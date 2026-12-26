import re
from typing import Any, Dict, List, Optional, Tuple

import yaml

VALID_SEVERITIES = {"info", "low", "medium", "high", "critical", "unknown"}
VOLATILE_HEADERS = {"host", "content-length", "cookie", "authorization", "connection", "accept-encoding", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"}


def slugify_id(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9\-_]+", "-", raw.strip().lower()).strip("-")
    return cleaned or "custom-http-detection"


def parse_raw_http(raw_request: str) -> Dict[str, Any]:
    normalized = raw_request.replace("\r\n", "\n").lstrip("\n")
    if "\n\n" in normalized:
        head_block, body = normalized.split("\n\n", 1)
    else:
        head_block, body = normalized, ""

    lines = [ln for ln in head_block.split("\n") if ln.strip()]
    if not lines:
        raise ValueError("Empty HTTP request input.")

    req_line = lines[0].strip()
    parts = req_line.split()
    if len(parts) < 2:
        raise ValueError(f"Malformed HTTP request line: {req_line}")

    method = parts[0].upper()
    path = parts[1]
    if not path.startswith("/"):
        path = "/" + path

    headers: List[Tuple[str, str]] = []
    for hline in lines[1:]:
        if ":" in hline:
            k, v = hline.split(":", 1)
            headers.append((k.strip(), v.strip()))

    return {
        "method": method,
        "path": path,
        "headers": headers,
        "body": body.strip(),
    }


def extract_response_indicators(raw_response: str) -> Tuple[int, List[str], Optional[str]]:
    if not raw_response or not raw_response.strip():
        return 200, [], None

    normalized = raw_response.replace("\r\n", "\n").lstrip("\n")
    if "\n\n" in normalized:
        head_block, body = normalized.split("\n\n", 1)
    else:
        head_block, body = normalized, ""

    status_code = 200
    lines = head_block.split("\n")
    if lines:
        m = re.match(r"^HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0].strip())
        if m:
            status_code = int(m.group(1))

    content_type = None
    for hline in lines[1:]:
        if ":" in hline:
            k, v = hline.split(":", 1)
            if k.strip().lower() == "content-type":
                content_type = v.strip().split(";")[0].strip()

    words: List[str] = []
    for candidate_line in body.splitlines():
        s = candidate_line.strip()
        if 4 <= len(s) <= 80 and s not in ("{", "}", "[]", "<html>", "</html>", "<body>", "</body>"):
            words.append(s)
            if len(words) >= 2:
                break

    return status_code, words, content_type


def generate_nuclei_template(
    raw_request: str,
    raw_response: str = "",
    template_id: str = "custom-exposure-check",
    name: str = "Custom Web Vulnerability / Exposure Check",
    author: str = "secrule-forge",
    severity: str = "medium",
    description: str = "",
    tags: str = "custom,exposure",
    match_words: Optional[List[str]] = None,
    match_status: Optional[int] = None,
) -> str:
    parsed = parse_raw_http(raw_request)
    inferred_status, inferred_words, inferred_ct = extract_response_indicators(raw_response)

    final_id = slugify_id(template_id)
    final_sev = severity.lower().strip() if severity.lower().strip() in VALID_SEVERITIES else "medium"
    final_status = match_status if match_status is not None else inferred_status
    final_words = [w for w in (match_words or inferred_words) if w]

    kept_headers = [
        (k, v)
        for k, v in parsed["headers"]
        if k.lower() not in VOLATILE_HEADERS
    ]

    info_block: Dict[str, Any] = {
        "name": name.strip() or "Custom Detection",
        "author": author.strip() or "secrule-forge",
        "severity": final_sev,
        "description": description.strip() or f"Detects anomalous response on {parsed['method']} {parsed['path']}.",
        "metadata": {"max-request": 1},
        "tags": ",".join([t.strip() for t in tags.split(",") if t.strip()]) or "custom",
    }

    http_entry: Dict[str, Any] = {}
    if kept_headers or parsed["body"]:
        raw_lines = [f"{parsed['method']} {parsed['path']} HTTP/1.1", "Host: {{Hostname}}"]
        for hk, hv in kept_headers:
            raw_lines.append(f"{hk}: {hv}")
        raw_payload = "\n".join(raw_lines)
        if parsed["body"]:
            raw_payload += "\n\n" + parsed["body"]
        http_entry["raw"] = [raw_payload]
    else:
        http_entry["method"] = parsed["method"]
        http_entry["path"] = [f"{{{{BaseURL}}}}{parsed['path']}"]

    matchers: List[Dict[str, Any]] = []
    if final_words:
        word_matcher: Dict[str, Any] = {
            "type": "word",
            "part": "body",
            "words": final_words,
        }
        if len(final_words) > 1:
            word_matcher["condition"] = "and"
        matchers.append(word_matcher)
    elif inferred_ct:
        matchers.append({"type": "word", "part": "header", "words": [inferred_ct]})
    else:
        matchers.append({"type": "word", "part": "body", "words": ["REPLACE_WITH_UNIQUE_BODY_MARKER"]})

    matchers.append({"type": "status", "status": [final_status]})

    http_entry["matchers-condition"] = "and"
    http_entry["matchers"] = matchers

    doc = {
        "id": final_id,
        "info": info_block,
        "http": [http_entry],
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True, default_flow_style=False)


def lint_nuclei_yaml(yaml_text: str) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []

    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return {"valid": False, "rule_type": "nuclei", "score": 0, "errors": [f"YAML syntax error: {exc}"], "warnings": []}

    if not isinstance(doc, dict):
        return {"valid": False, "rule_type": "nuclei", "score": 0, "errors": ["Root YAML document must be a mapping."], "warnings": []}

    for req_key in ("id", "info"):
        if req_key not in doc:
            errors.append(f"Missing required top-level field '{req_key}'.")

    tid = doc.get("id")
    if isinstance(tid, str) and not re.match(r"^[a-z0-9][a-z0-9\-_]*$", tid):
        warnings.append(f"Template id '{tid}' should be lowercase alphanumeric with hyphens (nuclei-templates convention).")

    if "requests" in doc and "http" not in doc:
        warnings.append("Deprecated 'requests:' block detected; migrate to 'http:' for Nuclei v3+ upstream PRs.")

    protocol_keys = {"http", "requests", "dns", "network", "headless", "file", "ssl", "websocket", "code", "javascript"}
    if not (protocol_keys & set(doc.keys())):
        errors.append("Missing protocol request block (e.g., 'http:', 'dns:', 'network:').")

    info = doc.get("info")
    if isinstance(info, dict):
        for field in ("name", "author", "severity"):
            if not info.get(field):
                errors.append(f"Missing required 'info.{field}' field.")
        sev = str(info.get("severity", "")).lower()
        if sev and sev not in VALID_SEVERITIES:
            errors.append(f"Invalid info.severity '{sev}'. Allowed: {sorted(VALID_SEVERITIES)}.")
        if not info.get("tags"):
            warnings.append("Missing 'info.tags'; upstream nuclei-templates PRs require descriptive tags.")
    else:
        errors.append("'info' must be a mapping.")

    http_blocks = doc.get("http") or doc.get("requests") or []
    if isinstance(http_blocks, list):
        for idx, block in enumerate(http_blocks, start=1):
            if not isinstance(block, dict):
                continue
            matchers = block.get("matchers")
            if not matchers or not isinstance(matchers, list):
                errors.append(f"http[{idx}] defines no 'matchers' list.")
                continue
            types = {m.get("type") for m in matchers if isinstance(m, dict)}
            if types == {"status"}:
                warnings.append(
                    f"http[{idx}] matches ONLY HTTP status code (high false-positive risk; rejected by nuclei-templates CI)."
                )
            if len(matchers) > 1 and block.get("matchers-condition") != "and":
                warnings.append(
                    f"http[{idx}] has multiple matchers without 'matchers-condition: and' (defaults to OR, may cause false positives)."
                )
            for m in matchers:
                if isinstance(m, dict) and "REPLACE_WITH_UNIQUE_BODY_MARKER" in str(m.get("words", [])):
                    warnings.append(f"http[{idx}] still contains placeholder word 'REPLACE_WITH_UNIQUE_BODY_MARKER'.")

    score = max(0, 100 - len(errors) * 35 - len(warnings) * 12)
    return {
        "valid": len(errors) == 0,
        "rule_type": "nuclei",
        "score": score,
        "errors": errors,
        "warnings": warnings,
    }
