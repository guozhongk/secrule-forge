import datetime
import json
import re
import uuid
from typing import Any, Dict, List, Tuple

import yaml

VALID_SIGMA_LEVELS = {"informational", "low", "medium", "high", "critical"}

ATTACK_MAPPINGS: List[Tuple[re.Pattern, List[str]]] = [
    (
        re.compile(r"(?:powershell|pwsh|cmd\.exe|/bin/bash|/bin/sh|-enc\b|encodedcommand|invoke-expression|iex\b)", re.I),
        ["attack.execution", "attack.t1059"],
    ),
    (
        re.compile(r"(?:\.\./|\.\.\\|union\s+select|\$\{jndi:|/etc/passwd|wp-admin|/actuator/env)", re.I),
        ["attack.initial_access", "attack.t1190"],
    ),
    (
        re.compile(r"(?:lsass|mimikatz|sekurlsa|/etc/shadow|ntds\.dit|procdump)", re.I),
        ["attack.credential_access", "attack.t1003"],
    ),
    (
        re.compile(r"(?:schtasks|crontab|/etc/cron|HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run)", re.I),
        ["attack.persistence", "attack.t1053"],
    ),
    (
        re.compile(r"(?:failed\s+password|invalid\s+user|authentication\s+failure|eventid[\"':=\s]+4625)", re.I),
        ["attack.credential_access", "attack.t1110"],
    ),
]

PRIORITY_LOG_KEYS = (
    "EventID",
    "event_id",
    "Image",
    "ParentImage",
    "CommandLine",
    "command",
    "cmd",
    "exe",
    "method",
    "cs-method",
    "url",
    "uri",
    "path",
    "cs-uri-stem",
    "cs-uri-query",
    "status",
    "sc-status",
    "User",
    "user",
    "action",
)

KV_PAIR_RE = re.compile(r'([A-Za-z0-9_.\-]+)=(?:"([^"]+)"|\'([^\']+)\'|([^\s,]+))')


def infer_mitre_tags(raw_text: str) -> List[str]:
    tags: List[str] = []
    for pat, mapped in ATTACK_MAPPINGS:
        if pat.search(raw_text):
            for t in mapped:
                if t not in tags:
                    tags.append(t)
    return tags or ["attack.execution"]


def infer_logsource(fields: Dict[str, Any], raw_text: str) -> Dict[str, str]:
    keys_lower = {k.lower() for k in fields}
    if {"image", "commandline"} & keys_lower or "powershell" in raw_text.lower() or "cmd.exe" in raw_text.lower():
        return {"category": "process_creation", "product": "windows"}
    if {"method", "url", "uri", "path", "cs-uri-stem"} & keys_lower or "HTTP/1." in raw_text:
        return {"category": "webserver"}
    if "sshd" in raw_text.lower() or "/bin/" in raw_text:
        return {"product": "linux", "service": "syslog"}
    return {"category": "application"}


def parse_log_fields(log_sample: str) -> Dict[str, Any]:
    text = log_sample.strip()
    if not text:
        raise ValueError("Empty log sample input.")

    # 1. Try JSON object (or first JSON line)
    first_line = text.splitlines()[0].strip()
    for candidate in (text, first_line):
        if candidate.startswith("{") and candidate.endswith("}"):
            try:
                parsed = json.loads(candidate)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                pass

    # 2. Try key=value pairs (Syslog / Auditd / CEF / Firewall logs)
    kv_matches = KV_PAIR_RE.findall(text)
    if kv_matches:
        extracted: Dict[str, Any] = {}
        for key, dq, sq, bare in kv_matches:
            val = dq or sq or bare
            extracted[key] = int(val) if val.isdigit() else val
        if extracted:
            return extracted

    # 3. Fallback keyword extraction from raw line
    tokens = [tok.strip("\"'") for tok in text.split() if len(tok.strip("\"'")) >= 4]
    interesting = [t for t in tokens if not re.match(r"^\d{2,4}[-/:]\d{2}", t)][:3]
    return {"keywords": interesting or [text[:64]]}


def generate_sigma_rule(
    log_sample: str,
    title: str = "Suspicious Event Pattern Detection",
    author: str = "secrule-forge",
    level: str = "high",
    description: str = "",
) -> str:
    fields = parse_log_fields(log_sample)
    tags = infer_mitre_tags(log_sample)
    logsource = infer_logsource(fields, log_sample)
    final_level = level.lower().strip() if level.lower().strip() in VALID_SIGMA_LEVELS else "high"

    selection: Dict[str, Any] = {}
    if "keywords" in fields and len(fields) == 1:
        selection = {"keywords": fields["keywords"]}
    else:
        for k in PRIORITY_LOG_KEYS:
            if k in fields and fields[k] not in ("", None):
                val = fields[k]
                if isinstance(val, str) and len(val) > 24 and (" " in val or "/" in val or "\\" in val):
                    selection[f"{k}|contains"] = val
                else:
                    selection[k] = val
        if not selection:
            for k, val in list(fields.items())[:4]:
                if isinstance(val, (str, int, float, bool)) and val != "":
                    selection[k] = val

    rule_doc: Dict[str, Any] = {
        "title": title.strip() or "Suspicious Activity Detection",
        "id": str(uuid.uuid4()),
        "status": "experimental",
        "description": description.strip() or "Auto-generated Sigma detection rule from observed event sample.",
        "author": author.strip() or "secrule-forge",
        "date": datetime.date.today().strftime("%Y/%m/%d"),
        "tags": tags,
        "logsource": logsource,
        "detection": {
            "selection": selection["keywords"] if list(selection.keys()) == ["keywords"] else selection,
            "condition": "selection",
        },
        "falsepositives": ["Legitimate administrative maintenance scripts"],
        "level": final_level,
    }
    return yaml.safe_dump(rule_doc, sort_keys=False, allow_unicode=True, default_flow_style=False)


UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)


def lint_sigma_yaml(yaml_text: str) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []

    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return {"valid": False, "rule_type": "sigma", "score": 0, "errors": [f"YAML syntax error: {exc}"], "warnings": []}

    if not isinstance(doc, dict):
        return {"valid": False, "rule_type": "sigma", "score": 0, "errors": ["Root YAML document must be a mapping."], "warnings": []}

    for req in ("title", "logsource", "detection"):
        if req not in doc:
            errors.append(f"Missing required Sigma field '{req}'.")

    rule_id = doc.get("id")
    if not rule_id:
        warnings.append("Missing 'id' UUIDv4 (required for SigmaHQ upstream PRs).")
    elif not UUID_RE.match(str(rule_id)):
        errors.append(f"Invalid 'id' value '{rule_id}': Sigma requires a valid UUID.")

    logsource = doc.get("logsource")
    if isinstance(logsource, dict):
        if not ({k for k in ("category", "product", "service")} & set(logsource.keys())):
            errors.append("'logsource' must specify at least one of 'category', 'product', or 'service'.")
    else:
        errors.append("'logsource' must be a mapping.")

    detection = doc.get("detection")
    if isinstance(detection, dict):
        if "condition" not in detection:
            errors.append("'detection' block is missing required 'condition' expression.")
        if len(detection.keys()) <= 1:
            errors.append("'detection' block has no search identifiers besides 'condition'.")
    else:
        errors.append("'detection' must be a mapping.")

    level = str(doc.get("level", "")).lower()
    if not level:
        warnings.append("Missing 'level' severity (informational/low/medium/high/critical).")
    elif level not in VALID_SIGMA_LEVELS:
        errors.append(f"Invalid Sigma level '{level}'.")

    tags = doc.get("tags") or []
    if not tags:
        warnings.append("No MITRE ATT&CK 'tags' specified (e.g., attack.execution, attack.t1059).")
    elif isinstance(tags, list):
        for t in tags:
            if not str(t).startswith(("attack.", "cve.", "detection.", "car.")):
                warnings.append(f"Tag '{t}' does not follow SigmaHQ namespace prefix (attack.*, cve.*, detection.*).")

    score = max(0, 100 - len(errors) * 35 - len(warnings) * 10)
    return {
        "valid": len(errors) == 0,
        "rule_type": "sigma",
        "score": score,
        "errors": errors,
        "warnings": warnings,
    }
