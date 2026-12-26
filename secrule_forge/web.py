import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict

import yaml

from . import __version__
from .ai_copilot import refine_rule_with_ai
from .nuclei_engine import generate_nuclei_template, lint_nuclei_yaml
from .sigma_engine import generate_sigma_rule, lint_sigma_yaml


def auto_lint_yaml(yaml_text: str, rule_type: str = "auto") -> Dict[str, Any]:
    chosen = rule_type.lower().strip()
    if chosen == "auto":
        try:
            doc = yaml.safe_load(yaml_text)
        except yaml.YAMLError as exc:
            return {"valid": False, "rule_type": "unknown", "score": 0, "errors": [f"YAML syntax error: {exc}"], "warnings": []}
        if isinstance(doc, dict) and ("logsource" in doc or "detection" in doc):
            chosen = "sigma"
        else:
            chosen = "nuclei"
    if chosen == "sigma":
        return lint_sigma_yaml(yaml_text)
    return lint_nuclei_yaml(yaml_text)


HTML_UI = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>SecRule Forge — Nuclei v3 & SigmaHQ Detection Studio</title>
<style>
  :root {
    --bg: #0b1120;
    --panel: #111827;
    --border: #1f2937;
    --accent: #10b981;
    --accent-hover: #059669;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, monospace;
    background: var(--bg); color: var(--text); line-height: 1.5;
  }
  header {
    padding: 16px 28px; border-bottom: 1px solid var(--border);
    display: flex; justify-content: space-between; align-items: center; background: #0f172a;
  }
  header h1 { margin: 0; font-size: 18px; letter-spacing: 0.4px; }
  header span.badge {
    font-size: 12px; padding: 3px 10px; border-radius: 999px;
    background: rgba(16,185,129,0.15); color: var(--accent); border: 1px solid rgba(16,185,129,0.35);
  }
  .container { max-width: 1260px; margin: 20px auto; padding: 0 20px; }
  .tabs { display: flex; gap: 10px; margin-bottom: 18px; }
  .tab-btn {
    padding: 9px 18px; border-radius: 8px; border: 1px solid var(--border);
    background: var(--panel); color: var(--muted); cursor: pointer; font-weight: 600;
  }
  .tab-btn.active { background: rgba(16,185,129,0.16); color: var(--accent); border-color: var(--accent); }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
  @media (max-width: 900px) { .grid { grid-template-columns: 1fr; } }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px;
  }
  .card h2 { margin: 0 0 12px; font-size: 15px; color: #f3f4f6; display: flex; justify-content: space-between; }
  label { display: block; font-size: 12px; color: var(--muted); margin: 8px 0 4px; }
  input, select, textarea {
    width: 100%; background: #090e1a; color: var(--text); border: 1px solid #283548;
    border-radius: 6px; padding: 9px 11px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px;
  }
  textarea { min-height: 175px; resize: vertical; }
  .row { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 10px; }
  .actions { display: flex; gap: 10px; margin-top: 14px; flex-wrap: wrap; }
  button.primary {
    background: var(--accent); color: #04130d; border: none; padding: 9px 16px;
    border-radius: 6px; font-weight: 700; cursor: pointer;
  }
  button.primary:hover { background: var(--accent-hover); }
  button.secondary {
    background: #1e293b; color: var(--text); border: 1px solid #334155;
    padding: 9px 14px; border-radius: 6px; cursor: pointer;
  }
  .lint-box {
    margin-top: 12px; padding: 11px 14px; border-radius: 8px; background: #090e1a;
    border: 1px solid var(--border); font-size: 12.5px;
  }
  .score-ok { color: var(--accent); font-weight: 700; }
  .score-warn { color: var(--warn); font-weight: 700; }
  .score-err { color: var(--err); font-weight: 700; }
  .hidden { display: none; }
</style>
</head>
<body>
<header>
  <h1>SecRule Forge <small style="color:#9ca3af;font-weight:400;">| Nuclei v3 & SigmaHQ Detection Workbench</small></h1>
  <span class="badge">Local-First + Ollama / OpenAI Ready</span>
</header>
<div class="container">
  <div class="tabs">
    <button class="tab-btn active" onclick="switchTab('nuclei', this)">HTTP Packet &rarr; Nuclei v3 YAML</button>
    <button class="tab-btn" onclick="switchTab('sigma', this)">Log Event &rarr; SigmaHQ Rule + ATT&amp;CK</button>
    <button class="tab-btn" onclick="switchTab('linter', this)">Upstream PR Rule Linter</button>
  </div>

  <div id="tab-nuclei" class="grid">
    <div class="card">
      <h2>Raw HTTP Capture <button class="secondary" style="padding:3px 9px;font-size:11px" onclick="loadNucleiDemo()">Load Sample</button></h2>
      <div class="row">
        <div><label>Template ID</label><input id="n-id" value="spring-actuator-env-exposure" /></div>
        <div><label>Severity</label>
          <select id="n-sev"><option>info</option><option>low</option><option>medium</option><option selected>high</option><option>critical</option></select>
        </div>
        <div><label>Tags</label><input id="n-tags" value="springboot,actuator,exposure,misconfig" /></div>
      </div>
      <label>Rule Title</label>
      <input id="n-name" value="Spring Boot Actuator Env Configuration Exposure" />
      <label>Raw HTTP Request (Burp / curl)</label>
      <textarea id="n-req"></textarea>
      <label>Raw HTTP Response (optional, auto-extracts status &amp; body indicators)</label>
      <textarea id="n-resp" style="min-height:115px"></textarea>
      <div class="actions">
        <button class="primary" onclick="generateNuclei()">Forge Nuclei Template</button>
        <button class="secondary" onclick="aiRefine('n-out', 'n-lint')">AI Copilot Harden (Ollama/API)</button>
      </div>
    </div>
    <div class="card">
      <h2>Generated Nuclei v3 YAML <button class="secondary" style="padding:3px 9px;font-size:11px" onclick="copyOut('n-out')">Copy YAML</button></h2>
      <textarea id="n-out" style="min-height:360px" placeholder="Generated Nuclei v3 YAML will appear here..."></textarea>
      <div id="n-lint" class="lint-box">Upstream PR Quality Gate: waiting for generation...</div>
    </div>
  </div>

  <div id="tab-sigma" class="grid hidden">
    <div class="card">
      <h2>Observed Log / EDR Sample <button class="secondary" style="padding:3px 9px;font-size:11px" onclick="loadSigmaDemo()">Load Sample</button></h2>
      <div class="row">
        <div style="grid-column: span 2;"><label>Sigma Rule Title</label><input id="s-title" value="Suspicious Encoded PowerShell Execution" /></div>
        <div><label>Level</label>
          <select id="s-level"><option>low</option><option>medium</option><option selected>high</option><option>critical</option></select>
        </div>
      </div>
      <label>JSON / Syslog / Auditd / Windows Event Log Snippet</label>
      <textarea id="s-log" style="min-height:245px"></textarea>
      <div class="actions">
        <button class="primary" onclick="generateSigma()">Forge Sigma Rule + ATT&amp;CK Tags</button>
        <button class="secondary" onclick="aiRefine('s-out', 's-lint')">AI Copilot Harden (Ollama/API)</button>
      </div>
    </div>
    <div class="card">
      <h2>Generated SigmaHQ YAML <button class="secondary" style="padding:3px 9px;font-size:11px" onclick="copyOut('s-out')">Copy YAML</button></h2>
      <textarea id="s-out" style="min-height:360px" placeholder="Generated Sigma YAML will appear here..."></textarea>
      <div id="s-lint" class="lint-box">SigmaHQ Schema &amp; ATT&amp;CK Check: waiting for generation...</div>
    </div>
  </div>

  <div id="tab-linter" class="grid hidden">
    <div class="card">
      <h2>Paste Existing Nuclei or Sigma YAML</h2>
      <textarea id="l-in" style="min-height:360px" placeholder="Paste any Nuclei template or Sigma rule YAML before submitting a GitHub PR..."></textarea>
      <div class="actions">
        <button class="primary" onclick="runStandaloneLint()">Validate &amp; Score Rule</button>
      </div>
    </div>
    <div class="card">
      <h2>PR Readiness &amp; False-Positive Audit</h2>
      <div id="l-out" class="lint-box" style="min-height:360px">Paste a rule on the left and click Validate.</div>
    </div>
  </div>
</div>

<script>
function switchTab(name, btn) {
  ['nuclei', 'sigma', 'linter'].forEach(t => {
    document.getElementById('tab-' + t).classList.toggle('hidden', t !== name);
  });
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
}

function loadNucleiDemo() {
  document.getElementById('n-req').value =
    "GET /actuator/env HTTP/1.1\\nHost: target.example.com\\nAccept: application/json\\nUser-Agent: Mozilla/5.0";
  document.getElementById('n-resp').value =
    "HTTP/1.1 200 OK\\nContent-Type: application/vnd.spring-boot.actuator.v3+json\\n\\n{\\n  \\"activeProfiles\\": [\\"prod\\"],\\n  \\"propertySources\\": []\\n}";
}

function loadSigmaDemo() {
  document.getElementById('s-log').value = JSON.stringify({
    "EventID": 1,
    "Image": "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
    "ParentImage": "C:\\\\Windows\\\\System32\\\\cmd.exe",
    "CommandLine": "powershell.exe -NoP -NonI -W Hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA",
    "User": "CORP\\\\svc_web"
  }, null, 2);
}

function renderLint(elId, lint, extraNote) {
  const el = document.getElementById(elId);
  const cls = !lint.valid ? 'score-err' : (lint.warnings.length ? 'score-warn' : 'score-ok');
  let html = `<div>Type: <b>${lint.rule_type.toUpperCase()}</b> | Quality Score: <span class="${cls}">${lint.score}/100</span> | Valid: <b>${lint.valid ? 'YES' : 'NO'}</b></div>`;
  if (lint.errors.length) {
    html += `<div style="color:#ef4444;margin-top:6px">Errors:<br/>- ${lint.errors.join('<br/>- ')}</div>`;
  }
  if (lint.warnings.length) {
    html += `<div style="color:#f59e0b;margin-top:6px">Warnings:<br/>- ${lint.warnings.join('<br/>- ')}</div>`;
  }
  if (!lint.errors.length && !lint.warnings.length) {
    html += `<div style="color:#10b981;margin-top:6px">All upstream schema and anti-false-positive checks passed.</div>`;
  }
  if (extraNote) {
    html += `<div style="color:#93c5fd;margin-top:6px">AI Copilot: ${extraNote}</div>`;
  }
  el.innerHTML = html;
}

async function generateNuclei() {
  const res = await fetch('/api/nuclei/generate', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      raw_request: document.getElementById('n-req').value,
      raw_response: document.getElementById('n-resp').value,
      template_id: document.getElementById('n-id').value,
      name: document.getElementById('n-name').value,
      severity: document.getElementById('n-sev').value,
      tags: document.getElementById('n-tags').value
    })
  });
  const data = await res.json();
  if (data.error) { alert(data.error); return; }
  document.getElementById('n-out').value = data.yaml;
  renderLint('n-lint', data.lint);
}

async function generateSigma() {
  const res = await fetch('/api/sigma/generate', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      log_sample: document.getElementById('s-log').value,
      title: document.getElementById('s-title').value,
      level: document.getElementById('s-level').value
    })
  });
  const data = await res.json();
  if (data.error) { alert(data.error); return; }
  document.getElementById('s-out').value = data.yaml;
  renderLint('s-lint', data.lint);
}

async function runStandaloneLint() {
  const res = await fetch('/api/lint', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ yaml: document.getElementById('l-in').value, rule_type: 'auto' })
  });
  const data = await res.json();
  renderLint('l-out', data);
}

async function aiRefine(outId, lintId) {
  const yamlText = document.getElementById(outId).value;
  if (!yamlText.trim()) { alert('Generate or paste a YAML rule first.'); return; }
  const res = await fetch('/api/ai/refine', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ yaml: yamlText })
  });
  const data = await res.json();
  document.getElementById(outId).value = data.refined_yaml;
  renderLint(lintId, data.lint, data.explanation);
}

function copyOut(id) {
  navigator.clipboard.writeText(document.getElementById(id).value);
}

loadNucleiDemo();
loadSigmaDemo();
</script>
</body>
</html>
"""


class SecRuleRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read_json(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
        return json.loads(body)

    def do_GET(self) -> None:
        if self.path == "/api/health":
            self._send_json(200, {"status": "ok", "service": "secrule-forge", "version": __version__})
            return
        if self.path in ("/", "/index.html"):
            raw = HTML_UI.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        self._send_json(404, {"error": "Not found"})

    def do_POST(self) -> None:
        try:
            payload = self._read_json()
        except json.JSONDecodeError:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        if self.path == "/api/nuclei/generate":
            try:
                yml = generate_nuclei_template(
                    raw_request=payload.get("raw_request", ""),
                    raw_response=payload.get("raw_response", ""),
                    template_id=payload.get("template_id", "custom-check"),
                    name=payload.get("name", "Custom Detection"),
                    author=payload.get("author", "secrule-forge"),
                    severity=payload.get("severity", "medium"),
                    tags=payload.get("tags", "custom"),
                )
                self._send_json(200, {"yaml": yml, "lint": lint_nuclei_yaml(yml)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/sigma/generate":
            try:
                yml = generate_sigma_rule(
                    log_sample=payload.get("log_sample", ""),
                    title=payload.get("title", "Suspicious Event Detection"),
                    author=payload.get("author", "secrule-forge"),
                    level=payload.get("level", "high"),
                )
                self._send_json(200, {"yaml": yml, "lint": lint_sigma_yaml(yml)})
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
            return

        if self.path == "/api/lint":
            result = auto_lint_yaml(payload.get("yaml", ""), payload.get("rule_type", "auto"))
            self._send_json(200, result)
            return

        if self.path == "/api/ai/refine":
            res = refine_rule_with_ai(
                yaml_text=payload.get("yaml", ""),
                instruction=payload.get("instruction", "Reduce false positives and polish metadata."),
                model=payload.get("model", "qwen2.5:7b"),
            )
            res["lint"] = auto_lint_yaml(res["refined_yaml"], "auto")
            self._send_json(200, res)
            return

        self._send_json(404, {"error": "Unknown API endpoint"})


def create_server(host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), SecRuleRequestHandler)
