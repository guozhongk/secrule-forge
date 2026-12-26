import json
import threading
import unittest
import urllib.request

from secrule_forge.nuclei_engine import generate_nuclei_template, lint_nuclei_yaml
from secrule_forge.sigma_engine import generate_sigma_rule, lint_sigma_yaml
from secrule_forge.web import create_server


class TestSecRuleForge(unittest.TestCase):
    def test_http_to_nuclei_generation_and_linter(self) -> None:
        raw_req = "GET /actuator/env HTTP/1.1\nHost: demo.local\nX-Custom-Probe: 1\n"
        raw_resp = 'HTTP/1.1 200 OK\nContent-Type: application/json\n\n{"activeProfiles":["prod"]}\n'
        yml = generate_nuclei_template(
            raw_request=raw_req,
            raw_response=raw_resp,
            template_id="Spring Actuator Env",
            name="Spring Actuator Env Exposure",
            severity="high",
            tags="springboot,exposure",
        )
        lint = lint_nuclei_yaml(yml)
        self.assertTrue(lint["valid"])
        self.assertEqual(lint["score"], 100)
        self.assertIn("id: spring-actuator-env", yml)

    def test_nuclei_linter_catches_status_only_false_positive_and_deprecated_requests(self) -> None:
        bad_rule = """
id: Bad_ID
info:
  name: Status Only Check
  author: tester
  severity: low
requests:
  - method: GET
    path:
      - "{{BaseURL}}/admin"
    matchers:
      - type: status
        status:
          - 200
"""
        lint = lint_nuclei_yaml(bad_rule)
        self.assertTrue(lint["valid"])
        self.assertGreaterEqual(len(lint["warnings"]), 3)
        self.assertLess(lint["score"], 80)

    def test_sigma_generation_mitre_mapping_and_linter(self) -> None:
        sample = json.dumps(
            {
                "EventID": 1,
                "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                "CommandLine": "powershell.exe -enc SQBFAFgA",
            }
        )
        yml = generate_sigma_rule(sample, title="Encoded PowerShell Execution", level="high")
        lint = lint_sigma_yaml(yml)
        self.assertTrue(lint["valid"])
        self.assertEqual(lint["score"], 100)
        self.assertIn("attack.t1059", yml)

    def test_web_studio_http_endpoints(self) -> None:
        server = create_server("127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(f"http://127.0.0.1:{port}/api/health", timeout=5) as resp:
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")

            with opener.open(f"http://127.0.0.1:{port}/", timeout=5) as html_resp:
                html = html_resp.read().decode("utf-8")
                self.assertIn("SecRule Forge", html)

            req_payload = json.dumps(
                {
                    "raw_request": "GET /api/v1/debug HTTP/1.1\nHost: example.com",
                    "raw_response": "HTTP/1.1 200 OK\n\ndebug_secret_dump_enabled",
                    "template_id": "debug-endpoint-leak",
                    "severity": "high",
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/nuclei/generate",
                data=req_payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with opener.open(req, timeout=5) as gen_resp:
                body = json.loads(gen_resp.read().decode("utf-8"))
                self.assertTrue(body["lint"]["valid"])
                self.assertIn("debug_secret_dump_enabled", body["yaml"])
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
