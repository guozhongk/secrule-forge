import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .nuclei_engine import generate_nuclei_template
from .sigma_engine import generate_sigma_rule
from .web import auto_lint_yaml, create_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secrule-forge",
        description="Nuclei v3 & SigmaHQ detection rule generator, PR linter, and local Web Studio.",
    )
    parser.add_argument("--version", action="version", version=f"secrule-forge {__version__}")
    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Start the SecRule Forge Web Studio")
    serve_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    serve_p.add_argument("--port", type=int, default=8787, help="Bind port (default: 8787)")

    n_p = sub.add_parser("http2nuclei", help="Convert raw HTTP request file to Nuclei v3 YAML")
    n_p.add_argument("request_file", help="Path to raw HTTP request text file")
    n_p.add_argument("--response-file", help="Optional raw HTTP response file")
    n_p.add_argument("--id", default="custom-http-check", help="Nuclei template ID")
    n_p.add_argument("--name", default="Custom HTTP Detection", help="Template display name")
    n_p.add_argument("--severity", default="medium", help="Severity (info/low/medium/high/critical)")
    n_p.add_argument("--tags", default="custom,web", help="Comma-separated tags")

    s_p = sub.add_parser("log2sigma", help="Convert JSON/Syslog/EDR log file to SigmaHQ YAML")
    s_p.add_argument("log_file", help="Path to sample log event file")
    s_p.add_argument("--title", default="Suspicious Log Event Detection", help="Sigma rule title")
    s_p.add_argument("--level", default="high", help="Sigma severity level")

    l_p = sub.add_parser("lint", help="Validate a Nuclei or Sigma YAML rule for upstream PR readiness")
    l_p.add_argument("rule_file", help="Path to YAML rule file")
    l_p.add_argument("--type", choices=["auto", "nuclei", "sigma"], default="auto", help="Rule format")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        server = create_server(args.host, args.port)
        actual_port = server.server_address[1]
        print(f"SecRule Forge Web Studio listening on http://{args.host}:{actual_port}")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    if args.command == "http2nuclei":
        raw_req = Path(args.request_file).read_text(encoding="utf-8")
        raw_resp = Path(args.response_file).read_text(encoding="utf-8") if args.response_file else ""
        print(
            generate_nuclei_template(
                raw_request=raw_req,
                raw_response=raw_resp,
                template_id=args.id,
                name=args.name,
                severity=args.severity,
                tags=args.tags,
            ),
            end="",
        )
        return 0

    if args.command == "log2sigma":
        raw_log = Path(args.log_file).read_text(encoding="utf-8")
        print(generate_sigma_rule(raw_log, title=args.title, level=args.level), end="")
        return 0

    if args.command == "lint":
        raw_yaml = Path(args.rule_file).read_text(encoding="utf-8")
        res = auto_lint_yaml(raw_yaml, args.type)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
