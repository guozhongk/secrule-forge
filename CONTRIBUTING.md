# Contributing to secrule-forge

Contributions are welcome — including new MITRE ATT&CK inference mappings, Nuclei v3 / SigmaHQ lint rules, and Web Studio improvements.

## Development Workflow

```bash
python3 -m unittest discover -s tests -v
python3 -m secrule_forge http2nuclei examples/sample_http.req --response-file examples/sample_http.resp
python3 -m secrule_forge log2sigma examples/sample_edr.json
```

## Guidelines
- Keep generated templates aligned with upstream `projectdiscovery/nuclei-templates` (v3 `http:` syntax) and `SigmaHQ/sigma` schemas.
- Add unit tests in `tests/test_secrule_forge.py` for every new lint rule or parser improvement.
