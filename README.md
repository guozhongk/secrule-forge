# secrule-forge

**Local-First Web Workbench & CLI for ProjectDiscovery `nuclei-templates` (v3) and `SigmaHQ` Detection Engineering — with Upstream PR Quality Gate & AI Copilot.**

[![License: MIT](https://img.shields.io/badge/License-MIT-emerald.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-3776AB.svg)](pyproject.toml)
[![Ecosystem](https://img.shields.io/badge/Ecosystem-Nuclei%20v3%20%7C%20SigmaHQ-10b981.svg)](#features)

[English](#features) | [中文说明](#中文说明)

---

## Features

Built as a companion developer workbench for contributors to **[projectdiscovery/nuclei-templates](https://github.com/projectdiscovery/nuclei-templates)** and **[SigmaHQ/sigma](https://github.com/SigmaHQ/sigma)**:

1. **Raw HTTP Packet &rarr; Nuclei v3 YAML**: Converts Burp Suite / `curl` HTTP request & response captures into clean Nuclei v3 templates (`http:` block, stripped volatile headers, automatic body/header + status `and` matchers).
2. **Log Event &rarr; SigmaHQ Rule + MITRE ATT&CK Mapper**: Parses JSON EDR events, Syslog/Auditd `key=value` logs, or raw command strings into valid Sigma rules with UUIDv4 IDs and inferred `attack.tXXXX` technique tags.
3. **Upstream PR Linter & False-Positive Scorer**: Catches the exact issues that get `nuclei-templates` and `sigma` PRs rejected (e.g., deprecated `requests:` blocks, status-200-only false-positive matchers, missing `matchers-condition: and`, invalid Sigma UUIDs or logsource blocks).
4. **Offline-Ready Web Studio + Optional LLM Copilot**: Air-gapped dark-mode Web UI (`secrule-forge serve`), with optional one-click rule hardening via local **Ollama** (`http://127.0.0.1:11434`) or any OpenAI-compatible API (`OPENAI_API_KEY` / `DASHSCOPE_API_KEY`).

## Quick Start

```bash
pip install -e .

# Launch the interactive Web Workbench at http://127.0.0.1:8787
secrule-forge serve --port 8787

# CLI: Convert raw HTTP packet to Nuclei v3 YAML
secrule-forge http2nuclei capture.req --response-file capture.resp --id spring-env-leak --severity high

# CLI: Convert EDR/Syslog sample to Sigma YAML
secrule-forge log2sigma event.json --title "Suspicious Encoded PowerShell" --level high

# CLI: Lint an existing Nuclei or Sigma rule before opening an upstream GitHub PR
secrule-forge lint my-template.yaml
```

---

## 中文说明

`secrule-forge` 是一款围绕开源安全两大核心规则生态 —— **ProjectDiscovery Nuclei (`nuclei-templates`)** 与 **SigmaHQ (`sigma`)** 打造的可视化规则锻造工作台与上游 PR 质量检测工具：

- **双模驱动（离线确定性引擎 + 本地/云端大模型增强）**：无需 API Key 即可离线将原始 HTTP 请求/响应对转换为符合 Nuclei v3 规范的 YAML 模板，或将 JSON/Syslog 日志转化为自动标注 **MITRE ATT&CK 战术标签** 的 Sigma 规则；同时支持一键调用本地 `Ollama` 或百炼 DashScope / OpenAI 接口优化正则与降噪。
- **上游开源贡献友好**：内置针对 `nuclei-templates` 与 `SigmaHQ` 社区 PR 审核标准的静态 Linter（如拦截仅匹配 `status: 200` 的高误报规则、废弃的 `requests:` 字段等），非常适合日常产出高质量安全规则并向头部开源仓库提交 PR。
