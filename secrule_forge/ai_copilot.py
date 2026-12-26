import json
import os
import re
import urllib.error
import urllib.request
from typing import Dict

SYSTEM_PROMPT = (
    "You are a Senior Detection Engineer contributing to ProjectDiscovery nuclei-templates "
    "and SigmaHQ. Refine the provided YAML detection rule according to the user's instruction, "
    "reducing false positives while keeping valid YAML syntax. Return ONLY the refined YAML inside "
    "a ```yaml ... ``` fenced block followed by one short explanation sentence."
)


def refine_rule_with_ai(
    yaml_text: str,
    instruction: str = "Harden matchers to minimize false positives and improve metadata descriptions.",
    model: str = "qwen2.5:7b",
    timeout: int = 18,
) -> Dict[str, str]:
    api_key = os.environ.get("OPENAI_API_KEY") or os.environ.get("DASHSCOPE_API_KEY")
    base_url = os.environ.get("OPENAI_BASE_URL", "").rstrip("/")
    prompt = f"Instruction: {instruction}\n\nCurrent Rule YAML:\n```yaml\n{yaml_text}\n```"

    if api_key:
        endpoint = f"{base_url or 'https://api.openai.com/v1'}/chat/completions"
        payload = {
            "model": model,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
            "temperature": 0.2,
        }
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
    else:
        ollama_host = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434").rstrip("/")
        endpoint = f"{ollama_host}/api/chat"
        payload = {
            "model": model,
            "stream": False,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        headers = {"Content-Type": "application/json"}

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    try:
        opener = (
            urllib.request.build_opener(urllib.request.ProxyHandler({}))
            if ("127.0.0.1" in endpoint or "localhost" in endpoint)
            else urllib.request.build_opener()
        )
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        raw_reply = ""
        if "choices" in data and data["choices"]:
            raw_reply = data["choices"][0]["message"]["content"]
        elif "message" in data:
            raw_reply = data["message"].get("content", "")

        m = re.search(r"```(?:yaml|yml)?\s*\n([\s\S]*?)```", raw_reply)
        refined_yaml = m.group(1).strip() if m else yaml_text.strip()
        explanation = re.sub(r"```(?:yaml|yml)?[\s\S]*?```", "", raw_reply).strip()
        return {
            "status": "ok",
            "refined_yaml": refined_yaml,
            "explanation": explanation or "Rule refined via LLM endpoint.",
        }
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {
            "status": "offline",
            "refined_yaml": yaml_text,
            "explanation": (
                f"LLM endpoint unreachable ({exc}). Deterministic rule preserved; "
                "start local Ollama (`ollama serve`) or set OPENAI_API_KEY / OPENAI_BASE_URL."
            ),
        }
