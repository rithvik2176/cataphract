"""Adapter for servers that speak the OpenAI chat-completions format (NVIDIA-hosted or self-hosted Nemotron, vLLM, ...).

llm.run_agent keeps one conversation format and one loop, so tool permissions, step limits and budgets are the same for
every provider. This module only translates a turn. Unlike the Anthropic API, these servers may not enforce a tool's
schema, so calls are checked here and a malformed one is handed back to the model instead of reaching a handler."""
from __future__ import annotations

import json
import time
from types import SimpleNamespace
from typing import Any, Dict, List, Optional

import httpx

from .. import config

MAX_TOKENS = 16000
ATTEMPTS = 4
_TYPES = {"string": str, "integer": int, "number": (int, float), "boolean": bool, "array": list, "object": dict}


def _llm():
    from . import llm
    return llm


def schema_problem(value: Any, schema: Dict, at: str = "input") -> Optional[str]:
    """First mismatch between a value and the subset of JSON Schema our tools use."""
    kind = schema.get("type")
    if kind and (not isinstance(value, _TYPES[kind]) or (kind in ("integer", "number") and isinstance(value, bool))):
        return f"{at} must be of type {kind}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{at} must be one of {', '.join(map(str, schema['enum']))}"
    if kind == "object":
        props = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                return f"{at}.{name} is missing"
        for name, v in value.items():
            if name in props:
                p = schema_problem(v, props[name], f"{at}.{name}")
                if p:
                    return p
            elif schema.get("additionalProperties") is False:
                return f"{at}.{name} is not a known field"
    if kind == "array":
        for i, v in enumerate(value):
            p = schema_problem(v, schema.get("items", {}), f"{at}[{i}]")
            if p:
                return p
    return None


def to_messages(system: str, messages: List[Dict]) -> List[Dict]:
    out: List[Dict] = [{"role": "system", "content": system}]
    for m in messages:
        if isinstance(m["content"], str):
            out.append({"role": m["role"], "content": m["content"]})
        elif m["role"] == "assistant":
            calls = [{"id": b.id, "type": "function", "function": {"name": b.name, "arguments": json.dumps(b.input)}}
                     for b in m["content"] if b.type == "tool_use"]
            text = "".join(b.text for b in m["content"] if b.type == "text")
            out.append({"role": "assistant", "content": text, **({"tool_calls": calls} if calls else {})})
        else:
            out += [{"role": "tool", "tool_call_id": r["tool_use_id"], "content": r["content"]} for r in m["content"]]
    return out


def _error_text(r: httpx.Response) -> str:
    try:
        body = r.json()
        err = body.get("error") or body.get("detail") or body.get("message") or ""
        text = str(err.get("message") or "") if isinstance(err, dict) else str(err)
    except Exception:
        text = ""
    if config.LLM_API_KEY:
        text = text.replace(config.LLM_API_KEY, "***")
    return text[:300]


class Client:
    def __init__(self):
        if not (config.LLM_BASE_URL and config.LLM_MODEL and config.LLM_API_KEY):
            raise _llm().LLMUnavailable("CATAPHRACT_LLM_BASE_URL, CATAPHRACT_LLM_MODEL and CATAPHRACT_LLM_API_KEY must all be set")
        # Redirects are not followed: the key and the customer's code go to the configured server only.
        self.http = httpx.Client(timeout=httpx.Timeout(600, connect=20), follow_redirects=False,
                                 headers={"Authorization": f"Bearer {config.LLM_API_KEY}"})

    def close(self):
        self.http.close()

    def _post(self, body: Dict) -> Dict:
        LLMError, LLMUnavailable = _llm().LLMError, _llm().LLMUnavailable
        for attempt in range(ATTEMPTS):
            last = attempt == ATTEMPTS - 1
            wait = float(2 ** attempt)
            try:
                r = self.http.post(f"{config.LLM_BASE_URL}/chat/completions", json=body)
            except httpx.HTTPError:
                if last:
                    raise LLMError("Could not reach the AI server")
                time.sleep(wait)
                continue
            if r.status_code == 200:
                try:
                    doc = r.json()
                except ValueError:
                    doc = None
                if not isinstance(doc, dict):
                    raise LLMError("The AI server's reply was not a JSON object")
                return doc
            if r.status_code in (401, 403):
                raise LLMUnavailable("The AI server rejected the credentials (CATAPHRACT_LLM_API_KEY)")
            if (r.status_code == 429 or r.status_code >= 500) and not last:
                try:
                    wait = min(20.0, max(0.0, float(r.headers.get("retry-after", wait))))
                except ValueError:
                    pass
                time.sleep(wait)
                continue
            if r.status_code == 429:
                raise LLMError("Rate limited by the AI server")
            raise LLMError(f"AI server error {r.status_code}: {_error_text(r)}".rstrip(": "))
        raise LLMError("Could not reach the AI server")  # pragma: no cover

    def turn(self, *, system: str, messages: List[Dict], tools: List[Dict]) -> SimpleNamespace:
        LLMError = _llm().LLMError
        sent = to_messages(system, messages)
        body: Dict[str, Any] = {"max_tokens": MAX_TOKENS, **config.LLM_EXTRA_BODY,
                                "model": config.LLM_MODEL, "messages": sent, "stream": False}
        if tools:
            body["tools"] = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                               "parameters": t["input_schema"]}} for t in tools]
            body["tool_choice"] = "auto"
        doc = self._post(body)
        try:
            choice = doc["choices"][0]
            msg = choice["message"]
            text, calls = msg.get("content") or "", msg.get("tool_calls") or []
            schemas = {t["name"]: t["input_schema"] for t in tools}
            blocks = [SimpleNamespace(type="text", text=text)] if isinstance(text, str) and text else []
            for i, c in enumerate(calls):
                name, raw, problem = str(c["function"]["name"]), c["function"].get("arguments"), None
                try:
                    inp = raw if isinstance(raw, dict) else json.loads(raw or "{}")
                except ValueError:
                    inp, problem = {}, "the arguments were not valid JSON"
                if problem is None and name in schemas:
                    problem = schema_problem(inp, schemas[name])
                blocks.append(SimpleNamespace(type="tool_use", id=str(c.get("id") or f"call_{len(messages)}_{i}"), name=name,
                                              input=inp if isinstance(inp, dict) else {}, problem=problem))
        except (KeyError, IndexError, TypeError, AttributeError):
            raise LLMError("The AI server's reply was not in the chat-completions format")
        stop = {"length": "max_tokens", "content_filter": "refusal"}.get(choice.get("finish_reason"), "end_turn")
        if msg.get("refusal") and not calls:
            stop = "refusal"
        usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
        # A server that reports no usage must not get an unlimited budget: estimate at four characters per token.
        used_in = usage.get("prompt_tokens") or len(json.dumps(body)) // 4
        used_out = usage.get("completion_tokens") or len(json.dumps(msg)) // 4
        return SimpleNamespace(stop_reason=stop, content=blocks, usage=SimpleNamespace(input_tokens=used_in, output_tokens=used_out))
