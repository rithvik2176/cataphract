"""Agent runtime: a manual tool loop over the Claude Messages API, or over an OpenAI-compatible server (openai_chat.py).

Why a manual loop instead of the tool runner: every tool call is checked against the
calling agent's declared permissions, paths are confined to the job worktree, and the
loop enforces per-agent step limits and a per-job token budget.

Repository content is untrusted data: system prompts tell the model so, and the tools
are the real control (read-only for most agents, constrained writes for others, no
network, no arbitrary shell)."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from .. import config

BETAS = ["server-side-fallback-2026-07-01"]
ANTHROPIC = "Anthropic API"


class LLMUnavailable(Exception):
    pass


class LLMError(Exception):
    pass


def credentials_present() -> bool:
    if config.LLM_ON_WORKERS:
        return True
    if config.LLM_PROVIDER == "openai":
        return bool(config.LLM_BASE_URL and config.LLM_MODEL and config.LLM_API_KEY)
    if os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN"):
        return True
    return (Path.home() / ".config" / "anthropic").exists() or bool(os.getenv("ANTHROPIC_PROFILE"))


def recipient() -> str:
    """Who receives code snippets when AI is on, as shown to the admin who allows it."""
    if config.LLM_PROVIDER == "openai":
        return urlsplit(config.LLM_BASE_URL).hostname or "an unconfigured AI server"
    return ANTHROPIC


def org_allows(settings: Dict) -> bool:
    """The organization's opt-in covers the recipient it was given for: moving the server to another AI provider asks again.
    Opt-ins without a recipient predate the choice of provider, when it could only be Anthropic."""
    return bool(settings.get("llm_enabled")) and settings.get("llm_recipient", ANTHROPIC) == recipient()


def tool(name: str, description: str, props: Dict[str, Dict], required: Optional[List[str]] = None) -> Dict:
    return {"name": name, "description": description, "strict": True,
            "input_schema": {"type": "object", "properties": props, "required": required if required is not None else list(props),
                             "additionalProperties": False}}


class Budget:
    def __init__(self, limit: int):
        self.limit, self.input, self.output, self.calls = limit, 0, 0, 0

    @property
    def used(self):
        return self.input + self.output

    def charge(self, usage):
        self.calls += 1
        self.input += (getattr(usage, "input_tokens", 0) or 0) + (getattr(usage, "cache_read_input_tokens", 0) or 0)
        self.output += getattr(usage, "output_tokens", 0) or 0

    def to_dict(self):
        return {"calls": self.calls, "input_tokens": self.input, "output_tokens": self.output, "limit": self.limit}


class _Claude:
    def __init__(self):
        try:
            import anthropic
        except ImportError:
            raise LLMUnavailable("anthropic SDK not installed")
        self.sdk = anthropic
        self.client = anthropic.Anthropic(max_retries=3, timeout=600)

    def close(self):
        pass

    def turn(self, *, system: str, messages: List[Dict], tools: List[Dict]):
        anthropic = self.sdk
        try:
            return self.client.beta.messages.create(
                model=config.LLM_MODEL, max_tokens=16000, system=system, messages=messages, tools=tools,
                output_config={"effort": config.LLM_EFFORT}, betas=BETAS, fallbacks="default",
            )
        except anthropic.AuthenticationError:
            raise LLMUnavailable("Anthropic credentials are invalid or missing")
        except anthropic.RateLimitError as e:
            raise LLMError(f"Rate limited by the Claude API: {e.message}")
        except anthropic.BadRequestError as e:
            raise LLMError(f"Claude API rejected the request: {e.message}")
        except anthropic.APIStatusError as e:
            raise LLMError(f"Claude API error {e.status_code}")
        except anthropic.APIConnectionError:
            raise LLMError("Could not reach the Claude API")


def _client():
    if config.LLM_PROVIDER == "openai":
        from .openai_chat import Client
        return Client()
    return _Claude()


def run_agent(*, system: str, user: str, tools: List[Dict], handlers: Dict[str, Callable[[Dict], Any]],
              final_tool: str, max_steps: int, budget: Budget, log: Callable[[str], None]) -> Dict:
    """Run one agent to completion; returns the input of its final (submit) tool."""
    client = _client()
    try:
        return _loop(client, system, user, tools, handlers, final_tool, max_steps, budget, log)
    finally:
        client.close()


def _loop(client, system, user, tools, handlers, final_tool, max_steps, budget, log) -> Dict:
    messages: List[Dict] = [{"role": "user", "content": user}]
    nudged = False
    for step in range(max_steps):
        if budget.used >= budget.limit:
            raise LLMError(f"Job LLM token budget exhausted ({budget.used}/{budget.limit})")
        resp = client.turn(system=system, messages=messages, tools=tools)
        budget.charge(resp.usage)
        if resp.stop_reason == "refusal":
            raise LLMError("The model declined this request")
        if resp.stop_reason == "max_tokens":
            raise LLMError("Model response exceeded max_tokens")
        messages.append({"role": "assistant", "content": resp.content})
        uses = [b for b in resp.content if b.type == "tool_use"]
        if not uses:
            if nudged:
                raise LLMError(f"Agent ended without calling {final_tool}")
            nudged = True
            messages.append({"role": "user", "content": f"Finish by calling the {final_tool} tool with your result."})
            continue
        results = []
        final = None
        for u in uses:
            inp = u.input if isinstance(u.input, dict) else {}
            problem = getattr(u, "problem", None)      # set by adapters whose server does not enforce the tool's schema
            if problem:
                results.append({"type": "tool_result", "tool_use_id": u.id, "is_error": True,
                                "content": f"Error: {problem}. Call the tool again with corrected input."})
                continue
            if u.name == final_tool:
                final = inp
                results.append({"type": "tool_result", "tool_use_id": u.id, "content": "Recorded."})
                continue
            h = handlers.get(u.name)
            if h is None:
                results.append({"type": "tool_result", "tool_use_id": u.id, "is_error": True,
                                "content": f"Tool {u.name} is not permitted for this agent."})
                continue
            try:
                out = h(inp)
                text = out if isinstance(out, str) else json.dumps(out, default=str)
                results.append({"type": "tool_result", "tool_use_id": u.id, "content": text[:30000]})
                log(f"tool {u.name}({_brief(inp)})")
            except PermissionError as e:
                results.append({"type": "tool_result", "tool_use_id": u.id, "is_error": True, "content": f"Denied: {e}"})
                log(f"denied {u.name}: {e}")
            except Exception as e:  # tool bugs must not crash the agent
                results.append({"type": "tool_result", "tool_use_id": u.id, "is_error": True, "content": f"Error: {type(e).__name__}: {e}"})
        if final is not None:
            return final
        messages.append({"role": "user", "content": results})
    raise LLMError(f"Agent exceeded its step limit ({max_steps})")


def _brief(inp: Dict) -> str:
    s = ", ".join(f"{k}={str(v)[:60]!s}" for k, v in inp.items() if k not in ("content", "new_text", "old_text"))
    return s[:160]
