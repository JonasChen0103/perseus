"""Model client. One OpenAI-compatible code path for every backend (DeepSeek, LM Studio, Ollama).

Configured only through the environment:
  PERSEUS_BASE_URL   e.g. http://host.docker.internal:1234/v1  or  https://<your-host>/v1
  PERSEUS_API_KEY    key or token for that endpoint
  PERSEUS_MODEL      model name as that endpoint lists it
PERSEUS_MODEL_LABEL and PERSEUS_ENDPOINT_LABEL, the names the viewer shows instead, are read in web.py
and never used here.
"""

from __future__ import annotations

import json
import os
import time
from urllib.parse import urlparse

import openai


class LLMError(Exception):
    """The model endpoint failed; the message is safe to show."""


def config() -> dict:
    base, model = os.environ.get("PERSEUS_BASE_URL", ""), os.environ.get("PERSEUS_MODEL", "")
    if not base or not model:
        raise LLMError("PERSEUS_BASE_URL and PERSEUS_MODEL are not set (see .env.example)")
    return {
        "base_url": base,
        "model": model,
        "api_key": os.environ.get("PERSEUS_API_KEY") or "none",
        "host": urlparse(base).hostname or base,
    }


_usage_ok = True  # flips off if the endpoint rejects stream_options
USER_AGENT = "perseus/0.1"  # say who we are instead of a generic SDK name; some gateways ask for it


def _session_header(host: str) -> str:
    """Gateways that route and cache per conversation want a stable id. OpenCode's requires one."""
    return os.environ.get("PERSEUS_SESSION_HEADER") or ("x-opencode-session" if host.endswith("opencode.ai") else "")


def chat(messages: list[dict], tools: list[dict], on_text=None, session: str = "") -> tuple[dict, str, dict]:
    """One streamed model turn. Returns (assistant message, reasoning text, stats).
    session: a stable id for this conversation, sent to gateways that ask for one."""
    global _usage_ok
    c = config()
    headers = {"User-Agent": USER_AGENT}
    if session and (name := _session_header(c["host"])):
        headers[name] = "ses_" + "".join(ch for ch in session if ch.isalnum())
    client = openai.OpenAI(
        base_url=c["base_url"], api_key=c["api_key"], timeout=600, max_retries=1, default_headers=headers
    )
    kwargs = dict(model=c["model"], messages=messages, tools=tools, stream=True)
    if (temp := os.environ.get("PERSEUS_TEMPERATURE", "0.2")) != "":
        kwargs["temperature"] = float(temp)
    if limit := os.environ.get("PERSEUS_MAX_TOKENS"):  # unset: the endpoint's own default
        kwargs["max_tokens"] = int(limit)
    if extra := os.environ.get("PERSEUS_EXTRA_BODY"):  # provider-specific knobs, as JSON
        try:
            kwargs["extra_body"] = json.loads(extra)
        except ValueError as e:
            raise LLMError(f"PERSEUS_EXTRA_BODY is not valid JSON: {e}") from e

    t0 = time.time()
    first = None
    text: list[str] = []
    think: list[str] = []
    calls: dict[int, dict] = {}
    chunks = 0
    usage = None
    try:
        try:
            stream = client.chat.completions.create(
                **kwargs, **({"stream_options": {"include_usage": True}} if _usage_ok else {})
            )
        except openai.BadRequestError:
            if not _usage_ok:
                raise
            _usage_ok = False  # endpoint does not know stream_options
            stream = client.chat.completions.create(**kwargs)
        # Streaming keeps bytes flowing, which matters behind Cloudflare's ~100 s idle limit.
        for chunk in stream:
            if getattr(chunk, "usage", None):
                usage = chunk.usage
            if not chunk.choices:
                continue
            d = chunk.choices[0].delta
            first = first or time.time()
            chunks += 1
            if d.content:
                text.append(d.content)
                if on_text:
                    on_text(d.content)
            extra = getattr(d, "model_extra", None) or {}
            if r := (extra.get("reasoning_content") or extra.get("reasoning")):
                think.append(r)
            for tc in d.tool_calls or []:
                slot = calls.setdefault(tc.index, {"id": "", "name": "", "arguments": ""})
                slot["id"] = tc.id or slot["id"]
                if tc.function:
                    slot["name"] += tc.function.name or ""
                    slot["arguments"] += tc.function.arguments or ""
    except openai.OpenAIError as e:
        raise LLMError(f"{c['host']}: {type(e).__name__}: {str(e)[:300]}") from e

    msg: dict = {"role": "assistant", "content": "".join(text) or None}
    if calls:
        msg["tool_calls"] = [
            {
                "id": s["id"] or f"call_{i}",
                "type": "function",
                "function": {"name": s["name"], "arguments": s["arguments"] or "{}"},
            }
            for i, s in sorted(calls.items())
        ]
    reasoning = "".join(think)
    # DeepSeek's thinking mode rejects (HTTP 400) a tool conversation whose earlier assistant turns
    # lack their reasoning_content, so it is sent back unless switched off.
    if reasoning and os.environ.get("PERSEUS_ECHO_REASONING", "1") != "0":
        msg["reasoning_content"] = reasoning

    gen = max(time.time() - (first or t0), 0.2)
    out_tokens = getattr(usage, "completion_tokens", None) or chunks  # ~1 token per chunk
    stats = {
        "seconds": round(time.time() - t0, 1),
        "ttft": round((first or time.time()) - t0, 1),
        "out_tokens": out_tokens,
        "tok_s": round(out_tokens / gen, 1),
        "in_tokens": getattr(usage, "prompt_tokens", None),
    }
    return msg, reasoning, stats
