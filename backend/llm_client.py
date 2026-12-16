"""Minimal LLM clients for GitCyber's AI reviewer: OpenAI, OpenRouter (or any
OpenAI-compatible server) and Google Gemini.

Only plain JSON-mode completion is used. No provider-side tools, function calling, web
search or code execution are ever enabled: the reviewer runs its own, read-only tool
protocol, so the model has no way to act outside the scan.
"""

from __future__ import annotations

import asyncio
import os
import re
from dataclasses import dataclass
from typing import Optional, Protocol

import httpx

MAX_OUTPUT_TOKENS = 2000
# Reasoning models spend output tokens thinking before they answer.
REASONING_OUTPUT_TOKENS = 8000
_RETRY_STATUSES = {429, 500, 502, 503, 504}
_RETRIES = 2
# Gemini puts the model in the URL path; OpenAI-compatible APIs only in the JSON body.
_URL_MODEL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")
_BODY_MODEL_RE = re.compile(r"^[A-Za-z0-9._:/@+-]{1,200}$")


class LLMError(Exception):
    """A provider call failed. The message is safe to show: no key, no URL."""


@dataclass
class LLMReply:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0


class LLMClient(Protocol):
    provider: str
    model: str

    async def complete(self, system: str, messages: list[dict]) -> LLMReply:
        """`messages` alternate {"role": "user"|"assistant", "content": str}, user first."""
        ...


def _retry_delay(resp: httpx.Response, attempt: int) -> float:
    try:
        wanted = float(resp.headers.get("retry-after", ""))
    except ValueError:
        wanted = 0.0
    return min(10.0, max(wanted, 1.5 * (attempt + 1)))


async def _post(transport, timeout: float, url: str, headers: dict, payload: dict) -> dict:
    """POST with a couple of retries on overload answers (free endpoints often flap).
    The caller's own deadline still bounds the total time."""
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout, connect=10.0), transport=transport, follow_redirects=False
    ) as client:
        for attempt in range(_RETRIES + 1):
            try:
                resp = await client.post(url, headers=headers, json=payload)
            except httpx.TimeoutException:
                raise LLMError("the model did not answer in time") from None
            except httpx.HTTPError:
                raise LLMError("the model provider could not be reached") from None
            if resp.status_code not in _RETRY_STATUSES or attempt == _RETRIES:
                break
            await asyncio.sleep(_retry_delay(resp, attempt))
    if resp.status_code != 200:
        hint = " (model overloaded or unavailable)" if resp.status_code in (502, 503) else ""
        hint = " (rate limit)" if resp.status_code == 429 else hint
        raise LLMError(f"the model provider answered HTTP {resp.status_code}{hint}")
    try:
        data = resp.json()
    except ValueError:
        raise LLMError("unreadable answer from the model provider") from None
    if not isinstance(data, dict):
        raise LLMError("unexpected answer from the model provider")
    return data


def _int(value) -> int:
    return value if isinstance(value, int) and value >= 0 else 0


class OpenAIChatClient:
    """OpenAI chat completions, or any server speaking the same protocol (OpenRouter...)."""

    def __init__(self, api_key: str, model: str, base_url: str = "https://api.openai.com/v1",
                 timeout: float = 30.0, transport: Optional[httpx.AsyncBaseTransport] = None, *,
                 provider: str = "openai", token_field: str = "max_completion_tokens",
                 max_tokens: int = MAX_OUTPUT_TOKENS, extra: Optional[dict] = None):
        if not _BODY_MODEL_RE.match(model):
            raise LLMError("invalid model name")
        self._key = api_key
        self.model = model
        self.provider = provider
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._transport = transport
        self._token_field = token_field
        self._max_tokens = max_tokens
        self._extra = extra or {}

    async def complete(self, system: str, messages: list[dict]) -> LLMReply:
        data = await _post(
            self._transport, self._timeout, f"{self._base_url}/chat/completions",
            {"Authorization": f"Bearer {self._key}"},
            {
                **self._extra,
                "model": self.model,
                "response_format": {"type": "json_object"},
                self._token_field: self._max_tokens,
                "messages": [{"role": "system", "content": system}, *messages],
            },
        )
        try:
            choice = data["choices"][0]
            text = choice["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("unexpected answer from the model provider") from None
        if not isinstance(text, str) or not text.strip():
            if isinstance(choice, dict) and choice.get("finish_reason") == "length":
                raise LLMError("the model used its whole output budget before answering "
                               "(raise GITCYBER_LLM_MAX_OUTPUT_TOKENS)")
            raise LLMError("the model returned no text")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return LLMReply(text, _int(usage.get("prompt_tokens")), _int(usage.get("completion_tokens")))


class GeminiClient:
    provider = "gemini"

    def __init__(self, api_key: str, model: str, timeout: float = 30.0,
                 transport: Optional[httpx.AsyncBaseTransport] = None):
        if not _URL_MODEL_RE.match(model):
            raise LLMError("invalid model name")
        self._key = api_key
        self.model = model
        self._timeout = timeout
        self._transport = transport

    async def complete(self, system: str, messages: list[dict]) -> LLMReply:
        contents = [
            {"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]}
            for m in messages
        ]
        data = await _post(
            self._transport, self._timeout,
            f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent",
            # Header, not ?key=: an URL can end up in logs and exception messages.
            {"x-goog-api-key": self._key},
            {
                "systemInstruction": {"parts": [{"text": system}]},
                "contents": contents,
                "generationConfig": {"responseMimeType": "application/json", "maxOutputTokens": MAX_OUTPUT_TOKENS},
            },
        )
        try:
            parts = data["candidates"][0]["content"]["parts"]
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
        except (KeyError, IndexError, TypeError, AttributeError):
            raise LLMError("the model returned no text (possibly blocked by the provider)") from None
        usage = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
        return LLMReply(text, _int(usage.get("promptTokenCount")), _int(usage.get("candidatesTokenCount")))


def _env_number(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def get_llm_client() -> Optional[LLMClient]:
    """The configured provider, or None. Order: OpenAI, OpenRouter, Gemini."""
    timeout = _env_number("GITCYBER_LLM_TIMEOUT_S", 90)
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if openai_key:
        return OpenAIChatClient(
            openai_key,
            os.environ.get("GITCYBER_OPENAI_MODEL", "gpt-4o-mini"),
            os.environ.get("GITCYBER_OPENAI_BASE_URL", "https://api.openai.com/v1"),
            timeout,
            max_tokens=int(_env_number("GITCYBER_LLM_MAX_OUTPUT_TOKENS", MAX_OUTPUT_TOKENS)),
        )
    openrouter_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if openrouter_key:
        model = os.environ.get("OPENROUTER_MODEL", "").strip()
        if not model:
            raise LLMError("set OPENROUTER_MODEL to a model id from openrouter.ai/models")
        return OpenAIChatClient(
            openrouter_key, model, "https://openrouter.ai/api/v1", timeout,
            provider="openrouter", token_field="max_tokens",
            max_tokens=int(_env_number("GITCYBER_LLM_MAX_OUTPUT_TOKENS", REASONING_OUTPUT_TOKENS)),
            # Short reasoning is enough to apply the rules; ignored by models that don't reason.
            extra={"reasoning": {"effort": "low", "exclude": True}},
        )
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if gemini_key:
        return GeminiClient(gemini_key, os.environ.get("GITCYBER_GEMINI_MODEL", "gemini-2.0-flash"), timeout)
    return None
