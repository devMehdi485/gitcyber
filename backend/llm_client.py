"""Minimal LLM clients for GitCyber's AI reviewer: OpenAI (or any OpenAI-compatible server)
and Google Gemini.

Only plain JSON-mode completion is used. No provider-side tools, function calling, web
search or code execution are ever enabled: the reviewer runs its own, read-only tool
protocol, so the model has no way to act outside the scan.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Optional, Protocol

import httpx

MAX_OUTPUT_TOKENS = 2000
_MODEL_RE = re.compile(r"^[A-Za-z0-9._:-]{1,100}$")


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


async def _post(transport, timeout: float, url: str, headers: dict, payload: dict) -> dict:
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout, connect=10.0), transport=transport, follow_redirects=False
        ) as client:
            resp = await client.post(url, headers=headers, json=payload)
    except httpx.TimeoutException:
        raise LLMError("the model did not answer in time") from None
    except httpx.HTTPError:
        raise LLMError("the model provider could not be reached") from None
    if resp.status_code != 200:
        raise LLMError(f"the model provider answered HTTP {resp.status_code}")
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
    provider = "openai"

    def __init__(self, api_key: str, model: str, base_url: str = "https://api.openai.com/v1",
                 timeout: float = 30.0, transport: Optional[httpx.AsyncBaseTransport] = None):
        if not _MODEL_RE.match(model):
            raise LLMError("invalid model name")
        self._key = api_key
        self.model = model
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._transport = transport

    async def complete(self, system: str, messages: list[dict]) -> LLMReply:
        data = await _post(
            self._transport, self._timeout, f"{self._base_url}/chat/completions",
            {"Authorization": f"Bearer {self._key}"},
            {
                "model": self.model,
                "response_format": {"type": "json_object"},
                "max_completion_tokens": MAX_OUTPUT_TOKENS,
                "messages": [{"role": "system", "content": system}, *messages],
            },
        )
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            raise LLMError("unexpected answer from the model provider") from None
        if not isinstance(text, str):
            raise LLMError("the model returned no text")
        usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
        return LLMReply(text, _int(usage.get("prompt_tokens")), _int(usage.get("completion_tokens")))


class GeminiClient:
    provider = "gemini"

    def __init__(self, api_key: str, model: str, timeout: float = 30.0,
                 transport: Optional[httpx.AsyncBaseTransport] = None):
        if not _MODEL_RE.match(model):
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


def get_llm_client() -> Optional[LLMClient]:
    """The configured provider, or None. OpenAI wins if both keys are set."""
    try:
        timeout = float(os.environ.get("GITCYBER_LLM_TIMEOUT_S", "30"))
    except ValueError:
        timeout = 30.0
    openai_key = os.environ.get("OPENAI_API_KEY", "").strip()
    if openai_key:
        return OpenAIChatClient(
            openai_key,
            os.environ.get("GITCYBER_OPENAI_MODEL", "gpt-4o-mini"),
            os.environ.get("GITCYBER_OPENAI_BASE_URL", "https://api.openai.com/v1"),
            timeout,
        )
    gemini_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if gemini_key:
        return GeminiClient(gemini_key, os.environ.get("GITCYBER_GEMINI_MODEL", "gemini-2.0-flash"), timeout)
    return None
