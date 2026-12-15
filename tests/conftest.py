"""Shared test setup."""

import pytest


@pytest.fixture(autouse=True)
def _no_real_llm(monkeypatch):
    """Tests never call a real model provider, whatever keys the developer has set."""
    for name in ("OPENAI_API_KEY", "OPENROUTER_API_KEY", "GEMINI_API_KEY"):
        monkeypatch.delenv(name, raising=False)
