"""Pytest configuration and Windows-safe in-process asyncio event loop factory."""

from __future__ import annotations

import asyncio
import sys
from typing import Any

import pytest

from app.config import get_settings


@pytest.fixture(autouse=True)
def _isolate_cloud_env_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Prevent local developer .env cloud API keys from leaking into offline pytest runs."""
    for var in (
        "GEMINI_API_KEY",
        "OPENAI_API_KEY",
        "OPENAI_COMPATIBLE_API_KEY",
        "SECAUDIT_LLM_PROVIDER",
        "SECAUDIT_LLM_MODEL",
    ):
        monkeypatch.setenv(var, "")
    monkeypatch.setenv("SECAUDIT_LLM_PROVIDER", "mock")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


if sys.platform == "win32":

    class _DummyWakeupSocket:
        """No-op socket stub avoiding loopback TCP socketpair() in offline tests."""

        def fileno(self) -> int:
            return -1

        def close(self) -> None:
            pass

    class _InProcessProactor(asyncio.IocpProactor):
        """IOCP proactor with bounded poll interval so thread-pool callbacks wake promptly."""

        def select(self, timeout: float | None = None) -> list[Any]:
            capped = 0.005 if (timeout is None or timeout > 0.005) else timeout
            return super().select(capped)

    class _InProcessProactorLoop(asyncio.ProactorEventLoop):
        """Windows ProactorEventLoop without a loopback TCP self-pipe.

        Python's default Windows event loop calls ``socket.socketpair()`` to build a
        cross-thread wakeup pipe via ``127.0.0.1``, which can block in network-isolated
        Windows CI/sandbox environments. This loop uses a bounded IOCP poll instead
        so both single-thread coroutines and AnyIO worker threads complete promptly.
        """

        def __init__(self) -> None:
            super().__init__(_InProcessProactor())

        def _make_self_pipe(self) -> None:
            self._ssock = _DummyWakeupSocket()  # type: ignore[assignment]
            self._csock = _DummyWakeupSocket()  # type: ignore[assignment]
            self._internal_fds = 0

        def _close_self_pipe(self) -> None:
            self._ssock = None
            self._csock = None

        def _write_to_self(self) -> None:
            pass

        def _loop_self_reading(self, f: Any = None) -> None:
            pass

    def pytest_asyncio_loop_factories(config: Any, item: Any) -> dict[str, Any]:
        return {"inproc": _InProcessProactorLoop}
