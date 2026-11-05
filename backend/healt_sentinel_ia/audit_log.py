"""Small JSONL audit log for LLM tool access.

Only operational metadata is recorded. Tool arguments and returned values are
intentionally excluded because they may contain PHI.
"""

from datetime import datetime, timezone
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
from time import perf_counter
from typing import Any

_LOGGER_NAME = "healt_sentinel_ia.tool_audit"
_LOG_PATH = Path(__file__).resolve().parents[2] / "logs" / "tool_access.jsonl"


def _logger() -> logging.Logger:
    logger = logging.getLogger(_LOGGER_NAME)
    if logger.handlers:
        return logger
    try:
        _LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        handler = RotatingFileHandler(_LOG_PATH, maxBytes=5_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    except OSError:
        # Logging must never make an otherwise valid agent request fail.
        logger.addHandler(logging.NullHandler())
    return logger


def record_tool_access(
    provider: str,
    tool_name: str,
    success: bool,
    duration_ms: float,
    error: str | None = None,
) -> None:
    event: dict[str, Any] = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "llm_tool_access",
        "provider": provider,
        "tool": tool_name,
        "success": success,
        "duration_ms": round(duration_ms, 2),
    }
    if error:
        event["error"] = error[:300]
    try:
        _logger().info(json.dumps(event, ensure_ascii=False))
    except Exception:
        pass


def start_timer() -> float:
    return perf_counter()
