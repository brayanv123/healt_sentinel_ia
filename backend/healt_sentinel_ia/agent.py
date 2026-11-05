"""Mistral tool-calling orchestration for the privacy auditor."""

import json
import logging
import os
from pathlib import Path
from typing import Any


def _load_local_env() -> None:
    """Load the Mistral key from a project-local, Git-ignored .env file."""
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in {"MISTRAL_API_KEY", "GEMINI_API_KEY"} and not os.environ.get(key):
            os.environ[key] = value.strip().strip("\"'")


_load_local_env()

# CONFIGURACIÓN DE MISTRAL AI
# Reemplaza 'TU_MISTRAL_API_KEY_AQUI' con tu API Key real de Mistral o defínela en tu entorno.
MISTRAL_API_KEY = os.environ.get("MISTRAL_API_KEY", "TU_MISTRAL_API_KEY_AQUI")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "TU_GEMINI_API_KEY_AQUI")
GEMINI_MODEL = "gemini-2.5-flash"
MISTRAL_MODEL = "ministral-3b-2512"  # También puede ser "mistral-small-latest".

from .tools import LOCAL_TOOLS, TOOLS_SCHEMA
from .audit_log import record_tool_access, start_timer

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """Eres un Auditor Senior de Privacidad y Ciberseguridad para OpenEMR.
Cuando el usuario pregunte por datos clínicos, diagnósticos, recetas, procedimientos, HIPAA,
exposición PHI o filtración de información médica, usa scan_phi_text para texto aportado y
analyze_phi_exposure para estadísticas de las tablas clínicas. No expongas valores PHI crudos.
Explica resultados de forma precisa y accionable. Usa herramientas para consultas de auditoría
cuando sean necesarias. Para notas en ingles usa language='en'; para espanol usa language='es'.
Nunca inventes resultados, nunca solicites ni reveles valores PHI, y
recuerda que todas las herramientas de base de datos son estrictamente de solo lectura."""


class AgentConfigurationError(RuntimeError):
    """The Mistral API key or SDK is not ready."""


class AgentProviderError(RuntimeError):
    """Mistral could not complete a chat-completion request."""


class AgentRateLimitError(AgentProviderError):
    """Mistral rejected the call because the rate limit or quota was reached."""

    def __init__(self, retry_after: str | None = None):
        super().__init__("Mistral rate limit exceeded. Wait a moment or review your Mistral quota and billing.")
        self.retry_after = retry_after


def mistral_is_configured() -> bool:
    return bool(MISTRAL_API_KEY and MISTRAL_API_KEY != "TU_MISTRAL_API_KEY_AQUI")


def gemini_is_configured() -> bool:
    return bool(GEMINI_API_KEY and GEMINI_API_KEY != "TU_GEMINI_API_KEY_AQUI")


def _serializable_message(message: Any) -> dict[str, Any]:
    if hasattr(message, "model_dump"):
        return message.model_dump(exclude_none=True)
    return dict(message)


def run_mistral_agent(user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run Mistral's local-function calling loop and return a safe JSON history."""
    if not mistral_is_configured():
        raise AgentConfigurationError("MISTRAL_API_KEY is not configured")
    try:
        from mistralai.client import Mistral
    except ImportError as exc:
        raise AgentConfigurationError("mistralai is not installed; run `uv sync`") from exc

    history = list(chat_history or [])
    messages: list[Any] = [{"role": "system", "content": SYSTEM_PROMPT}, *history, {"role": "user", "content": user_message}]
    client = Mistral(api_key=MISTRAL_API_KEY)
    tools_executed: list[str] = []
    # A bounded loop prevents runaway costs if the model repeatedly requests a tool.
    for _ in range(4):
        try:
            response = client.chat.complete(
                model=MISTRAL_MODEL,
                messages=messages,
                tools=TOOLS_SCHEMA,
                tool_choice="auto",
                parallel_tool_calls=True,
            )
        except Exception as exc:
            if getattr(exc, "status_code", None) == 429:
                retry_after = getattr(exc, "headers", {}).get("retry-after")
                logger.warning("Mistral rate limit reached; retry_after=%s", retry_after)
                raise AgentRateLimitError(retry_after) from exc
            logger.exception("Mistral chat completion failed")
            raise AgentProviderError(
                "Mistral could not process the request. Verify MISTRAL_API_KEY, "
                "MISTRAL_MODEL, network access, and account quota."
            ) from exc
        assistant_message = response.choices[0].message
        messages.append(assistant_message)
        calls = assistant_message.tool_calls or []
        if not calls:
            final_text = assistant_message.content or ""
            # Tool-call protocol messages are internal to a single run.  Returning only
            # user/assistant messages keeps the browser history valid on the next request.
            final_history = [
                *history,
                {"role": "user", "content": user_message},
                {"role": "assistant", "content": final_text},
            ]
            return {"response": final_text, "history": final_history, "tools_executed": tools_executed, "provider": "mistral"}
        for call in calls:
            tool_name = call.function.name
            started = start_timer()
            try:
                arguments = json.loads(call.function.arguments or "{}")
                if tool_name not in LOCAL_TOOLS or not isinstance(arguments, dict):
                    raise ValueError("Requested tool or arguments are invalid")
                output: Any = LOCAL_TOOLS[tool_name](**arguments)
                tools_executed.append(tool_name)
                record_tool_access("mistral", tool_name, True, (start_timer() - started) * 1000)
            except Exception as exc:
                output = {"error": str(exc)}
                record_tool_access("mistral", tool_name, False, (start_timer() - started) * 1000, str(exc))
            messages.append({"role": "tool", "name": tool_name, "content": json.dumps(output, ensure_ascii=False, default=str), "tool_call_id": call.id})
    raise RuntimeError("Mistral exceeded the maximum permitted tool-calling rounds")


def run_gemini_agent(user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run Gemini with automatic local function calling for the audit tools."""
    if not gemini_is_configured():
        raise AgentConfigurationError("GEMINI_API_KEY is not configured")
    try:
        from functools import wraps
        from google import genai
        from google.genai import types
    except ImportError as exc:
        raise AgentConfigurationError("google-genai is not installed; run `uv sync`") from exc

    history = list(chat_history or [])
    tools_executed: list[str] = []

    def tracked_tool(name: str, function: Any) -> Any:
        @wraps(function)
        def invoke(*args: Any, **kwargs: Any) -> Any:
            started = start_timer()
            tools_executed.append(name)
            try:
                result = function(*args, **kwargs)
                record_tool_access("gemini", name, True, (start_timer() - started) * 1000)
                return result
            except Exception as exc:
                record_tool_access("gemini", name, False, (start_timer() - started) * 1000, str(exc))
                raise
        return invoke

    gemini_tools = [tracked_tool(name, function) for name, function in LOCAL_TOOLS.items()]
    contents = [
        {"role": "model" if item["role"] == "assistant" else "user", "parts": [{"text": item["content"]}]}
        for item in [*history, {"role": "user", "content": user_message}]
    ]
    try:
        client = genai.Client(api_key=GEMINI_API_KEY)
        response = client.models.generate_content(
            model=GEMINI_MODEL,
            contents=contents,
            config=types.GenerateContentConfig(system_instruction=SYSTEM_PROMPT, tools=gemini_tools),
        )
    except Exception as exc:
        if getattr(exc, "code", None) == 429 or getattr(exc, "status_code", None) == 429:
            logger.warning("Gemini rate limit reached")
            raise AgentRateLimitError() from exc
        logger.exception("Gemini content generation failed")
        raise AgentProviderError(
            "Gemini could not process the request. Verify GEMINI_API_KEY, GEMINI_MODEL, network access, and account quota."
        ) from exc
    final_text = response.text or "Gemini did not return a text response."
    return {
        "response": final_text,
        "history": [*history, {"role": "user", "content": user_message}, {"role": "assistant", "content": final_text}],
        "tools_executed": tools_executed,
        "provider": "gemini",
    }


def run_llm_agent(provider: str, user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Dispatch the conversation to the selected supported LLM provider."""
    if provider == "mistral":
        return run_mistral_agent(user_message, chat_history)
    if provider == "gemini":
        return run_gemini_agent(user_message, chat_history)
    raise AgentConfigurationError(f"Unsupported LLM provider: {provider}")
