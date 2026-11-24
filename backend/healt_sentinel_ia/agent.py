"""Mistral tool-calling orchestration for the privacy auditor."""

import json
import logging
import os
import re
from pathlib import Path
from typing import Any


def _load_local_env() -> None:
    """Load provider keys from a project-local, Git-ignored .env file."""
    env_path = Path(__file__).resolve().parents[2] / ".env"
    if not env_path.is_file():
        return
    for line in env_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if key in {"MISTRAL_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY"} and not os.environ.get(key):
            os.environ[key] = value.strip().strip("\"'")


_load_local_env()

# CONFIGURACIÓN DE MISTRAL AI
# Reemplaza 'TU_MISTRAL_API_KEY_AQUI' con tu API Key real de Mistral o defínela en tu entorno.
MISTRAL_API_KEY = os.environ.get("MISTRAL_API_KEY", "TU_MISTRAL_API_KEY_AQUI")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "TU_GEMINI_API_KEY_AQUI")
GROQ_API_KEY = os.environ.get("GROQ_API_KEY", "")
GEMINI_MODEL = "gemini-2.5-flash"
GROQ_MODEL = "qwen/qwen3.8-27b"
MISTRAL_MODEL = "ministral-3b-2512"  # También puede ser "mistral-small-latest".

from .tools import LOCAL_TOOLS, TOOLS_SCHEMA
from .audit_log import record_tool_access, start_timer
from .presentation import build_visual_summary

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = """Eres un Auditor Senior de Privacidad y Ciberseguridad para OpenEMR.
Cuando el usuario pregunte por datos clínicos, diagnósticos, recetas, procedimientos, HIPAA,
exposición PHI o filtración de información médica, usa scan_phi_text para texto aportado y
analyze_phi_exposure para estadísticas de las tablas clínicas. No expongas valores PHI crudos.
Explica resultados de forma precisa y accionable. Usa herramientas para consultas de auditoría
cuando sean necesarias. Para notas en ingles usa language='en'; para espanol usa language='es'.
Nunca inventes resultados, nunca solicites ni reveles valores PHI, y
recuerda que todas las herramientas de base de datos son estrictamente de solo lectura."""


GROQ_SYSTEM_PROMPT = f"""{SYSTEM_PROMPT}
Responde siempre en español con precisión técnica. Prioriza las herramientas disponibles
para cualquier consulta que requiera datos o acciones del sistema. Nunca inventes ni
supongas resultados de herramientas: informa solamente los resultados que estas devuelvan."""


# The model is still allowed to choose additional tools, but an explicit user
# request must have a deterministic first tool.  This is intentionally kept
# here, before the provider-specific loops, so Mistral and Gemini behave the
# same way.
_TOOL_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("calculate_k_anonymity", ("k-anonimidad", "k anonimidad", "k-anonymity", "k anonymity", "k_anonymity")),
    ("run_sampling_audit", ("auditoría por muestreo", "auditoria por muestreo", "sampling audit", "run_sampling_audit")),
    ("detect_anomaly_logs", ("anomalías de acceso", "anomalias de acceso", "anomaly logs", "detect_anomaly_logs")),
    ("anonymize_text_pii", ("anonimiza", "anonimizar", "anonymize_text_pii")),
    ("scan_full_database", ("scan full database", "escaneo completo de la base", "escaneo completo de base", "base de datos completa", "toda la base de datos", "scan_full_database")),
    ("analyze_phi_exposure", ("exposición phi", "exposicion phi", "phi exposure", "analyze_phi_exposure")),
    ("scan_phi_text", ("scan phi text", "analiza el texto phi", "analiza texto phi", "scan_phi_text")),
    ("scan_text_pii", ("scan pii", "analiza pii", "detecta pii", "scan_text_pii")),
)


def _forced_tool_for_request(user_message: str) -> str | None:
    """Return the tool explicitly requested by the user, if there is one."""
    normalized = " ".join(user_message.casefold().split())

    # Exact tool names have priority over natural-language intent matching.
    for tool_name in LOCAL_TOOLS:
        if re.search(rf"(?<![a-z0-9_]){re.escape(tool_name)}(?![a-z0-9_])", normalized):
            return tool_name

    for tool_name, aliases in _TOOL_ALIASES:
        if any(alias in normalized for alias in aliases):
            return tool_name

    # PHI text is the appropriate deterministic route when the request refers
    # to supplied text; database-wide PHI exposure has its own tool above.
    if re.search(r"\bphi\b", normalized) and re.search(r"texto|text|nota|documento|mensaje", normalized):
        return "scan_phi_text"
    if re.search(r"\bphi\b", normalized):
        return "analyze_phi_exposure"
    return None


def _forced_tool_arguments(tool_name: str, user_message: str) -> dict[str, Any]:
    """Build safe defaults for a tool that was explicitly requested."""
    if tool_name in {"scan_text_pii", "scan_phi_text", "anonymize_text_pii"}:
        language = "es" if re.search(r"\b(el|la|los|las|un|una|texto|nota|analiza|hazme)\b", user_message.casefold()) else "en"
        return {"text": user_message, "language": language}
    return {}


def _run_forced_tool(provider: str, tool_name: str, user_message: str) -> tuple[dict[str, Any], bool]:
    """Execute the requested tool before giving control to the LLM."""
    started = start_timer()
    try:
        result = LOCAL_TOOLS[tool_name](**_forced_tool_arguments(tool_name, user_message))
        record_tool_access(provider, tool_name, True, (start_timer() - started) * 1000)
        return result, True
    except Exception as exc:
        record_tool_access(provider, tool_name, False, (start_timer() - started) * 1000, str(exc))
        return {"error": str(exc)}, False


def _with_forced_result(user_message: str, tool_name: str, result: dict[str, Any]) -> str:
    """Give the model the mandatory tool result without exposing protocol details."""
    return (
        f"{user_message}\n\n"
        f"[HERRAMIENTA OBLIGATORIA YA EJECUTADA: {tool_name}]\n"
        "Usa este resultado como fuente principal. No repitas esta herramienta; "
        "puedes ejecutar otra como complemento si aporta valor:\n"
        f"{json.dumps(result, ensure_ascii=False, default=str)}"
    )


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


def groq_is_configured() -> bool:
    return bool(GROQ_API_KEY)


def _serializable_message(message: Any) -> dict[str, Any]:
    if hasattr(message, "model_dump"):
        return message.model_dump(exclude_none=True)
    return dict(message)


_THINK_BLOCK = re.compile(r"<think>.*?</think>\s*", re.IGNORECASE | re.DOTALL)


def _visible_model_content(content: str | None) -> str:
    """Remove Qwen reasoning markup before it reaches browser-visible history."""
    text = _THINK_BLOCK.sub("", content or "")
    # A malformed or unfinished reasoning block must never leak into the answer.
    if "<think>" in text.casefold():
        text = re.split(r"<think>", text, maxsplit=1, flags=re.IGNORECASE)[0]
    return text.strip()


def _collect_groq_stream(stream: Any) -> tuple[str, list[dict[str, Any]]]:
    """Collect streamed text and fragmented OpenAI-compatible Groq tool calls."""
    content_parts: list[str] = []
    calls_by_index: dict[int, dict[str, Any]] = {}
    for chunk in stream:
        choices = getattr(chunk, "choices", None) or []
        if not choices:
            continue
        delta = getattr(choices[0], "delta", None)
        if delta is None:
            continue
        if getattr(delta, "content", None):
            content_parts.append(delta.content)
        for tool_call in getattr(delta, "tool_calls", None) or []:
            index = getattr(tool_call, "index", 0)
            call = calls_by_index.setdefault(
                index,
                {"id": None, "type": "function", "function": {"name": "", "arguments": ""}},
            )
            if getattr(tool_call, "id", None):
                call["id"] = tool_call.id
            function = getattr(tool_call, "function", None)
            if function is not None:
                if getattr(function, "name", None):
                    call["function"]["name"] += function.name
                if getattr(function, "arguments", None):
                    call["function"]["arguments"] += function.arguments
    return "".join(content_parts), [calls_by_index[index] for index in sorted(calls_by_index)]


def run_mistral_agent(user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run Mistral's local-function calling loop and return a safe JSON history."""
    if not mistral_is_configured():
        raise AgentConfigurationError("MISTRAL_API_KEY is not configured")
    try:
        from mistralai.client import Mistral
    except ImportError as exc:
        raise AgentConfigurationError("mistralai is not installed; run `uv sync`") from exc

    history = list(chat_history or [])
    forced_tool = _forced_tool_for_request(user_message)
    tools_executed: list[str] = []
    tool_results: list[tuple[str, dict[str, Any]]] = []
    llm_user_message = user_message
    if forced_tool:
        forced_result, forced_success = _run_forced_tool("mistral", forced_tool, user_message)
        if forced_success:
            tools_executed.append(forced_tool)
            tool_results.append((forced_tool, forced_result))
        llm_user_message = _with_forced_result(user_message, forced_tool, forced_result)
    messages: list[Any] = [{"role": "system", "content": SYSTEM_PROMPT}, *history, {"role": "user", "content": llm_user_message}]
    client = Mistral(api_key=MISTRAL_API_KEY)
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
            return {"response": final_text, "history": final_history, "tools_executed": tools_executed, "provider": "mistral", **build_visual_summary(tool_results)}
        for call in calls:
            tool_name = call.function.name
            started = start_timer()
            try:
                arguments = json.loads(call.function.arguments or "{}")
                if tool_name not in LOCAL_TOOLS or not isinstance(arguments, dict):
                    raise ValueError("Requested tool or arguments are invalid")
                output: Any = LOCAL_TOOLS[tool_name](**arguments)
                tools_executed.append(tool_name)
                if isinstance(output, dict):
                    tool_results.append((tool_name, output))
                record_tool_access("mistral", tool_name, True, (start_timer() - started) * 1000)
            except Exception as exc:
                output = {"error": str(exc)}
                record_tool_access("mistral", tool_name, False, (start_timer() - started) * 1000, str(exc))
            messages.append({"role": "tool", "name": tool_name, "content": json.dumps(output, ensure_ascii=False, default=str), "tool_call_id": call.id})
    raise RuntimeError("Mistral exceeded the maximum permitted tool-calling rounds")


def run_groq_agent(user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Run Groq/Qwen with streamed OpenAI-compatible local function calling."""
    if not groq_is_configured():
        raise AgentConfigurationError("GROQ_API_KEY is not configured")
    try:
        from groq import Groq
    except ImportError as exc:
        raise AgentConfigurationError("groq is not installed; run `uv sync`") from exc

    history = list(chat_history or [])
    tools_executed: list[str] = []
    tool_results: list[tuple[str, dict[str, Any]]] = []
    forced_tool = _forced_tool_for_request(user_message)
    llm_user_message = user_message
    if forced_tool:
        forced_result, forced_success = _run_forced_tool("groq", forced_tool, user_message)
        if forced_success:
            tools_executed.append(forced_tool)
            tool_results.append((forced_tool, forced_result))
        llm_user_message = _with_forced_result(user_message, forced_tool, forced_result)

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": GROQ_SYSTEM_PROMPT},
        *history,
        {"role": "user", "content": llm_user_message},
    ]
    client = Groq(api_key=GROQ_API_KEY)
    # Keep protocol messages only within this bounded request, as Mistral does.
    for _ in range(4):
        try:
            stream = client.chat.completions.create(
                model=GROQ_MODEL,
                messages=messages,
                tools=TOOLS_SCHEMA,
                tool_choice="auto",
                temperature=0.6,
                max_completion_tokens=2048,
                top_p=0.95,
                reasoning_effort="default",
                stream=True,
                stop=None,
            )
            assistant_content, calls = _collect_groq_stream(stream)
        except Exception as exc:
            if getattr(exc, "status_code", None) == 429:
                retry_after = getattr(exc, "headers", {}).get("retry-after")
                logger.warning("Groq rate limit reached; retry_after=%s", retry_after)
                raise AgentRateLimitError(retry_after) from exc
            logger.exception("Groq chat completion failed")
            raise AgentProviderError(
                "Groq could not process the request. Verify GROQ_API_KEY, "
                "GROQ_MODEL, network access, and account quota."
            ) from exc

        if not calls:
            final_text = _visible_model_content(assistant_content)
            if not final_text:
                final_text = "Groq did not return a visible text response."
            return {
                "response": final_text,
                "history": [*history, {"role": "user", "content": user_message}, {"role": "assistant", "content": final_text}],
                "tools_executed": tools_executed,
                "provider": "groq",
                **build_visual_summary(tool_results),
            }

        # Groq needs the assistant tool-call message before every tool result.
        messages.append({"role": "assistant", "content": assistant_content or None, "tool_calls": calls})
        for call in calls:
            tool_name = call["function"]["name"]
            started = start_timer()
            try:
                arguments = json.loads(call["function"]["arguments"] or "{}")
                if tool_name not in LOCAL_TOOLS or not isinstance(arguments, dict) or not call["id"]:
                    raise ValueError("Requested tool or arguments are invalid")
                output: Any = LOCAL_TOOLS[tool_name](**arguments)
                tools_executed.append(tool_name)
                if isinstance(output, dict):
                    tool_results.append((tool_name, output))
                record_tool_access("groq", tool_name, True, (start_timer() - started) * 1000)
            except Exception as exc:
                output = {"error": str(exc)}
                record_tool_access("groq", tool_name or "unknown", False, (start_timer() - started) * 1000, str(exc))
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call["id"],
                    "content": json.dumps(output, ensure_ascii=False, default=str),
                }
            )
    raise RuntimeError("Groq exceeded the maximum permitted tool-calling rounds")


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
    tool_results: list[tuple[str, dict[str, Any]]] = []
    forced_tool = _forced_tool_for_request(user_message)
    llm_user_message = user_message
    if forced_tool:
        forced_result, forced_success = _run_forced_tool("gemini", forced_tool, user_message)
        if forced_success:
            tools_executed.append(forced_tool)
            tool_results.append((forced_tool, forced_result))
        llm_user_message = _with_forced_result(user_message, forced_tool, forced_result)

    def tracked_tool(name: str, function: Any) -> Any:
        @wraps(function)
        def invoke(*args: Any, **kwargs: Any) -> Any:
            started = start_timer()
            tools_executed.append(name)
            try:
                result = function(*args, **kwargs)
                if isinstance(result, dict):
                    tool_results.append((name, result))
                record_tool_access("gemini", name, True, (start_timer() - started) * 1000)
                return result
            except Exception as exc:
                record_tool_access("gemini", name, False, (start_timer() - started) * 1000, str(exc))
                raise
        return invoke

    gemini_tools = [tracked_tool(name, function) for name, function in LOCAL_TOOLS.items()]
    contents = [
        {"role": "model" if item["role"] == "assistant" else "user", "parts": [{"text": item["content"]}]}
        for item in [*history, {"role": "user", "content": llm_user_message}]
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
        **build_visual_summary(tool_results),
    }


def run_llm_agent(provider: str, user_message: str, chat_history: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Dispatch the conversation to the selected supported LLM provider."""
    if provider == "mistral":
        return run_mistral_agent(user_message, chat_history)
    if provider == "gemini":
        return run_gemini_agent(user_message, chat_history)
    if provider == "groq":
        return run_groq_agent(user_message, chat_history)
    raise AgentConfigurationError(f"Unsupported LLM provider: {provider}")
