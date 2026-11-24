"""FastAPI application for OpenEMR privacy and security auditing."""

from pathlib import Path
import logging
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import analytics
from .agent import (
    AgentConfigurationError,
    AgentProviderError,
    AgentRateLimitError,
    gemini_is_configured,
    groq_is_configured,
    mistral_is_configured,
    run_llm_agent,
)
from .config import settings
from .database import DatabaseError, fetch_one, table_column_exists, quote_identifier
from .pii import NlpUnavailableError, anonymize, detect
from .schemas import AnonymizeRequest, AnonymizeResponse, ChatRequest, ChatResponse, PhiTextRequest, PhiTextResponse, TableScanRequest, TextScanRequest, TextScanResponse
from .tools import scan_full_database
from .phi import analyze_phi_exposure, scan_phi_text


class _SuppressModelsProbeLog(logging.Filter):
    """Keep the console focused on application requests, not external probes."""

    def filter(self, record: logging.LogRecord) -> bool:
        return "/v1/models" not in record.getMessage()


logging.getLogger("uvicorn.access").addFilter(_SuppressModelsProbeLog())

app = FastAPI(title="OpenEMR Security & Privacy Bridge", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
FRONTEND_DIR = PROJECT_ROOT / "frontend"
STATIC_DIR = FRONTEND_DIR / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/", response_class=FileResponse, include_in_schema=False)
def read_index() -> FileResponse:
    """Serve the local Stitch-compatible dashboard."""
    return FileResponse(FRONTEND_DIR / "index.html")


def _http_error(exc: Exception) -> HTTPException:
    if isinstance(exc, (ValueError, DatabaseError)):
        return HTTPException(status_code=400, detail=str(exc))
    if isinstance(exc, NlpUnavailableError):
        return HTTPException(status_code=500, detail=str(exc))
    return HTTPException(status_code=500, detail="Internal audit service error")


@app.get("/health")
def health() -> dict[str, Any]:
    db = nlp = False
    errors: dict[str, str] = {}
    try:
        fetch_one("SELECT 1 AS ok")
        db = True
    except DatabaseError as exc:
        errors["mysql"] = str(exc)
    try:
        detect("Prueba de disponibilidad")
        nlp = True
    except Exception as exc:
        errors["presidio"] = str(exc)
    mistral = mistral_is_configured()
    gemini = gemini_is_configured()
    groq = groq_is_configured()
    if not mistral:
        errors["mistral"] = "MISTRAL_API_KEY is not configured"
    if not gemini:
        errors["gemini"] = "GEMINI_API_KEY is not configured"
    if not groq:
        errors["groq"] = "GROQ_API_KEY is not configured"
    return {
        "status": "ok" if db and nlp and (mistral or gemini or groq) else "degraded",
        "mysql_connected": db,
        "spacy_loaded": nlp,
        "mistral_ready": mistral,
        "gemini_ready": gemini,
        "groq_ready": groq,
        # Kept for existing API consumers.
        "presidio_available": nlp,
        "mistral_configured": mistral,
        "groq_configured": groq,
        "errors": errors,
    }


@app.post("/chat", response_model=ChatResponse)
def chat(payload: ChatRequest) -> dict[str, Any]:
    """Conversational OpenEMR privacy auditor with locally executed LLM tools."""
    try:
        return run_llm_agent(payload.provider, payload.message, [message.model_dump() for message in payload.history])
    except AgentConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except AgentRateLimitError as exc:
        headers = {"Retry-After": exc.retry_after} if exc.retry_after else None
        raise HTTPException(status_code=429, detail=str(exc), headers=headers) from exc
    except AgentProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/scan/text", response_model=TextScanResponse)
def scan_text(payload: TextScanRequest) -> dict[str, Any]:
    try:
        entities = detect(payload.text, payload.language)
        return {"entities": entities, "total_findings": len(entities)}
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/scan/phi-text", response_model=PhiTextResponse)
def scan_phi_text_endpoint(payload: PhiTextRequest) -> dict[str, Any]:
    try:
        return scan_phi_text(payload.text, payload.language)
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/scan/table")
def scan_table(payload: TableScanRequest) -> dict[str, Any]:
    try:
        if payload.limit > settings.max_scan_limit:
            raise ValueError(f"limit must not exceed {settings.max_scan_limit}")
        if not table_column_exists(payload.table_name, payload.column_name):
            raise HTTPException(status_code=404, detail="Table or column was not found")
        table, column = quote_identifier(payload.table_name), quote_identifier(payload.column_name)
        from .database import fetch_all
        rows = fetch_all(f"SELECT {column} AS value FROM {table} WHERE {column} IS NOT NULL LIMIT %s", (payload.limit,))
        counts: dict[str, int] = {}
        contaminated = 0
        for row in rows:
            entities = detect(str(row["value"]), payload.language)
            if entities:
                contaminated += 1
            for entity in entities:
                counts[entity["entity_type"]] = counts.get(entity["entity_type"], 0) + 1
        return {"rows_analyzed": len(rows), "rows_with_pii": contaminated, "pii_type_breakdown": counts}
    except HTTPException:
        raise
    except Exception as exc:
        raise _http_error(exc) from exc


@app.post("/anonymize", response_model=AnonymizeResponse)
def anonymize_text(payload: AnonymizeRequest) -> dict[str, Any]:
    try:
        text, alterations = anonymize(payload.text, payload.language, payload.operators)
        return {"anonymized_text": text, "alterations": alterations}
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/stats/k-anonymity")
def get_k_anonymity() -> dict[str, Any]:
    try:
        return analytics.k_anonymity()
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/stats/sampling-audit")
def get_sampling_audit(sample_size: int = Query(100, ge=1, le=1000), confidence: float = Query(0.95, gt=0, lt=1)) -> dict[str, Any]:
    try:
        return analytics.sampling_audit(sample_size, confidence)
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/stats/anomaly-logs")
def get_anomaly_logs(contamination: float = Query(0.05, gt=0, le=0.5)) -> dict[str, Any]:
    try:
        return analytics.anomaly_logs(contamination)
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/stats/phi-analysis")
def get_phi_analysis(sample_limit: int = Query(100, ge=1, le=1000)) -> dict[str, Any]:
    try:
        return analyze_phi_exposure(sample_limit)
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/scan/full-database")
def get_full_database_scan(
    sample_per_table: int = Query(30, ge=1, le=100),
    workers: int | None = Query(None, ge=1, le=8),
    random_seed: int | None = Query(None),
) -> dict[str, Any]:
    """Randomly sample text-column tables without returning raw PHI."""
    try:
        return scan_full_database(sample_per_table, workers, random_seed)
    except Exception as exc:
        raise _http_error(exc) from exc


@app.get("/stats/summary-report")
def summary_report() -> dict[str, Any]:
    """Compact consolidated response designed for n8n AI-agent consumption."""
    sections: dict[str, Any] = {}
    for name, action in (("k_anonymity", analytics.k_anonymity), ("sampling_audit", lambda: analytics.sampling_audit(100, 0.95)), ("anomaly_logs", lambda: analytics.anomaly_logs(0.05))):
        try:
            sections[name] = action()
        except Exception as exc:
            sections[name] = {"error": str(exc)}
    return {"report": sections}


def main() -> None:
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
