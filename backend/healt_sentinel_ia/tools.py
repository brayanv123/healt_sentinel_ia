"""Read-only local tools exposed to the Mistral privacy-auditor agent."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from . import analytics
from .config import settings
from .database import fetch_all, quote_identifier
from .pii import anonymize, detect, detect_multilingual
from .phi import analyze_phi_exposure, scan_phi_text


def scan_text_pii(text: str, language: str = "en") -> dict[str, Any]:
    """Detect PII/PHI in English or Spanish free text with Presidio."""
    entities = detect(text, language)
    return {"entities": entities, "total_findings": len(entities)}


def scan_phi_text_tool(text: str, language: str = "en") -> dict[str, Any]:
    return scan_phi_text(text, language)


def analyze_phi_exposure_tool(sample_limit: int = 100) -> dict[str, Any]:
    return analyze_phi_exposure(sample_limit)


def anonymize_text_pii(text: str, language: str = "en") -> dict[str, Any]:
    """Replace PII/PHI detected in English or Spanish free text."""
    anonymized_text, alterations = anonymize(text, language, None)
    return {"anonymized_text": anonymized_text, "alterations": alterations}


def calculate_k_anonymity() -> dict[str, Any]:
    """Calculate OpenEMR patient quasi-identifier re-identification risk."""
    return analytics.k_anonymity()


def run_sampling_audit(sample_size: int = 100) -> dict[str, Any]:
    """Estimate PII exposure in encounter reasons using a Wilson 95% interval."""
    if not 1 <= sample_size <= settings.max_scan_limit:
        raise ValueError(f"sample_size must be between 1 and {settings.max_scan_limit}")
    return analytics.sampling_audit(sample_size, 0.95)


def detect_anomaly_logs(contamination: float = 0.05) -> dict[str, Any]:
    """Find unusual OpenEMR access sessions using IsolationForest."""
    if not 0 < contamination <= 0.5:
        raise ValueError("contamination must be greater than 0 and at most 0.5")
    return analytics.anomaly_logs(contamination)


def _scan_table_sample(table_name: str, columns: list[str], sample_per_table: int) -> dict[str, Any]:
    """Fetch one sample per table and analyze each sampled row once."""
    projection = ", ".join(quote_identifier(column) for column in columns)
    rows = fetch_all(
        f"SELECT {projection} FROM {quote_identifier(table_name)} LIMIT %s",
        (sample_per_table,),
    )
    type_counts: Counter[str] = Counter()
    rows_with_pii = 0
    for row in rows:
        parts = [str(row[column]) for column in columns if row.get(column) is not None]
        if not parts:
            continue
        # OpenEMR data is configured as English, so avoid a second Spanish pass.
        row_text = " ".join(parts)
        findings = detect(row_text, "en")
        if findings:
            rows_with_pii += 1
            type_counts.update(finding["entity_type"] for finding in findings)
    return {"table": table_name, "columns": columns, "rows_scanned": len(rows), "rows_with_pii": rows_with_pii, "type_counts": type_counts}


def scan_full_database(sample_per_table: int = 30, workers: int | None = None) -> dict[str, Any]:
    """Read samples from all text columns and summarize PII findings.

    Metadata is obtained from INFORMATION_SCHEMA and every data query remains a SELECT.
    Values themselves are never returned, avoiding PHI disclosure through this tool.
    """
    if not 1 <= sample_per_table <= 100:
        raise ValueError("sample_per_table must be between 1 and 100")
    worker_count = workers if workers is not None else settings.max_db_scan_workers
    if not 1 <= worker_count <= 8:
        raise ValueError("workers must be between 1 and 8")
    text_columns = fetch_all(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = %s AND data_type IN "
        "('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext')",
        (settings.mysql_database,),
    )
    columns_scanned = rows_scanned = contaminated_rows = 0
    type_counts: Counter[str] = Counter()
    affected_columns: list[dict[str, Any]] = []
    tables: dict[str, list[str]] = {}
    for metadata in text_columns:
        tables.setdefault(str(metadata["table_name"]), []).append(str(metadata["column_name"]))
    # Load Presidio/spaCy before starting workers so lazy initialization occurs once.
    if text_columns:
        detect("", "en")
    parallel_workers = min(worker_count, len(tables) or 1)
    jobs = [(table, columns, sample_per_table) for table, columns in tables.items()]
    def consume(results: Any) -> None:
        nonlocal columns_scanned, rows_scanned, contaminated_rows
        for result in results:
            columns_scanned += len(result["columns"])
            rows_scanned += result["rows_scanned"]
            contaminated_rows += result["rows_with_pii"]
            type_counts.update(result["type_counts"])
            if result["rows_with_pii"]:
                affected_columns.extend({"table": result["table"], "column": column, "rows_with_pii": result["rows_with_pii"]} for column in result["columns"])

    if parallel_workers == 1:
        consume(_scan_table_sample(*job) for job in jobs)
    else:
        with ThreadPoolExecutor(max_workers=parallel_workers) as executor:
            consume(executor.map(lambda job: _scan_table_sample(*job), jobs))
    return {
        "text_columns_scanned": columns_scanned,
        "rows_scanned": rows_scanned,
        "rows_with_pii": contaminated_rows,
        "pii_type_breakdown": dict(type_counts),
        "affected_columns": affected_columns,
        "parallel_workers": parallel_workers,
    }


LOCAL_TOOLS = {
    "scan_text_pii": scan_text_pii,
    "scan_phi_text": scan_phi_text_tool,
    "analyze_phi_exposure": analyze_phi_exposure_tool,
    "anonymize_text_pii": anonymize_text_pii,
    "calculate_k_anonymity": calculate_k_anonymity,
    "run_sampling_audit": run_sampling_audit,
    "detect_anomaly_logs": detect_anomaly_logs,
    "scan_full_database": scan_full_database,
}


_LANGUAGE_PROPERTY = {
    "type": "string",
    "enum": ["en", "es"],
    "default": "en",
    "description": "Language of the submitted text.",
}


TOOLS_SCHEMA: list[dict[str, Any]] = [
    {"type": "function", "function": {"name": "scan_text_pii", "description": "Detecta PII/PHI en texto libre en español.", "parameters": {"type": "object", "properties": {"text": {"type": "string", "description": "Texto a analizar."}}, "required": ["text"], "additionalProperties": False}}},
    {"type": "function", "function": {"name": "anonymize_text_pii", "description": "Anonimiza PII/PHI en texto libre en español.", "parameters": {"type": "object", "properties": {"text": {"type": "string", "description": "Texto a anonimizar."}}, "required": ["text"], "additionalProperties": False}}},
    {"type": "function", "function": {"name": "calculate_k_anonymity", "description": "Calcula k-anonimato y riesgo de fiscal para patient_data.", "parameters": {"type": "object", "properties": {}, "additionalProperties": False}}},
    {"type": "function", "function": {"name": "run_sampling_audit", "description": "Audita PII en una muestra de notas form_encounter.reason con IC Wilson 95%.", "parameters": {"type": "object", "properties": {"sample_size": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100}}, "additionalProperties": False}}},
    {"type": "function", "function": {"name": "detect_anomaly_logs", "description": "Detecta sesiones anómalas en logs de acceso OpenEMR.", "parameters": {"type": "object", "properties": {"contamination": {"type": "number", "exclusiveMinimum": 0, "maximum": 0.5, "default": 0.05}}, "additionalProperties": False}}},
    {"type": "function", "function": {"name": "scan_full_database", "description": "Escanea una muestra por tabla y analiza cada fila una sola vez, sin devolver valores PHI.", "parameters": {"type": "object", "properties": {"sample_per_table": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30}, "workers": {"type": "integer", "minimum": 1, "maximum": 8, "description": "Opcional; omitir para usar MAX_DB_SCAN_WORKERS."}}, "additionalProperties": False}}},
]

# Add PHI-specific schemas after the legacy schemas to preserve existing clients.
TOOLS_SCHEMA.extend([
    {"type": "function", "function": {"name": "scan_phi_text", "description": "Analyze English clinical entities and PHI exposure risk; Spanish is also supported.", "parameters": {"type": "object", "properties": {"text": {"type": "string"}, "language": {"type": "string", "enum": ["en", "es"], "default": "en"}}, "required": ["text"], "additionalProperties": False}}},
    {"type": "function", "function": {"name": "analyze_phi_exposure", "description": "Analyze PHI exposure in OpenEMR clinical tables using SELECT only.", "parameters": {"type": "object", "properties": {"sample_limit": {"type": "integer", "minimum": 1, "maximum": 1000, "default": 100}}, "additionalProperties": False}}},
])

# English is the default because OpenEMR's records are predominantly English;
# Spanish remains explicitly available to the model and direct callers.
for _tool in TOOLS_SCHEMA[:2]:
    _tool["function"]["description"] = "Detect or anonymize PII/PHI in English or Spanish text."
    _tool["function"]["parameters"]["properties"]["language"] = _LANGUAGE_PROPERTY
