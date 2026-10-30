"""Read-only local tools exposed to the Mistral privacy-auditor agent."""

from collections import Counter
from typing import Any

from . import analytics
from .config import settings
from .database import fetch_all, quote_identifier
from .pii import anonymize, detect, detect_multilingual


def scan_text_pii(text: str, language: str = "en") -> dict[str, Any]:
    """Detect PII/PHI in English or Spanish free text with Presidio."""
    entities = detect(text, language)
    return {"entities": entities, "total_findings": len(entities)}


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


def scan_full_database(sample_per_table: int = 30) -> dict[str, Any]:
    """Read samples from all text columns and summarize PII findings.

    Metadata is obtained from INFORMATION_SCHEMA and every data query remains a SELECT.
    Values themselves are never returned, avoiding PHI disclosure through this tool.
    """
    if not 1 <= sample_per_table <= 100:
        raise ValueError("sample_per_table must be between 1 and 100")
    text_columns = fetch_all(
        "SELECT table_name, column_name FROM information_schema.columns "
        "WHERE table_schema = %s AND data_type IN "
        "('char', 'varchar', 'tinytext', 'text', 'mediumtext', 'longtext')",
        (settings.mysql_database,),
    )
    columns_scanned = rows_scanned = contaminated_rows = 0
    type_counts: Counter[str] = Counter()
    affected_columns: list[dict[str, Any]] = []
    for metadata in text_columns:
        table = quote_identifier(str(metadata["table_name"]))
        column = quote_identifier(str(metadata["column_name"]))
        rows = fetch_all(
            f"SELECT {column} AS value FROM {table} WHERE {column} IS NOT NULL LIMIT %s",
            (sample_per_table,),
        )
        columns_scanned += 1
        rows_scanned += len(rows)
        column_hits = 0
        for row in rows:
            findings = detect_multilingual(str(row["value"]))
            if findings:
                contaminated_rows += 1
                column_hits += 1
                type_counts.update(finding["entity_type"] for finding in findings)
        if column_hits:
            affected_columns.append({"table": metadata["table_name"], "column": metadata["column_name"], "rows_with_pii": column_hits})
    return {
        "text_columns_scanned": columns_scanned,
        "rows_scanned": rows_scanned,
        "rows_with_pii": contaminated_rows,
        "pii_type_breakdown": dict(type_counts),
        "affected_columns": affected_columns,
    }


LOCAL_TOOLS = {
    "scan_text_pii": scan_text_pii,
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
    {"type": "function", "function": {"name": "scan_full_database", "description": "Escanea muestras de todas las columnas de texto sin devolver valores PHI.", "parameters": {"type": "object", "properties": {"sample_per_table": {"type": "integer", "minimum": 1, "maximum": 100, "default": 30}}, "additionalProperties": False}}},
]

# English is the default because OpenEMR's records are predominantly English;
# Spanish remains explicitly available to the model and direct callers.
for _tool in TOOLS_SCHEMA[:2]:
    _tool["function"]["description"] = "Detect or anonymize PII/PHI in English or Spanish text."
    _tool["function"]["parameters"]["properties"]["language"] = _LANGUAGE_PROPERTY
