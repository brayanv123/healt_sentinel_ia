"""Presidio initialization, detection and anonymization services."""

from functools import lru_cache
from typing import Any

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig


class NlpUnavailableError(RuntimeError):
    pass


@lru_cache(maxsize=1)
def analyzer() -> AnalyzerEngine:
    """Create an English/Spanish Presidio engine lazily.

    Install models with ``uv run python -m spacy download es_core_news_lg`` and
    ``uv run python -m spacy download en_core_web_lg``.
    Lazy loading lets /health give a useful diagnostic when it is absent.
    """
    try:
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [
                    {"lang_code": "es", "model_name": "es_core_news_lg"},
                    {"lang_code": "en", "model_name": "en_core_web_lg"},
                ],
            }
        )
        return AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["es", "en"])
    except Exception as exc:  # model loading errors vary by spaCy version
        raise NlpUnavailableError(f"Presidio English/Spanish models unavailable: {exc}") from exc


def detect(text: str, language: str = "es") -> list[dict[str, Any]]:
    if language not in {"es", "en"}:
        raise ValueError("Only Spanish ('es') and English ('en') are configured")
    results = analyzer().analyze(text=text, language=language)
    return [
        {"entity_type": item.entity_type, "score": float(item.score), "start": item.start, "end": item.end}
        for item in results
    ]


def detect_multilingual(text: str) -> list[dict[str, Any]]:
    """Run both recognizer sets, preserving only the strongest duplicate span."""
    merged: dict[tuple[str, int, int], dict[str, Any]] = {}
    for language in ("en", "es"):
        for finding in detect(text, language):
            key = (finding["entity_type"], finding["start"], finding["end"])
            if key not in merged or finding["score"] > merged[key]["score"]:
                merged[key] = finding
    return sorted(merged.values(), key=lambda item: (item["start"], item["end"]))


def anonymize(text: str, language: str, operators: dict[str, dict[str, Any]] | None) -> tuple[str, list[dict[str, Any]]]:
    findings = detect(text, language)
    analyzer_results = analyzer().analyze(text=text, language=language)
    operator_configs = None
    if operators:
        operator_configs = {}
        for entity, config in operators.items():
            name = config.get("operator", "replace")
            params = config.get("params", {})
            if not isinstance(name, str) or not isinstance(params, dict):
                raise ValueError("Operator needs string 'operator' and object 'params'")
            operator_configs[entity] = OperatorConfig(operator_name=name, params=params)
    result = AnonymizerEngine().anonymize(text=text, analyzer_results=analyzer_results, operators=operator_configs)
    return result.text, findings
