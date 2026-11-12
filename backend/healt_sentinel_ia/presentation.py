"""Safe, deterministic presentation data for the conversational UI.

This module deliberately works only with aggregated tool output.  It never
includes source text, entity offsets, patient identifiers, user identifiers,
or individual audit records in the response sent to the browser.
"""

from collections import Counter
from typing import Any


def _number(value: Any) -> float | int:
    """Return a finite JSON-friendly number, defaulting invalid input to zero."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        return value if value == value and value not in (float("inf"), float("-inf")) else 0
    return 0


def _card(label: str, value: Any, detail: str = "", tone: str = "neutral") -> dict[str, str]:
    return {"label": label, "value": str(value), "detail": detail, "tone": tone}


def _chart(chart_type: str, title: str, labels: list[str], values: list[Any], unit: str = "") -> dict[str, Any] | None:
    pairs = [(str(label), _number(value)) for label, value in zip(labels, values, strict=False)]
    pairs = [(label, value) for label, value in pairs if value > 0]
    if not pairs:
        return None
    return {
        "type": chart_type,
        "title": title,
        "labels": [label for label, _ in pairs],
        "values": [value for _, value in pairs],
        "unit": unit,
    }


def build_visual_summary(tool_results: list[tuple[str, dict[str, Any]]]) -> dict[str, list[dict[str, Any]]]:
    """Build compact KPIs and charts from successful tool executions.

    The final successful result for each tool is used, which avoids duplicate
    widgets when a provider retries a call in the same agent turn.
    """
    latest = {name: result for name, result in tool_results if isinstance(result, dict) and not result.get("error")}
    cards: list[dict[str, str]] = []
    charts: list[dict[str, Any]] = []

    for name, result in latest.items():
        if name in {"scan_text_pii", "scan_phi_text"}:
            total = int(_number(result.get("total_findings")))
            risk = str(result.get("risk_level", "detected"))
            cards.extend([
                _card("Hallazgos detectados", total, "en el texto analizado", "danger" if total else "success"),
                _card("Nivel de riesgo", risk.capitalize(), "evaluación automatizada", "danger" if risk == "critical" else "neutral"),
            ])
            counts = Counter(str(entity.get("entity_type", "OTRO")) for entity in result.get("entities", []) if isinstance(entity, dict))
            chart = _chart("bar", "Hallazgos por tipo", list(counts), list(counts.values()), "hallazgos")
            if chart:
                charts.append(chart)

        elif name == "anonymize_text_pii":
            changes = len(result.get("alterations", []))
            cards.append(_card("Elementos protegidos", changes, "sustituidos en el texto", "success"))
            counts = Counter(str(entity.get("entity_type", "OTRO")) for entity in result.get("alterations", []) if isinstance(entity, dict))
            chart = _chart("bar", "Elementos anonimizados por tipo", list(counts), list(counts.values()), "elementos")
            if chart:
                charts.append(chart)

        elif name == "analyze_phi_exposure":
            records = int(_number(result.get("records_scanned")))
            high_risk = int(_number(result.get("high_risk_records")))
            cards.extend([
                _card("Registros revisados", records, "muestra clínica agregada"),
                _card("Registros de riesgo alto", high_risk, f"{_number(result.get('high_risk_percentage'))}% de la muestra", "danger" if high_risk else "success"),
            ])
            chart = _chart("bar", "Entidades clínicas por tipo", list((result.get("medical_entity_breakdown") or {}).keys()), list((result.get("medical_entity_breakdown") or {}).values()), "entidades")
            if chart:
                charts.append(chart)
            chart = _chart("bar", "Hallazgos por tabla", list((result.get("affected_tables") or {}).keys()), list((result.get("affected_tables") or {}).values()), "hallazgos")
            if chart:
                charts.append(chart)

        elif name == "calculate_k_anonymity":
            total = int(_number(result.get("total_patients")))
            at_risk = _number(result.get("k_less_than_3_percentage"))
            cards.extend([
                _card("Pacientes evaluados", total, "en grupos de equivalencia"),
                _card("Con k < 3", f"{at_risk}%", "riesgo de reidentificación", "danger" if at_risk else "success"),
                _card("Riesgo del fiscal", f"{_number(result.get('prosecutor_risk')):.3f}", "índice agregado"),
            ])
            chart = _chart("doughnut", "Cobertura de k-anonimato", ["k < 3", "k ≥ 3"], [at_risk, max(0, 100 - at_risk)], "%")
            if chart:
                charts.append(chart)

        elif name == "run_sampling_audit":
            sample = int(_number(result.get("sample_size")))
            proportion = _number(result.get("pii_proportion")) * 100
            interval = result.get("confidence_interval") or {}
            cards.extend([
                _card("Notas muestreadas", sample, f"de {_number(result.get('population_notes'))} disponibles"),
                _card("Exposición estimada", f"{proportion:.1f}%", f"IC 95%: {_number(interval.get('lower')) * 100:.1f}%–{_number(interval.get('upper')) * 100:.1f}%", "danger" if proportion else "success"),
            ])
            chart = _chart("doughnut", "Proporción estimada de exposición", ["Con PII", "Sin PII"], [proportion, max(0, 100 - proportion)], "%")
            if chart:
                charts.append(chart)

        elif name == "detect_anomaly_logs":
            events = int(_number(result.get("total_events")))
            anomalies = int(_number(result.get("anomalous_sessions")))
            cards.extend([
                _card("Eventos analizados", events, "registros de acceso agregados"),
                _card("Sesiones anómalas", anomalies, "requieren revisión", "danger" if anomalies else "success"),
            ])
            chart = _chart("doughnut", "Sesiones analizadas", ["Anómalas", "Sin anomalía"], [anomalies, max(0, events - anomalies)], "sesiones")
            if chart:
                charts.append(chart)

        elif name == "scan_full_database":
            rows = int(_number(result.get("rows_scanned")))
            exposed = int(_number(result.get("rows_with_pii")))
            cards.extend([
                _card("Filas revisadas", rows, f"en {_number(result.get('text_columns_scanned'))} columnas de texto"),
                _card("Filas con PII", exposed, "en la muestra revisada", "danger" if exposed else "success"),
            ])
            chart = _chart("bar", "PII detectada por tipo", list((result.get("pii_type_breakdown") or {}).keys()), list((result.get("pii_type_breakdown") or {}).values()), "hallazgos")
            if chart:
                charts.append(chart)

    return {"cards": cards[:6], "charts": charts[:2]}
