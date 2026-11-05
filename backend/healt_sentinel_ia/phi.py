"""English-first PHI detection and read-only OpenEMR exposure analysis."""

from collections import Counter
from functools import lru_cache
import re
from typing import Any

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .config import settings
from .database import fetch_all, quote_identifier, table_columns

MEDICAL_ENTITY_TYPES = ("MEDICAL_DISEASE_DISORDER", "MEDICAL_MEDICATION", "MEDICAL_THERAPEUTIC_PROCEDURE", "MEDICAL_CLINICAL_EVENT")
MEDICAL_TYPES = set(MEDICAL_ENTITY_TYPES) | {
    "MEDICAL_BIOLOGICAL_ATTRIBUTE", "MEDICAL_BIOLOGICAL_STRUCTURE", "MEDICAL_FAMILY_HISTORY", "MEDICAL_HISTORY",
    "MEDICAL_CONDITION", "MEDICAL_TEST", "MEDICAL_ANATOMY", "MEDICAL_SYMPTOM", "MEDICAL_LAB_TEST", "MEDICAL_ALLERGY", "MEDICAL_VITAL_SIGN",
}
PII_TYPES = {"PERSON", "PHONE_NUMBER", "DATE_TIME", "DOB"}


class Icd10Recognizer(PatternRecognizer):
    def __init__(self, language: str) -> None:
        super().__init__(supported_entity="MEDICAL_ICD10", patterns=[Pattern("icd10", r"\b[A-Z][0-9]{2}(?:\.[0-9]{1,2})?\b", 0.88)], supported_language=language)


class MedicationDoseRecognizer(PatternRecognizer):
    def __init__(self, language: str) -> None:
        patterns = [r"\b\d+(?:[.,]\d+)?\s*(?:mg|g|mcg|μg|ml|mL|cc|tablets?|capsules?)\b"]
        patterns.append(r"\b(?:every|q\.?\s*)\s*\d+\s*(?:hours?|hrs?|days?)\b" if language == "en" else r"\bcada\s+\d+\s*(?:horas?|h|d[ií]as?)\b")
        super().__init__(supported_entity="MEDICAL_DOSAGE", patterns=[Pattern(f"dose_{i}", value, 0.82) for i, value in enumerate(patterns)], supported_language=language)


class ClinicalTermsRecognizer(PatternRecognizer):
    """Deterministic vocabulary fallback when the Transformer is unavailable."""

    def __init__(self, entity: str, terms: tuple[str, ...], language: str) -> None:
        pattern = r"\b(?:" + "|".join(re.escape(term) for term in terms) + r")\b"
        super().__init__(supported_entity=entity, patterns=[Pattern(entity.lower(), pattern, 0.62)], supported_language=language)


def _add_custom_recognizers(engine: AnalyzerEngine) -> None:
    english_terms = {
        "MEDICAL_DISEASE_DISORDER": ("diabetes", "hypertension", "depression", "hiv", "asthma", "pneumonia", "cancer", "stroke", "covid-19"),
        "MEDICAL_MEDICATION": ("metformin", "aspirin", "amoxicillin", "omeprazole", "insulin", "ibuprofen", "warfarin", "prednisone"),
        "MEDICAL_THERAPEUTIC_PROCEDURE": ("surgery", "mri", "magnetic resonance", "electrocardiogram", "biopsy", "ultrasound", "dialysis", "chemotherapy"),
        "MEDICAL_CLINICAL_EVENT": ("hospital admission", "hospital discharge", "emergency room", "referral", "follow-up", "readmission"),
        "MEDICAL_SYMPTOM": ("fever", "cough", "headache", "nausea", "vomiting", "chest pain", "shortness of breath", "fatigue"),
        "MEDICAL_LAB_TEST": ("blood test", "cbc", "glucose test", "creatinine", "hemoglobin a1c", "urinalysis", "culture"),
        "MEDICAL_ANATOMY": ("heart", "lung", "liver", "kidney", "brain", "left arm", "right knee"),
        "MEDICAL_ALLERGY": ("penicillin allergy", "drug allergy", "food allergy", "latex allergy"),
        "MEDICAL_VITAL_SIGN": ("blood pressure", "heart rate", "oxygen saturation", "body temperature", "respiratory rate"),
    }
    spanish_terms = {
        "MEDICAL_DISEASE_DISORDER": ("diabetes", "hipertensión", "depresión", "vih", "asma", "neumonía"),
        "MEDICAL_MEDICATION": ("metformina", "aspirina", "amoxicilina", "omeprazol", "insulina"),
        "MEDICAL_THERAPEUTIC_PROCEDURE": ("cirugía", "resonancia magnética", "electrocardiograma", "biopsia"),
        "MEDICAL_CLINICAL_EVENT": ("ingreso hospitalario", "alta médica", "urgencias", "remisión"),
    }
    recognizers = [Icd10Recognizer(language) for language in ("en", "es")]
    recognizers += [MedicationDoseRecognizer(language) for language in ("en", "es")]
    recognizers += [ClinicalTermsRecognizer(entity, terms, "en") for entity, terms in english_terms.items()]
    recognizers += [ClinicalTermsRecognizer(entity, terms, "es") for entity, terms in spanish_terms.items()]
    for recognizer in recognizers:
        engine.registry.add_recognizer(recognizer)


@lru_cache(maxsize=1)
def phi_analyzer() -> AnalyzerEngine:
    provider = NlpEngineProvider(nlp_configuration={"nlp_engine_name": "spacy", "models": [{"lang_code": "en", "model_name": "en_core_web_lg"}, {"lang_code": "es", "model_name": "es_core_news_lg"}]})
    engine = AnalyzerEngine(nlp_engine=provider.create_engine(), supported_languages=["en", "es"])
    _add_custom_recognizers(engine)
    try:
        from presidio_analyzer.predefined_recognizers import MedicalNERRecognizer
        engine.registry.add_recognizer(MedicalNERRecognizer(model_name="blaze999/Medical-NER", supported_language="en", supported_entities=list(MEDICAL_TYPES), threshold=0.30))
    except Exception:
        pass
    return engine


def scan_phi_text(text: str, language: str = "en") -> dict[str, Any]:
    if language not in {"en", "es"}:
        raise ValueError("Only English ('en') and Spanish ('es') are configured")
    results = phi_analyzer().analyze(text=text, language=language)
    entities = [{"entity_type": item.entity_type, "score": float(item.score), "start": item.start, "end": item.end} for item in results]
    medical = any(item["entity_type"].startswith("MEDICAL_") for item in entities)
    pii = any(item["entity_type"] in PII_TYPES for item in entities)
    return {"entities": sorted(entities, key=lambda item: (item["start"], item["end"])), "risk_level": _risk_level(medical, pii, False), "total_findings": len(entities)}


def _risk_level(medical: bool, pii: bool, patient_id: bool) -> str:
    if medical and pii:
        return "critical"
    if medical and patient_id:
        return "medium"
    if medical:
        return "low"
    return "none"


def analyze_phi_exposure(sample_limit: int = 100) -> dict[str, Any]:
    if not 1 <= sample_limit <= settings.max_scan_limit:
        raise ValueError(f"sample_limit must be between 1 and {settings.max_scan_limit}")
    targets = {"form_encounter": ("reason",), "prescriptions": ("drug", "dosage", "notes"), "lists": ("title", "comments"), "billing": ("code_text",)}
    records = high_risk = 0
    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    by_table: Counter[str] = Counter()
    for table, requested_columns in targets.items():
        available = table_columns(table)
        selected = [column for column in requested_columns if column in available]
        if not selected:
            continue
        patient_column = "patient_id" if "patient_id" in available else None
        sql_columns = selected + ([patient_column] if patient_column else [])
        projection = ", ".join(quote_identifier(column) for column in sql_columns)
        rows = fetch_all(f"SELECT {projection} FROM {quote_identifier(table)} LIMIT %s", (sample_limit,))
        for row_number, row in enumerate(rows):
            records += 1
            text = " ".join(str(row[column]) for column in selected if row.get(column) is not None)
            if not text:
                continue
            entities = scan_phi_text(text, "en")["entities"]
            medical = any(item["entity_type"].startswith("MEDICAL_") for item in entities)
            pii = any(item["entity_type"] in PII_TYPES for item in entities)
            patient_id = bool(patient_column and re.fullmatch(r"\d+", str(row.get(patient_column, ""))))
            level = _risk_level(medical, pii, patient_id)
            counts.update(item["entity_type"] for item in entities)
            if level == "critical":
                high_risk += 1
            if entities:
                score = {"critical": 100, "medium": 60, "low": 25, "none": 0}[level]
                findings.append({"table": table, "row_number": row_number + 1, "risk_level": level, "risk_score": score, "entity_types": sorted({item["entity_type"] for item in entities})})
                by_table[table] += 1
    findings.sort(key=lambda item: (-item["risk_score"], item["table"], item["row_number"]))
    breakdown = {entity: counts[entity] for entity in MEDICAL_ENTITY_TYPES}
    breakdown.update({key: value for key, value in counts.items() if key not in breakdown})
    return {"records_scanned": records, "medical_entity_breakdown": breakdown, "high_risk_records": high_risk, "high_risk_percentage": round((high_risk / records) * 100, 2) if records else 0.0, "findings": findings[:5], "affected_tables": dict(by_table), "sample_limit_per_table": sample_limit}
