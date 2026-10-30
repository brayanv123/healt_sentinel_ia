"""Privacy and security analytical computations."""

from collections import Counter
from math import sqrt
from typing import Any

import pandas as pd
from scipy.stats import norm
from sklearn.ensemble import IsolationForest

from .database import DatabaseError, fetch_all, fetch_one, table_columns
from .pii import detect_multilingual


def k_anonymity() -> dict[str, Any]:
    rows = fetch_all("SELECT `DOB`, `sex`, `postal_code` FROM `patient_data`")
    if not rows:
        return {"total_patients": 0, "equivalence_classes": 0, "k_less_than_3_percentage": 0.0, "prosecutor_risk": 0.0}
    frame = pd.DataFrame(rows).fillna("<NULL>")
    sizes = frame.groupby(["DOB", "sex", "postal_code"], dropna=False).size()
    vulnerable_records = int(sizes[sizes < 3].sum())
    # One 1/|Ei| term per record, normalized by N, exactly as specified.
    risk = float(sum((1 / size) * size for size in sizes) / len(frame))
    return {
        "total_patients": len(frame), "equivalence_classes": len(sizes),
        "k_less_than_3_percentage": round(vulnerable_records / len(frame) * 100, 4),
        "prosecutor_risk": round(risk, 6),
    }


def sampling_audit(sample_size: int, confidence: float) -> dict[str, Any]:
    total_row = fetch_one("SELECT COUNT(*) AS total FROM `form_encounter` WHERE `reason` IS NOT NULL")
    population = int(total_row["total"] if total_row else 0)
    if population == 0:
        return {"sample_size": 0, "population_notes": 0, "pii_proportion": 0.0, "confidence_interval": {"lower": 0.0, "upper": 0.0}}
    n = min(sample_size, population)
    rows = fetch_all("SELECT `reason` FROM `form_encounter` WHERE `reason` IS NOT NULL ORDER BY RAND() LIMIT %s", (n,))
    exposed = sum(bool(detect_multilingual(str(row["reason"]))) for row in rows)
    proportion = exposed / n
    z = float(norm.ppf(1 - (1 - confidence) / 2))
    denominator = 1 + z * z / n
    centre = (proportion + z * z / (2 * n)) / denominator
    margin = z * sqrt((proportion * (1 - proportion) + z * z / (4 * n)) / n) / denominator
    return {"sample_size": n, "population_notes": population, "pii_proportion": round(proportion, 6), "confidence_interval": {"lower": round(max(0.0, centre - margin), 6), "upper": round(min(1.0, centre + margin), 6)}}


def anomaly_logs(contamination: float) -> dict[str, Any]:
    columns = table_columns("log")
    user_col = next((name for name in ("user", "user_id", "userid") if name in columns), None)
    patient_col = next((name for name in ("patient_id", "pid") if name in columns), None)
    time_col = next((name for name in ("date", "time", "event_date") if name in columns), None)
    if not all((user_col, patient_col, time_col)):
        return {"total_events": 0, "anomalous_sessions": 0, "anomalies": [], "message": "The log table lacks required user, patient, or timestamp columns."}
    query = f"SELECT `{user_col}` AS actor, `{patient_col}` AS patient, `{time_col}` AS occurred_at FROM `log` WHERE `{time_col}` IS NOT NULL"
    rows = fetch_all(query)
    if len(rows) < 3:
        return {"total_events": len(rows), "anomalous_sessions": 0, "anomalies": [], "message": "Insufficient log events for anomaly detection (minimum: 3)."}
    frame = pd.DataFrame(rows)
    frame["occurred_at"] = pd.to_datetime(frame["occurred_at"], errors="coerce")
    frame = frame.dropna(subset=["occurred_at"])
    if len(frame) < 3:
        return {"total_events": len(rows), "anomalous_sessions": 0, "anomalies": [], "message": "No usable timestamped log events."}
    frame["hour"] = frame["occurred_at"].dt.floor("h")
    grouped = frame.groupby(["actor", "hour"], dropna=False).agg(access_count=("patient", "size"), patient_diversity=("patient", "nunique")).reset_index()
    if len(grouped) < 3:
        return {"total_events": len(frame), "anomalous_sessions": 0, "anomalies": [], "message": "Insufficient user sessions for anomaly detection (minimum: 3)."}
    labels = IsolationForest(contamination=contamination, random_state=42).fit_predict(grouped[["access_count", "patient_diversity"]])
    anomalies = []
    for record, label in zip(grouped.to_dict("records"), labels, strict=True):
        if label == -1:
            anomalies.append({"user": str(record["actor"]), "time_window": record["hour"].isoformat(), "access_count": int(record["access_count"]), "patient_diversity": int(record["patient_diversity"]), "score": -1})
    return {"total_events": len(frame), "anomalous_sessions": len(anomalies), "anomalies": anomalies}
