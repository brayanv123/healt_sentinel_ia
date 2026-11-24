"""Pydantic models exposed by the REST API."""

from typing import Any, Literal
from pydantic import BaseModel, Field, field_validator


class TextScanRequest(BaseModel):
    text: str = Field(min_length=1, max_length=100_000)
    language: str = Field(default="es", pattern=r"^(en|es)$", description="Text language: English or Spanish.")


class TableScanRequest(BaseModel):
    table_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    column_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z_][A-Za-z0-9_]*$")
    limit: int = Field(default=100, ge=1, le=1000)
    language: str = Field(default="en", pattern=r"^(en|es)$")


class AnonymizeRequest(TextScanRequest):
    operators: dict[str, dict[str, Any]] | None = None

    @field_validator("operators")
    @classmethod
    def validate_operator_values(cls, value: dict[str, dict[str, Any]] | None):
        if value is not None and any(not isinstance(config, dict) for config in value.values()):
            raise ValueError("Each operator must be an object")
        return value


class EntityResult(BaseModel):
    entity_type: str
    score: float
    start: int
    end: int


class TextScanResponse(BaseModel):
    entities: list[EntityResult]
    total_findings: int


class PhiTextRequest(TextScanRequest):
    """Text submitted to the clinical PHI classifier."""

    language: str = Field(default="en", pattern=r"^(en|es)$", description="Clinical text language; English is the default.")


class PhiTextResponse(TextScanResponse):
    risk_level: Literal["none", "low", "medium", "critical"]


class AnonymizeResponse(BaseModel):
    anonymized_text: str
    alterations: list[EntityResult]


class ChatHistoryMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(min_length=1, max_length=100_000)


class ChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=100_000)
    history: list[ChatHistoryMessage] = Field(default_factory=list, max_length=50)
    provider: Literal["mistral", "gemini", "groq"] = "mistral"


class ChatResponse(BaseModel):
    response: str
    history: list[ChatHistoryMessage]
    tools_executed: list[str] = Field(default_factory=list)
    provider: Literal["mistral", "gemini", "groq"]
    cards: list[dict[str, str]] = Field(default_factory=list)
    charts: list[dict[str, Any]] = Field(default_factory=list)
