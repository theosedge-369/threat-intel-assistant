"""Pydantic models for Build 1."""
from __future__ import annotations

from typing import List, Literal

from pydantic import BaseModel, Field, field_validator


class TriageResult(BaseModel):
    """Structured triage output returned by Haiku for one article.

    These are the minimum fields the Build 1 acceptance checklist
    requires. Phase 3 will extend the schema (IOCs, hunt queries, etc.).
    """

    relevance_0_10: int = Field(ge=0, le=10)
    tier: Literal["CRITICAL", "DAILY", "WEEKLY", "SKIP"]
    brief_25w: str
    why_it_matters: List[str]
    mitre_ttps: List[str] = Field(default_factory=list)

    @field_validator("brief_25w")
    @classmethod
    def _brief_nonempty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError("brief_25w must be non-empty")
        return value.strip()

    @field_validator("why_it_matters")
    @classmethod
    def _why_nonempty(cls, value: List[str]) -> List[str]:
        cleaned = [s.strip() for s in value if s and s.strip()]
        if not cleaned:
            raise ValueError("why_it_matters must have at least one entry")
        return cleaned
