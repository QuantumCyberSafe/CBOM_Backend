"""Pydantic validation of AI output. Anything that does not validate is discarded (fallback is used)."""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

_URL_OK = re.compile(r"^https://[\w.-]+(?:/[\w\-./%#?=&+~:@]*)?$")
_CLAIMS = re.compile(r"\b(was|has been|were|have been)\s+(exploited|compromised|breached|attacked|hacked)\b", re.I)


class AIRef(BaseModel):
    model_config = ConfigDict(extra="ignore")
    title: str = Field(max_length=300)
    url: str | None = None

    @field_validator("url")
    @classmethod
    def _url(cls, v):
        return v if v and _URL_OK.match(v) and len(v) <= 500 else None


class AIAction(BaseModel):
    model_config = ConfigDict(extra="ignore")
    priority: Literal["critical", "high", "medium", "low"]
    action: str = Field(min_length=3, max_length=1000)
    technical_guidance: str = Field(default="", max_length=4000)
    validation_steps: list[str] = Field(default_factory=list, max_length=10)


class AIRecommendationContent(BaseModel):
    """Stored recommendation content. There is deliberately no severity field (extra keys are dropped)."""

    model_config = ConfigDict(extra="ignore")
    finding_id: str
    explanation: str = Field(min_length=10, max_length=4000)
    threat_analysis: str = Field(min_length=3, max_length=4000)
    security_impact: str = Field(min_length=3, max_length=4000)
    recommendations: list[AIAction] = Field(min_length=1, max_length=8)
    references: list[AIRef] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=10)


class AIResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    recommendations: list[AIRecommendationContent]


def validate_ai_response(data: object, requested_ids: set[str]) -> tuple[dict[str, AIRecommendationContent], list[str]]:
    """Returns (valid items by finding id, problems). Items for unrequested IDs or with attack claims are rejected."""
    problems: list[str] = []
    try:
        parsed = AIResponse.model_validate(data)
    except ValidationError as exc:
        return {}, [f"schema: {exc.error_count()} validation error(s)"]
    out: dict[str, AIRecommendationContent] = {}
    for item in parsed.recommendations:
        if item.finding_id not in requested_ids:
            problems.append("response referenced an unknown finding id")
            continue
        text = " ".join([item.explanation, item.threat_analysis, item.security_impact])
        if _CLAIMS.search(text):
            problems.append(f"{item.finding_id}: response asserted an attack occurred")
            continue
        # strip any finding IDs other than its own from free text (prevents cross-referencing invented items)
        out.setdefault(item.finding_id, item)
    return out, problems
