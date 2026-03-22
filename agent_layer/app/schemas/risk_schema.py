from pydantic import BaseModel, Field
from typing import List, Literal


class ThreatItemInput(BaseModel):
    """A single threat entry produced by Agent A (Threat Researcher)."""

    issue: str
    mitre_id: str
    attack_vector: str


class RiskInput(BaseModel):
    """
    Input payload for Agent B (Financial Analyst).

    Combines the threat list from Agent A with the raw open_ports list so
    the analyst can apply critical-port weighting independently.
    """

    threats: List[ThreatItemInput] = Field(
        ...,
        description="Ordered list of threats from Agent A.",
    )
    open_ports: List[int] = Field(
        default_factory=list,
        description="Open ports from the original OSINT scan (used for port-weight bonus).",
    )


class RiskResponse(BaseModel):
    """Output produced by Agent B (Financial Analyst)."""

    breach_probability: float = Field(
        ...,
        ge=0.05,
        le=0.40,
        description="Estimated probability of a breach; capped in [0.05, 0.40].",
    )
    risk_level: Literal["Low", "Medium", "High"] = Field(
        ...,
        description="Human-readable risk tier derived from breach_probability.",
    )
    reasoning: str = Field(
        ...,
        description="LLM-generated (or rule-fallback) plain-English explanation.",
    )
