from pydantic import BaseModel
from typing import List


class OsintInput(BaseModel):
    """Input payload passed from the OSINT Data Layer (Tier 1)."""
    open_ports: List[int]
    ssl_valid: bool
    tech_stack: List[str]


class ThreatItem(BaseModel):
    """A single mapped threat with its MITRE ATT&CK technique."""
    issue: str
    mitre_id: str
    attack_vector: str


class ThreatResponse(BaseModel):
    """Full response returned by Agent A (Threat Researcher)."""
    threats: List[ThreatItem]
