"""
FastAPI route: POST /risk
--------------------------
Accepts Agent A's threat list and the original open_ports list,
then delegates to Agent B (Financial Analyst) for probabilistic scoring.
"""

from fastapi import APIRouter, HTTPException
from app.schemas.risk_schema import RiskInput, RiskResponse
from app.agents.financial_analyst import run_financial_analyst

router = APIRouter(prefix="/risk", tags=["Agent B — Financial Analyst"])


@router.post("/", response_model=RiskResponse)
def assess_risk(payload: RiskInput) -> RiskResponse:
    """
    Convert a threat list into a breach probability and risk tier.

    Accepts the JSON output of Agent A (Threat Researcher) together with the
    raw open_ports list (for critical-port weighting), and returns a
    deterministic probability score enriched with an LLM reasoning string.

    Parameters
    ----------
    payload : RiskInput
        threats    — list of threat objects from Agent A
        open_ports — list of integers from the OSINT scan

    Returns
    -------
    RiskResponse
        breach_probability : float  — in [0.05, 0.40]
        risk_level         : str    — "Low" | "Medium" | "High"
        reasoning          : str    — plain-English explanation
    """
    try:
        result = run_financial_analyst(
            threats=[t.model_dump() for t in payload.threats],
            open_ports=payload.open_ports,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))

    return RiskResponse(**result)
