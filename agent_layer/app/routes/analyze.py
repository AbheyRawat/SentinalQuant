from fastapi import APIRouter, HTTPException
from services.osint_service import scan_target
from services.risk_service import analyze_risk
from services.simulation_service import run_monte_carlo

router = APIRouter()

@router.get("/analyze")
def analyze(domain: str):
    try:
        # Step 1: OSINT
        osint_data = scan_target(domain)
        
        # Step 2: Risk analysis (Agent A + B)
        risk_output = analyze_risk(osint_data)
        
        threats = risk_output["threats"]
        probability = risk_output["breach_probability"]
        risk_score = risk_output.get("risk_score", 0)
        
        # Step 3: Monte Carlo call
        simulation_result = run_monte_carlo(probability)
        
        # Step 4: Final response
        return {
            # Requested Output Format (from Step 1)
            "domain": domain,
            "risk_score": risk_output.get("risk_level", "Unknown"),
            "risk_score_numeric": risk_score,
            "breach_probability": probability,
            "expected_loss": simulation_result["annual_loss_expectancy"],
            
            # Existing Extended Output (Preserved to maintain feature parity)
            "annual_loss_expectancy": simulation_result["annual_loss_expectancy"],
            "loss_range": [
                simulation_result["min_loss"],
                simulation_result["max_loss"]
            ],
            "p90_loss": simulation_result.get("p90_loss"),
            "std_dev": simulation_result.get("std_dev"),
            "threats": threats
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))
