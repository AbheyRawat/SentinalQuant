from app.agents.threat_researcher import run_threat_researcher
from app.agents.financial_analyst import run_financial_analyst

def analyze_risk(osint_data: dict) -> dict:
    """
    Runs Agent A (Threat Researcher) and Agent B (Financial Analyst).
    Passes live HTTP evidence (redirect, HSTS) to both agents for
    evidence-based calibration.
    """
    open_ports  = osint_data.get("open_ports", [])
    ssl_valid   = osint_data.get("ssl_valid", True)
    tech_stack  = osint_data.get("tech_stack", [])
    vulns       = osint_data.get("vulns", [])

    # HTTP evidence fields (injected by OSINT layer's http_service)
    port80_redirects_https = osint_data.get("port80_redirects_https", False)
    hsts_enabled           = osint_data.get("hsts_enabled", False)

    # Agent A — Threat Researcher (evidence-aware)
    threats = run_threat_researcher(
        open_ports=open_ports,
        ssl_valid=ssl_valid,
        tech_stack=tech_stack,
        vulns=vulns,
        port80_redirects_https=port80_redirects_https,
    )

    # Agent B — Financial Analyst (HSTS credit + CVE/EOL gate)
    financial_analysis = run_financial_analyst(
        threats=threats,
        open_ports=open_ports,
        vulns=vulns,
        hsts_enabled=hsts_enabled,
    )

    return {
        "threats": threats,
        "risk_score": financial_analysis["risk_score"],
        "breach_probability": financial_analysis["breach_probability"],
        "risk_level": financial_analysis["risk_level"],
        "reasoning": financial_analysis["reasoning"],
    }
