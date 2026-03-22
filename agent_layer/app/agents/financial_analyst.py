"""
Agent B — Financial Analyst (v3 — Evidence-Based)
---------------------------------------------------
Hybrid deterministic + LLM agent that converts a threat list (from Agent A)
into a risk_score (0–100 scale) and a risk tier.

Evidence-Based Scoring Rules (v3)
----------------------------------
* Baseline: every active domain starts at 5 pts.
* Port 80 base risk (+10) only if port 80 is open AND no HTTPS redirect.
* Severity weights: High=+25, Medium=+15, Low=+5 per threat.
* HIGH-TRUST GATE: Score is capped at 50 unless at least one of these
  is present (i.e., concrete evidence of exploitation potential):
    - A known CVE (Shodan vuln)
    - A confirmed EOL/version-mismatch threat from Agent A
* HSTS Security Credit: -10 pts if HSTS header is present on the target.
* Final score clamped to [0, 100].

Output schema
-------------
{
    "breach_probability": float,   # risk_score / 100 (backward compat)
    "risk_score": int,             # 0–100 integer scale
    "risk_level": str,             # "Low" | "Medium" | "High"
    "reasoning": str               # plain-English explanation
}
"""

import os
import json
from typing import Any, Dict, List, Optional

from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import HumanMessage, SystemMessage


# ---------------------------------------------------------------------------
# 1. Scoring constants (deterministic, v3 — Evidence-Based)
# ---------------------------------------------------------------------------

# Global baseline for any live domain (internet exposure floor)
_GLOBAL_BASELINE: int = 2

# Maximum score without concrete evidence (CVE or SSL Exploit)
_HIGH_TRUST_CAP: int = 99

# Security credit for HSTS-hardened domains
_HSTS_CREDIT: int = -10

# Hard bounds
_MIN_SCORE: int = 2   # Minimum floor mandated by Evidence-Only rules
_MAX_SCORE: int = 100

# Risk-level thresholds
_LOW_THRESHOLD: int    = 30
_MEDIUM_THRESHOLD: int = 60


# ---------------------------------------------------------------------------
# 2. Evidence helpers
# ---------------------------------------------------------------------------

def _has_critical_evidence(threats: List[Dict[str, str]], vulns: List[str]) -> bool:
    """
    Returns True if at least one form of critical evidence exists:
      - A known CVE from Shodan (vulns list is not empty)
      - An Expired/Invalid SSL threat (T1557)
    """
    if vulns:
        return True
    for t in threats:
        # Check for SSL threat
        if t.get("mitre_id") == "T1557" or "SSL certificate" in t.get("issue", ""):
            return True
    return False


# ---------------------------------------------------------------------------
# 3. Deterministic scoring logic (v4 - Evidence-Only Diminishing Returns)
# ---------------------------------------------------------------------------

def _score_threats(
    threats: List[Dict[str, str]],
    open_ports: List[int],
    vulns: List[str],
    hsts_enabled: bool,
) -> int:
    """
    Compute an evidence-based risk score on a 2–100 scale using Decaying Weights.

    Algorithm (v4)
    --------------
    1. Start at _GLOBAL_BASELINE (2).
    2. Group threats by severity.
    3. Apply diminishing returns using Weighted Average logic:
       High 1: +30, High 2: +15, High 3+: +5
       Medium 1: +15, Medium 2: +5, Medium 3+: +2
       Low 1: +5, Low 2: +2, Low 3+: +1
       Informational: +0
    4. HSTS Credit: -10 if HSTS header is present.
    5. CEILING: if no Known Critical CVE or Expired SSL, cap at 99.
    6. FLOOR: min score clamped to 2.
    """
    score: int = _GLOBAL_BASELINE

    # Group threats
    counts: Dict[str, int] = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}

    for threat in threats:
        sev = threat.get("severity", "Medium")
        if sev not in counts:
            sev = "Medium"
        counts[sev] += 1

    # Diminishing Returns for High Threats
    for i in range(counts["High"]):
        if i == 0:
            score += 30
        elif i == 1:
            score += 15
        else:
            score += 5
            
    # Diminishing Returns for Medium Threats
    for i in range(counts["Medium"]):
        if i == 0:
            score += 15
        elif i == 1:
            score += 5
        else:
            score += 2

    # Diminishing Returns for Low Threats
    for i in range(counts["Low"]):
        if i == 0:
            score += 5
        elif i == 1:
            score += 2
        else:
            score += 1

    # HSTS Credit
    if hsts_enabled:
        score += _HSTS_CREDIT

    # Ensure baseline floor before ceiling check
    score = max(_MIN_SCORE, score)

    # Ceiling Gate
    if not _has_critical_evidence(threats, vulns):
        score = min(score, _HIGH_TRUST_CAP)

    return max(_MIN_SCORE, min(_MAX_SCORE, score))


def _derive_risk_level(score: int) -> str:
    """
    Low ≤ 30 | Medium 30–60 | High > 60
    """
    if score <= _LOW_THRESHOLD:
        return "Low"
    if score <= _MEDIUM_THRESHOLD:
        return "Medium"
    return "High"


# ---------------------------------------------------------------------------
# 4. LLM reasoning layer
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """You are a senior cyber-insurance actuary and financial risk analyst.
You will receive:
  - A list of security threats (each with issue, MITRE ID, attack vector, severity)
  - A computed risk score (0-100, from deterministic evidence-based models)
  - A risk level (Low / Medium / High)
  - Whether HSTS was detected (which lowers risk)
  - Whether concrete evidence (CVE / EOL version) was found

Your job: write a concise, professional 2-4 sentence reasoning paragraph.

Rules:
- Do NOT second-guess or recalculate the score.
- Mention the most significant threats by name.
- If HSTS is present, mention it as a hardening factor that reduced the score.
- If no CVE/EOL was found, explain that the score is capped at 50 due to lack of concrete evidence.
- If EOL software was detected, highlight it as the primary risk driver.
- Use plain, business-friendly language.
- Respond with ONLY the reasoning text (no JSON, no markdown, no bullets).
"""


def _generate_reasoning(
    threats: List[Dict[str, str]],
    vulns: List[str],
    risk_score: int,
    risk_level: str,
    hsts_enabled: bool,
) -> str:
    """
    Ask the LLM to produce a plain-English justification.
    Falls back to a rule-generated string if API is unavailable.
    """
    has_evidence = _has_critical_evidence(threats, vulns)

    # Build fallback string
    severity_counts: Dict[str, int] = {}
    for t in threats:
        sev = t.get("severity", "Unknown")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1
    severity_summary = ", ".join(f"{count} {sev}" for sev, count in severity_counts.items())
    hsts_note = " HSTS credit applied (-10 pts)." if hsts_enabled else ""
    evidence_note = (
        "" if has_evidence
        else " Score capped at 99: no Known Critical CVE or Expired SSL found."
    )

    fallback = (
        f"{len(threats)} threat(s) identified ({severity_summary}). "
        f"Risk score: {risk_score}/100 ({risk_level} risk).{hsts_note}{evidence_note} "
        f"Top concerns: {', '.join(t['issue'] for t in threats[:3]) if threats else 'none'}."
    )

    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or not threats:
        return fallback

    try:
        llm = ChatGoogleGenerativeAI(
            model="gemini-1.5-flash",
            temperature=0.3,
            google_api_key=api_key,
        )

        threat_summary = json.dumps(threats, indent=2)
        user_msg = (
            f"Threats identified:\n{threat_summary}\n\n"
            f"Known CVEs from Shodan: {vulns if vulns else 'None'}\n"
            f"HSTS enabled: {hsts_enabled}\n"
            f"Concrete evidence (CVE/EOL) found: {has_evidence}\n"
            f"Computed risk score: {risk_score}/100\n"
            f"Risk level: {risk_level}"
        )

        response = llm(
            [
                SystemMessage(content=_SYSTEM_PROMPT),
                HumanMessage(content=user_msg),
            ]
        )
        text = response.content.strip()
        return text if text else fallback

    except Exception:
        return fallback


# ---------------------------------------------------------------------------
# 5. Public interface — called by risk_service
# ---------------------------------------------------------------------------

def run_financial_analyst(
    threats: List[Dict[str, str]],
    open_ports: List[int],
    vulns: Optional[List[str]] = None,
    hsts_enabled: bool = False,
) -> Dict[str, Any]:
    """
    Orchestrate deterministic scoring + LLM reasoning for Agent B.

    Parameters
    ----------
    threats      : threat dicts from Agent A (with 'severity' field)
    open_ports   : open port integers from OSINT scan
    vulns        : raw CVE strings from Shodan (used in evidence gate)
    hsts_enabled : True if HSTS header detected (gives -10 Security Credit)

    Returns
    -------
    dict:
        risk_score         : int   — 0–100
        breach_probability : float — risk_score / 100 (backward compat)
        risk_level         : str   — "Low" | "Medium" | "High"
        reasoning          : str   — explanation paragraph
    """
    if vulns is None:
        vulns = []

    risk_score = _score_threats(threats, open_ports, vulns, hsts_enabled)
    risk_level = _derive_risk_level(risk_score)
    reasoning  = _generate_reasoning(threats, vulns, risk_score, risk_level, hsts_enabled)

    return {
        "risk_score": risk_score,
        "breach_probability": round(risk_score / 100, 2),
        "risk_level": risk_level,
        "reasoning": reasoning,
    }
