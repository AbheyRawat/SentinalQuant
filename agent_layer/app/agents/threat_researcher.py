"""
Agent A — Threat Researcher (v3 — Evidence-Based)
--------------------------------------------------
Hybrid rule-based + LLM agent that maps OSINT findings to MITRE ATT&CK
techniques and returns a structured threat list.

Evidence-based calibration rules (v3)
--------------------------------------
* Port 80 severity depends on live HTTP evidence:
    - Redirects to HTTPS (301/302) → severity "Low" (Informational)
    - No redirect                   → severity "High" (unencrypted traffic)
* EOL software detection flags outdated tech-stack versions as "High".
* LLM enriches anything rules don't cover.

Every threat dict carries 'severity': "Low" | "Medium" | "High".
"""

import os
import re
import json
from datetime import datetime
from typing import List, Dict, Any, Optional


from langchain_google_genai import ChatGoogleGenerativeAI
from langchain_core.messages import HumanMessage, SystemMessage


# ---------------------------------------------------------------------------
# 1. Rule-based MITRE mappings (deterministic, fast)
# ---------------------------------------------------------------------------

PORT_MITRE_MAP: Dict[int, Dict[str, str]] = {
    21:   {"issue": "FTP open — unencrypted file transfer",          "mitre_id": "T1071.002", "attack_vector": "Network", "severity": "High"},
    22:   {"issue": "SSH exposed — brute-force / lateral movement",  "mitre_id": "T1110",     "attack_vector": "Network", "severity": "High"},
    23:   {"issue": "Telnet open — plaintext remote access",         "mitre_id": "T1021",     "attack_vector": "Network", "severity": "High"},
    25:   {"issue": "SMTP open — potential mail relay abuse",        "mitre_id": "T1566",     "attack_vector": "Email",   "severity": "Medium"},
    80:   {"issue": "HTTP open — unencrypted web traffic",           "mitre_id": "T1190",     "attack_vector": "Network", "severity": "Medium"},
    443:  {"issue": "HTTPS open — web application attack surface",   "mitre_id": "T1190",     "attack_vector": "Network", "severity": "Low"},
    445:  {"issue": "SMB open — lateral movement / ransomware risk", "mitre_id": "T1021.002", "attack_vector": "Network", "severity": "High"},
    1433: {"issue": "MSSQL exposed — database credential attack",   "mitre_id": "T1078",     "attack_vector": "Network", "severity": "High"},
    3306: {"issue": "MySQL exposed — unauthorised DB access",        "mitre_id": "T1078",     "attack_vector": "Network", "severity": "High"},
    3389: {"issue": "RDP open — external remote services abuse",     "mitre_id": "T1133",     "attack_vector": "Network", "severity": "High"},
    5900: {"issue": "VNC exposed — remote desktop hijack",          "mitre_id": "T1133",     "attack_vector": "Network", "severity": "High"},
    6379: {"issue": "Redis exposed — unauthenticated data access",  "mitre_id": "T1078",     "attack_vector": "Network", "severity": "High"},
    8080: {"issue": "Alt-HTTP open — proxy / web app attack",       "mitre_id": "T1190",     "attack_vector": "Network", "severity": "Medium"},
    8443: {"issue": "Alt-HTTPS open — web application attack",      "mitre_id": "T1190",     "attack_vector": "Network", "severity": "Low"},
    27017:{"issue": "MongoDB exposed — unauthenticated DB access",  "mitre_id": "T1078",     "attack_vector": "Network", "severity": "High"},
}

SSL_THREAT = {
    "issue": "Invalid / expired SSL certificate — MITM risk",
    "mitre_id": "T1557",
    "attack_vector": "Network",
    "severity": "High",
}


# ---------------------------------------------------------------------------
# 1b. End-of-Life (EOL) software detection
# ---------------------------------------------------------------------------

# Known software with their approximate EOL / latest-major-release dates.
# If a detected version is older than _EOL_THRESHOLD_YEARS, it's flagged High.
_EOL_THRESHOLD_YEARS: int = 2

# Map of software name (lowercase) -> list of (version_prefix, release_year)
# This is a pragmatic lookup; extend as needed.
_SOFTWARE_EOL_DB: Dict[str, List[tuple]] = {
    "nginx":      [("1.18", 2020), ("1.20", 2021), ("1.22", 2022), ("1.24", 2023), ("1.25", 2024), ("1.26", 2024), ("1.27", 2025)],
    "apache":     [("2.4.41", 2019), ("2.4.46", 2020), ("2.4.51", 2021), ("2.4.54", 2022), ("2.4.57", 2023), ("2.4.58", 2024), ("2.4.62", 2024)],
    "openssl":    [("1.0", 2016), ("1.1.0", 2018), ("1.1.1", 2023), ("3.0", 2023), ("3.1", 2024), ("3.2", 2024), ("3.3", 2024), ("3.4", 2025)],
    "php":        [("7.2", 2020), ("7.3", 2021), ("7.4", 2022), ("8.0", 2023), ("8.1", 2024), ("8.2", 2025), ("8.3", 2025)],
    "node":       [("12", 2022), ("14", 2023), ("16", 2023), ("18", 2025), ("20", 2026)],
    "nodejs":     [("12", 2022), ("14", 2023), ("16", 2023), ("18", 2025), ("20", 2026)],
    "jquery":     [("1.", 2016), ("2.", 2017), ("3.0", 2020), ("3.3", 2021), ("3.5", 2022), ("3.6", 2023), ("3.7", 2024)],
    "wordpress":  [("4.", 2021), ("5.", 2022), ("6.0", 2023), ("6.3", 2024), ("6.4", 2024), ("6.5", 2025)],
    "django":     [("2.", 2021), ("3.", 2022), ("4.0", 2023), ("4.1", 2024), ("4.2", 2025), ("5.0", 2025)],
    "express":    [("4.", 2024), ("5.", 2025)],
    "react":      [("16.", 2022), ("17.", 2023), ("18.", 2025)],
    "angular":    [("12", 2022), ("13", 2022), ("14", 2023), ("15", 2024), ("16", 2024), ("17", 2025)],
    "tomcat":     [("8.5", 2022), ("9.0", 2024), ("10.0", 2024), ("10.1", 2025)],
    "iis":        [("7", 2018), ("8", 2020), ("10", 2025)],
}


def _detect_eol_threats(tech_stack: List[str]) -> List[Dict[str, str]]:
    """
    Scan the tech_stack list for entries that contain a version number.
    If the version maps to a release older than _EOL_THRESHOLD_YEARS,
    flag it as a High-severity EOL threat.

    Handles formats like:
        "nginx/1.18.0", "PHP/7.2", "Apache 2.4.41", "jQuery 1.11", "node 14"
    """
    current_year = datetime.now().year
    threats: List[Dict[str, str]] = []

    for tech in tech_stack:
        # Normalise: lowercase, strip whitespace
        normalised = tech.strip().lower()

        # Try to extract name and version from common patterns:
        #   name/version   |   name version   |   name-version
        match = re.match(r"([a-z]+)[/\s\-]+(\d[\d.]*)", normalised)
        if not match:
            continue

        name, version = match.group(1), match.group(2)

        if name not in _SOFTWARE_EOL_DB:
            continue

        # Find the best matching entry in the EOL DB
        release_year = None
        for prefix, year in sorted(_SOFTWARE_EOL_DB[name], key=lambda x: len(x[0]), reverse=True):
            if version.startswith(prefix):
                release_year = year
                break

        if release_year is None:
            # Version not in our DB — try to guess: if the major version
            # is lower than the lowest known entry, it's definitely EOL.
            earliest_year = min(y for _, y in _SOFTWARE_EOL_DB[name])
            if earliest_year - 1 >= current_year - _EOL_THRESHOLD_YEARS:
                continue  # Can't determine; skip
            release_year = earliest_year - 1  # assume older

        age = current_year - release_year
        if age >= _EOL_THRESHOLD_YEARS:
            threats.append({
                "issue": f"End-of-Life software: {tech} (released ~{release_year}, {age}yr old)",
                "mitre_id": "T1190",
                "attack_vector": "Application",
                "severity": "High",
            })

    return threats


def _apply_rules(
    open_ports: List[int],
    ssl_valid: bool,
    port80_redirects_https: bool = False,
) -> List[Dict[str, str]]:
    """
    Fire deterministic rules against ports and SSL state.

    Port-80 Evidence Rule (v3)
    --------------------------
    If port 80 is open AND the live probe shows it redirects to HTTPS:
      → severity downgraded to "Low" (informational — redirect in place)
    If port 80 is open AND no redirect detected:
      → severity "High" (unencrypted traffic, real attack surface)

    Deduplicates by mitre_id so the same technique isn't repeated for
    functionally identical ports.
    """
    threats: List[Dict[str, str]] = []
    seen_mitre_ids: set = set()

    for port in open_ports:
        mapping = PORT_MITRE_MAP.get(port)
        if not mapping:
            continue

        threat = mapping.copy()

        # Evidence-based port-80 calibration
        if port == 80:
            if port80_redirects_https:
                threat["severity"] = "Informational"
                threat["issue"] = (
                    "HTTP open — redirects to HTTPS (301/302). "
                    "Informational: redirect in place"
                )
            else:
                threat["severity"] = "High"
                threat["issue"] = (
                    "HTTP open — NO redirect to HTTPS detected. "
                    "Unencrypted traffic is a real attack surface."
                )

        if threat["mitre_id"] not in seen_mitre_ids:
            threats.append(threat)
            seen_mitre_ids.add(threat["mitre_id"])

    if not ssl_valid:
        threats.append(SSL_THREAT.copy())

    return threats


# ---------------------------------------------------------------------------
# 2. LLM enrichment — covers tech-stack threats not in the rule table
# ---------------------------------------------------------------------------

_SYSTEM_PROMPT = """You are a senior cybersecurity analyst with deep expertise in MITRE ATT&CK.
Given a list of technologies used by a target, identify the top 1-3 most relevant threats
that are NOT already covered by common port-level findings.
Respond ONLY with a valid JSON array — no markdown, no prose.
Each element must have exactly these keys:
  "issue"         : short description of the vulnerability
  "mitre_id"      : MITRE ATT&CK technique ID (e.g. T1190)
  "attack_vector" : one of Network, Email, Physical, or Application

If you find no new threats, return an empty array [].
"""


def _enrich_with_llm(tech_stack: List[str]) -> List[Dict[str, Any]]:
    """
    Ask the LLM to surface tech-stack-specific threats.

    Falls back to an empty list if the API key is missing or the call fails,
    keeping the agent usable in air-gapped / offline environments.
    """
    api_key = os.getenv("GEMINI_API_KEY")
    if not api_key or not tech_stack:
        return []

    try:
        llm = ChatGoogleGenerativeAI(
            model="gemini-1.5-flash",
            temperature=0,
            google_api_key=api_key,
        )
        user_msg = f"Technologies detected on target: {', '.join(tech_stack)}"
        response = llm([
            SystemMessage(content=_SYSTEM_PROMPT),
            HumanMessage(content=user_msg),
        ])
        parsed: List[Dict[str, Any]] = json.loads(response.content)
        # Validate minimal structure before accepting, default severity to Medium
        validated = []
        for item in parsed:
            if isinstance(item, dict) and all(k in item for k in ("issue", "mitre_id", "attack_vector")):
                item.setdefault("severity", "Medium")
                validated.append(item)
        return validated
    except Exception:
        # Silently degrade — rule-based results are always returned
        return []


def _process_vulns(vulns: List[str]) -> List[Dict[str, str]]:
    """
    Convert raw Shodan vulnerabilities into threat dicts.
    """
    threats = []
    for vuln in vulns:
        threats.append({
            "issue": f"CVE Detected: {vuln}",
            "mitre_id": "T1190",  # Map to 'Exploit Public-Facing Application' as a general rule
            "attack_vector": "Network",
            "severity": "High",
        })
    return threats


# ---------------------------------------------------------------------------
# 3. Public interface — called by the FastAPI route
# ---------------------------------------------------------------------------

def run_threat_researcher(
    open_ports: List[int],
    ssl_valid: bool,
    tech_stack: List[str],
    vulns: Optional[List[str]] = None,
    port80_redirects_https: bool = False,
) -> List[Dict[str, str]]:
    """
    Orchestrate rule-based mapping + EOL detection + Vuln processing + LLM enrichment.

    Parameters
    ----------
    open_ports             : list of int  — open ports from OSINT scan
    ssl_valid              : bool         — whether the SSL cert is valid
    tech_stack             : list of str  — detected web technologies
    vulns                  : list of str  — detected vulnerabilities (CVEs)
    port80_redirects_https : bool         — True if port 80 redirects to HTTPS
                                           (from live HTTP probe)

    Returns
    -------
    List of threat dicts with keys: issue, mitre_id, attack_vector, severity.
    Findings ordered: port/SSL rules → EOL detection → CVEs → LLM enrichment.
    """
    if vulns is None:
        vulns = []

    rule_threats = _apply_rules(open_ports, ssl_valid, port80_redirects_https)
    eol_threats  = _detect_eol_threats(tech_stack)
    vuln_threats = _process_vulns(vulns)
    llm_threats  = _enrich_with_llm(tech_stack)

    # Combine all
    all_threats = rule_threats + eol_threats + vuln_threats

    # Deduplicate LLM results against existing mitre_ids
    existing_ids = {t["mitre_id"] for t in all_threats}
    unique_llm   = [t for t in llm_threats if t["mitre_id"] not in existing_ids]

    return all_threats + unique_llm

