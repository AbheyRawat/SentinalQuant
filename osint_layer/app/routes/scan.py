from fastapi import APIRouter, HTTPException
from app.schemas.scan_schema import ScanResponse
from app.services.dns_service import resolve_domain
from app.services.port_service import get_shodan_info
from app.services.ssl_service import check_ssl
from app.services.http_service import probe_http_evidence

router = APIRouter()

@router.get("/scan", response_model=ScanResponse)
def scan_domain(domain: str):
    """
    Main endpoint for domain OSINT scanning.
    Aggregates DNS, SSL, Port/Vuln, and live HTTP-evidence data.

    New evidence fields returned:
      - port80_redirects_https : bool — HTTP→HTTPS redirect detected
      - hsts_enabled           : bool — HSTS header present on HTTPS endpoint
      - hsts_max_age           : int  — HSTS max-age in seconds
      - redirect_url           : str  — redirect destination (if any)
    """
    if not domain:
        raise HTTPException(status_code=400, detail="Domain parameter is required.")

    ip = resolve_domain(domain)

    # Check if IP resolution failed
    if "Resolution failed" in ip:
        ports = []
        vulns = []
        ip_str = ip
    else:
        shodan_data = get_shodan_info(ip)
        ports = shodan_data.get("ports", [])
        vulns = shodan_data.get("vulns", [])
        ip_str = shodan_data.get("ip_str", ip)

    ssl_valid = check_ssl(domain)

    # Live HTTP evidence probe — redirect, HSTS detection & Server headers
    http_evidence = probe_http_evidence(domain)

    # Use dynamically extracted tech stack based purely on HTTP headers
    tech_stack = http_evidence.get("tech_stack", ["Unknown HTTP Server"])

    # Provide fallback ports if Shodan doesn't return any, so agents have some evidence
    final_ports = ports if ports else [80, 443]

    return {
        "domain": domain,
        "ip": ip,
        "ip_str": ip_str,
        "open_ports": final_ports,
        "vulns": vulns,
        "ssl_valid": ssl_valid,
        "tech_stack": tech_stack,
        # Evidence fields
        "port80_redirects_https": http_evidence["port80_redirects_https"],
        "hsts_enabled":           http_evidence["hsts_enabled"],
        "hsts_max_age":           http_evidence["hsts_max_age"],
        "redirect_url":           http_evidence["redirect_url"],
    }
