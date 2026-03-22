from pydantic import BaseModel
from typing import List


class ScanResponse(BaseModel):
    domain: str
    ip: str
    ip_str: str                      # Shodan-compatible IP string
    open_ports: List[int]
    vulns: List[str]
    ssl_valid: bool
    tech_stack: List[str]

    # Evidence fields (populated by the HTTP probe service)
    port80_redirects_https: bool = False  # True if HTTP→HTTPS redirect detected
    hsts_enabled: bool = False            # True if HSTS header present on HTTPS
    hsts_max_age: int = 0                 # HSTS max-age in seconds
    redirect_url: str = ""               # Redirect destination (if any)
