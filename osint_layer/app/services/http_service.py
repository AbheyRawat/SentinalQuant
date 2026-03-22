"""
HTTP Evidence Service
---------------------
Probes a domain over HTTP to gather security-relevant evidence:

1. Redirect chain analysis — does HTTP eventually lead to HTTPS?
   Follows up to 5 hops. Any hop that lands on https:// counts.
2. HSTS detection — does the final HTTPS response carry Strict-Transport-Security?

Falls back gracefully to safe defaults on any network failure.
Uses a short timeout so it doesn't block the API response.
"""

import urllib.request
import urllib.error
from typing import Dict, Any


_TIMEOUT_SECONDS: int = 4
_MAX_REDIRECT_HOPS: int = 5


def probe_http_evidence(domain: str) -> Dict[str, Any]:
    """
    Perform a live HTTP probe of the domain on port 80.

    Follows the redirect chain manually (up to _MAX_REDIRECT_HOPS) to
    determine whether HTTP eventually leads to an HTTPS destination.

    Returns
    -------
    dict with keys:
        port80_redirects_https : bool  — True if HTTP chain ends at HTTPS
        hsts_enabled           : bool  — True if HSTS header present on HTTPS
        redirect_url           : str   — final redirect URL (or "")
        hsts_max_age           : int   — HSTS max-age in seconds (0 if absent)
    """
    result: Dict[str, Any] = {
        "port80_redirects_https": False,
        "hsts_enabled": False,
        "redirect_url": "",
        "hsts_max_age": 0,
        "tech_stack": [],
    }

    # --- Step 1: Follow redirect chain from HTTP ---
    class _NoAutoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None  # we handle redirects manually

    opener = urllib.request.build_opener(_NoAutoRedirect)
    current_url = f"http://{domain}/"

    def _extract_tech(headers) -> None:
        """Helper to append Server and X-Powered-By to tech_stack"""
        for hdr, val in headers.items():
            if hdr.lower() in ["server", "x-powered-by"]:
                if val not in result["tech_stack"]:
                    result["tech_stack"].append(val)

    for _ in range(_MAX_REDIRECT_HOPS):
        try:
            req = urllib.request.Request(
                current_url,
                headers={"User-Agent": "SentinelQuant/1.0"}
            )
            with opener.open(req, timeout=_TIMEOUT_SECONDS) as resp:
                _extract_tech(resp.headers)
                # Got a 200 — chain ended here
                break
        except urllib.error.HTTPError as e:
            _extract_tech(e.headers)
            if e.code in (301, 302, 307, 308):
                location = e.headers.get("Location", "")
                if not location:
                    break
                result["redirect_url"] = location
                if location.startswith("https://"):
                    result["port80_redirects_https"] = True
                    break  # confirmed HTTPS redirect
                else:
                    current_url = location
            else:
                break
        except Exception:
            break  # network error

    # --- Step 2: Check HSTS on the HTTPS endpoint ---
    try:
        https_url = f"https://{domain}/"
        req2 = urllib.request.Request(
            https_url,
            headers={"User-Agent": "SentinelQuant/1.0"}
        )
        with urllib.request.urlopen(req2, timeout=_TIMEOUT_SECONDS) as resp:
            _extract_tech(resp.headers)
            sts_header = resp.headers.get("Strict-Transport-Security", "")
            if sts_header:
                result["hsts_enabled"] = True
                for part in sts_header.split(";"):
                    part = part.strip()
                    if part.lower().startswith("max-age="):
                        try:
                            result["hsts_max_age"] = int(part.split("=", 1)[1].strip())
                        except ValueError:
                            pass
    except urllib.error.HTTPError as e:
        _extract_tech(e.headers)
    except Exception:
        pass  # HTTPS probe failure

    # Guarantee some baseline tech if none was found to prevent empty fields
    if not result["tech_stack"]:
        result["tech_stack"] = ["Unknown HTTP Server"]

    return result
