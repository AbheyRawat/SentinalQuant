import socket

def resolve_domain(domain: str) -> str:
    """Resolve a domain to an IP address."""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except (socket.gaierror, socket.herror, Exception) as e:
        return f"Resolution failed: {str(e)}"
