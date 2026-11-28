from ipaddress import ip_address
from urllib.parse import urlsplit, urlunsplit

def normalize_ip(value: str):
    address = ip_address(value)
    if not address.is_global:
        raise ValueError("only global ip addresses can be normalized")

    version = "ipv4" if address.version == 4 else "ipv6"
    return version, str(address)

def normalize_domain(value: str):
    return value.lower().rstrip(".")

def normalize_url(value: str):
    parts = urlsplit(value)
    if parts.scheme not in ("http", "https"):
        raise ValueError("only http/https URLs can be normalized")

    if not parts.hostname:
        raise ValueError("URL is missing a host")

    default_port = {"http": 80, "https": 443}[parts.scheme]
    if parts.port and parts.port != default_port:
        netloc = f"{parts.hostname}:{parts.port}"
    else:
        netloc = parts.hostname

    canonical = urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))
    return "url", canonical
