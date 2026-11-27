from ipaddress import ip_address

def normalize_ip(value: str):
    address = ip_address(value)
    if not address.is_global:
        raise ValueError("only global ip addresses can be normalized")

    version = "ipv4" if address.version == 4 else "ipv6"
    return version, str(address)

def normalize_domain(value: str):
    return value.lower().rstrip(".")
