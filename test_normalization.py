import pytest
from normalization import normalize_ip, normalize_domain, normalize_url

def test_normalize_ip_returns_type_and_canonical_value():
    result = normalize_ip("8.8.8.8")
    assert result == ("ipv4", "8.8.8.8")

def test_normalize_ip_rejects_private_address():
    with pytest.raises(ValueError):
        normalize_ip("10.0.0.1")

def test_normalize_ip_returns_ipv6_type():
    result = normalize_ip("2606:4700:4700::1111")
    assert result[0] == "ipv6"

def test_normalize_ip_rejects_malformed_input():
    with pytest.raises(ValueError):
        normalize_ip("not-an-ip")

def test_normalize_domain_lowercases():
    result = normalize_domain("Example.COM")
    assert result == "example.com"

def test_normalize_domain_strips_trailing_dot():
    result = normalize_domain("example.com.")
    assert result == "example.com"

def test_normalize_url_returns_type_and_canonical_value():
    result = normalize_url("http://example.com/path")
    assert result == ("url", "http://example.com/path")

def test_normalize_url_rejects_non_http_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com/path")

def test_normalize_url_rejects_missing_host():
    with pytest.raises(ValueError):
        normalize_url("http:///path")

def test_normalize_url_lowercases_scheme_and_host_but_not_path():
    result = normalize_url("HTTP://Example.COM/CaseSensitivePath")
    assert result == ("url", "http://example.com/CaseSensitivePath")

def test_normalize_url_strips_default_port():
    result = normalize_url("http://example.com:80/path")
    assert result == ("url", "http://example.com/path")

def test_normalize_url_keeps_non_default_port():
    result = normalize_url("http://example.com:8080/path")
    assert result == ("url", "http://example.com:8080/path")
