from datetime import datetime, timezone
import pytest
import geoip
from database import upsert_indicator, backfill_indicator_countries, indicator_coverage, engine
from sqlmodel import Session
from models import Indicator

NOW = datetime(2026, 12, 8, tzinfo=timezone.utc)
CSV = "1.0.0.0,1.0.0.255,AU\n8.8.8.0,8.8.8.255,US\n9.9.9.0,9.9.9.255,CH\n2001:4860::,2001:4860:ffff:ffff:ffff:ffff:ffff:ffff,US\n"

@pytest.fixture
def geo_csv(tmp_path, monkeypatch):
    path = tmp_path / "dbip.csv"
    path.write_text(CSV)
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(path))
    geoip.reset()
    yield path
    geoip.reset()

def test_country_for_ipv4_in_range(geo_csv):
    assert geoip.country_for_ip("8.8.8.8") == "US"
    assert geoip.country_for_ip("1.0.0.255") == "AU"
    assert geoip.country_for_ip("8.8.9.1") is None

def test_country_for_ipv6(geo_csv):
    assert geoip.country_for_ip("2001:4860:4860::8888") == "US"

def test_country_for_url_with_ip_host(geo_csv):
    assert geoip.country_for_indicator("url", "http://9.9.9.9:8080/payload.exe") == "CH"

def test_country_for_domain_is_none(geo_csv):
    assert geoip.country_for_indicator("domain", "evil.example") is None
    assert geoip.country_for_indicator("url", "http://evil.example/x") is None
    assert geoip.country_for_indicator("ipv4", "not-an-ip") is None

def test_country_lookup_without_csv_returns_none(tmp_path, monkeypatch):
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(tmp_path / "missing.csv"))
    geoip.reset()
    assert geoip.country_for_ip("8.8.8.8") is None
    geoip.reset()

def test_upsert_indicator_sets_country(clean_db, geo_csv):
    assert upsert_indicator("ipv4", "8.8.8.8", NOW).country == "US"
    assert upsert_indicator("domain", "evil.example", NOW).country is None

def test_backfill_fills_existing(clean_db, tmp_path, monkeypatch):
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(tmp_path / "missing.csv"))
    geoip.reset()
    indicator = upsert_indicator("ipv4", "1.0.0.7", NOW)
    assert indicator.country is None

    path = tmp_path / "dbip.csv"
    path.write_text(CSV)
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(path))
    geoip.reset()
    assert backfill_indicator_countries() == 1
    with Session(engine) as session:
        assert session.get(Indicator, indicator.id).country == "AU"
    geoip.reset()

def test_coverage_counts_by_country(clean_db, geo_csv):
    upsert_indicator("ipv4", "8.8.8.8", NOW)
    upsert_indicator("ipv4", "8.8.8.9", NOW)
    upsert_indicator("ipv4", "1.0.0.1", NOW)
    upsert_indicator("ipv4", "203.0.113.5", NOW)
    upsert_indicator("url", "http://9.9.9.9/x", NOW)
    upsert_indicator("domain", "evil.example", NOW)
    assert indicator_coverage() == {"countries": {"US": 2, "AU": 1, "CH": 1}, "ip_indicators": 4, "geolocated": 3}

# a worker that started before fetch_geoip_data.py ran must pick the file up without a restart
def test_missing_csv_is_picked_up_once_it_appears(tmp_path, monkeypatch):
    path = tmp_path / "dbip.csv"
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(path))
    geoip.reset()
    assert geoip.country_for_ip("8.8.8.8") is None
    path.write_text(CSV)
    assert geoip.country_for_ip("8.8.8.8") == "US"
    geoip.reset()

def test_upsert_existing_indicator_fills_missing_country(clean_db, tmp_path, monkeypatch):
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(tmp_path / "missing.csv"))
    geoip.reset()
    assert upsert_indicator("ipv4", "8.8.8.8", NOW).country is None
    path = tmp_path / "dbip.csv"
    path.write_text(CSV)
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(path))
    geoip.reset()
    assert upsert_indicator("ipv4", "8.8.8.8", NOW).country == "US"
    geoip.reset()

def test_fetch_geoip_data_writes_csv_and_backfills(clean_db, tmp_path, monkeypatch):
    import gzip
    import fetch_geoip_data
    path = tmp_path / "data" / "dbip.csv"
    monkeypatch.setattr(geoip, "GEOIP_CSV_PATH", str(path))
    monkeypatch.setattr(fetch_geoip_data, "GEOIP_CSV_PATH", str(path))
    geoip.reset()
    indicator = upsert_indicator("ipv4", "9.9.9.9", NOW)
    assert indicator.country is None

    class Response:
        status_code = 200
        content = gzip.compress(CSV.encode())
        def raise_for_status(self):
            pass
    monkeypatch.setattr(fetch_geoip_data.requests, "get", lambda url, timeout: Response())

    fetch_geoip_data.fetch()
    assert path.read_text() == CSV
    with Session(engine) as session:
        assert session.get(Indicator, indicator.id).country == "CH"
    geoip.reset()
