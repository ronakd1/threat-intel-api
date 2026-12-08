from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta, timezone
from sqlmodel import Session, select
from sqlalchemy import func
from database import engine, get_or_create_connector_state
from models import SecurityEvent, NormalizedEvent
from tasks import poll_ad_connector, poll_defender_connector, poll_meraki_connector

BASE_TIME = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

def _ad_event(username: str, event_id: int, event_time: datetime):
    return {
        "EventID": event_id,
        "TimeCreated": event_time.isoformat(),
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": username,
            "TargetDomainName": "CORP",
            "SubjectUserSid": "S-1-0-0",
            "SubjectLogonId": "0x0",
            "Status": "0x0",
            "SubStatus": "0x0",
            "FailureReason": "%%2313",
            "LogonType": 3,
            "LogonProcessName": "NtLmSsp ",
            "AuthenticationPackageName": "NTLM",
            "WorkstationName": "ws-001",
            "IpAddress": "10.0.1.5",
            "IpPort": 51234,
        },
    }

ALL_EVENTS = [_ad_event("jane.doe", 4624, BASE_TIME + timedelta(minutes=i)) for i in range(4)]

def _mock_get(url, params=None, timeout=10):
    response = MagicMock()
    response.raise_for_status.return_value = None

    if url.endswith("/sim/ad/inventory"):
        response.json.return_value = {
            "identities": [{"external_id": "user-001", "username": "jane.doe", "display_name": "Jane Doe"}],
            "devices": [],
        }
    else:
        cursor = int(params["cursor"]) if params and params.get("cursor") else 0
        batch = ALL_EVENTS[cursor:cursor + 2]
        next_offset = cursor + len(batch)
        next_cursor = str(next_offset) if next_offset < len(ALL_EVENTS) else None
        response.json.return_value = {"events": batch, "next_cursor": next_cursor}

    return response

def _defender_event(report_id: int, time: datetime):
    return {
        "Timestamp": time.isoformat(),
        "DeviceId": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4",
        "DeviceName": "ws-001.corp.local",
        "ActionType": "ProcessCreated",
        "FileName": "powershell.exe",
        "FolderPath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "SHA256": "0" * 64,
        "ProcessId": 1000 + report_id,
        "ProcessCommandLine": "powershell.exe -NoProfile -Command Get-Date",
        "AccountDomain": "CORP",
        "AccountName": "jane.doe",
        "InitiatingProcessFileName": "explorer.exe",
        "InitiatingProcessFolderPath": "C:\\Windows\\explorer.exe",
        "InitiatingProcessCommandLine": "explorer.exe",
        "InitiatingProcessId": 2000 + report_id,
        "InitiatingProcessAccountName": "jane.doe",
        "ReportId": report_id,
    }

ALL_DEFENDER_EVENTS = [_defender_event(i + 1, BASE_TIME + timedelta(minutes=i)) for i in range(3)]

def _mock_defender_get(url, params=None, timeout=10):
    response = MagicMock()
    response.raise_for_status.return_value = None

    cursor = int(params["cursor"]) if params and params.get("cursor") else 0
    batch = ALL_DEFENDER_EVENTS[cursor:cursor + 2]
    next_offset = cursor + len(batch)
    next_cursor = str(next_offset) if next_offset < len(ALL_DEFENDER_EVENTS) else None
    response.json.return_value = {"events": batch, "next_cursor": next_cursor}

    return response

def _meraki_event(index: int, time: datetime):
    return {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "eventType": "IDS Alert",
        "deviceMac": "aa:bb:cc:dd:ee:1d",
        "clientMac": f"aa:bb:cc:11:22:{index:02x}",
        "srcIp": f"10.10.20.{10 + index}:5{1000 + index}",
        "destIp": f"203.0.113.{10 + index}:443",
        "protocol": "tcp/ip",
        "priority": "3",
        "classification": "3",
        "blocked": False,
        "message": "PROTOCOL-DNS dns response for rfc1918 10/8 address detected",
        "signature": "1:13249:9",
        "sigSource": "",
        "ruleId": "meraki:intrusion/snort/GID/1/SID/13249",
    }

ALL_MERAKI_EVENTS = [_meraki_event(i, BASE_TIME + timedelta(minutes=i)) for i in range(3)]

# real Dashboard API paging: bare array body, next page in the Link header
def _mock_meraki_get(url, params=None, timeout=10):
    response = MagicMock()
    response.raise_for_status.return_value = None

    cursor = int(params["startingAfter"]) if params and params.get("startingAfter") else 0
    batch = ALL_MERAKI_EVENTS[cursor:cursor + 2]
    next_offset = cursor + len(batch)
    response.json.return_value = batch
    response.links = {"next": {"url": f"{url}?perPage=2&startingAfter={next_offset}", "rel": "next"}} if next_offset < len(ALL_MERAKI_EVENTS) else {}

    return response

def test_poll_meraki_connector_ingests_evaluates_and_advances_cursor(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_meraki_get):
        poll_meraki_connector()
    state = get_or_create_connector_state("meraki")
    assert state.cursor == "2"
    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
    assert raw_count == 2

def test_poll_defender_connector_ingests_evaluates_and_advances_cursor(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_defender_get):
        poll_defender_connector()
    state = get_or_create_connector_state("defender")
    assert state.cursor == "2"
    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
    assert raw_count == 2

def test_poll_defender_connector_does_not_duplicate_once_the_feed_is_exhausted(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_defender_get):
        poll_defender_connector()
        poll_defender_connector()
        poll_defender_connector()

    state = get_or_create_connector_state("defender")
    assert state.cursor == "2"
    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
        normalized_count = session.exec(select(func.count()).select_from(NormalizedEvent)).one()
    assert raw_count == 3
    assert normalized_count == 3

def test_poll_ad_connector_ingests_evaluates_and_advances_cursor(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_get):
        poll_ad_connector()

    state = get_or_create_connector_state("ad")
    assert state.cursor == "2"

    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
    assert raw_count == 2

def test_poll_ad_connector_second_run_only_processes_events_after_cursor(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_get):
        poll_ad_connector()
        poll_ad_connector()

    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
    assert raw_count == 4

def test_poll_ad_connector_does_not_duplicate_once_the_feed_is_exhausted(clean_db):
    with patch("connectors.requests.get", side_effect=_mock_get):
        poll_ad_connector()
        poll_ad_connector()
        poll_ad_connector()
        poll_ad_connector()

    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
    assert raw_count == 4

SYSLOG_LINES = [f"<134>1 {1767268800 + i}.000000000 mx-edge firewall src=10.10.20.{10 + i} dst=142.250.72.14 mac=AA:BB:CC:11:22:{i:02X} protocol=tcp sport={51000 + i} dport=443 pattern: allow all" for i in range(3)]

def _mock_syslog_get(url, params=None, timeout=10):
    response = MagicMock()
    response.raise_for_status.return_value = None
    cursor = int(params["cursor"]) if params and params.get("cursor") else 0
    batch = SYSLOG_LINES[cursor:cursor + 2]
    next_offset = cursor + len(batch)
    response.json.return_value = {"lines": batch, "next_cursor": str(next_offset) if next_offset < len(SYSLOG_LINES) else None}
    return response

def test_poll_meraki_syslog_ingests_and_advances_its_own_cursor(clean_db):
    from tasks import poll_meraki_syslog
    with patch("connectors.requests.get", side_effect=_mock_syslog_get):
        poll_meraki_syslog()
    assert get_or_create_connector_state("meraki_syslog").cursor == "2"
    with Session(engine) as session:
        assert session.exec(select(func.count()).select_from(SecurityEvent)).one() == 2

def test_meraki_syslog_poll_is_scheduled():
    from celery_app import celery_app
    assert any(entry["task"] == "tasks.poll_meraki_syslog" for entry in celery_app.conf.beat_schedule.values())

# beat fires every minute; a run that outlives the interval must not stack a second copy on top of itself
# (in the soak, overlapping sysmon runs grew to 384s each, held every worker, and left all four connectors degraded)
def test_sysmon_adapter_skips_while_a_run_is_in_flight():
    import tasks
    with tasks.single_flight("run_sysmon_adapter") as acquired:
        assert acquired
        with patch("tasks.sysmon_adapter.run", side_effect=AssertionError("ran while locked")):
            assert tasks.run_sysmon_adapter() == {"skipped": "already running"}
    with patch("tasks.sysmon_adapter.run", return_value={"fetched": 0}):
        assert tasks.run_sysmon_adapter() == {"fetched": 0}

def test_connector_poll_skips_while_a_poll_is_in_flight(clean_db):
    import tasks
    with tasks.single_flight("poll:defender"):
        with patch("connectors.DefenderConnector.fetch", side_effect=AssertionError("fetched while locked")):
            assert poll_defender_connector() == {"skipped": "already running"}

# the soak worker (tip) and pytest (tip_test) share one redis
def test_lock_keys_are_scoped_to_the_database():
    import tasks
    assert tasks._lock_key("poll:ad").endswith(":tip_test:poll:ad")
