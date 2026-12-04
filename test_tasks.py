from unittest.mock import patch, MagicMock
from datetime import datetime, timedelta, timezone
from sqlmodel import Session, select
from sqlalchemy import func
from database import engine, get_or_create_connector_state
from models import SecurityEvent
from tasks import poll_ad_connector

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
