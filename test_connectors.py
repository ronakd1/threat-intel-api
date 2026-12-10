from unittest.mock import patch, MagicMock
from datetime import datetime, timezone
from sqlmodel import Session, select, func
from database import upsert_identity, upsert_device, upsert_dhcp_lease, get_device_by_mac, get_device_by_ip_at_time, engine
from models import Identity, SecurityEvent, NormalizedEvent, Device, DHCPLease
from connectors import sync_ad_inventory, ingest_ad_events, ingest_defender_events, ingest_meraki_events

def test_upsert_identity_creates_then_updates(clean_db):
    first = upsert_identity("user-001", "jane.doe", "Jane Doe")
    assert first.username == "jane.doe"

    second = upsert_identity("user-001", "jane.doe2", "Jane D.")
    assert second.id == first.id
    assert second.username == "jane.doe2"

def test_upsert_device_creates_then_updates(clean_db):
    first = upsert_device("device-001", "ws-001", "workstation")
    second = upsert_device("device-001", "ws-001b", "workstation")
    assert second.id == first.id
    assert second.hostname == "ws-001b"

def test_upsert_device_persists_mac_and_owner(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    device = upsert_device("device-001", "ws-001", "workstation", mac_address="aa:bb:cc:dd:ee:01", primary_identity_id=identity.id)
    assert device.mac_address == "aa:bb:cc:dd:ee:01"
    assert device.primary_identity_id == identity.id

def test_upsert_device_without_mac_or_owner_still_works(clean_db):
    device = upsert_device("device-002", "fileserver-001", "server")
    assert device.mac_address is None
    assert device.primary_identity_id is None

def test_get_device_by_mac_returns_matching_device(clean_db):
    upsert_device("device-003", "ws-003", "workstation", mac_address="aa:bb:cc:dd:ee:03")
    found = get_device_by_mac("aa:bb:cc:dd:ee:03")
    assert found.external_id == "device-003"

def test_get_device_by_mac_returns_none_for_unknown_mac(clean_db):
    assert get_device_by_mac("00:00:00:00:00:00") is None

def test_get_device_by_ip_at_time_resolves_via_active_lease(clean_db):
    upsert_device("device-004", "ws-004", "workstation", mac_address="aa:bb:cc:dd:ee:04")
    upsert_dhcp_lease("aa:bb:cc:dd:ee:04", "10.20.1.40", datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 2, 1, tzinfo=timezone.utc))
    found = get_device_by_ip_at_time("10.20.1.40", datetime(2026, 1, 15, tzinfo=timezone.utc))
    assert found.external_id == "device-004"

def test_get_device_by_ip_at_time_returns_none_outside_lease_window(clean_db):
    upsert_device("device-005", "ws-005", "workstation", mac_address="aa:bb:cc:dd:ee:05")
    upsert_dhcp_lease("aa:bb:cc:dd:ee:05", "10.20.1.50", datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 2, 1, tzinfo=timezone.utc))
    assert get_device_by_ip_at_time("10.20.1.50", datetime(2026, 3, 1, tzinfo=timezone.utc)) is None

def test_get_device_by_ip_at_time_returns_none_for_unleased_ip(clean_db):
    assert get_device_by_ip_at_time("10.20.1.99", datetime(2026, 1, 15, tzinfo=timezone.utc)) is None

def test_sync_ad_inventory_persists_identities_and_devices(clean_db):
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "identities": [{"external_id": "user-001", "username": "jane.doe", "display_name": "Jane Doe"}],
        "devices": [{"external_id": "device-001", "hostname": "ws-001", "device_type": "workstation"}],
    }
    mock_response.raise_for_status.return_value = None

    with patch("connectors.requests.get", return_value=mock_response) as mock_get:
        result = sync_ad_inventory()

    assert result == {"identities": 1, "devices": 1}
    mock_get.assert_called_once()

def test_sync_ad_inventory_persists_mac_owner_and_leases(clean_db):
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "identities": [{"external_id": "user-001", "username": "jane.doe", "display_name": "Jane Doe"}],
        "devices": [{"external_id": "device-001", "hostname": "ws-001", "device_type": "workstation", "mac_address": "aa:bb:cc:dd:ee:01", "primary_identity_id": "user-001", "ip": "10.20.1.1"}],
        "leases": [{"mac": "aa:bb:cc:dd:ee:01", "ip": "10.20.1.1", "leased_at": "2026-01-01T00:00:00+00:00", "expires_at": "2027-01-01T00:00:00+00:00"}],
    }
    mock_response.raise_for_status.return_value = None

    with patch("connectors.requests.get", return_value=mock_response):
        sync_ad_inventory()

    with Session(engine) as session:
        device = session.exec(select(Device).where(Device.external_id == "device-001")).first()
    assert device.mac_address == "aa:bb:cc:dd:ee:01"
    assert device.primary_identity_id is not None

    with Session(engine) as session:
        lease_count = session.exec(select(func.count()).select_from(DHCPLease)).one()
    assert lease_count == 1

def test_sync_ad_inventory_is_idempotent_on_repeat_call(clean_db):
    mock_response = MagicMock()
    mock_response.json.return_value = {
        "identities": [{"external_id": "user-001", "username": "jane.doe", "display_name": "Jane Doe"}],
        "devices": [{"external_id": "device-001", "hostname": "ws-001", "device_type": "workstation"}],
    }
    mock_response.raise_for_status.return_value = None

    with patch("connectors.requests.get", return_value=mock_response):
        sync_ad_inventory()
        sync_ad_inventory()

    with Session(engine) as session:
        count = session.exec(select(func.count()).select_from(Identity)).one()
    assert count == 1

def _ad_event(username: str = "jane.doe", event_id: int = 4624):
    return {
        "EventID": event_id,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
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

def test_ingest_ad_events_persists_raw_and_normalized_event(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")

    result = ingest_ad_events([_ad_event()])

    assert result["fetched"] == 1
    assert result["persisted"] == 1
    assert result["skipped"] == 0
    assert len(result["normalized_events"]) == 1
    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
        normalized = session.exec(select(NormalizedEvent)).first()
    assert raw_count == 1
    assert normalized.outcome == "success"
    assert normalized.identity_id is not None

def test_ingest_ad_events_is_idempotent_on_replay(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    event = _ad_event()

    ingest_ad_events([event])
    ingest_ad_events([event])

    with Session(engine) as session:
        raw_count = session.exec(select(func.count()).select_from(SecurityEvent)).one()
        normalized_count = session.exec(select(func.count()).select_from(NormalizedEvent)).one()
    assert raw_count == 1
    assert normalized_count == 1

def test_ingest_ad_events_skips_malformed_event_without_aborting_batch(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    malformed = {"EventID": 4624, "TimeCreated": "2026-01-01T12:00:00+00:00", "Computer": "dc01.corp.local"}

    result = ingest_ad_events([malformed, _ad_event()])

    assert result["fetched"] == 2
    assert result["persisted"] == 1
    assert result["skipped"] == 1
    assert len(result["normalized_events"]) == 1

def test_ingest_ad_events_skips_event_with_unparseable_timestamp(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    bad_timestamp_event = _ad_event()
    bad_timestamp_event["TimeCreated"] = "not-a-real-timestamp"

    result = ingest_ad_events([bad_timestamp_event, _ad_event()])

    assert result["fetched"] == 2
    assert result["persisted"] == 1
    assert result["skipped"] == 1

def test_ingest_ad_events_sets_low_severity_for_success(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")

    ingest_ad_events([_ad_event(event_id=4624)])

    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.severity == "low"

def test_ingest_ad_events_sets_medium_severity_for_failure(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")

    ingest_ad_events([_ad_event(event_id=4625)])

    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.severity == "medium"

def _logoff_event(username: str = "jane.doe"):
    return {
        "EventID": 4634,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": username,
            "TargetDomainName": "CORP",
            "TargetLogonId": "0x3e7fa2",
        },
    }

def test_ingest_ad_events_persists_logon_id_attribute_for_logoff_event(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")

    ingest_ad_events([_logoff_event()])

    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.attributes["logon_id"] == "0x3e7fa2"

def test_ingest_ad_events_persists_vendor_attributes_in_jsonb(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    event = _logoff_event()
    event["EventData"]["LogonType"] = 3

    ingest_ad_events([event])

    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.attributes["EventID"] == 4634
    assert normalized.attributes["LogonType"] == 3
    assert normalized.attributes["TargetUserSid"] == "S-1-5-21-1-2-3-1001"

def _defender_event(file_name="powershell.exe", command_line="powershell.exe -Command Get-Process", initiating="explorer.exe"):
    return {
        "Timestamp": "2026-01-01T12:00:03.123456Z",
        "DeviceId": "device-sha-abc123",
        "DeviceName": "ws-001.corp.local",
        "ActionType": "ProcessCreated",
        "FileName": file_name,
        "FolderPath": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        "SHA256": "a" * 64,
        "ProcessId": 4821,
        "ProcessCommandLine": command_line,
        "AccountDomain": "CORP",
        "AccountName": "jane.doe",
        "InitiatingProcessFileName": initiating,
        "InitiatingProcessFolderPath": "C:\\Windows\\explorer.exe",
        "InitiatingProcessCommandLine": initiating,
        "InitiatingProcessId": 3310,
        "InitiatingProcessAccountName": "jane.doe",
        "ReportId": 192837465,
    }

def test_ingest_defender_events_persists_raw_and_normalized_event(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    result = ingest_defender_events([_defender_event()])
    assert result["fetched"] == 1
    assert result["persisted"] == 1
    assert len(result["normalized_events"]) == 1
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.category == "process_execution"
    assert normalized.identity_id is not None
    assert normalized.attributes["FileName"] == "powershell.exe"

def test_ingest_defender_events_is_idempotent_on_replay(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    event = _defender_event()
    ingest_defender_events([event])
    ingest_defender_events([event])
    with Session(engine) as session:
        normalized_count = session.exec(select(func.count()).select_from(NormalizedEvent)).one()
    assert normalized_count == 1

def test_ingest_defender_events_skips_malformed_event_without_aborting_batch(clean_db):
    upsert_identity("user-001", "jane.doe", "Jane Doe")
    malformed = {"Timestamp": "2026-01-01T12:00:00Z"}
    result = ingest_defender_events([malformed, _defender_event()])
    assert result["fetched"] == 2
    assert result["persisted"] == 1
    assert result["skipped"] == 1

def _ids_alert_event(message="POLICY-OTHER HTTP request by IPv4 address attempt", blocked=False, client_mac="11:22:33:44:55:66"):
    return {"ts": "2026-01-01T12:00:03.123456Z", "eventType": "IDS Alert", "deviceMac": "aa:bb:cc:dd:ee:1d",
            "clientMac": client_mac, "srcIp": "10.10.20.15:51544", "destIp": "185.220.101.7:443", "protocol": "tcp/ip",
            "priority": "2", "classification": "30", "blocked": blocked, "message": message,
            "signature": "1:23179:4", "sigSource": "", "ruleId": "meraki:intrusion/snort/GID/1/SID/23179"}

def _tls_decrypt_alert_event(client_ip="10.10.20.30"):
    return {"ts": "2026-01-01T12:10:00.000000Z", "eventType": "TLS Decrypt Alert", "deviceMac": "aa:bb:cc:dd:ee:1d",
            "clientName": "ws-021", "clientIp": client_ip, "srcIp": f"{client_ip}:51000", "destIp": "17.248.150.20:443",
            "protocol": "tcp", "sourcePort": 51000, "destinationPort": 443,
            "message": "Connection to destination failed to be decrypted", "errorCode": 0,
            "serverName": "gateway.icloud.com", "direction": 2, "nbarApplication": "icloud"}

def test_ingest_meraki_events_stores_bare_ips_and_specific_event_type(clean_db):
    ingest_meraki_events([_ids_alert_event()])
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
        raw = session.exec(select(SecurityEvent)).first()
    assert (normalized.src_ip, normalized.dst_ip, normalized.outcome) == ("10.10.20.15", "185.220.101.7", "allowed")
    assert raw.event_type == "ids_alert"
    assert raw.payload["srcIp"] == "10.10.20.15:51544"

def test_ingest_meraki_events_resolves_uppercase_client_mac(clean_db):
    upsert_device("device-001", "ws-001", "workstation", mac_address="11:22:33:44:55:66")
    ingest_meraki_events([_ids_alert_event(client_mac="11:22:33:44:55:66".upper())])
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.hostname == "ws-001"

def test_ingest_meraki_events_resolves_identity_via_mac(clean_db):
    identity = upsert_identity("user-001", "jane.doe", "Jane Doe")
    upsert_device("device-001", "ws-001", "workstation", mac_address="11:22:33:44:55:66", primary_identity_id=identity.id)
    result = ingest_meraki_events([_ids_alert_event(client_mac="11:22:33:44:55:66")])
    assert result["persisted"] == 1
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.identity_id == identity.id
    assert normalized.device_id is not None
    assert normalized.hostname == "ws-001"

def test_ingest_meraki_events_resolves_identity_via_dhcp_lease_for_tls_decrypt_alert(clean_db):
    identity = upsert_identity("user-002", "john.smith", "John Smith")
    upsert_device("device-002", "ws-002", "workstation", mac_address="aa:aa:aa:aa:aa:aa", primary_identity_id=identity.id)
    upsert_dhcp_lease("aa:aa:aa:aa:aa:aa", "10.10.20.30", datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 2, 1, tzinfo=timezone.utc))
    result = ingest_meraki_events([_tls_decrypt_alert_event(client_ip="10.10.20.30")])
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.identity_id == identity.id

def test_ingest_meraki_events_falls_back_to_dhcp_lease_when_client_mac_is_unknown(clean_db):
    identity = upsert_identity("user-003", "amy.lee", "Amy Lee")
    upsert_device("device-003", "ws-003", "workstation", mac_address="aa:aa:aa:aa:aa:03", primary_identity_id=identity.id)
    upsert_dhcp_lease("aa:aa:aa:aa:aa:03", "10.10.20.15", datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 2, 1, tzinfo=timezone.utc))
    ingest_meraki_events([_ids_alert_event(client_mac="ff:ff:ff:ff:ff:01")])
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert (normalized.hostname, normalized.identity_id) == ("ws-003", identity.id)

def test_ingest_meraki_events_leaves_identity_none_when_unresolvable(clean_db):
    result = ingest_meraki_events([_ids_alert_event(client_mac="ff:ff:ff:ff:ff:ff")])
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent)).first()
    assert normalized.identity_id is None
    assert normalized.device_id is None

def test_ingest_meraki_events_is_idempotent_on_replay(clean_db):
    event = _ids_alert_event()
    ingest_meraki_events([event])
    ingest_meraki_events([event])
    with Session(engine) as session:
        count = session.exec(select(func.count()).select_from(NormalizedEvent)).one()
    assert count == 1

def _link_response(events, link=None):
    response = MagicMock()
    response.raise_for_status.return_value = None
    response.json.return_value = events
    response.links = {"next": {"url": link, "rel": "next"}} if link else {}
    return response

def test_meraki_connector_reads_next_cursor_from_link_header():
    from connectors import MerakiConnector
    link = "http://sim/sim/meraki/api/v1/organizations/549236/appliance/security/events?perPage=100&startingAfter=100"
    with patch("connectors.requests.get", return_value=_link_response([_ids_alert_event()], link)) as get:
        batch = MerakiConnector().fetch("0")
    assert batch == {"events": [_ids_alert_event()], "next_cursor": "100"}
    url = get.call_args.args[0]
    assert url.endswith("/sim/meraki/api/v1/organizations/549236/appliance/security/events")
    assert get.call_args.kwargs["params"] == {"perPage": 500, "startingAfter": "0"}

def test_meraki_connector_has_no_next_cursor_without_link_header():
    from connectors import MerakiConnector
    with patch("connectors.requests.get", return_value=_link_response([])) as get:
        batch = MerakiConnector().fetch(None)
    assert batch == {"events": [], "next_cursor": None}
    assert get.call_args.kwargs["params"] == {"perPage": 500}

SYSLOG_FW_LINE = "<134>1 1767268804.223456789 mx-edge firewall src=10.10.20.15 dst=198.51.100.77 mac=11:22:33:44:55:66 protocol=tcp sport=51544 dport=443 pattern: allow all"
SYSLOG_URL_LINE = "<134>1 1767268805.323456789 mx-edge urls src=10.10.20.15:52345 dst=142.250.72.14:443 mac=11:22:33:44:55:66 request: GET https://classroom.google.com/"

def test_ingest_meraki_syslog_lines_resolves_host_and_keeps_raw_line(clean_db):
    from connectors import ingest_meraki_syslog_lines
    upsert_device("device-001", "ws-001", "workstation", mac_address="11:22:33:44:55:66")
    result = ingest_meraki_syslog_lines([SYSLOG_FW_LINE, SYSLOG_URL_LINE])
    assert result["persisted"] == 2
    with Session(engine) as session:
        normalized = session.exec(select(NormalizedEvent).order_by(NormalizedEvent.event_time)).all()
        raw = session.exec(select(SecurityEvent).order_by(SecurityEvent.occurred_at)).all()
    assert [n.hostname for n in normalized] == ["ws-001", "ws-001"]
    assert [n.category for n in normalized] == ["network_connection", "web_request"]
    assert normalized[0].dst_ip == "198.51.100.77" and normalized[0].source == "meraki"
    assert [r.payload for r in raw] == [{"syslog": SYSLOG_FW_LINE}, {"syslog": SYSLOG_URL_LINE}]
    assert [r.event_type for r in raw] == ["firewall", "url"]

def test_ingest_meraki_syslog_lines_falls_back_to_dhcp_lease(clean_db):
    from connectors import ingest_meraki_syslog_lines
    upsert_device("device-002", "ws-002", "workstation", mac_address="aa:aa:aa:aa:aa:aa")
    upsert_dhcp_lease("aa:aa:aa:aa:aa:aa", "10.10.20.15", datetime(2026, 1, 1, tzinfo=timezone.utc), datetime(2026, 2, 1, tzinfo=timezone.utc))
    ingest_meraki_syslog_lines([SYSLOG_FW_LINE])
    with Session(engine) as session:
        assert session.exec(select(NormalizedEvent)).first().hostname == "ws-002"

def test_ingest_meraki_syslog_lines_skips_malformed_and_is_idempotent(clean_db):
    from connectors import ingest_meraki_syslog_lines
    result = ingest_meraki_syslog_lines(["garbage", SYSLOG_FW_LINE])
    assert (result["fetched"], result["persisted"], result["skipped"]) == (2, 1, 1)
    assert ingest_meraki_syslog_lines([SYSLOG_FW_LINE])["persisted"] == 0

def test_ingest_meraki_syslog_lines_flags_threat_feed_destination(clean_db):
    from connectors import ingest_meraki_syslog_lines
    from database import upsert_indicator
    upsert_indicator("ipv4", "198.51.100.77", datetime(2026, 1, 1, tzinfo=timezone.utc))
    ingest_meraki_syslog_lines([SYSLOG_FW_LINE, SYSLOG_URL_LINE])
    with Session(engine) as session:
        flags = {n.dst_ip: n.attributes["ti_match"] for n in session.exec(select(NormalizedEvent)).all()}
    assert flags == {"198.51.100.77": True, "142.250.72.14": False}

def test_is_known_malicious_ip_is_false_with_no_indicators(clean_db):
    from database import is_known_malicious_ip
    assert is_known_malicious_ip("198.51.100.77") is False

def test_meraki_syslog_connector_fetches_lines():
    from connectors import MerakiSyslogConnector
    response = MagicMock()
    response.raise_for_status.return_value = None
    response.json.return_value = {"lines": [SYSLOG_FW_LINE], "next_cursor": "1"}
    with patch("connectors.requests.get", return_value=response) as get:
        batch = MerakiSyslogConnector().fetch("0")
    assert batch == {"events": [SYSLOG_FW_LINE], "next_cursor": "1"}
    assert get.call_args.args[0].endswith("/sim/meraki/syslog") and get.call_args.kwargs["params"] == {"cursor": "0", "limit": 500}

def test_ingest_ad_1102_without_event_data_persists(clean_db):
    upsert_identity("user-001", "dadmin", "D Admin")
    payload = {"EventID": 1102, "TimeCreated": "2026-01-01T12:00:00+00:00", "Computer": "dc01.corp.local", "Channel": "Security",
               "UserData": {"LogFileCleared": {"SubjectUserSid": "S-1-5-21-1-2-3-1104", "SubjectUserName": "dadmin", "SubjectDomainName": "CORP", "SubjectLogonId": "0x55cd1d"}}}
    result = ingest_ad_events([payload])
    assert result["persisted"] == 1
    assert result["normalized_events"][0].identity_id is not None

def test_ingest_ad_machine_account_service_ticket_has_no_identity(clean_db):
    upsert_identity("user-001", "ws-001", "Not A Machine")
    payload = {"EventID": 4769, "TimeCreated": "2026-01-01T12:00:00+00:00", "Computer": "dc01.corp.local", "Channel": "Security",
               "EventData": {"TargetUserName": "ws-001$@CORP.LOCAL", "TargetDomainName": "CORP.LOCAL", "ServiceName": "ldap/dc01", "ServiceSid": "S-1-5-21-1-2-3-1000",
                             "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:10.10.20.11", "IpPort": "50000", "Status": "0x0"}}
    result = ingest_ad_events([payload])
    assert result["persisted"] == 1
    assert result["normalized_events"][0].identity_id is None

def test_ingest_defender_registry_event_keeps_its_own_raw_event_type(clean_db):
    upsert_identity("user-001", "mary.smith", "Mary Smith")
    payload = {"Timestamp": "2026-01-01T12:00:00+00:00", "DeviceId": "device-sha-device-011", "DeviceName": "ws-011.corp.local", "ActionType": "RegistryValueSet",
               "RegistryKey": "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "RegistryValueType": "String", "RegistryValueName": "u",
               "RegistryValueData": "u.exe", "InitiatingProcessAccountDomain": "corp", "InitiatingProcessAccountName": "mary.smith", "InitiatingProcessFileName": "reg.exe", "ReportId": 5}
    result = ingest_defender_events([payload])
    assert result["normalized_events"][0].identity_id is not None
    with Session(engine) as session:
        assert session.exec(select(SecurityEvent)).one().event_type == "registry_value_set"

def test_ingest_ad_raw_event_type_follows_the_normalized_action(clean_db):
    payload = {"EventID": 4740, "TimeCreated": "2026-01-01T12:00:00+00:00", "Computer": "dc01.corp.local", "Channel": "Security",
               "EventData": {"TargetUserName": "mary.smith", "TargetDomainName": "WS-011", "TargetSid": "S-1-5-21-1-2-3-1001",
                             "SubjectUserSid": "S-1-5-18", "SubjectUserName": "DC01$", "SubjectDomainName": "CORP", "SubjectLogonId": "0x3e7"}}
    ingest_ad_events([payload])
    with Session(engine) as session:
        assert session.exec(select(SecurityEvent)).one().event_type == "lockout"

def test_ingest_ad_kerberos_username_matches_identity_case_insensitively(clean_db):
    upsert_identity("user-001", "mary.smith", "Mary Smith")
    payload = {"EventID": 4769, "TimeCreated": "2026-01-01T12:00:00+00:00", "Computer": "dc01.corp.local", "Channel": "Security",
               "EventData": {"TargetUserName": "MARY.SMITH@CORP.LOCAL", "TargetDomainName": "CORP.LOCAL", "ServiceName": "cifs/fileserver-026", "ServiceSid": "S-1-5-21-1-2-3-1000",
                             "TicketOptions": "0x40810000", "TicketEncryptionType": "0x12", "IpAddress": "::ffff:10.10.20.11", "IpPort": "50000", "Status": "0x0"}}
    assert ingest_ad_events([payload])["normalized_events"][0].identity_id is not None

def test_ingest_ad_logon_records_target_device_type(clean_db):
    upsert_device("device-dc01", "dc01", "domain_controller")
    from simulator.ad_events import build_logon_event
    raw = build_logon_event(datetime(2026, 1, 1, 12, tzinfo=timezone.utc), {"external_id": "user-001", "username": "mary.smith"}, "dc01", "10.10.30.14", 10)
    event = ingest_ad_events([raw])["normalized_events"][0]
    assert event.attributes["target_device_type"] == "domain_controller"

def test_ingest_defender_reports_unsupported_action_types(clean_db):
    payload = {"Timestamp": "2026-01-01T12:00:00+00:00", "DeviceId": "d", "DeviceName": "ws-011.corp.local", "ActionType": "DnsQueryResponse", "ReportId": 9}
    result = ingest_defender_events([payload, dict(payload, ReportId=10)])
    assert result["skipped"] == 2
    assert result["unsupported"] == {"DnsQueryResponse": 2}

def test_ingest_ad_lockout_records_caller_device_type(clean_db):
    upsert_device("device-027", "appserver-027", "server")
    from simulator.ad_events import build_lockout_event
    raw = build_lockout_event(datetime(2026, 1, 1, 12, tzinfo=timezone.utc), {"external_id": "user-001", "username": "mary.smith"}, "appserver-027")
    assert ingest_ad_events([raw])["normalized_events"][0].attributes["caller_device_type"] == "server"
