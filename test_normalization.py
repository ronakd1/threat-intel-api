import pytest
from datetime import datetime, timezone
from normalization import normalize_ip, normalize_domain, normalize_url, normalize_hash, normalize_cidr, normalize_ad_event, normalize_defender_event, normalize_meraki_event, _canonical_hostname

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

def test_normalize_hash_accepts_sha256_and_lowercases():
    sha256 = "A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2C3D4E5F6A1B2"
    result = normalize_hash(sha256)
    assert result == ("hash", sha256.lower())

def test_normalize_hash_rejects_non_hex_length():
    with pytest.raises(ValueError):
        normalize_hash("not-a-hash")

def test_normalize_cidr_returns_type_and_canonical_value():
    result = normalize_cidr("1.10.16.0/20")
    assert result == ("cidr", "1.10.16.0/20")

def test_normalize_cidr_rejects_garbage_input():
    with pytest.raises(ValueError):
        normalize_cidr("not-a-cidr")

def _ad_event(event_id: int, status: str = "0x0", sub_status: str = "0x0"):
    return {
        "EventID": event_id,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": "jane.doe",
            "TargetDomainName": "CORP",
            "SubjectUserSid": "S-1-0-0",
            "SubjectLogonId": "0x0",
            "Status": status,
            "SubStatus": sub_status,
            "FailureReason": "%%2313",
            "LogonType": 3,
            "LogonProcessName": "NtLmSsp ",
            "AuthenticationPackageName": "NTLM",
            "WorkstationName": "ws-001",
            "IpAddress": "10.0.1.5",
            "IpPort": 51234,
        },
    }

def test_normalize_ad_event_maps_failure_event():
    result = normalize_ad_event(_ad_event(4625, status="0xC000006D", sub_status="0xC000006A"))
    assert result["outcome"] == "failure"
    assert result["username"] == "jane.doe"
    assert result["hostname"] == "ws-001"
    assert result["src_ip"] == "10.0.1.5"
    assert result["event_time"] == datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)

def test_normalize_ad_event_maps_success_event():
    result = normalize_ad_event(_ad_event(4624))
    assert result["outcome"] == "success"
    assert result["category"] == "authentication"
    assert result["action"] == "logon"

def _logoff_event():
    return {
        "EventID": 4634,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": "jane.doe",
            "TargetDomainName": "CORP",
            "TargetLogonId": "0x3e7fa2",
        },
    }

def _password_change_event(event_id, subject_username, target_username):
    return {
        "EventID": event_id,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "SubjectUserSid": "S-1-5-21-1-2-3-1002",
            "SubjectUserName": subject_username,
            "SubjectDomainName": "CORP",
            "SubjectLogonId": "0x0",
            "TargetUserSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": target_username,
            "TargetDomainName": "CORP",
        },
    }

def _group_membership_event():
    return {
        "EventID": 4728,
        "TimeCreated": "2026-01-01T12:00:00+00:00",
        "Computer": "dc01.corp.local",
        "Channel": "Security",
        "EventData": {
            "SubjectUserSid": "S-1-5-21-1-2-3-1002",
            "SubjectUserName": "admin.bob",
            "SubjectDomainName": "CORP",
            "SubjectLogonId": "0x0",
            "MemberName": "jane.doe",
            "MemberSid": "S-1-5-21-1-2-3-1001",
            "TargetUserName": "Domain Admins",
            "TargetDomainName": "CORP",
            "TargetSid": "S-1-5-21-1-2-3-9001",
        },
    }

def test_normalize_ad_event_maps_logoff_event():
    result = normalize_ad_event(_logoff_event())
    assert result["action"] == "logoff"
    assert result["attributes"]["logon_id"] == "0x3e7fa2"

def test_normalize_ad_event_maps_self_password_change():
    result = normalize_ad_event(_password_change_event(4723, "jane.doe", "jane.doe"))
    assert result["category"] == "credential_management"

def test_normalize_ad_event_maps_admin_password_reset_to_target_username():
    result = normalize_ad_event(_password_change_event(4724, "admin.bob", "jane.doe"))
    assert result["username"] == "jane.doe"

def test_normalize_ad_event_maps_group_membership_to_member_username():
    result = normalize_ad_event(_group_membership_event())
    assert result["username"] == "jane.doe"

def test_normalize_ad_event_captures_logon_vendor_fields():
    attributes = normalize_ad_event(_ad_event(4624))["attributes"]
    assert attributes["EventID"] == 4624
    assert attributes["LogonType"] == 3
    assert attributes["AuthenticationPackageName"] == "NTLM"
    assert attributes["LogonProcessName"] == "NtLmSsp "
    assert attributes["IpAddress"] == "10.0.1.5"
    assert attributes["IpPort"] == 51234

def test_normalize_ad_event_logon_drops_fields_not_in_4624_schema():
    attributes = normalize_ad_event(_ad_event(4624))["attributes"]
    assert "Status" not in attributes
    assert "FailureReason" not in attributes

def test_normalize_ad_event_captures_failure_status_fields():
    attributes = normalize_ad_event(_ad_event(4625, status="0xC000006D", sub_status="0xC000006A"))["attributes"]
    assert attributes["Status"] == "0xC000006D"
    assert attributes["SubStatus"] == "0xC000006A"
    assert attributes["FailureReason"] == "%%2313"
    assert attributes["LogonType"] == 3
    assert "logon_id" not in attributes

def test_normalize_ad_event_logoff_captures_vendor_fields_and_keeps_logon_id():
    attributes = normalize_ad_event(_logoff_event())["attributes"]
    assert attributes["TargetLogonId"] == "0x3e7fa2"
    assert attributes["TargetUserSid"] == "S-1-5-21-1-2-3-1001"
    assert attributes["logon_id"] == "0x3e7fa2"
    assert "LogonType" not in attributes

def test_normalize_ad_event_password_change_captures_subject_and_distinguishes_event_id():
    self_change = normalize_ad_event(_password_change_event(4723, "jane.doe", "jane.doe"))["attributes"]
    admin_reset = normalize_ad_event(_password_change_event(4724, "admin.bob", "jane.doe"))["attributes"]
    assert self_change["EventID"] == 4723
    assert admin_reset["EventID"] == 4724
    assert admin_reset["SubjectUserName"] == "admin.bob"
    assert admin_reset["TargetUserName"] == "jane.doe"
    assert "LogonType" not in admin_reset

def test_normalize_ad_event_group_membership_captures_vendor_fields_and_keeps_group_name():
    attributes = normalize_ad_event(_group_membership_event())["attributes"]
    assert attributes["group_name"] == "Domain Admins"
    assert attributes["TargetSid"] == "S-1-5-21-1-2-3-9001"
    assert attributes["MemberSid"] == "S-1-5-21-1-2-3-1001"
    assert attributes["SubjectUserName"] == "admin.bob"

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

def test_normalize_defender_event_maps_core_fields():
    result = normalize_defender_event(_defender_event())
    assert result["category"] == "process_execution"
    assert result["action"] == "process_created"
    assert result["outcome"] == "observed"
    assert result["username"] == "jane.doe"
    assert result["hostname"] == "ws-001"
    assert result["src_ip"] is None
    assert result["event_time"] == datetime(2026, 1, 1, 12, 0, 3, 123456, tzinfo=timezone.utc)

def test_normalize_defender_event_captures_vendor_attributes():
    attributes = normalize_defender_event(_defender_event())["attributes"]
    assert attributes["FileName"] == "powershell.exe"
    assert attributes["ProcessCommandLine"] == "powershell.exe -Command Get-Process"
    assert attributes["InitiatingProcessFileName"] == "explorer.exe"
    assert attributes["ReportId"] == 192837465
    assert attributes["DeviceId"] == "device-sha-abc123"

def test_normalize_defender_event_does_not_duplicate_top_level_fields_into_attributes():
    attributes = normalize_defender_event(_defender_event())["attributes"]
    assert "Timestamp" not in attributes
    assert "DeviceName" not in attributes
    assert "AccountName" not in attributes

def _ids_alert_event(message="GPL SNMP public access tcp", blocked=False, client_mac="11:22:33:44:55:66"):
    return {"ts": "2026-01-01T12:00:03.123456Z", "eventType": "IDS Alert", "deviceMac": "aa:bb:cc:00:00:01",
            "clientMac": client_mac, "srcIp": "10.20.1.15", "destIp": "185.220.101.7", "protocol": "tcp",
            "classification": "Potentially Bad Traffic", "priority": "1", "message": message,
            "signature": message, "sigSource": "IDS-Alert", "ruleId": "meraki:intrusion/snort/GID/1/SID/1411",
            "blocked": blocked}

def _file_scanned_event(disposition="malicious", action="blocked", client_mac="11:22:33:44:55:77"):
    return {"ts": "2026-01-01T12:05:00.000000Z", "eventType": "File Scanned", "clientName": "ws-014",
            "clientMac": client_mac, "clientIp": "10.20.1.22", "srcIp": "10.20.1.22", "destIp": "93.184.216.34",
            "protocol": "https", "uri": "https://example.com/invoice.exe", "canonicalName": "invoice.exe",
            "destinationPort": 443, "fileHash": "a" * 64, "fileType": "exe", "disposition": disposition,
            "action": action, "fileSizeBytes": 184320}

def _tls_decrypt_alert_event(message="Unsupported cipher suite", client_ip="10.20.1.30"):
    return {"ts": "2026-01-01T12:10:00.000000Z", "eventType": "TLS Decrypt Alert", "clientName": "ws-021",
            "clientIp": client_ip, "srcIp": client_ip, "destIp": "45.33.32.156", "protocol": "tcp",
            "message": message, "serverName": "cdn.badtls.example", "nbarApplication": "SSL",
            "sourcePort": 51000, "destinationPort": 443, "errorCode": "1", "direction": 1}

def test_normalize_meraki_event_maps_ids_alert_core_fields():
    result = normalize_meraki_event(_ids_alert_event())
    assert result["category"] == "network_security"
    assert result["action"] == "ids_alert"
    assert result["outcome"] == "observed"
    assert result["username"] is None
    assert result["src_ip"] == "10.20.1.15"
    assert result["client_mac"] == "11:22:33:44:55:66"
    assert result["client_ip"] is None
    assert result["event_time"] == datetime(2026, 1, 1, 12, 0, 3, 123456, tzinfo=timezone.utc)

def test_normalize_meraki_event_ids_alert_attributes():
    attributes = normalize_meraki_event(_ids_alert_event())["attributes"]
    assert attributes["message"] == "GPL SNMP public access tcp"
    assert attributes["blocked"] is False
    assert attributes["priority"] == "1"
    assert attributes["clientMac"] == "11:22:33:44:55:66"

def test_normalize_meraki_event_file_scanned_maps_core_and_attributes():
    result = normalize_meraki_event(_file_scanned_event())
    assert result["action"] == "file_scanned"
    assert result["client_mac"] == "11:22:33:44:55:77"
    assert result["client_ip"] == "10.20.1.22"
    assert result["attributes"]["disposition"] == "malicious"
    assert result["attributes"]["fileType"] == "exe"

def test_normalize_meraki_event_tls_decrypt_alert_has_no_client_mac():
    result = normalize_meraki_event(_tls_decrypt_alert_event())
    assert result["action"] == "tls_decrypt_alert"
    assert result["client_mac"] is None
    assert result["client_ip"] == "10.20.1.30"
    assert result["attributes"]["message"] == "Unsupported cipher suite"

def test_normalize_meraki_event_does_not_duplicate_top_level_fields_into_attributes():
    attributes = normalize_meraki_event(_ids_alert_event())["attributes"]
    assert "ts" not in attributes
    assert "eventType" not in attributes

def test_canonical_hostname_strips_domain_and_lowercases():
    assert _canonical_hostname("WS-001.corp.local") == "ws-001"
    assert _canonical_hostname("ws-001") == "ws-001"
    assert _canonical_hostname("-") is None
    assert _canonical_hostname("") is None
    assert _canonical_hostname(None) is None

def test_normalize_defender_event_uses_short_hostname():
    assert normalize_defender_event(_defender_event())["hostname"] == "ws-001"

def test_normalize_ad_event_computer_fallback_uses_short_hostname():
    event = _ad_event(4624)
    event["EventData"]["WorkstationName"] = "-"
    assert normalize_ad_event(event)["hostname"] == "dc01"
