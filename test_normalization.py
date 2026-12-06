import pytest
from datetime import datetime, timezone
from normalization import normalize_ip, normalize_domain, normalize_url, normalize_hash, normalize_cidr, normalize_ad_event, normalize_defender_event, normalize_meraki_event, _canonical_hostname, normalize_meraki_syslog_line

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

# verbatim from developer.cisco.com getOrganizationApplianceSecurityEvents sample response
REAL_FILE_SAMPLE = {"ts": "2018-02-11T00:00:00.090210Z", "eventType": "File Scanned", "clientName": "COMPUTER-M-V78J",
    "clientMac": "10:dd:b1:eb:88:f8", "clientIp": "192.168.128.2", "srcIp": "192.168.128.2", "destIp": "119.192.233.48",
    "protocol": "http", "uri": "http://www.favorite-icons.com/program/FavoriteIconsUninstall.exe",
    "canonicalName": "PUA.Win.Dropper.Kraddare::1201", "destinationPort": 80,
    "fileHash": "3ec1b9a95fe62aa25fc959643a0f227b76d253094681934daaf628d3574b3463", "fileType": "MS_EXE",
    "fileSizeBytes": 193688, "disposition": "Malicious", "action": "Blocked"}
REAL_IDS_SAMPLE = {"ts": "2018-02-11T00:00:00.090210Z", "eventType": "IDS Alert", "deviceMac": "00:18:0a:01:02:03",
    "clientMac": "A1:B2:C3:D4:E5:F6", "srcIp": "1.2.3.4:34195", "destIp": "10.20.30.40:80", "protocol": "tcp/ip",
    "priority": "2", "classification": "4", "blocked": True, "message": "SERVER-WEBAPP JBoss JMX console access attempt",
    "signature": "1:21516:9", "sigSource": "", "ruleId": "meraki:intrusion/snort/GID/1/SID/26267"}
REAL_TLS_SAMPLE = {"ts": "2018-02-11T00:00:00.090210Z", "eventType": "TLS Decrypt Alert", "deviceMac": "00:18:0a:01:02:03",
    "clientName": "COMPUTER-M-V78J", "clientIp": "192.168.128.2", "srcIp": "192.168.128.2:51528",
    "destIp": "119.192.233.48:443", "protocol": "tcp", "sourcePort": 51528, "destinationPort": 443,
    "message": "Connection to destination failed to be decrypted", "errorCode": 0, "serverName": "www.example.com",
    "direction": 2, "nbarApplication": "web-browsing"}

def test_normalize_meraki_event_maps_ids_alert_core_fields():
    result = normalize_meraki_event(REAL_IDS_SAMPLE)
    assert (result["category"], result["action"], result["outcome"]) == ("network_security", "ids_alert", "blocked")
    assert result["username"] is None
    assert (result["src_ip"], result["dst_ip"]) == ("1.2.3.4", "10.20.30.40")
    assert result["client_mac"] == "a1:b2:c3:d4:e5:f6"
    assert result["client_ip"] is None
    assert result["event_time"] == datetime(2018, 2, 11, 0, 0, 0, 90210, tzinfo=timezone.utc)

def test_normalize_meraki_event_ids_alert_attributes_keep_raw_and_add_ports():
    attributes = normalize_meraki_event(REAL_IDS_SAMPLE)["attributes"]
    assert attributes["srcIp"] == "1.2.3.4:34195" and attributes["destIp"] == "10.20.30.40:80"
    assert (attributes["sport"], attributes["dport"]) == (34195, 80)
    assert attributes["message"] == "SERVER-WEBAPP JBoss JMX console access attempt"
    assert attributes["blocked"] is True and attributes["priority"] == "2" and attributes["classification"] == "4"

def test_normalize_meraki_event_unblocked_ids_alert_is_allowed():
    assert normalize_meraki_event({**REAL_IDS_SAMPLE, "blocked": False})["outcome"] == "allowed"

def test_normalize_meraki_event_tolerates_ip_without_port():
    result = normalize_meraki_event({**REAL_IDS_SAMPLE, "srcIp": "10.10.20.5"})
    assert result["src_ip"] == "10.10.20.5"
    assert "sport" not in result["attributes"]

def test_normalize_meraki_event_file_scanned_maps_outcome_and_renames_vendor_action():
    result = normalize_meraki_event(REAL_FILE_SAMPLE)
    assert (result["action"], result["outcome"]) == ("file_scanned", "blocked")
    assert (result["src_ip"], result["dst_ip"]) == ("192.168.128.2", "119.192.233.48")
    assert result["client_ip"] == "192.168.128.2"
    assert result["attributes"]["vendor_action"] == "Blocked"
    assert "action" not in result["attributes"]
    assert result["attributes"]["disposition"] == "Malicious" and result["attributes"]["dport"] == 80
    assert normalize_meraki_event({**REAL_FILE_SAMPLE, "action": "Allowed"})["outcome"] == "allowed"

def test_normalize_meraki_event_tls_decrypt_alert():
    result = normalize_meraki_event(REAL_TLS_SAMPLE)
    assert (result["action"], result["outcome"]) == ("tls_decrypt_alert", "failed")
    assert result["client_mac"] is None and result["client_ip"] == "192.168.128.2"
    assert (result["src_ip"], result["dst_ip"]) == ("192.168.128.2", "119.192.233.48")
    assert (result["attributes"]["sport"], result["attributes"]["dport"]) == (51528, 443)
    assert result["attributes"]["serverName"] == "www.example.com" and result["attributes"]["deviceMac"] == "00:18:0a:01:02:03"

def test_normalize_meraki_event_does_not_duplicate_top_level_fields_into_attributes():
    attributes = normalize_meraki_event(REAL_IDS_SAMPLE)["attributes"]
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

SYSLOG_FW = "<134>1 1767268804.223456789 mx-edge firewall src=10.10.30.8 dst=8.8.8.8 mac=AA:BB:CC:DD:EE:08 protocol=udp sport=61001 dport=53 pattern: deny all"
SYSLOG_URL = "<134>1 1767268805.323456789 mx-edge urls src=10.10.20.5:52345 dst=142.250.72.14:443 mac=AA:BB:CC:DD:EE:05 request: GET https://classroom.google.com/"

def test_normalize_meraki_syslog_firewall_line():
    n = normalize_meraki_syslog_line(SYSLOG_FW)
    assert (n["category"], n["action"], n["outcome"], n["event_type"]) == ("network_connection", "connection", "denied", "firewall")
    assert (n["src_ip"], n["dst_ip"], n["mac"]) == ("10.10.30.8", "8.8.8.8", "aa:bb:cc:dd:ee:08")
    assert n["attributes"] == {"mac": "AA:BB:CC:DD:EE:08", "protocol": "udp", "sport": 61001, "dport": 53, "pattern": "deny all", "dst_internal": False}
    assert n["event_time"] == datetime(2026, 1, 1, 12, 0, 4, 223456, tzinfo=timezone.utc)

def test_normalize_meraki_syslog_firewall_allow_to_internal():
    n = normalize_meraki_syslog_line(SYSLOG_FW.replace("dst=8.8.8.8", "dst=10.10.10.53").replace("deny all", "allow all"))
    assert n["outcome"] == "allowed" and n["attributes"]["dst_internal"] is True

def test_normalize_meraki_syslog_url_line():
    n = normalize_meraki_syslog_line(SYSLOG_URL)
    assert (n["category"], n["action"], n["outcome"], n["event_type"]) == ("web_request", "http_request", "observed", "url")
    assert (n["src_ip"], n["dst_ip"]) == ("10.10.20.5", "142.250.72.14")
    a = n["attributes"]
    assert (a["method"], a["url"], a["domain"]) == ("GET", "https://classroom.google.com/", "classroom.google.com")
    assert (a["sport"], a["dport"], a["dst_internal"]) == (52345, 443, False)

@pytest.mark.parametrize("bad", [
    "garbage",
    "",
    SYSLOG_FW.replace(" firewall ", " events "),
    SYSLOG_FW.replace("src=10.10.30.8 ", ""),
    SYSLOG_FW.replace(" pattern: deny all", ""),
    SYSLOG_URL.replace(" request: GET https://classroom.google.com/", ""),
    SYSLOG_FW.replace("dport=53", "dport=fifty"),
])
def test_normalize_meraki_syslog_rejects_malformed_lines(bad):
    with pytest.raises(ValueError):
        normalize_meraki_syslog_line(bad)
