from simulator.meraki_events import MX_DEVICE_MAC, _meraki_ts

# events the cross-source scenarios are built from: shared by test_soc_e2e's replays and live mode

def build_failed_login_event(identity: dict, device: dict, time) -> dict:
    return {
        "EventID": 4625,
        "TimeCreated": time.isoformat(),
        "Computer": f"{device['hostname']}.corp.local",
        "Channel": "Security",
        "EventData": {
            "TargetUserSid": "S-1-5-21-111111111-222222222-333333333-9999",
            "TargetUserName": identity["username"],
            "TargetDomainName": "CORP",
            "SubjectUserSid": "S-1-0-0",
            "SubjectLogonId": "0x0",
            "Status": "0xC000006D",
            "SubStatus": "0xC000006A",
            "FailureReason": "%%2313",
            "LogonType": 3,
            "LogonProcessName": "NtLmSsp ",
            "AuthenticationPackageName": "NTLM",
            "WorkstationName": device["hostname"],
            "IpAddress": "203.0.113.50",
            "IpPort": 51000,
        },
    }

def build_ids_alert_event(device: dict, time, blocked: bool, priority: str, sid: int) -> dict:
    return {
        "ts": _meraki_ts(time), "eventType": "IDS Alert", "deviceMac": MX_DEVICE_MAC,
        "clientMac": device["mac_address"], "srcIp": f"{device['ip']}:{50000 + sid % 10000}", "destIp": "185.220.101.7:443",
        "protocol": "tcp/ip", "priority": priority, "classification": "30", "blocked": blocked,
        "message": "POLICY-OTHER HTTP request by IPv4 address attempt", "signature": f"1:{sid}:1", "sigSource": "",
        "ruleId": f"meraki:intrusion/snort/GID/1/SID/{sid}",
    }

def build_tls_decrypt_alert_event(device: dict, time, source_port: int, server_name: str = "gateway.icloud.com", nbar_application: str = "icloud") -> dict:
    return {
        "ts": _meraki_ts(time), "eventType": "TLS Decrypt Alert", "deviceMac": MX_DEVICE_MAC, "clientName": device["hostname"],
        "clientIp": device["ip"], "srcIp": f"{device['ip']}:{source_port}", "destIp": "17.248.150.20:443", "protocol": "tcp",
        "sourcePort": source_port, "destinationPort": 443, "message": "Connection to destination failed to be decrypted",
        "errorCode": 0, "serverName": server_name, "direction": 2, "nbarApplication": nbar_application,
    }

def build_defender_process_event(device: dict, identity: dict, time, file_name: str, folder_path: str, command_line: str, report_id: int) -> dict:
    return {
        "Timestamp": time.isoformat(), "DeviceId": f"device-sha-{device['external_id']}", "DeviceName": f"{device['hostname']}.corp.local",
        "ActionType": "ProcessCreated", "FileName": file_name, "FolderPath": folder_path, "SHA256": "c" * 64, "ProcessId": 7000 + report_id % 1000,
        "ProcessCommandLine": command_line, "AccountDomain": "CORP", "AccountName": identity["username"],
        "InitiatingProcessFileName": "explorer.exe", "InitiatingProcessFolderPath": "C:\\Windows\\explorer.exe",
        "InitiatingProcessCommandLine": "explorer.exe", "InitiatingProcessId": 4100, "InitiatingProcessAccountName": identity["username"],
        "ReportId": report_id,
    }
