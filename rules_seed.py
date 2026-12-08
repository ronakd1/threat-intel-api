from database import upsert_rule, get_or_create_rule_deployment

AD_IDENTITY_RULES: list[dict] = [
    {
        "rule_id": "AUTH-001",
        "title": "Multiple failed logon attempts for a single account",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-002",
        "title": "Successful logon following a failed-logon burst",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"action": "logon", "outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-001", "group_by": "identity_id", "window_minutes": 5},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-003",
        "title": "Multiple failed logons from a single source address (password spray)",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "src_ip", "window_minutes": 10, "min_count": 8},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via password spray",
    },
    {
        "rule_id": "AUTH-004",
        "title": "Successful logon from a source address previously seen password-spraying",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-003", "group_by": "src_ip", "window_minutes": 10},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via password spray",
    },
    {
        "rule_id": "AUTH-005",
        "title": "Multiple failed logons targeting a single host",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "hostname", "window_minutes": 15, "min_count": 10},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Host-targeted brute force",
    },
    {
        "rule_id": "AUTH-006",
        "title": "Successful logon on a host previously targeted by repeated failed logons",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-005", "group_by": "hostname", "window_minutes": 15},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Host-targeted brute force",
    },
    {
        "rule_id": "AUTH-007",
        "title": "Sustained failed logon attempts against a single account over an extended period",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 60, "min_count": 10},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-008",
        "title": "Successful logon following a sustained failed-logon campaign",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-007", "group_by": "identity_id", "window_minutes": 60},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-009",
        "title": "High-volume failed logons from a single source (aggressive password spray)",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "src_ip", "window_minutes": 30, "min_count": 15},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via password spray",
    },
    {
        "rule_id": "AUTH-010",
        "title": "Successful logon from a source conducting an aggressive password spray",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-009", "group_by": "src_ip", "window_minutes": 30},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via password spray",
    },
    {
        "rule_id": "AUTH-011",
        "title": "Abnormally high successful-logon volume for a single account in a short window",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "count_threshold", "selection": "sel_success", "group_by": "identity_id", "window_minutes": 5, "min_count": 10},
        "severity": "low",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Anomalous authentication volume",
    },
    {
        "rule_id": "AUTH-012",
        "title": "Abnormally high successful-logon volume on a single host in a short window",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "count_threshold", "selection": "sel_success", "group_by": "hostname", "window_minutes": 10, "min_count": 15},
        "severity": "low",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Anomalous authentication volume",
    },
    {
        "rule_id": "AUTH-013",
        "title": "Rapid-fire failed logon attempts for a single account",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "identity_id", "window_minutes": 3, "min_count": 8},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-014",
        "title": "Successful logon immediately following a rapid failed-logon burst",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-013", "group_by": "identity_id", "window_minutes": 3},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account compromise via brute force",
    },
    {
        "rule_id": "AUTH-015",
        "title": "Sustained failed logons targeting a single host over an extended period",
        "logsource": {"category": "authentication"},
        "selections": {"sel_fail": {"outcome": "failure"}},
        "condition": {"kind": "count_threshold", "selection": "sel_fail", "group_by": "hostname", "window_minutes": 60, "min_count": 20},
        "severity": "medium",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Host-targeted brute force",
    },
    {
        "rule_id": "AUTH-016",
        "title": "Successful logon on a host following a sustained failed-logon campaign",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-015", "group_by": "hostname", "window_minutes": 60},
        "severity": "high",
    
        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Host-targeted brute force",
    },
    {
        "rule_id": "SESSION-001",
        "title": "Authenticated session exceeded the maximum expected duration",
        "logsource": {"category": "authentication"},
        "selections": {
            "sel_logon": {"action": "logon", "outcome": "success"},
            "sel_logoff": {"action": "logoff"},
        },
        "condition": {
            "kind": "duration",
            "start_selection": "sel_logon",
            "end_selection": "sel_logoff",
            "correlation_field": "logon_id",
            "group_by": "identity_id",
            "max_duration_minutes": 480,
        },
        "severity": "medium",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Abnormally long authenticated session",
    },
    {
        "rule_id": "PRIV-001",
        "title": "Member added to a sensitive security group",
        "logsource": {"category": "privilege_management"},
        # built-in privileged AD groups only; staff join class/department groups all day
        "selections": {"sel_group_add": {"category": "privilege_management", "action": "group_membership_change",
                                         "group_name": ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators", "Backup Operators", "Server Operators", "Group Policy Creator Owners"]}},
        "condition": {"kind": "match", "selection": "sel_group_add"},
        "severity": "high",

        "mitre_tactics": ["Privilege Escalation"],
        "risk_scenario": "Unauthorized privilege escalation",
    },
    {
        "rule_id": "CRED-001",
        "title": "Repeated password resets on a single account",
        "logsource": {"category": "credential_management"},
        "selections": {"sel_password_change": {"category": "credential_management", "action": "password_change"}},
        "condition": {"kind": "count_threshold", "selection": "sel_password_change", "group_by": "identity_id", "window_minutes": 15, "min_count": 2},
        "severity": "medium",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Repeated password resets on one account",
    },
]

DEFENDER_PROCESS_RULES: list[dict] = [
    {
        "rule_id": "DEFEND-001",
        "title": "regsvr32.exe used to execute remote scriptlet (Squiblydoo)",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_regsvr32": {"FileName": "regsvr32.exe", "ProcessCommandLine": {"contains": "/i:http"}}},
        "condition": {"kind": "match", "selection": "sel_regsvr32"},
        "severity": "high",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "LOLBin-based remote code execution via regsvr32",
    },
    {
        "rule_id": "DEFEND-002",
        "title": "certutil.exe used to download a remote payload",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_certutil": {"FileName": "certutil.exe", "ProcessCommandLine": {"contains": "urlcache"}}},
        "condition": {"kind": "match", "selection": "sel_certutil"},
        "severity": "high",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "LOLBin-based payload download via certutil",
    },
    {
        "rule_id": "DEFEND-003",
        "title": "mshta.exe spawned by an Office application",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_mshta": {"FileName": "mshta.exe", "InitiatingProcessFileName": ["outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe"]}},
        "condition": {"kind": "match", "selection": "sel_mshta"},
        "severity": "high",

        "mitre_tactics": ["Initial Access", "Execution"],
        "risk_scenario": "Malicious document launching mshta.exe",
    },
    {
        "rule_id": "DEFEND-004",
        "title": "cmd.exe spawned by an Office application",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_office_cmd": {"FileName": "cmd.exe", "InitiatingProcessFileName": ["outlook.exe", "winword.exe", "excel.exe", "powerpnt.exe"]}},
        "condition": {"kind": "match", "selection": "sel_office_cmd"},
        "severity": "high",

        "mitre_tactics": ["Execution"],
        "risk_scenario": "Malicious document launching cmd.exe",
    },
    {
        "rule_id": "DEFEND-005",
        "title": "powershell.exe invoked with an encoded command",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_enc_powershell": {"FileName": "powershell.exe", "ProcessCommandLine": {"contains": "-enc"}}},
        "condition": {"kind": "match", "selection": "sel_enc_powershell"},
        "severity": "medium",

        "mitre_tactics": ["Execution", "Defense Evasion"],
        "risk_scenario": "Obfuscated PowerShell execution",
    },
    {
        "rule_id": "DEFEND-006",
        "title": "powershell.exe invoked with an execution-policy bypass",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_bypass_powershell": {"FileName": "powershell.exe", "ProcessCommandLine": {"contains": "bypass"}}},
        "condition": {"kind": "match", "selection": "sel_bypass_powershell"},
        "severity": "medium",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "PowerShell execution-policy bypass",
    },
    {
        "rule_id": "DEFEND-007",
        "title": "Script interpreter invoked against a file in the Downloads folder",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_script_downloads": {"FileName": ["wscript.exe", "cscript.exe"], "ProcessCommandLine": {"contains": "downloads"}}},
        "condition": {"kind": "match", "selection": "sel_script_downloads"},
        "severity": "medium",

        "mitre_tactics": ["Execution"],
        "risk_scenario": "Script execution from a user-writable download location",
    },
    {
        "rule_id": "DEFEND-008",
        "title": "Process executing from a temp directory",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_temp_path": {"FolderPath": {"contains": "temp"}}},
        "condition": {"kind": "match", "selection": "sel_temp_path"},
        "severity": "medium",

        "mitre_tactics": ["Execution", "Defense Evasion"],
        "risk_scenario": "Execution from a user-writable temp directory",
    },
    {
        "rule_id": "DEFEND-009",
        "title": "Scheduled task created via schtasks.exe",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_schtasks_create": {"FileName": "schtasks.exe", "ProcessCommandLine": {"contains": "/create"}}},
        "condition": {"kind": "match", "selection": "sel_schtasks_create"},
        "severity": "medium",

        "mitre_tactics": ["Persistence"],
        "risk_scenario": "Scheduled-task-based persistence",
    },
    {
        "rule_id": "DEFEND-010",
        "title": "net.exe used to modify the local administrators group",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_net_admin": {"FileName": "net.exe", "ProcessCommandLine": {"contains": "administrators"}}},
        "condition": {"kind": "match", "selection": "sel_net_admin"},
        "severity": "high",

        "mitre_tactics": ["Persistence", "Privilege Escalation"],
        "risk_scenario": "Unauthorized local administrator addition",
    },
    {
        "rule_id": "DEFEND-011",
        "title": "vssadmin.exe used to delete shadow copies",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_shadow_delete": {"FileName": "vssadmin.exe", "ProcessCommandLine": {"contains": "delete shadows"}}},
        "condition": {"kind": "match", "selection": "sel_shadow_delete"},
        "severity": "high",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "Shadow-copy deletion ahead of ransomware/destructive activity",
    },
    {
        "rule_id": "DEFEND-012",
        "title": "Burst of discovery commands on a single host",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_discovery": {"FileName": ["whoami.exe", "nltest.exe", "net.exe", "systeminfo.exe"]}},
        "condition": {"kind": "count_threshold", "selection": "sel_discovery", "group_by": "hostname", "window_minutes": 10, "min_count": 3},
        "severity": "medium",

        "mitre_tactics": ["Discovery"],
        "risk_scenario": "Post-compromise host/domain discovery",
    },
    {
        "rule_id": "DEFEND-013",
        "title": "High-volume process-creation burst on a single host",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_any_process": {}},
        # tuned against the simulator's benign density (<=4/host/15min), far below a real host's - revisit after a generator-density pass
        "condition": {"kind": "count_threshold", "selection": "sel_any_process", "group_by": "hostname", "window_minutes": 15, "min_count": 10},
        "severity": "medium",

        "mitre_tactics": ["Execution"],
        "risk_scenario": "Abnormal process-creation volume on one host",
    },
    {
        "rule_id": "DEFEND-014",
        "title": "Scheduled-task persistence following an encoded PowerShell execution",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_schtasks_create": {"FileName": "schtasks.exe", "ProcessCommandLine": {"contains": "/create"}}},
        "condition": {"kind": "sequence", "selection": "sel_schtasks_create", "after_rule_id": "DEFEND-005", "group_by": "hostname", "window_minutes": 10},
        "severity": "high",

        "mitre_tactics": ["Execution", "Persistence"],
        "risk_scenario": "LOLBin/PowerShell execution followed by scheduled-task persistence",
    },
    {
        "rule_id": "DEFEND-015",
        "title": "Administrators group modification following shadow-copy deletion",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_net_admin": {"FileName": "net.exe", "ProcessCommandLine": {"contains": "administrators"}}},
        "condition": {"kind": "sequence", "selection": "sel_net_admin", "after_rule_id": "DEFEND-011", "group_by": "hostname", "window_minutes": 10},
        "severity": "high",

        "mitre_tactics": ["Impact", "Persistence"],
        "risk_scenario": "Shadow-copy deletion followed by backdoor admin account creation",
    },
]

MERAKI_NETWORK_RULES: list[dict] = [
    {
        "rule_id": "MERAKI-001",
        "title": "IDS alert matched a malware command-and-control signature",
        "logsource": {"category": "network_security"},
        "selections": {"sel_trojan": {"action": "ids_alert", "message": {"contains": "MALWARE-CNC"}}},
        "condition": {"kind": "match", "selection": "sel_trojan"},
        "severity": "high",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Trojan command-and-control traffic detected by the IDS",
    },
    {
        "rule_id": "MERAKI-002",
        "title": "IDS alert signature matched an exploit kit",
        "logsource": {"category": "network_security"},
        "selections": {"sel_exploit_kit": {"action": "ids_alert", "message": {"contains": "EXPLOIT-KIT"}}},
        "condition": {"kind": "match", "selection": "sel_exploit_kit"},
        "severity": "high",

        "mitre_tactics": ["Initial Access", "Execution"],
        "risk_scenario": "Exploit-kit delivery detected by the IDS",
    },
    {
        "rule_id": "MERAKI-003",
        "title": "IDS alert signature matched a network scan",
        "logsource": {"category": "network_security"},
        "selections": {"sel_scan": {"action": "ids_alert", "message": {"contains": "INDICATOR-SCAN"}}},
        "condition": {"kind": "match", "selection": "sel_scan"},
        "severity": "medium",

        "mitre_tactics": ["Discovery"],
        "risk_scenario": "Network scanning activity detected by the IDS",
    },
    {
        "rule_id": "MERAKI-004",
        "title": "High-priority IDS alert left unblocked",
        "logsource": {"category": "network_security"},
        "selections": {"sel_unblocked_critical": {"action": "ids_alert", "blocked": False, "priority": "1"}},
        "condition": {"kind": "match", "selection": "sel_unblocked_critical"},
        "severity": "high",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Critical-priority IDS signature fired in detection-only mode and was not blocked",
    },
    {
        "rule_id": "MERAKI-005",
        "title": "IDS alert matched an indicator-of-compromise signature",
        "logsource": {"category": "network_security"},
        "selections": {"sel_compromise": {"action": "ids_alert", "message": {"contains": "INDICATOR-COMPROMISE"}}},
        "condition": {"kind": "match", "selection": "sel_compromise"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Traffic matched a signature for activity typical of an already-compromised host"
    },
    {
        "rule_id": "MERAKI-006",
        "title": "Burst of IDS alerts for a single identity",
        "logsource": {"category": "network_security"},
        "selections": {"sel_ids_alert": {"action": "ids_alert"}},
        # benign generator picks among 27 eligible devices and rolls ids_alert 45% of the time, so one
        # identity-bearing device sees an IDS Alert roughly once every ~30+ hours - 5 in 5 minutes is far
        # above that and comfortably below the simulator's 6-event injected burst scenario; provisional,
        # confirm against Task 8's replay
        "condition": {"kind": "count_threshold", "selection": "sel_ids_alert", "group_by": "identity_id", "window_minutes": 5, "min_count": 5},
        "severity": "medium",

        "mitre_tactics": ["Discovery"],
        "risk_scenario": "Sustained IDS alert volume for one identity, consistent with scanning or probing",
    },
    {
        "rule_id": "MERAKI-007",
        "title": "IDS alert matched a sensitive-data signature",
        "logsource": {"category": "network_security"},
        "selections": {"sel_info_leak": {"action": "ids_alert", "message": {"contains": "SENSITIVE-DATA"}}},
        "condition": {"kind": "match", "selection": "sel_info_leak"},
        "severity": "high",

        "mitre_tactics": ["Exfiltration"],
        "risk_scenario": "Sensitive data (e.g. student SSNs) leaving the network detected by the IDS",
    },
    {
        "rule_id": "MERAKI-008",
        "title": "IDS alert matched a blocklisted host or user-agent signature",
        "logsource": {"category": "network_security"},
        "selections": {"sel_botnet": {"action": "ids_alert", "message": {"contains": "BLACKLIST"}}},
        "condition": {"kind": "match", "selection": "sel_botnet"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Traffic to a known-bad host or from a known-malicious user agent detected by the IDS",
    },
    {
        "rule_id": "MERAKI-009",
        "title": "File scan flagged a downloaded file as malicious",
        "logsource": {"category": "network_security"},
        "selections": {"sel_malicious_file": {"action": "file_scanned", "disposition": "Malicious"}},
        "condition": {"kind": "match", "selection": "sel_malicious_file"},
        "severity": "high",

        "mitre_tactics": ["Initial Access"],
        "risk_scenario": "Malware download confirmed by security-appliance file scanning",
    },
    {
        # keys on the requested uri, not canonicalName - canonicalName is AMP's threat name, not a file name.
        # the vendor's File Scanned "action" lives in attributes as vendor_action (a bare "action" key is
        # shadowed by NormalizedEvent.action during matching)
        "rule_id": "MERAKI-010",
        "title": "Downloaded file URL matched a common invoice-lure name",
        "logsource": {"category": "network_security"},
        "selections": {"sel_invoice_lure": {"action": "file_scanned", "uri": {"contains": "invoice"}}},
        "condition": {"kind": "match", "selection": "sel_invoice_lure"},
        "severity": "high",

        "mitre_tactics": ["Execution"],
        "risk_scenario": "Malicious-lure filename pattern commonly used in phishing attachments",
    },
    {
        "rule_id": "MERAKI-011",
        "title": "File scan observed a Windows executable download",
        "logsource": {"category": "network_security"},
        "selections": {"sel_exe_download": {"action": "file_scanned", "fileType": "MS_EXE"}},
        "condition": {"kind": "match", "selection": "sel_exe_download"},
        "severity": "medium",

        "mitre_tactics": ["Initial Access"],
        "risk_scenario": "Executable file downloaded over the network",
    },
    {
        "rule_id": "MERAKI-012",
        "title": "Unblocked IDS alert following a confirmed malicious file download",
        "logsource": {"category": "network_security"},
        "selections": {"sel_unblocked_ids_alert": {"action": "ids_alert", "blocked": False}},
        "condition": {"kind": "sequence", "selection": "sel_unblocked_ids_alert", "after_rule_id": "MERAKI-009", "group_by": "identity_id", "window_minutes": 30},
        "severity": "high",

        "mitre_tactics": ["Initial Access", "Command and Control"],
        "risk_scenario": "Malware download followed by unblocked command-and-control traffic from the same identity",
    },
    {
        "rule_id": "MERAKI-013",
        "title": "TLS decrypt failure to a dynamic-DNS host",
        "logsource": {"category": "network_security"},
        "selections": {"sel_ddns_tls": {"action": "tls_decrypt_alert", "serverName": {"contains": "duckdns.org"}}},
        "condition": {"kind": "match", "selection": "sel_ddns_tls"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Encrypted session the MX couldn't inspect, to a free dynamic-DNS name commonly used for C2",
    },
    {
        "rule_id": "MERAKI-014",
        "title": "TLS decrypt failure on a non-standard port",
        "logsource": {"category": "network_security"},
        "selections": {"sel_decrypt_failed": {"action": "tls_decrypt_alert", "dport": [4443, 8443, 9001]}},
        "condition": {"kind": "match", "selection": "sel_decrypt_failed"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Uninspectable TLS on a non-standard port (9001 is Tor's ORPort), consistent with custom encrypted command-and-control",
    },
    {
        "rule_id": "MERAKI-015",
        "title": "Burst of TLS decrypt alerts for a single identity",
        "logsource": {"category": "network_security"},
        "selections": {"sel_tls_decrypt_alert": {"action": "tls_decrypt_alert"}},
        # tls_decrypt_alert is the rarest of the three benign event types (~15% of an already-sparse feed
        # spread across 27 eligible devices) - 4 in 10 minutes for one identity is far above that baseline;
        # no injector scenario exists yet for this one, so this is provisional, confirm against Task 8's replay
        "condition": {"kind": "count_threshold", "selection": "sel_tls_decrypt_alert", "group_by": "identity_id", "window_minutes": 10, "min_count": 4},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Sustained TLS decrypt-failure volume for one identity, consistent with encrypted command-and-control",
    },
]

# MX firewall/URL syslog. group_by hostname: syslog carries no user, and hostname is what
# Defender shares. thresholds sit well clear of the benign generator (see test_soc_e2e syslog replay)
# count rules group by src_ip, not hostname: BYOD/guest devices never resolve to a hostname but still scan and beacon
MERAKI_SYSLOG_RULES: list[dict] = [
    {
        "rule_id": "MERAKI-016",
        "title": "Burst of firewall-denied connections from one host",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_denied": {"action": "connection", "outcome": "denied"}},
        # benign deny rate is ~2% spread over 27 hosts - a handful a day per host at most
        "condition": {"kind": "count_threshold", "selection": "sel_denied", "group_by": "src_ip", "window_minutes": 10, "min_count": 8},
        "severity": "medium",

        "mitre_tactics": ["Command and Control", "Discovery"],
        "risk_scenario": "A host repeatedly hitting firewall deny rules - malware retrying blocked callbacks or a user hammering a blocked service",
    },
    {
        "rule_id": "MERAKI-017",
        "title": "Internal lateral-movement port sweep from one host",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_lateral": {"action": "connection", "dst_internal": True, "dport": [445, 139, 3389, 22]}},
        # counts connections, not distinct targets - the engine has no distinct-count; benign traffic never
        # touches these ports internally
        "condition": {"kind": "count_threshold", "selection": "sel_lateral", "group_by": "src_ip", "window_minutes": 5, "min_count": 10},
        "severity": "high",

        "mitre_tactics": ["Discovery", "Lateral Movement"],
        "risk_scenario": "A workstation sweeping SMB/RDP/SSH across internal hosts, typical of worm or hands-on-keyboard lateral movement",
    },
    {
        "rule_id": "MERAKI-018",
        "title": "Outbound connection on a telnet, Metasploit or IRC port",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_bad_port": {"action": "connection", "dst_internal": False, "dport": [23, 4444, 6667]}},
        "condition": {"kind": "match", "selection": "sel_bad_port"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Outbound traffic on ports classically used by reverse shells and IRC botnets",
    },
    {
        "rule_id": "MERAKI-019",
        "title": "Outbound RDP to the internet",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_rdp_out": {"action": "connection", "dst_internal": False, "dport": 3389}},
        "condition": {"kind": "match", "selection": "sel_rdp_out"},
        "severity": "high",

        "mitre_tactics": ["Command and Control", "Exfiltration"],
        "risk_scenario": "A school host opening RDP to an external server, a common remote-control and exfiltration channel",
    },
    {
        "rule_id": "MERAKI-020",
        "title": "Outbound SMB to the internet",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_smb_out": {"action": "connection", "dst_internal": False, "dport": 445}},
        "condition": {"kind": "match", "selection": "sel_smb_out"},
        "severity": "medium",

        "mitre_tactics": ["Exfiltration", "Credential Access"],
        "risk_scenario": "SMB leaving the network - NTLM hash leakage or file exfiltration to an external share",
    },
    {
        "rule_id": "MERAKI-021",
        "title": "DNS to an external resolver, bypassing the school DNS filter",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_dns_bypass": {"action": "connection", "dst_internal": False, "dport": 53}},
        "condition": {"kind": "match", "selection": "sel_dns_bypass"},
        "severity": "low",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "A host resolving names outside the school DNS server, sidestepping content filtering (CIPA) and DNS logging",
    },
    {
        "rule_id": "MERAKI-022",
        "title": "Connection to an IP on the threat-intelligence feeds",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_ti_match": {"action": "connection", "ti_match": True}},
        "condition": {"kind": "match", "selection": "sel_ti_match"},
        "severity": "high",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "A school host talking to an address the ThreatFox/URLhaus/AbuseIPDB/MalwareBazaar/Spamhaus feeds list as malicious",
    },
    {
        "rule_id": "MERAKI-023",
        "title": "Raw paste-site content fetched",
        "logsource": {"category": "web_request"},
        "selections": {"sel_paste_raw": {"action": "http_request", "url": {"contains": "pastebin.com/raw"}}},
        "condition": {"kind": "match", "selection": "sel_paste_raw"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control", "Execution"],
        "risk_scenario": "Raw paste fetches are a common second-stage payload or config download channel",
    },
    {
        "rule_id": "MERAKI-024",
        "title": "Web proxy or anonymizer site visited",
        "logsource": {"category": "web_request"},
        "selections": {"sel_anonymizer": {"action": "http_request", "domain": ["hidemyass.com", "www.hidemyass.com", "proxysite.com", "www.proxysite.com", "croxyproxy.com", "www.croxyproxy.com"]}},
        "condition": {"kind": "match", "selection": "sel_anonymizer"},
        "severity": "low",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "A student or attacker tunnelling around the school content filter through a web proxy",
    },
    {
        "rule_id": "MERAKI-025",
        "title": "Repeated requests to a dynamic-DNS host (beaconing)",
        "logsource": {"category": "web_request"},
        "selections": {"sel_ddns": {"action": "http_request", "domain": {"contains": "duckdns.org"}}},
        "condition": {"kind": "count_threshold", "selection": "sel_ddns", "group_by": "src_ip", "window_minutes": 15, "min_count": 6},
        "severity": "medium",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Regular check-ins to a free dynamic-DNS name, the shape of malware beaconing to its C2",
    },
]

CROSS_SOURCE_RULES: list[dict] = [
    {
        "rule_id": "XSRC-001",
        "title": "Unblocked network security alert from an identity recently hit by a credential-stuffing burst",
        "logsource": {"category": "network_security"},
        "selections": {"sel_unblocked_alert": {"action": "ids_alert", "blocked": False}},
        "condition": {"kind": "sequence", "selection": "sel_unblocked_alert", "after_rule_id": "AUTH-001", "group_by": "identity_id", "window_minutes": 15},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Command and Control"],
        "risk_scenario": "Credential-stuffing login burst against an identity followed by a live, unblocked command-and-control callback from that same identity",
    },
    {
        "rule_id": "XSRC-002",
        "title": "Network C2 alert on a host that just ran encoded PowerShell",
        "logsource": {"category": "network_security"},
        "selections": {"sel_c2_alert": {"action": "ids_alert", "message": {"contains": "MALWARE-CNC"}}},
        "condition": {"kind": "sequence", "selection": "sel_c2_alert", "after_rule_id": "DEFEND-005", "group_by": "hostname", "window_minutes": 30},
        "severity": "high",

        "mitre_tactics": ["Execution", "Command and Control"],
        "risk_scenario": "Defender saw an encoded PowerShell launch and the MX then caught that same host calling out to C2",
    },
    {
        "rule_id": "XSRC-003",
        "title": "Process launched from a Temp folder after a malicious download on the same host",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_temp_process": {"action": "process_created", "FolderPath": {"contains": "\\temp\\"}}},
        "condition": {"kind": "sequence", "selection": "sel_temp_process", "after_rule_id": "MERAKI-009", "group_by": "hostname", "window_minutes": 30},
        "severity": "critical",

        "mitre_tactics": ["Initial Access", "Execution"],
        "risk_scenario": "The MX's AMP flagged a malicious download and Defender then saw a binary run out of a Temp folder on that host",
    },
]

def seed_rules() -> int:
    total = 0
    for rule in AD_IDENTITY_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "ad", "windows_security_log")
        total += 1
    for rule in DEFENDER_PROCESS_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "defender", "microsoft_defender_for_endpoint")
        total += 1
    for rule in MERAKI_NETWORK_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "meraki", "cisco_meraki_mx")
        total += 1
    for rule in MERAKI_SYSLOG_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "meraki", "cisco_meraki_mx")
        total += 1
    for rule in CROSS_SOURCE_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "cross_source", "multi_vendor")
        total += 1
    return total
