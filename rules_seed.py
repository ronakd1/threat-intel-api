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
        "selections": {"sel_success": {"outcome": "success"}},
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
        "selections": {"sel_group_add": {"category": "privilege_management", "action": "group_membership_change"}},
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
    return total
