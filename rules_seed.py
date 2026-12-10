from database import upsert_rule, get_or_create_rule_deployment, update_rule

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
        "selections": {"sel_group_add": {"category": "privilege_management", "action": "group_membership_change", "EventID": 4728,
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
    {
        "rule_id": "AUTH-017",
        "title": "Burst of account lockouts from one workstation",
        "logsource": {"category": "account_lockout"},
        "selections": {"sel_lockout": {"action": "lockout", "caller_device_type": "workstation"}},
        "condition": {"kind": "count_threshold", "selection": "sel_lockout", "group_by": "hostname", "window_minutes": 15, "min_count": 3},
        "severity": "high",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Password guessing from one machine locking out several accounts, or one account repeatedly",
    },
    {
        "rule_id": "AUTH-018",
        "title": "Successful logon on a computer right after a lockout burst",
        "logsource": {"category": "authentication"},
        "selections": {"sel_success": {"action": "logon", "outcome": "success"}},
        "condition": {"kind": "sequence", "selection": "sel_success", "after_rule_id": "AUTH-017", "group_by": "hostname", "window_minutes": 15},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Initial Access"],
        "risk_scenario": "Password guessing on one machine that ends in a working logon",
    },
    {
        "rule_id": "AUTH-019",
        "title": "RDP logon to a server from the student network",
        "logsource": {"category": "authentication"},
        "selections": {"sel_student_rdp": {"action": "logon", "outcome": "success", "LogonType": 10, "target_device_type": "server", "IpAddress": {"startswith": "10.10.30."}}},
        "condition": {"kind": "match", "selection": "sel_student_rdp"},
        "severity": "high",

        "mitre_tactics": ["Lateral Movement"],
        "risk_scenario": "A student-VLAN machine opening a remote desktop session on a school server",
    },
    {
        "rule_id": "AUTH-020",
        "title": "Interactive or RDP logon to the domain controller from the student network",
        "logsource": {"category": "authentication"},
        "selections": {"sel_student_dc": {"action": "logon", "outcome": "success", "LogonType": [2, 10], "target_device_type": "domain_controller", "IpAddress": {"startswith": "10.10.30."}}},
        "condition": {"kind": "match", "selection": "sel_student_dc"},
        "severity": "medium",

        "mitre_tactics": ["Lateral Movement"],
        "risk_scenario": "A student-VLAN machine authenticating directly to the domain controller",
    },
    {
        "rule_id": "KERB-001",
        "title": "Kerberos TGT requested with RC4 after pre-authentication (overpass-the-hash)",
        "logsource": {"category": "kerberos"},
        "selections": {"sel_rc4_tgt": {"action": "kerberos_tgt", "TicketEncryptionType": "0x17", "PreAuthType": "2"}},
        "condition": {"kind": "match", "selection": "sel_rc4_tgt"},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Lateral Movement"],
        "risk_scenario": "A stolen NT hash turned into a Kerberos ticket on a domain where every client uses AES",
    },
    {
        "rule_id": "KERB-002",
        "title": "Burst of RC4 service tickets for one account (Kerberoasting)",
        "logsource": {"category": "kerberos"},
        "selections": {"sel_rc4_tgs": {"action": "kerberos_service_ticket", "TicketEncryptionType": "0x17"}},
        "condition": {"kind": "count_threshold", "selection": "sel_rc4_tgs", "group_by": "identity_id", "window_minutes": 10, "min_count": 5},
        "severity": "high",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "One account harvesting crackable service tickets for many services",
    },
    {
        "rule_id": "KERB-003",
        "title": "Kerberos TGT requested without pre-authentication (AS-REP roasting)",
        "logsource": {"category": "kerberos"},
        "selections": {"sel_no_preauth": {"action": "kerberos_tgt", "PreAuthType": "0"}},
        "condition": {"kind": "match", "selection": "sel_no_preauth"},
        "severity": "high",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Account with pre-authentication disabled leaking a crackable TGT",
    },
    {
        "rule_id": "AUDIT-001",
        "title": "Security audit log cleared",
        "logsource": {"category": "audit"},
        "selections": {"sel_cleared": {"action": "log_cleared"}},
        "condition": {"kind": "match", "selection": "sel_cleared"},
        "severity": "critical",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "Someone wiping the Security log to hide activity",
    },
    {
        "rule_id": "PRIV-002",
        "title": "Member added to Administrators or a builtin operator group",
        "logsource": {"category": "privilege_management"},
        "selections": {"sel_local_admin": {"EventID": 4732, "group_name": ["Administrators", "Account Operators", "Backup Operators", "Server Operators"]}},
        "condition": {"kind": "match", "selection": "sel_local_admin"},
        "severity": "high",

        "mitre_tactics": ["Privilege Escalation", "Persistence"],
        "risk_scenario": "Account granted local administrator rights",
    },
    {
        "rule_id": "PRIV-003",
        "title": "Member added to Enterprise Admins or Schema Admins",
        "logsource": {"category": "privilege_management"},
        "selections": {"sel_forest_admin": {"EventID": 4756, "group_name": ["Enterprise Admins", "Schema Admins"]}},
        "condition": {"kind": "match", "selection": "sel_forest_admin"},
        "severity": "critical",

        "mitre_tactics": ["Privilege Escalation", "Persistence"],
        "risk_scenario": "Account granted forest-wide administrator rights",
    },
    {
        "rule_id": "ACCT-001",
        "title": "Burst of account creations by one account",
        "logsource": {"category": "account_management"},
        "selections": {"sel_created": {"action": "account_created"}},
        "condition": {"kind": "count_threshold", "selection": "sel_created", "group_by": "identity_id", "window_minutes": 10, "min_count": 5},
        "severity": "medium",

        "mitre_tactics": ["Persistence"],
        "risk_scenario": "One account creating many accounts in minutes, outside normal IT provisioning pace",
    },
    {
        "rule_id": "ACCT-002",
        "title": "Account created by an identity that just logged in after a brute-force burst",
        "logsource": {"category": "account_management"},
        "selections": {"sel_created": {"action": "account_created"}},
        "condition": {"kind": "sequence", "selection": "sel_created", "after_rule_id": "AUTH-002", "group_by": "identity_id", "window_minutes": 15},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Persistence"],
        "risk_scenario": "A brute-forced account immediately creating a backdoor account",
    },
    {
        "rule_id": "AUDIT-002",
        "title": "Security log cleared on a machine right after an Administrators group add",
        "logsource": {"category": "audit"},
        "selections": {"sel_cleared": {"action": "log_cleared"}},
        "condition": {"kind": "sequence", "selection": "sel_cleared", "after_rule_id": "PRIV-002", "group_by": "hostname", "window_minutes": 15},
        "severity": "critical",

        "mitre_tactics": ["Privilege Escalation", "Defense Evasion"],
        "risk_scenario": "An account grants itself admin rights and then wipes the Security log",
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
    {
        "rule_id": "DEFEND-016",
        "title": "Registry Run-key persistence",
        "logsource": {"category": "registry"},
        "selections": {"sel_run_key": {"RegistryKey": {"contains": "\\CurrentVersion\\Run"}, "InitiatingProcessFileName": ["reg.exe", "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"]}},
        "condition": {"kind": "match", "selection": "sel_run_key"},
        "severity": "high",

        "mitre_tactics": ["Persistence"],
        "risk_scenario": "Program set to start at every logon via a Run or RunOnce key",
    },
    {
        "rule_id": "DEFEND-017",
        "title": "Defender real-time protection disabled via registry",
        "logsource": {"category": "registry"},
        "selections": {"sel_av_off": {"RegistryValueName": ["DisableAntiSpyware", "DisableRealtimeMonitoring"], "RegistryValueData": "1"}},
        "condition": {"kind": "match", "selection": "sel_av_off"},
        "severity": "critical",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "Antivirus switched off through policy registry values",
    },
    {
        "rule_id": "DEFEND-018",
        "title": "File dropped in a Startup folder",
        "logsource": {"category": "file_activity"},
        "selections": {"sel_startup": {"action": "file_created", "FolderPath": {"contains": "\\Start Menu\\Programs\\Startup\\"}}},
        "condition": {"kind": "match", "selection": "sel_startup"},
        "severity": "high",

        "mitre_tactics": ["Persistence"],
        "risk_scenario": "File placed where Windows runs it at logon",
    },
    {
        "rule_id": "DEFEND-019",
        "title": "Mass file renames on one host",
        "logsource": {"category": "file_activity"},
        "selections": {"sel_rename": {"action": "file_renamed"}},
        "condition": {"kind": "count_threshold", "selection": "sel_rename", "group_by": "hostname", "window_minutes": 5, "min_count": 20},
        "severity": "critical",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "Ransomware encrypting and renaming many files",
    },
    {
        "rule_id": "DEFEND-020",
        "title": "Ransom-note file created",
        "logsource": {"category": "file_activity"},
        "selections": {"sel_note": {"action": "file_created", "FileName": {"contains": "DECRYPT"}}},
        "condition": {"kind": "match", "selection": "sel_note"},
        "severity": "critical",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "Ransomware leaving decryption instructions",
    },
    {
        "rule_id": "DEFEND-021",
        "title": "LSASS memory dump via comsvcs.dll MiniDump",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_comsvcs": {"FileName": "rundll32.exe", "ProcessCommandLine": {"contains_all": ["comsvcs"], "contains_any": ["minidump", "#24"]}}},
        "condition": {"kind": "match", "selection": "sel_comsvcs"},
        "severity": "critical",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Credential theft by dumping LSASS with a built-in DLL",
    },
    {
        "rule_id": "DEFEND-022",
        "title": "procdump targeting LSASS",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_procdump": {"FileName": ["procdump.exe", "procdump64.exe"], "ProcessCommandLine": {"contains": "lsass"}}},
        "condition": {"kind": "match", "selection": "sel_procdump"},
        "severity": "critical",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Credential theft by dumping LSASS with Sysinternals procdump",
    },
    {
        "rule_id": "DEFEND-023",
        "title": "wevtutil clearing an event log",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_wevtutil": {"FileName": "wevtutil.exe", "ProcessCommandLine": {"contains_any": [" cl ", " clear-log "]}}},
        "condition": {"kind": "match", "selection": "sel_wevtutil"},
        "severity": "high",

        "mitre_tactics": ["Defense Evasion"],
        "risk_scenario": "Event logs wiped from the command line",
    },
    {
        "rule_id": "DEFEND-024",
        "title": "bcdedit disabling Windows recovery",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_bcdedit": {"FileName": "bcdedit.exe", "ProcessCommandLine": {"contains": "recoveryenabled no"}}},
        "condition": {"kind": "match", "selection": "sel_bcdedit"},
        "severity": "high",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "Recovery turned off ahead of ransomware encryption",
    },
    {
        "rule_id": "DEFEND-025",
        "title": "PowerShell connecting to a public IP",
        "logsource": {"category": "endpoint_network"},
        "selections": {"sel_ps_public": {"InitiatingProcessFileName": "powershell.exe", "RemoteIPType": "Public"}},
        "condition": {"kind": "match", "selection": "sel_ps_public"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control", "Execution"],
        "risk_scenario": "PowerShell reaching the internet, typical of download cradles",
    },
    {
        "rule_id": "DEFEND-026",
        "title": "Process connecting on a known-bad port",
        "logsource": {"category": "endpoint_network"},
        "selections": {"sel_bad_port": {"RemotePort": [4444, 6667, 1337]}},
        "condition": {"kind": "match", "selection": "sel_bad_port"},
        "severity": "high",

        "mitre_tactics": ["Command and Control"],
        "risk_scenario": "Endpoint connecting on Metasploit, IRC or leet ports",
    },
    {
        "rule_id": "DEFEND-027",
        "title": "Run-key persistence after encoded PowerShell",
        "logsource": {"category": "registry"},
        "selections": {"sel_run_key": {"RegistryKey": {"contains": "\\CurrentVersion\\Run"}, "InitiatingProcessFileName": ["reg.exe", "powershell.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"]}},
        "condition": {"kind": "sequence", "selection": "sel_run_key", "after_rule_id": "DEFEND-005", "group_by": "hostname", "window_minutes": 10},
        "severity": "high",

        "mitre_tactics": ["Execution", "Persistence"],
        "risk_scenario": "Obfuscated PowerShell followed by logon persistence on the same host",
    },
    {
        "rule_id": "DEFEND-028",
        "title": "Ransom note after a mass-rename burst",
        "logsource": {"category": "file_activity"},
        "selections": {"sel_note": {"action": "file_created", "FileName": {"contains": "DECRYPT"}}},
        "condition": {"kind": "sequence", "selection": "sel_note", "after_rule_id": "DEFEND-019", "group_by": "hostname", "window_minutes": 15},
        "severity": "critical",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "Mass file renames followed by a ransom note on the same host",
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
    {
        "rule_id": "MERAKI-026",
        "title": "IDS alert matched a cryptocurrency-mining signature",
        "logsource": {"category": "network_security"},
        "selections": {"sel_miner": {"action": "ids_alert", "message": {"contains": "cryptocurrency"}}},
        "condition": {"kind": "match", "selection": "sel_miner"},
        "severity": "medium",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "A school machine mining cryptocurrency",
    },
    {
        "rule_id": "MERAKI-031",
        "title": "Shortcut (.lnk) file downloaded",
        "logsource": {"category": "network_security"},
        "selections": {"sel_lnk": {"action": "file_scanned", "uri": {"contains": ".lnk"}}},
        "condition": {"kind": "match", "selection": "sel_lnk"},
        "severity": "medium",

        "mitre_tactics": ["Initial Access", "Execution"],
        "risk_scenario": "LNK files disguised as documents, a common phishing payload",
    },
    {
        "rule_id": "MERAKI-032",
        "title": "Tor site visited after a malicious download on the same host",
        "logsource": {"category": "web_request"},
        "selections": {"sel_tor": {"action": "http_request", "domain": ["www.torproject.org", "torproject.org", "dist.torproject.org", "onion.ws", "onion.ly", "onion.pet"]}},
        "condition": {"kind": "sequence", "selection": "sel_tor", "after_rule_id": "MERAKI-009", "group_by": "hostname", "window_minutes": 30},
        "severity": "high",

        "mitre_tactics": ["Initial Access", "Command and Control"],
        "risk_scenario": "AMP flagged a malicious file and the host then reached for Tor",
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
    {
        "rule_id": "MERAKI-027",
        "title": "Tor Browser download or Tor2web gateway visited",
        "logsource": {"category": "web_request"},
        "selections": {"sel_tor": {"action": "http_request", "domain": ["www.torproject.org", "torproject.org", "dist.torproject.org", "onion.ws", "onion.ly", "onion.pet"]}},
        "condition": {"kind": "match", "selection": "sel_tor"},
        "severity": "high",

        "mitre_tactics": ["Command and Control", "Defense Evasion"],
        "risk_scenario": "A student or staff machine getting onto Tor, around the content filter",
    },
    {
        "rule_id": "MERAKI-028",
        "title": "Outbound connection to a cryptocurrency mining-pool port",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_pool": {"action": "connection", "dst_internal": False, "dport": [3333, 5555, 14444]}},
        "condition": {"kind": "match", "selection": "sel_pool"},
        "severity": "medium",

        "mitre_tactics": ["Impact"],
        "risk_scenario": "A school machine talking to a mining pool",
    },
    {
        "rule_id": "MERAKI-029",
        "title": "Outbound SSH to the internet",
        "logsource": {"category": "network_connection"},
        "selections": {"sel_ssh_out": {"action": "connection", "dst_internal": False, "dport": 22}},
        "condition": {"kind": "match", "selection": "sel_ssh_out"},
        "severity": "medium",

        "mitre_tactics": ["Command and Control", "Exfiltration"],
        "risk_scenario": "Interactive tunnels out of the school network",
    },
    {
        "rule_id": "MERAKI-030",
        "title": "File-sharing site used for uploads",
        "logsource": {"category": "web_request"},
        "selections": {"sel_sharing": {"action": "http_request", "domain": ["mega.nz", "transfer.sh", "anonfiles.com"]}},
        "condition": {"kind": "match", "selection": "sel_sharing"},
        "severity": "medium",

        "mitre_tactics": ["Exfiltration"],
        "risk_scenario": "Data leaving through anonymous file-sharing sites",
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
    {
        "rule_id": "XSRC-004",
        "title": "Encoded PowerShell from an identity that just logged in after a brute-force burst",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_enc_powershell": {"FileName": "powershell.exe", "ProcessCommandLine": {"contains": "-enc"}}},
        "condition": {"kind": "sequence", "selection": "sel_enc_powershell", "after_rule_id": "AUTH-002", "group_by": "identity_id", "window_minutes": 30},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Execution"],
        "risk_scenario": "A brute-forced account logs in and that same identity immediately runs obfuscated PowerShell",
    },
    {
        "rule_id": "XSRC-005",
        "title": "Dynamic-DNS callback from an identity whose brute-forced session ran encoded PowerShell",
        "logsource": {"category": "network_security"},
        "selections": {"sel_ddns_tls": {"action": "tls_decrypt_alert", "serverName": {"contains": "duckdns.org"}}},
        "condition": {"kind": "sequence", "selection": "sel_ddns_tls", "after_rule_id": "XSRC-004", "group_by": "identity_id", "window_minutes": 30},
        "severity": "critical",

        "mitre_tactics": ["Credential Access", "Execution", "Command and Control"],
        "risk_scenario": "Brute-force login, encoded PowerShell and a dynamic-DNS callback, all from one identity across AD, Defender and the MX",
    },
    {
        "rule_id": "XSRC-006",
        "title": "LSASS dump by an account that just Kerberoasted",
        "logsource": {"category": "process_execution"},
        "selections": {"sel_comsvcs": {"FileName": "rundll32.exe", "ProcessCommandLine": {"contains_all": ["comsvcs"], "contains_any": ["minidump", "#24"]}}},
        "condition": {"kind": "sequence", "selection": "sel_comsvcs", "after_rule_id": "KERB-002", "group_by": "identity_id", "window_minutes": 30},
        "severity": "critical",

        "mitre_tactics": ["Credential Access"],
        "risk_scenario": "Service-ticket harvesting in AD followed by an LSASS dump under the same account",
    },
    {
        "rule_id": "XSRC-008",
        "title": "Dynamic-DNS request from a host with new Run-key persistence",
        "logsource": {"category": "web_request"},
        "selections": {"sel_ddns": {"action": "http_request", "domain": {"contains": "duckdns.org"}}},
        "condition": {"kind": "sequence", "selection": "sel_ddns", "after_rule_id": "DEFEND-016", "group_by": "hostname", "window_minutes": 60},
        "severity": "high",

        "mitre_tactics": ["Persistence", "Command and Control"],
        "risk_scenario": "Persistence planted on a host that then reaches a dynamic-DNS name",
    },
    {
        "rule_id": "XSRC-009",
        "title": "File-sharing upload from a host that just dumped LSASS",
        "logsource": {"category": "web_request"},
        "selections": {"sel_sharing": {"action": "http_request", "domain": ["mega.nz", "transfer.sh", "anonfiles.com"]}},
        "condition": {"kind": "sequence", "selection": "sel_sharing", "after_rule_id": "DEFEND-021", "group_by": "hostname", "window_minutes": 60},
        "severity": "high",

        "mitre_tactics": ["Credential Access", "Exfiltration"],
        "risk_scenario": "Credential dump followed by a file-sharing site visit from the same host",
    },
]

# ids renamed or removed; an already-seeded db keeps the old row, so switch it off
RETIRED_RULE_IDS = ["XSRC-007"]

def seed_rules() -> int:
    total = 0
    for rule_id in RETIRED_RULE_IDS:
        try:
            update_rule(rule_id, {"enabled": False})
        except ValueError:
            pass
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
