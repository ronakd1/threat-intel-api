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

def seed_rules() -> int:
    for rule in AD_IDENTITY_RULES:
        upsert_rule(rule)
        get_or_create_rule_deployment(rule["rule_id"], "ad", "windows_security_log")
    return len(AD_IDENTITY_RULES)
