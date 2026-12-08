from datetime import timedelta
from database import list_enabled_rules, get_normalized_events_matching, get_correlated_event, get_recent_finding, insert_finding, create_or_update_incident
from models import NormalizedEvent

SCOPE_FIELDS = ("identity_id", "device_id", "src_ip", "hostname")

def _scope_kwargs(group_by: str, group_value) -> dict:
    return {field: (group_value if field == group_by else None) for field in SCOPE_FIELDS}

def _matches_selection(event: NormalizedEvent, selection: dict) -> bool:
    for field, expected in selection.items():
        value = getattr(event, field) if hasattr(event, field) else event.attributes.get(field)
        if isinstance(expected, dict) and "contains" in expected:
            if not isinstance(value, str) or expected["contains"].lower() not in value.lower():
                return False
        elif isinstance(expected, list):
            if value not in expected:
                return False
        elif value != expected:
            return False
    return True

def _evaluate_rule(rule, event: NormalizedEvent):
    condition = rule.condition
    kind = condition["kind"]

    if kind == "duration":
        end_selection = rule.selections[condition["end_selection"]]
        if not _matches_selection(event, end_selection):
            return None

        group_by = condition["group_by"]
        group_value = getattr(event, group_by)
        if group_by not in SCOPE_FIELDS or group_value is None:
            return None

        correlation_value = event.attributes.get(condition["correlation_field"])
        if correlation_value is None:
            return None

        start_selection = rule.selections[condition["start_selection"]]
        start_event = get_correlated_event(start_selection, condition["correlation_field"], correlation_value, event.event_time)
        if not start_event:
            return None

        duration_minutes = (event.event_time - start_event.event_time).total_seconds() / 60
        if duration_minutes <= condition["max_duration_minutes"]:
            return None

        return insert_finding(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            severity=rule.severity,
            evidence_event_ids=[start_event.id, event.id],
            explanation=rule.title,
            occurred_at=event.event_time,
            **_scope_kwargs(group_by, group_value),
        )

    selection = rule.selections[condition["selection"]]
    if not _matches_selection(event, selection):
        return None

    if kind == "match":
        return insert_finding(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            severity=rule.severity,
            identity_id=event.identity_id,
            device_id=event.device_id,
            hostname=event.hostname,
            src_ip=event.src_ip,
            evidence_event_ids=[event.id],
            explanation=rule.title,
            occurred_at=event.event_time,
        )

    group_by = condition["group_by"]
    group_value = getattr(event, group_by)
    if group_by not in SCOPE_FIELDS or group_value is None:
        return None

    window_start = event.event_time - timedelta(minutes=condition["window_minutes"])
    window_end = event.event_time
    scope_kwargs = _scope_kwargs(group_by, group_value)

    if kind == "count_threshold":
        matching_events = get_normalized_events_matching(selection, group_by, group_value, window_start, window_end, category=event.category)
        if len(matching_events) < condition["min_count"]:
            return None

        already_fired = get_recent_finding(rule.rule_id, group_by, group_value, window_start, window_end)
        if already_fired:
            return None

        # name the host when the whole window is one machine; a DHCP-reused ip spanning two stays unnamed
        hostnames = {e.hostname for e in matching_events if e.hostname}
        if group_by != "hostname" and len(hostnames) == 1:
            scope_kwargs["hostname"] = hostnames.pop()

        return insert_finding(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            severity=rule.severity,
            evidence_event_ids=[e.id for e in matching_events],
            explanation=rule.title,
            occurred_at=event.event_time,
            **scope_kwargs,
        )

    if kind == "sequence":
        after_rule_id = condition["after_rule_id"]
        prior_finding = get_recent_finding(after_rule_id, group_by, group_value, window_start, window_end)
        if not prior_finding:
            return None

        finding = insert_finding(
            rule_id=rule.rule_id,
            rule_version=rule.version,
            severity=rule.severity,
            evidence_event_ids=[*prior_finding.evidence_event_ids, event.id],
            explanation=rule.title,
            occurred_at=event.event_time,
            **scope_kwargs,
        )
        create_or_update_incident(prior_finding.id, finding.id, rule.title, event.event_time)
        return finding

    return None

def evaluate_rules_for_event(event: NormalizedEvent) -> list:
    findings = []

    for rule in list_enabled_rules():
        if rule.logsource.get("category") != event.category:
            continue

        try:
            finding = _evaluate_rule(rule, event)
        except (KeyError, AttributeError, TypeError):
            continue

        if finding:
            findings.append(finding)

    return findings
