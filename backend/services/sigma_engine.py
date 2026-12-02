"""
Lightweight Sigma-inspired rule engine.

Rules live as YAML files in app/rules/*.yml, using a simplified subset of
Sigma's structure: a `detection.selection` block of field matchers, an
optional `threshold` block for count-based correlation rules, and metadata
(severity, attack_type, MITRE technique IDs, suggested mitigation).

This isn't a full implementation of the Sigma specification (no full
condition-expression parser, no aggregation functions beyond `count`), but
it captures the core Sigma workflow of "declarative field-matching rules
mapped to ATT&CK techniques" that the platform needs.
"""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


@dataclass
class Rule:
    id: str
    title: str
    description: str
    attack_type: str
    severity: str
    mitre: List[str]
    logsource_types: List[str]
    selection: Dict[str, Any]
    threshold: Optional[Dict[str, Any]]
    suggested_mitigation: str
    status: str = "stable"


def load_rules() -> List[Rule]:
    rules: List[Rule] = []
    if not RULES_DIR.exists():
        return rules

    for path in sorted(RULES_DIR.glob("*.yml")):
        try:
            data = yaml.safe_load(path.read_text())
        except yaml.YAMLError:
            continue
        if not data:
            continue

        logsource = data.get("logsource", {})
        source_type = logsource.get("source_type", [])
        if isinstance(source_type, str):
            source_type = [source_type]

        rules.append(
            Rule(
                id=data.get("id", path.stem),
                title=data.get("title", path.stem),
                description=data.get("description", ""),
                attack_type=data.get("attack_type", data.get("title", "Unknown")),
                severity=data.get("severity", "medium"),
                mitre=data.get("mitre", []),
                logsource_types=source_type,
                selection=data.get("detection", {}).get("selection", {}),
                threshold=data.get("detection", {}).get("threshold"),
                suggested_mitigation=data.get("suggested_mitigation", "").strip(),
                status=data.get("status", "stable"),
            )
        )
    return rules


def _get_nested(obj: Dict[str, Any], dotted_key: str) -> Any:
    parts = dotted_key.split(".")
    current: Any = obj
    for part in parts:
        if isinstance(current, dict):
            current = current.get(part)
        else:
            return None
    return current


def log_matches_selection(log_dict: Dict[str, Any], selection: Dict[str, Any]) -> bool:
    """Evaluate a rule's `selection` block against a normalized log dict.
    All keys in the selection must match (implicit AND), mirroring Sigma's
    default `condition: selection` behavior."""
    for key, expected in selection.items():
        if key == "raw_message_contains":
            raw = (log_dict.get("raw_message") or "").lower()
            needles = expected if isinstance(expected, list) else [expected]
            if not any(str(n).lower() in raw for n in needles):
                return False
        elif key == "event_type_prefix":
            event_type = log_dict.get("event_type") or ""
            if not event_type.startswith(str(expected)):
                return False
        elif key.startswith("parsed_fields."):
            field_path = key.split(".", 1)[1]
            value = _get_nested(log_dict.get("parsed_fields") or {}, field_path)
            if value is None:
                return False
        else:
            actual = log_dict.get(key)
            if isinstance(expected, list):
                if actual not in expected:
                    return False
            else:
                if actual != expected:
                    return False
    return True


def rule_applies_to_source(rule: Rule, source_type: Optional[str]) -> bool:
    if not rule.logsource_types:
        return True
    return source_type in rule.logsource_types


@dataclass
class RuleMatch:
    rule: Rule
    log_ids: List[str]
    group_key: Optional[str] = None
    triggering_log_id: Optional[str] = None


def evaluate_simple_rules(rule: Rule, logs: List[Dict[str, Any]]) -> List[RuleMatch]:
    """Non-threshold rules: every matching log line is its own alert."""
    matches = []
    for log in logs:
        if not rule_applies_to_source(rule, log.get("source_type")):
            continue
        if log_matches_selection(log, rule.selection):
            matches.append(RuleMatch(rule=rule, log_ids=[log["id"]], triggering_log_id=log["id"]))
    return matches


def evaluate_threshold_rule(rule: Rule, logs: List[Dict[str, Any]]) -> List[RuleMatch]:
    """Threshold rules: group matching logs by `group_by` field, and fire
    one alert per group once the count within `window_minutes` exceeds the
    configured threshold. If `distinct_field` is set, count distinct values
    of that field within the group instead of raw log count (used for
    per-destination-port port-scan detection)."""
    threshold = rule.threshold or {}
    count_needed = threshold.get("count", 5)
    window = timedelta(minutes=threshold.get("window_minutes", 10))
    group_by = threshold.get("group_by", "source_ip")
    distinct_field = threshold.get("distinct_field")

    candidates = [
        log
        for log in logs
        if rule_applies_to_source(rule, log.get("source_type"))
        and log_matches_selection(log, rule.selection)
    ]
    candidates.sort(key=lambda l: l["timestamp"])

    groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for log in candidates:
        key = log.get(group_by)
        if key:
            groups[key].append(log)

    matches: List[RuleMatch] = []
    for key, group_logs in groups.items():
        # Sliding window: walk through logs, and whenever the count (or
        # distinct-value count) within `window` of the current log reaches
        # the threshold, fire once and move past that window.
        i = 0
        while i < len(group_logs):
            window_end = group_logs[i]["timestamp"] + window
            window_logs = [g for g in group_logs[i:] if g["timestamp"] <= window_end]

            if distinct_field:
                values = {
                    str(_get_nested(g.get("parsed_fields") or {}, distinct_field.split(".", 1)[-1]))
                    for g in window_logs
                }
                values.discard("None")
                hit = len(values) >= count_needed
            else:
                hit = len(window_logs) >= count_needed

            if hit:
                matches.append(
                    RuleMatch(
                        rule=rule,
                        log_ids=[g["id"] for g in window_logs],
                        group_key=str(key),
                        triggering_log_id=window_logs[-1]["id"],
                    )
                )
                i += len(window_logs)
            else:
                i += 1

    return matches


def evaluate_rules(rules: List[Rule], logs: List[Dict[str, Any]]) -> List[RuleMatch]:
    all_matches: List[RuleMatch] = []
    for rule in rules:
        if rule.threshold:
            all_matches.extend(evaluate_threshold_rule(rule, logs))
        else:
            all_matches.extend(evaluate_simple_rules(rule, logs))
    return all_matches
