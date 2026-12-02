"""
Log parsing and normalization.

Every parser below takes a raw log line (or record) from a specific source
and returns a dict with the *normalized* LogSHIELD fields:

    timestamp, hostname, source_ip, destination_ip, username, action,
    protocol, status, severity, event_type, raw_message, parsed_fields

Callers (the ingestion API) are responsible for turning these dicts into
LogEntry rows. Parsers are intentionally forgiving: if a field can't be
extracted, it's left as None rather than raising, so a batch ingest of
mixed-quality logs doesn't fail outright on one bad line.
"""
import csv
import io
import json
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from dateutil import parser as dateutil_parser

from app.db.models import Severity

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_IP_RE = r"(?:\d{1,3}\.){3}\d{1,3}"

# Keywords that bump inferred severity when no explicit severity is given.
_CRITICAL_KEYWORDS = ("root access", "data exfiltration", "ransomware", "breach")
_HIGH_KEYWORDS = ("failed password", "authentication failure", "denied", "blocked",
                   "drop", "attack", "exploit", "injection", "unauthorized", "invalid user")
_MEDIUM_KEYWORDS = ("warning", "timeout", "retry", "suspicious")


def safe_parse_time(value: Optional[str]) -> datetime:
    """Best-effort timestamp parsing; falls back to now() on failure."""
    if not value:
        return datetime.utcnow()
    try:
        return dateutil_parser.parse(value, fuzzy=True)
    except (ValueError, OverflowError):
        return datetime.utcnow()


def infer_severity(text: str, explicit: Optional[str] = None) -> Severity:
    if explicit:
        try:
            return Severity(explicit.lower())
        except ValueError:
            pass
    lowered = (text or "").lower()
    if any(k in lowered for k in _CRITICAL_KEYWORDS):
        return Severity.CRITICAL
    if any(k in lowered for k in _HIGH_KEYWORDS):
        return Severity.HIGH
    if any(k in lowered for k in _MEDIUM_KEYWORDS):
        return Severity.MEDIUM
    return Severity.INFO


def _base_record(raw_message: str, source_type: str) -> Dict[str, Any]:
    return {
        "timestamp": datetime.utcnow(),
        "hostname": None,
        "source_ip": None,
        "destination_ip": None,
        "username": None,
        "action": None,
        "protocol": None,
        "status": None,
        "severity": Severity.INFO,
        "event_type": None,
        "source_type": source_type,
        "raw_message": raw_message,
        "parsed_fields": {},
    }


# ---------------------------------------------------------------------------
# Linux syslog (RFC3164-ish): "<Mon DD HH:MM:SS> <host> <process>[pid]: <msg>"
# ---------------------------------------------------------------------------

_SYSLOG_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)


def parse_syslog(line: str) -> Dict[str, Any]:
    rec = _base_record(line, "syslog")
    m = _SYSLOG_RE.match(line.strip())
    if not m:
        rec["severity"] = infer_severity(line)
        return rec

    rec["timestamp"] = safe_parse_time(m.group("ts"))
    rec["hostname"] = m.group("host")
    rec["event_type"] = m.group("process")
    rec["action"] = m.group("msg")
    rec["parsed_fields"] = {"process": m.group("process"), "pid": m.group("pid")}
    rec["severity"] = infer_severity(m.group("msg"))
    return rec


# ---------------------------------------------------------------------------
# SSH auth log lines (a syslog subtype, split out for clearer attack signal)
# ---------------------------------------------------------------------------

_SSH_FAILED_RE = re.compile(
    r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>" + _IP_RE + r")(?: port (?P<port>\d+))?"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted password for (?P<user>\S+) from (?P<ip>" + _IP_RE + r")(?: port (?P<port>\d+))?"
)
_SSH_INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>" + _IP_RE + r")")


def parse_ssh(line: str) -> Dict[str, Any]:
    rec = parse_syslog(line)
    rec["source_type"] = "ssh"
    text = rec["action"] or line

    m = _SSH_FAILED_RE.search(text)
    if m:
        rec.update(
            username=m.group("user"),
            source_ip=m.group("ip"),
            protocol="ssh",
            status="failure",
            event_type="ssh_login_failed",
            severity=Severity.HIGH,
        )
        return rec

    m = _SSH_ACCEPTED_RE.search(text)
    if m:
        rec.update(
            username=m.group("user"),
            source_ip=m.group("ip"),
            protocol="ssh",
            status="success",
            event_type="ssh_login_success",
            severity=Severity.INFO,
        )
        return rec

    m = _SSH_INVALID_USER_RE.search(text)
    if m:
        rec.update(
            username=m.group("user"),
            source_ip=m.group("ip"),
            protocol="ssh",
            status="failure",
            event_type="ssh_invalid_user",
            severity=Severity.HIGH,
        )
        return rec

    rec["severity"] = infer_severity(text)
    return rec


# ---------------------------------------------------------------------------
# Apache / Nginx combined log format:
# 127.0.0.1 - frank [10/Oct/2023:13:55:36 -0700] "GET /x HTTP/1.1" 200 2326 "-" "curl/7.1"
# ---------------------------------------------------------------------------

_WEB_LOG_RE = re.compile(
    r'^(?P<ip>' + _IP_RE + r')\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
)


def _parse_web_log(line: str, source_type: str) -> Dict[str, Any]:
    rec = _base_record(line, source_type)
    m = _WEB_LOG_RE.match(line.strip())
    if not m:
        rec["severity"] = infer_severity(line)
        return rec

    status_code = m.group("status")
    path = m.group("path")
    user = m.group("user")

    rec.update(
        timestamp=safe_parse_time(m.group("ts").replace(":", " ", 1)),
        source_ip=m.group("ip"),
        username=None if user == "-" else user,
        action=f'{m.group("method")} {path}',
        protocol="http",
        status=status_code,
        event_type="web_request",
        parsed_fields={"method": m.group("method"), "path": path, "size": m.group("size")},
    )

    # Basic web-attack signature detection on the request path.
    lowered_path = path.lower()
    if any(sig in lowered_path for sig in ("union select", "' or 1=1", "--", "drop table")):
        rec["event_type"] = "sql_injection_attempt"
        rec["severity"] = Severity.HIGH
    elif any(sig in lowered_path for sig in ("<script", "onerror=", "javascript:")):
        rec["event_type"] = "xss_attempt"
        rec["severity"] = Severity.HIGH
    elif "../" in path or "..%2f" in lowered_path:
        rec["event_type"] = "path_traversal_attempt"
        rec["severity"] = Severity.HIGH
    elif status_code.startswith("4") or status_code.startswith("5"):
        rec["severity"] = Severity.MEDIUM
    else:
        rec["severity"] = Severity.INFO

    return rec


def parse_apache(line: str) -> Dict[str, Any]:
    return _parse_web_log(line, "apache")


def parse_nginx(line: str) -> Dict[str, Any]:
    return _parse_web_log(line, "nginx")


# ---------------------------------------------------------------------------
# Firewall logs: generic key=value format, e.g.
# "SRC=1.2.3.4 DST=10.0.0.5 PROTO=TCP SPT=51422 DPT=22 ACTION=DROP"
# ---------------------------------------------------------------------------

_KV_RE = re.compile(r"(\w+)=(\S+)")


def parse_firewall(line: str) -> Dict[str, Any]:
    rec = _base_record(line, "firewall")
    fields = {k.upper(): v for k, v in _KV_RE.findall(line)}

    action = fields.get("ACTION") or fields.get("VERDICT")
    rec.update(
        source_ip=fields.get("SRC") or fields.get("SOURCE"),
        destination_ip=fields.get("DST") or fields.get("DESTINATION"),
        protocol=fields.get("PROTO"),
        action=action,
        event_type="firewall_" + (action.lower() if action else "event"),
        parsed_fields={
            "src_port": fields.get("SPT"),
            "dst_port": fields.get("DPT"),
            **fields,
        },
    )
    if action and action.upper() in ("DROP", "DENY", "BLOCK", "REJECT"):
        rec["status"] = "blocked"
        rec["severity"] = Severity.MEDIUM
    else:
        rec["status"] = "allowed"
        rec["severity"] = Severity.INFO
    return rec


# ---------------------------------------------------------------------------
# Generic application logs: no fixed grammar, just severity inference.
# ---------------------------------------------------------------------------

def parse_application(line: str) -> Dict[str, Any]:
    rec = _base_record(line, "application")
    rec["action"] = line.strip()
    rec["event_type"] = "application_event"
    rec["severity"] = infer_severity(line)
    return rec


# ---------------------------------------------------------------------------
# Dispatcher for line-oriented text ingestion
# ---------------------------------------------------------------------------

_LINE_PARSERS = {
    "syslog": parse_syslog,
    "ssh": parse_ssh,
    "apache": parse_apache,
    "nginx": parse_nginx,
    "firewall": parse_firewall,
    "application": parse_application,
}


def parse_line(source_type: str, line: str) -> Dict[str, Any]:
    parser = _LINE_PARSERS.get(source_type, parse_application)
    return parser(line)


def parse_text_block(source_type: str, text: str) -> List[Dict[str, Any]]:
    """Parse a multi-line raw paste into a list of normalized records,
    skipping blank lines."""
    records = []
    for line in text.splitlines():
        if line.strip():
            records.append(parse_line(source_type, line))
    return records


# ---------------------------------------------------------------------------
# Generic signature classification, shared by every ingestion path.
#
# The line parsers above (parse_apache, parse_ssh, etc.) classify event_type
# as they parse a specific log grammar. CSV/JSON/manual entries have no fixed
# grammar, so this function re-applies the same attack signatures directly
# against the raw message text, letting uploaded/manual logs trigger the same
# Sigma rules as natively-parsed ones.
# ---------------------------------------------------------------------------

_GENERIC_SQLI_SIGNATURES = ("union select", "' or 1=1", "--", "drop table", "sql injection")
_GENERIC_XSS_SIGNATURES = ("<script", "onerror=", "javascript:", "xss")
_GENERIC_TRAVERSAL_SIGNATURES = ("../", "..%2f", "path traversal")
_GENERIC_FAILED_LOGIN_SIGNATURES = ("failed password", "authentication failure", "login failed", "invalid user")


def classify_generic_event(raw_message: str) -> Optional[str]:
    lowered = (raw_message or "").lower()
    if any(sig in lowered for sig in _GENERIC_SQLI_SIGNATURES):
        return "sql_injection_attempt"
    if any(sig in lowered for sig in _GENERIC_XSS_SIGNATURES):
        return "xss_attempt"
    if any(sig in lowered for sig in _GENERIC_TRAVERSAL_SIGNATURES):
        return "path_traversal_attempt"
    if any(sig in lowered for sig in _GENERIC_FAILED_LOGIN_SIGNATURES):
        return "ssh_login_failed"
    return None


# ---------------------------------------------------------------------------
# CSV / JSON upload: map arbitrary column/key names onto our schema
# ---------------------------------------------------------------------------

_FIELD_ALIASES = {
    "timestamp": ["timestamp", "time", "date", "datetime", "@timestamp"],
    "hostname": ["hostname", "host", "device"],
    "source_ip": ["source_ip", "src_ip", "srcip", "src", "client_ip"],
    "destination_ip": ["destination_ip", "dst_ip", "dstip", "dst", "server_ip"],
    "username": ["username", "user", "account"],
    "action": ["action", "message", "msg", "event", "description"],
    "protocol": ["protocol", "proto"],
    "status": ["status", "result", "outcome"],
    "severity": ["severity", "level", "priority"],
    "event_type": ["event_type", "type", "category"],
}


def _pick(row: Dict[str, Any], keys: List[str]) -> Optional[str]:
    lowered = {k.lower(): v for k, v in row.items()}
    for key in keys:
        if key in lowered and lowered[key] not in (None, ""):
            return str(lowered[key])
    return None


def map_common_fields(row: Dict[str, Any], source_type: str) -> Dict[str, Any]:
    raw_message = _pick(row, _FIELD_ALIASES["action"]) or json.dumps(row, default=str)
    rec = _base_record(raw_message, source_type)

    rec["timestamp"] = safe_parse_time(_pick(row, _FIELD_ALIASES["timestamp"]))
    rec["hostname"] = _pick(row, _FIELD_ALIASES["hostname"])
    rec["source_ip"] = _pick(row, _FIELD_ALIASES["source_ip"])
    rec["destination_ip"] = _pick(row, _FIELD_ALIASES["destination_ip"])
    rec["username"] = _pick(row, _FIELD_ALIASES["username"])
    rec["action"] = raw_message
    rec["protocol"] = _pick(row, _FIELD_ALIASES["protocol"])
    rec["status"] = _pick(row, _FIELD_ALIASES["status"])
    explicit_event_type = _pick(row, _FIELD_ALIASES["event_type"])
    rec["event_type"] = explicit_event_type or classify_generic_event(raw_message) or "imported_event"
    rec["severity"] = infer_severity(raw_message, _pick(row, _FIELD_ALIASES["severity"]))
    rec["parsed_fields"] = row
    return rec


def parse_csv(content: bytes, source_type: str = "csv") -> List[Dict[str, Any]]:
    text = content.decode("utf-8", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    return [map_common_fields(row, source_type) for row in reader if row]


def parse_json_upload(content: bytes, source_type: str = "json") -> List[Dict[str, Any]]:
    text = content.decode("utf-8", errors="replace")
    data = json.loads(text)
    if isinstance(data, dict):
        data = data.get("logs") or data.get("events") or [data]
    if not isinstance(data, list):
        raise ValueError("JSON upload must be an object, or a list of log objects")
    return [map_common_fields(row, source_type) for row in data if isinstance(row, dict)]


def parse_manual_entry(fields: Dict[str, Any]) -> Dict[str, Any]:
    raw_message = fields.get("raw_message") or fields.get("action") or "Manual log entry"
    rec = _base_record(raw_message, "manual")
    rec.update({k: v for k, v in fields.items() if k in rec})
    if fields.get("timestamp"):
        rec["timestamp"] = safe_parse_time(str(fields["timestamp"]))
    rec["severity"] = infer_severity(raw_message, fields.get("severity"))
    rec["event_type"] = fields.get("event_type") or classify_generic_event(raw_message) or "manual_entry"
    return rec


# ---------------------------------------------------------------------------
# Windows EVTX upload (pure-Python parser via python-evtx)
# ---------------------------------------------------------------------------

_EVTX_LEVEL_TO_SEVERITY = {
    "1": Severity.CRITICAL,   # Critical
    "2": Severity.HIGH,       # Error
    "3": Severity.MEDIUM,     # Warning
    "4": Severity.INFO,       # Information
    "5": Severity.INFO,       # Verbose
}


def parse_evtx(file_path: str) -> List[Dict[str, Any]]:
    """Parse a Windows .evtx file on disk into normalized log records."""
    import xml.etree.ElementTree as ET

    import Evtx.Evtx as evtx

    records: List[Dict[str, Any]] = []
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

    with evtx.Evtx(file_path) as log:
        for record in log.records():
            try:
                xml_str = record.xml()
                root = ET.fromstring(xml_str)
            except Exception:  # noqa: BLE001 - skip unparsable records
                continue

            system = root.find("e:System", ns)
            if system is None:
                continue

            event_id_el = system.find("e:EventID", ns)
            level_el = system.find("e:Level", ns)
            time_el = system.find("e:TimeCreated", ns)
            computer_el = system.find("e:Computer", ns)
            provider_el = system.find("e:Provider", ns)

            event_id = event_id_el.text if event_id_el is not None else None
            level = level_el.text if level_el is not None else None
            time_created = time_el.get("SystemTime") if time_el is not None else None
            computer = computer_el.text if computer_el is not None else None
            provider = provider_el.get("Name") if provider_el is not None else None

            event_data = {}
            data_node = root.find("e:EventData", ns)
            if data_node is not None:
                for d in data_node.findall("e:Data", ns):
                    name = d.get("Name") or f"Data{len(event_data)}"
                    event_data[name] = d.text

            rec = _base_record(
                raw_message=f"EventID={event_id} Provider={provider} {json.dumps(event_data, default=str)}",
                source_type="evtx",
            )
            rec["timestamp"] = safe_parse_time(time_created)
            rec["hostname"] = computer
            rec["event_type"] = f"windows_event_{event_id}"
            rec["action"] = provider
            rec["username"] = event_data.get("TargetUserName") or event_data.get("SubjectUserName")
            rec["source_ip"] = event_data.get("IpAddress")
            rec["severity"] = _EVTX_LEVEL_TO_SEVERITY.get(level, Severity.INFO)
            rec["parsed_fields"] = {"event_id": event_id, "level": level, **event_data}
            records.append(rec)

    return records
