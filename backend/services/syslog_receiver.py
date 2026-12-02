"""
Live syslog receiver (UDP, port 514 by default) - this is the actual "real
SIEM" ingestion path: target servers forward their own logs to LogSHIELD
continuously via their OS's syslog forwarding (rsyslog/syslog-ng/journald),
with zero manual copy-paste and zero involvement from an attacker. This is
what makes Live Monitoring genuinely live, rather than "upload a file after
the fact."

Design notes:
- Runs as a background asyncio UDP server alongside FastAPI's own HTTP
  server, started/stopped via the app's lifespan (see app/main.py).
- Each received line is auto-classified (SSH vs. generic syslog) and run
  through the same parsers used everywhere else (app/services/log_parser),
  so a live-forwarded log gets identical treatment to an uploaded one.
- A lightweight periodic task also runs the detection engine (Sigma rules
  + active ML model, if one is trained) over newly-received logs every 30
  seconds, so alerts appear automatically without an analyst clicking
  "Run Detection" - this is what makes detection real-time too, not just
  ingestion.
- Every receive/parse/store step is wrapped in try/except: a single
  malformed datagram must never crash the listener or drop the whole
  batch, since UDP syslog senders can't be told "please resend."
"""
import asyncio
from datetime import datetime, timedelta
from typing import Optional

from loguru import logger

from app.db.database import SessionLocal
from app.db.models import LogEntry, Setting
from app.services import detection_engine, log_parser
from app.ml import model_manager

DEFAULT_PORT = 514
DETECTION_INTERVAL_SECONDS = 30


def _classify_source_type(raw_line: str) -> str:
    lowered = raw_line.lower()
    if "sshd" in lowered or "ssh2" in lowered:
        return "ssh"
    if "iptables" in lowered or "ufw" in lowered or "firewalld" in lowered:
        return "firewall"
    return "syslog"


class SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self):
        self.received_count = 0

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        try:
            raw_line = data.decode("utf-8", errors="replace").strip()
        except Exception as exc:  # noqa: BLE001
            logger.warning("Syslog receiver: failed to decode datagram from {}: {}", addr, exc)
            return
        if not raw_line:
            return

        try:
            source_type = _classify_source_type(raw_line)
            record = log_parser.parse_line(source_type, raw_line)

            db = SessionLocal()
            try:
                entry = LogEntry(
                    timestamp=record["timestamp"],
                    hostname=record.get("hostname") or addr[0],
                    source_ip=record.get("source_ip") or addr[0],
                    destination_ip=record.get("destination_ip"),
                    username=record.get("username"),
                    action=record.get("action"),
                    protocol=record.get("protocol"),
                    status=record.get("status"),
                    severity=record.get("severity"),
                    event_type=record.get("event_type"),
                    source_type=source_type,
                    raw_message=raw_line,
                    parsed_fields=record.get("parsed_fields"),
                )
                db.add(entry)
                db.commit()
                self.received_count += 1
            finally:
                db.close()
        except Exception as exc:  # noqa: BLE001 - one bad line must never kill the listener
            logger.warning("Syslog receiver: failed to parse/store line from {}: {}", addr, exc)

    def error_received(self, exc):
        logger.warning("Syslog receiver socket error: {}", exc)


async def _run_periodic_detection():
    """Every DETECTION_INTERVAL_SECONDS, run the rule engine (and the
    active ML model, if any) over logs ingested in that window - this is
    what makes alerts appear automatically for live-forwarded logs,
    without an analyst manually clicking "Run Detection"."""
    while True:
        await asyncio.sleep(DETECTION_INTERVAL_SECONDS)
        db = SessionLocal()
        try:
            since = datetime.utcnow() - timedelta(seconds=DETECTION_INTERVAL_SECONDS + 5)
            recent_logs = db.query(LogEntry).filter(LogEntry.timestamp >= since).all()
            if not recent_logs:
                continue

            rule_alerts = detection_engine.run_rule_engine(db, recent_logs)

            active_model_row = db.query(Setting).filter(Setting.key == "active_ml_model").first()
            active_model = active_model_row.value if active_model_row else None
            ml_alerts = 0
            if active_model and model_manager.is_trained(active_model):
                ml_result = detection_engine.run_ml_detection(db, active_model, recent_logs)
                ml_alerts = ml_result.get("alerts_created", 0)

            if rule_alerts or ml_alerts:
                logger.info(
                    "Live detection pass: {} log(s) analyzed, {} rule alert(s), {} ML alert(s)",
                    len(recent_logs), rule_alerts, ml_alerts,
                )
        except Exception as exc:  # noqa: BLE001 - never let one bad pass kill the loop
            logger.warning("Periodic live detection pass failed: {}", exc)
        finally:
            db.close()


class SyslogReceiver:
    """Owns the UDP listener + periodic-detection background tasks and
    their lifecycle (start on app startup, clean shutdown on app stop)."""

    def __init__(self, port: int = DEFAULT_PORT):
        self.port = port
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.protocol: Optional[SyslogProtocol] = None
        self._detection_task: Optional[asyncio.Task] = None

    async def start(self):
        loop = asyncio.get_event_loop()
        try:
            self.transport, self.protocol = await loop.create_datagram_endpoint(
                SyslogProtocol, local_addr=("0.0.0.0", self.port)
            )
            logger.info("Syslog receiver listening on UDP port {}", self.port)
        except OSError as exc:
            logger.warning(
                "Syslog receiver could not bind UDP port {} ({}) - live log forwarding "
                "will be unavailable, but file upload/manual entry still work normally.",
                self.port, exc,
            )
            return

        self._detection_task = asyncio.create_task(_run_periodic_detection())

    async def stop(self):
        if self._detection_task:
            self._detection_task.cancel()
        if self.transport:
            self.transport.close()
            logger.info("Syslog receiver stopped")


syslog_receiver = SyslogReceiver()
