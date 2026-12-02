"""
Report generation: PDF (reportlab), Excel (openpyxl), CSV, and JSON exports
covering logs and alerts over a given time period.

Generated files are written to REPORTS_DIR and served back via a download
endpoint; metadata is persisted in the `reports` table so report history
survives container restarts (the directory is not currently a mounted
volume, so files themselves are ephemeral across container rebuilds -
regenerate if needed after a `docker compose down`/rebuild cycle).
"""
import csv
import io
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)
from sqlalchemy.orm import Session

from app.db.models import Alert, LogEntry, Severity

ReportPeriod = Literal["weekly", "monthly", "custom"]
ReportFormat = Literal["pdf", "csv", "excel", "json"]

REPORTS_DIR = Path(__file__).resolve().parent.parent / "generated_reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def resolve_period(period: ReportPeriod, start: Optional[datetime], end: Optional[datetime]) -> tuple:
    now = datetime.utcnow()
    if period == "weekly":
        return now - timedelta(days=7), now
    if period == "monthly":
        return now - timedelta(days=30), now
    if not start or not end:
        raise ValueError("custom period requires both start and end")
    return start, end


def gather_report_data(db: Session, start: datetime, end: datetime) -> Dict[str, Any]:
    logs = db.query(LogEntry).filter(LogEntry.timestamp.between(start, end)).all()
    alerts = db.query(Alert).filter(Alert.created_at.between(start, end)).all()

    severity_counts = {s.value: 0 for s in Severity}
    for log in logs:
        sev = log.severity.value if hasattr(log.severity, "value") else log.severity
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    attack_type_counts: Dict[str, int] = {}
    for alert in alerts:
        attack_type_counts[alert.attack_type] = attack_type_counts.get(alert.attack_type, 0) + 1

    return {
        "period_start": start,
        "period_end": end,
        "total_logs": len(logs),
        "total_alerts": len(alerts),
        "severity_counts": severity_counts,
        "attack_type_counts": attack_type_counts,
        "open_alerts": sum(1 for a in alerts if a.status == "open"),
        "resolved_alerts": sum(1 for a in alerts if a.status in ("resolved", "false_positive")),
        "logs": logs,
        "alerts": alerts,
    }


# ---------------------------------------------------------------------------
# PDF
# ---------------------------------------------------------------------------

def generate_pdf(data: Dict[str, Any], title: str) -> Path:
    filename = f"report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
    filepath = REPORTS_DIR / filename

    doc = SimpleDocTemplate(str(filepath), pagesize=letter, topMargin=0.75 * inch)
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "LogShieldTitle", parent=styles["Title"], textColor=colors.HexColor("#1d4ed8")
    )
    elements = []

    elements.append(Paragraph(title, title_style))
    elements.append(
        Paragraph(
            f"Period: {data['period_start'].strftime('%Y-%m-%d')} to "
            f"{data['period_end'].strftime('%Y-%m-%d')}",
            styles["Normal"],
        )
    )
    elements.append(
        Paragraph(f"Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}", styles["Normal"])
    )
    elements.append(Spacer(1, 0.3 * inch))

    # Summary table
    summary_rows = [
        ["Metric", "Value"],
        ["Total Logs", str(data["total_logs"])],
        ["Total Alerts", str(data["total_alerts"])],
        ["Open Alerts", str(data["open_alerts"])],
        ["Resolved Alerts", str(data["resolved_alerts"])],
    ]
    summary_table = Table(summary_rows, colWidths=[3 * inch, 2 * inch])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1d4ed8")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 0.3 * inch))

    # Severity breakdown
    elements.append(Paragraph("Log Severity Breakdown", styles["Heading2"]))
    sev_rows = [["Severity", "Count"]] + [
        [sev.title(), str(count)] for sev, count in data["severity_counts"].items()
    ]
    sev_table = Table(sev_rows, colWidths=[3 * inch, 2 * inch])
    sev_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ]
        )
    )
    elements.append(sev_table)
    elements.append(Spacer(1, 0.3 * inch))

    # Top attack types
    if data["attack_type_counts"]:
        elements.append(Paragraph("Detected Attack Types", styles["Heading2"]))
        attack_rows = [["Attack Type", "Count"]] + [
            [k, str(v)]
            for k, v in sorted(data["attack_type_counts"].items(), key=lambda x: -x[1])
        ]
        attack_table = Table(attack_rows, colWidths=[3 * inch, 2 * inch])
        attack_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ]
            )
        )
        elements.append(attack_table)
        elements.append(Spacer(1, 0.3 * inch))

    # Alert detail (first 25, to keep the PDF a sane size)
    if data["alerts"]:
        elements.append(Paragraph("Alert Detail (most recent 25)", styles["Heading2"]))
        alert_rows = [["Time", "Severity", "Title", "Source IP", "Status"]]
        for alert in sorted(data["alerts"], key=lambda a: a.created_at, reverse=True)[:25]:
            sev = alert.severity.value if hasattr(alert.severity, "value") else alert.severity
            alert_rows.append(
                [
                    alert.created_at.strftime("%Y-%m-%d %H:%M"),
                    sev.title(),
                    alert.title[:40],
                    alert.source_ip or "-",
                    alert.status,
                ]
            )
        alert_table = Table(alert_rows, colWidths=[1.2 * inch, 0.8 * inch, 2.2 * inch, 1.2 * inch, 1 * inch])
        alert_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#334155")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.whitesmoke, colors.white]),
                ]
            )
        )
        elements.append(alert_table)

    doc.build(elements)
    return filepath


# ---------------------------------------------------------------------------
# Excel
# ---------------------------------------------------------------------------

def generate_excel(data: Dict[str, Any]) -> Path:
    filename = f"report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.xlsx"
    filepath = REPORTS_DIR / filename

    wb = Workbook()
    header_fill = PatternFill(start_color="1D4ED8", end_color="1D4ED8", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)

    # Summary sheet
    summary_ws = wb.active
    summary_ws.title = "Summary"
    summary_ws.append(["Metric", "Value"])
    for cell in summary_ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    summary_ws.append(["Period Start", data["period_start"].strftime("%Y-%m-%d %H:%M")])
    summary_ws.append(["Period End", data["period_end"].strftime("%Y-%m-%d %H:%M")])
    summary_ws.append(["Total Logs", data["total_logs"]])
    summary_ws.append(["Total Alerts", data["total_alerts"]])
    summary_ws.append(["Open Alerts", data["open_alerts"]])
    summary_ws.append(["Resolved Alerts", data["resolved_alerts"]])
    summary_ws.column_dimensions["A"].width = 20
    summary_ws.column_dimensions["B"].width = 30

    # Alerts sheet
    alerts_ws = wb.create_sheet("Alerts")
    headers = ["Created At", "Severity", "Title", "Attack Type", "Source IP", "Risk Score", "Status", "MITRE Technique"]
    alerts_ws.append(headers)
    for cell in alerts_ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    for alert in data["alerts"]:
        sev = alert.severity.value if hasattr(alert.severity, "value") else alert.severity
        alerts_ws.append(
            [
                alert.created_at.strftime("%Y-%m-%d %H:%M:%S"),
                sev,
                alert.title,
                alert.attack_type,
                alert.source_ip or "",
                alert.risk_score,
                alert.status,
                alert.mitre_technique or "",
            ]
        )
    for col, width in zip("ABCDEFGH", [18, 10, 30, 20, 16, 10, 14, 24]):
        alerts_ws.column_dimensions[col].width = width

    # Logs sheet
    logs_ws = wb.create_sheet("Logs")
    log_headers = ["Timestamp", "Severity", "Source Type", "Event Type", "Source IP", "Username", "Raw Message"]
    logs_ws.append(log_headers)
    for cell in logs_ws[1]:
        cell.fill = header_fill
        cell.font = header_font
    for log in data["logs"][:5000]:  # cap to keep file size sane
        sev = log.severity.value if hasattr(log.severity, "value") else log.severity
        logs_ws.append(
            [
                log.timestamp.strftime("%Y-%m-%d %H:%M:%S"),
                sev,
                log.source_type or "",
                log.event_type or "",
                log.source_ip or "",
                log.username or "",
                (log.raw_message or "")[:200],
            ]
        )
    for col, width in zip("ABCDEFG", [18, 10, 14, 20, 16, 14, 50]):
        logs_ws.column_dimensions[col].width = width

    wb.save(str(filepath))
    return filepath


# ---------------------------------------------------------------------------
# CSV / JSON
# ---------------------------------------------------------------------------

def generate_csv(data: Dict[str, Any]) -> Path:
    filename = f"report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    filepath = REPORTS_DIR / filename

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Created At", "Severity", "Title", "Attack Type", "Source IP", "Risk Score", "Status"])
        for alert in data["alerts"]:
            sev = alert.severity.value if hasattr(alert.severity, "value") else alert.severity
            writer.writerow(
                [
                    alert.created_at.isoformat(),
                    sev,
                    alert.title,
                    alert.attack_type,
                    alert.source_ip or "",
                    alert.risk_score,
                    alert.status,
                ]
            )
    return filepath


def generate_json(data: Dict[str, Any]) -> Path:
    filename = f"report_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.json"
    filepath = REPORTS_DIR / filename

    payload = {
        "period_start": data["period_start"].isoformat(),
        "period_end": data["period_end"].isoformat(),
        "total_logs": data["total_logs"],
        "total_alerts": data["total_alerts"],
        "severity_counts": data["severity_counts"],
        "attack_type_counts": data["attack_type_counts"],
        "open_alerts": data["open_alerts"],
        "resolved_alerts": data["resolved_alerts"],
        "alerts": [
            {
                "id": a.id,
                "created_at": a.created_at.isoformat(),
                "severity": a.severity.value if hasattr(a.severity, "value") else a.severity,
                "title": a.title,
                "attack_type": a.attack_type,
                "source_ip": a.source_ip,
                "risk_score": a.risk_score,
                "status": a.status,
                "mitre_technique": a.mitre_technique,
            }
            for a in data["alerts"]
        ],
    }
    filepath.write_text(json.dumps(payload, indent=2))
    return filepath


def generate_report(
    db: Session,
    report_format: ReportFormat,
    period: ReportPeriod,
    title: str = "LogSHIELD Security Report",
    start: Optional[datetime] = None,
    end: Optional[datetime] = None,
) -> Dict[str, Any]:
    period_start, period_end = resolve_period(period, start, end)
    data = gather_report_data(db, period_start, period_end)

    generators = {
        "pdf": lambda: generate_pdf(data, title),
        "excel": lambda: generate_excel(data),
        "csv": lambda: generate_csv(data),
        "json": lambda: generate_json(data),
    }
    filepath = generators[report_format]()

    return {
        "filepath": str(filepath),
        "filename": filepath.name,
        "total_logs": data["total_logs"],
        "total_alerts": data["total_alerts"],
    }
