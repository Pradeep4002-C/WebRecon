"""Professional WebRecon assessment report generation.

The report is rendered from the unified assessment view-model and the raw
collector results that belong to that same assessment.  It does not
re-interpret or fabricate findings: findings, observations, checks and
coverage gaps come from ``modules.findings`` through the assessment.
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any, Mapping
from uuid import uuid4

# The PDF renderer is an optional runtime dependency.  Importing it lazily
# keeps the collector routes usable when it is not installed, and lets the
# report route answer with an explicit, actionable error instead of an
# opaque 500.
PDF_BACKEND_AVAILABLE = True
PDF_BACKEND_ERROR: str | None = None

from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        KeepTogether,
        PageBreak,
        Paragraph,
        Preformatted,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )
except ImportError as _backend_error:  # pragma: no cover - environment specific
    PDF_BACKEND_AVAILABLE = False
    PDF_BACKEND_ERROR = str(_backend_error)

from modules.analysis import MODULE_LABELS, MODULE_NAMES, analyze, http_evidence_view, module_state, traffic_evidence_view
from modules.assessment import build_assessment
from modules.findings import ENGINE_VERSION, SEVERITY_RANK, STATUS_DEFINITIONS, evaluate
from modules.http_analyzer import redact_http_cookie_values


class ReportBackendUnavailable(RuntimeError):
    """Raised when the PDF rendering dependency is not installed."""


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"

ASSESSMENT_ID_RE = re.compile(r"^WRA-[0-9a-f]{32}$")

SEVERITY_COLORS = {
    "high": "#dc2626",
    "medium": "#ea580c",
    "low": "#ca8a04",
    "info": "#2563eb",
}


def _plain_text(value: Any) -> str:
    return "Not available" if value is None else str(value)


def safe_text(value: Any) -> str:
    """Escape dynamic content for ReportLab paragraphs."""
    return escape(_plain_text(value))


def safe_filename(value: Any) -> str:
    """Return a filesystem-safe filename component."""

    text = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "current"))
    text = text.strip("._-")

    return text or "current"


def _as_mapping(value: Any) -> dict[str, Any]:
    return dict(value) if isinstance(value, Mapping) else {}


def _assessment_view(assessment: Any) -> dict[str, Any]:
    if not isinstance(assessment, Mapping):
        return {}

    view = assessment.get("view_model")

    if isinstance(view, Mapping):
        return dict(view)

    return dict(assessment)


def _raw_from_assessment(assessment: Any) -> dict[str, Any]:
    raw = {"scan": None, "traffic": None, "tls": None, "http": None}

    if not isinstance(assessment, Mapping):
        return raw

    modules = assessment.get("modules")

    if isinstance(modules, Mapping):
        for name in MODULE_NAMES:
            module = modules.get(name)

            if isinstance(module, Mapping) and "result" in module:
                raw[name] = module.get("result")

    for name in MODULE_NAMES:
        if raw[name] is None and name in assessment and assessment.get(name) is not None:
            raw[name] = assessment.get(name)

    if all(value is None for value in raw.values()) and isinstance(
        assessment.get("view_model"), Mapping
    ):
        return _raw_from_assessment(assessment["view_model"])

    return raw


def _parse_as_of(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value

    if isinstance(value, str):
        try:
            return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None

    return None


def _normalize_report_input(
    *args: Any,
    assessment: Any = None,
    assessment_id: Any = None,
    target: Any = None,
    meta: Any = None,
    as_of: Any = None,
    scan_result: Any = None,
    traffic_result: Any = None,
    tls_result: Any = None,
    http_result: Any = None,
    **kwargs: Any,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Resolve the various supported report entry points into one context."""

    if len(args) == 1 and isinstance(args[0], str) and ASSESSMENT_ID_RE.fullmatch(
        args[0]
    ):
        assessment_id = args[0]

    elif len(args) == 1:
        candidate = _assessment_view(args[0])

        if candidate and any(
            key in candidate
            for key in ("findings", "analysis", "modules", "assessment_id", "target")
        ):
            assessment = args[0]
        else:
            scan_result = args[0]

    elif len(args) >= 1:
        if scan_result is None:
            scan_result = args[0]
        if len(args) >= 2 and traffic_result is None:
            traffic_result = args[1]
        if len(args) >= 3 and tls_result is None:
            tls_result = args[2]

    if assessment is None and assessment_id is not None and isinstance(
        assessment_id, str
    ) and ASSESSMENT_ID_RE.fullmatch(assessment_id):
        from modules.storage import AssessmentRepository

        assessment = AssessmentRepository().get_record(assessment_id)
        if assessment is None:
            raise ValueError("The requested assessment was not found.")

    assessment = assessment if assessment is not None else kwargs.get("assessment")
    scan_result = scan_result if scan_result is not None else kwargs.get("scan_result")
    traffic_result = (
        traffic_result if traffic_result is not None else kwargs.get("traffic_result")
    )
    tls_result = tls_result if tls_result is not None else kwargs.get("tls_result")
    http_result = http_result if http_result is not None else kwargs.get("http_result")
    target = target if target is not None else kwargs.get("target")
    meta = meta if meta is not None else kwargs.get("meta")
    as_of = as_of if as_of is not None else kwargs.get("as_of")

    view = _assessment_view(assessment)
    if isinstance(assessment, Mapping) and "view_model" in assessment and "module_states" in assessment:
        from modules.storage import record_revision
        view["revision"] = record_revision(assessment)
    raw = _raw_from_assessment(assessment)
    raw.setdefault("http", None)
    raw["scan"] = raw["scan"] if raw["scan"] is not None else scan_result
    raw["traffic"] = (
        raw["traffic"] if raw["traffic"] is not None else traffic_result
    )
    raw["tls"] = raw["tls"] if raw["tls"] is not None else tls_result
    raw["http"] = raw["http"] if raw["http"] is not None else http_result

    if not isinstance(view, Mapping) or not any(
        key in view for key in ("findings", "analysis", "modules", "summary")
    ):
        if any(value is not None for value in raw.values()):
            as_of_dt = _parse_as_of(as_of) or datetime.now(timezone.utc)
            target_value = target or "Unknown"
            view = build_assessment(
                raw["scan"],
                raw["traffic"],
                raw["tls"],
                meta if isinstance(meta, Mapping) else {},
                as_of=as_of_dt,
                http=raw["http"],
                assessment_id=assessment_id if isinstance(assessment_id, str) else None,
                target=target_value,
                target_kind=None,
                created_at=None,
                updated_at=None,
                completed_at=None,
            )

    if not isinstance(view, Mapping):
        view = {}

    target_value = target or view.get("target") or "Unknown"

    if target_value == "Unknown":
        tls = raw.get("tls")

        if isinstance(tls, Mapping):
            connection = tls.get("connection")

            if isinstance(connection, Mapping) and connection.get("host"):
                target_value = connection.get("host")

    view = dict(view)
    view.setdefault("target", target_value)
    view.setdefault("assessment_id", assessment_id)
    view.setdefault("status", "complete" if view.get("complete") else "partial")

    analysis = view.get("analysis")

    if not isinstance(analysis, Mapping):
        analysis = analyze(raw["scan"], raw["traffic"], raw["tls"], datetime.now(timezone.utc), http=raw["http"])
        view["analysis"] = analysis

    evaluation = None

    if not isinstance(view.get("findings"), list):
        evaluation = evaluate(analysis)
        view["findings"] = evaluation["findings"]
        view["observations"] = evaluation["observations"]
        view["checks"] = evaluation["checks"]
        view["coverage_gaps"] = evaluation["coverage_gaps"]
        view["summary"] = evaluation["summary"]

    view.setdefault("observations", [])
    view.setdefault("checks", [])
    view.setdefault("coverage_gaps", [])
    view.setdefault("findings", [])
    view.setdefault("modules", {})
    view.setdefault("summary", {})
    view.setdefault("engine_version", ENGINE_VERSION)

    modules = {}

    for name in MODULE_NAMES:
        module = view["modules"].get(name) if isinstance(view["modules"], Mapping) else None

        if isinstance(module, Mapping):
            modules[name] = dict(module)
        else:
            modules[name] = {"state": module_state(name, raw.get(name)), "error": None}

        if raw.get(name) is not None:
            modules[name].setdefault("state", module_state(name, raw.get(name)))

    view["modules"] = modules

    return view, raw


def _module_label(name: str) -> str:
    return MODULE_LABELS.get(name, name.title())


def _on_page(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#64748b"))
    canvas.drawString(18 * mm, 12 * mm, "WebRecon Security Assessment Report")
    canvas.drawRightString(A4[0] - 18 * mm, 12 * mm, f"Page {doc.page}")
    canvas.restoreState()


def _make_styles():
    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="CoverTitle",
            parent=styles["Title"],
            fontSize=28,
            leading=34,
            textColor=colors.HexColor("#0f172a"),
            alignment=TA_CENTER,
            spaceAfter=8,
        )
    )
    styles.add(
        ParagraphStyle(
            name="CoverSubtitle",
            parent=styles["Heading2"],
            fontSize=13,
            leading=18,
            textColor=colors.HexColor("#1d4ed8"),
            alignment=TA_CENTER,
            spaceAfter=20,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SectionHeading",
            parent=styles["Heading1"],
            fontSize=15,
            leading=20,
            textColor=colors.HexColor("#1d4ed8"),
            spaceBefore=16,
            spaceAfter=8,
            keepWithNext=True,
        )
    )
    styles.add(
        ParagraphStyle(
            name="SubHeading",
            parent=styles["Heading2"],
            fontSize=11,
            leading=15,
            textColor=colors.HexColor("#334155"),
            spaceBefore=10,
            spaceAfter=5,
            keepWithNext=True,
        )
    )
    styles.add(
        ParagraphStyle(
            name="Body",
            parent=styles["BodyText"],
            fontSize=9.5,
            leading=13,
            spaceAfter=6,
        )
    )
    styles.add(
        ParagraphStyle(
            name="BodySmall",
            parent=styles["BodyText"],
            fontSize=8.5,
            leading=11.5,
            spaceAfter=4,
        )
    )
    styles.add(
        ParagraphStyle(
            name="Label",
            parent=styles["BodyText"],
            fontSize=8.5,
            leading=11,
            textColor=colors.HexColor("#334155"),
            spaceAfter=2,
            fontName="Helvetica-Bold",
        )
    )
    styles.add(
        ParagraphStyle(
            name="CodeBlock",
            fontName="Courier",
            fontSize=7.5,
            leading=9.5,
            backColor=colors.HexColor("#f1f5f9"),
            borderPadding=8,
            spaceAfter=8,
        )
    )
    styles.add(
        ParagraphStyle(
            name="BulletItem",
            parent=styles["BodyText"],
            fontSize=9.5,
            leading=13,
            leftIndent=14,
            firstLineIndent=-10,
            spaceAfter=4,
        )
    )

    return styles


def _table_style(header: bool = True) -> TableStyle:
    commands = [
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
    ]

    if header:
        commands.extend(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("BOTTOMPADDING", (0, 0), (-1, 0), 6),
            ]
        )

    return TableStyle(commands)


def make_table(data, widths, header: bool = True, repeat_rows: int = 1, *, split_in_row: bool = False):
    table = Table(data, colWidths=widths, repeatRows=repeat_rows if header else 0, splitInRow=int(split_in_row))
    table.setStyle(_table_style(header=header))
    return table


def _literal_table(rows, widths, style):
    """Wrap recorded text inside the cell after escaping it once."""
    wrapped = [rows[0]] + [[Paragraph(safe_text(value), style) for value in row] for row in rows[1:]]
    return make_table(wrapped, widths, split_in_row=True)


def _key_value_table(rows, widths):
    data = []

    for label, value in rows:
        data.append(
            [
                Paragraph(safe_text(label), ParagraphStyle("kvlabel", fontSize=8.5, fontName="Helvetica-Bold")),
                Paragraph(safe_text(value), ParagraphStyle("kvvalue", fontSize=8.5)),
            ]
        )

    return Table(data, colWidths=widths, style=_table_style(header=False))


def _bullets(items):
    flowables = []

    for item in items:
        flowables.append(Paragraph(f"\u2022  {safe_text(item)}", ParagraphStyle("bullet", fontSize=9.5, leading=13, leftIndent=14, firstLineIndent=-10, spaceAfter=4)))

    return flowables


def _affected_component(finding: Mapping[str, Any], target: str) -> str:
    evidence = finding.get("evidence") or []

    for item in evidence:
        if not isinstance(item, Mapping):
            continue

        label = str(item.get("label") or "").lower()

        if any(word in label for word in ("host", "target", "port", "subject", "connection", "certificate")):
            value = item.get("value")

            if value not in (None, ""):
                return str(value)

    module = finding.get("module")

    if module:
        return f"{_module_label(str(module))} ({target})"

    return target


def _evidence_table(evidence: Any):
    rows = [["Evidence", "Value"]]

    if isinstance(evidence, list) and evidence:
        for item in evidence:
            if not isinstance(item, Mapping):
                continue

            rows.append(
                [
                    Paragraph(safe_text(item.get("label")), ParagraphStyle("evlabel", fontSize=8, fontName="Helvetica-Bold")),
                    Paragraph(safe_text(item.get("value")), ParagraphStyle("evvalue", fontSize=8)),
                ]
            )
    else:
        rows.append(
            [
                Paragraph("None", ParagraphStyle("evlabel", fontSize=8, fontName="Helvetica-Bold")),
                Paragraph("No evidence recorded", ParagraphStyle("evvalue", fontSize=8)),
            ]
        )

    return make_table(rows, [42 * mm, 128 * mm], split_in_row=True)


def _severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(str(severity).lower(), "#334155")


def _module_state_text(state: str) -> str:
    return {
        "completed": "Completed",
        "partial": "Partial",
        "failed": "Failed",
        "not_run": "Not run",
    }.get(state, str(state).title())


def _status_counts(checks: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}

    for check in checks:
        status = str(check.get("status") or "unknown")
        counts[status] = counts.get(status, 0) + 1

    return counts


def _build_pdf(
    destination: str | BytesIO,
    assessment: Mapping[str, Any],
    raw: Mapping[str, Any],
) -> None:
    styles = _make_styles()
    story = []

    target = str(assessment.get("target") or "Unknown")
    assessment_id = assessment.get("assessment_id")
    status = str(assessment.get("status") or ("complete" if assessment.get("complete") else "partial"))
    as_of = assessment.get("as_of") or "Not available"
    created_at = assessment.get("created_at") or "Not available"
    updated_at = assessment.get("updated_at") or "Not available"
    completed_at = assessment.get("completed_at") or "Not available"
    findings = assessment.get("findings") or []
    observations = assessment.get("observations") or []
    checks = assessment.get("checks") or []
    coverage_gaps = assessment.get("coverage_gaps") or []
    summary = assessment.get("summary") or {}
    analysis = assessment.get("analysis") or {}
    modules = assessment.get("modules") or {}
    scan_summary = analysis.get("scan") if isinstance(analysis, Mapping) else {}
    traffic_summary = analysis.get("traffic") if isinstance(analysis, Mapping) else {}
    tls_summary = analysis.get("tls") if isinstance(analysis, Mapping) else {}
    tls_summary = tls_summary if isinstance(tls_summary, Mapping) else {}
    scan_raw = raw.get("scan")
    traffic_raw = raw.get("traffic")
    tls_raw = raw.get("tls")
    if isinstance(traffic_summary, Mapping) and (
        isinstance(traffic_raw, Mapping) or modules.get("traffic", {}).get("state") == "not_run"
    ):
        traffic_summary = traffic_evidence_view(traffic_summary, traffic_raw)

    scan_success = isinstance(scan_raw, Mapping) and scan_raw.get("success") is True
    traffic_success = isinstance(traffic_raw, Mapping) and traffic_raw.get("success") is True
    tls_success = isinstance(tls_raw, Mapping) and tls_raw.get("success") is True

    supported_tls = tls_summary.get("supported_versions") if isinstance(tls_summary, Mapping) else []
    supported_tls = supported_tls if isinstance(supported_tls, list) else []

    severity_counts = summary.get("severity_counts") if isinstance(summary, Mapping) else {}
    severity_counts = severity_counts if isinstance(severity_counts, Mapping) else {}

    # ------------------------------------------------------------------
    # Cover
    # ------------------------------------------------------------------

    story.append(Spacer(1, 28 * mm))
    story.append(Paragraph("WEBRECON", styles["CoverTitle"]))
    story.append(Paragraph("Security Assessment Report", styles["CoverSubtitle"]))
    story.append(Paragraph("Network Discovery, Traffic Analysis and TLS Security", styles["BodySmall"]))

    story.append(Spacer(1, 12 * mm))

    cover_rows = [
        ["Assessment ID", safe_text(assessment_id)],
        ["Target", safe_text(target)],
        ["Target type", safe_text(assessment.get("target_kind"))],
        ["Assessment status", status.title()],
        ["Assessment as of", safe_text(as_of)],
        ["Created", safe_text(created_at)],
        ["Updated", safe_text(updated_at)],
        ["Completed", safe_text(completed_at)],
        ["Findings", str(summary.get("finding_count", len(findings)))],
        ["Observations", str(summary.get("observation_count", len(observations)))],
        ["Coverage gaps", str(summary.get("not_tested_count", len(coverage_gaps)))],
    ]

    if assessment.get("revision"):
        cover_rows.insert(1, ["Assessment revision", assessment["revision"]])
    story.append(_key_value_table(cover_rows, [48 * mm, 122 * mm]))
    story.append(Spacer(1, 12 * mm))
    story.append(
        Paragraph(
            "Generated from the stored assessment record. Findings, observations, "
            "checks and coverage gaps are produced by the WebRecon findings engine.",
            styles["BodySmall"],
        )
    )
    story.append(PageBreak())

    # ------------------------------------------------------------------
    # Executive summary
    # ------------------------------------------------------------------

    story.append(Paragraph("1. Executive Summary", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "This report summarises the assessment stored by WebRecon. It does not "
            "calculate a risk score or grade. Only checks with direct evidence are "
            "reported as findings; untested items are listed as coverage gaps.",
            styles["Body"],
        )
    )

    def module_detail(name: str) -> str:
        """Describe a module without claiming a completed result is unknown."""

        module = modules.get(name) if isinstance(modules, Mapping) else None
        module = module if isinstance(module, Mapping) else {}

        error = module.get("error")

        if isinstance(error, str) and error.strip():
            return safe_text(error.strip())

        duration = module.get("duration_seconds")

        if isinstance(duration, (int, float)) and not isinstance(duration, bool):
            return f"{duration:g} s"

        return "—"

    executive_rows = [
        ["Module", "State", "Detail"],
        [
            "Network scan",
            _module_state_text(modules.get("scan", {}).get("state", module_state("scan", raw.get("scan")))),
            module_detail("scan"),
        ],
        [
            "Traffic capture",
            _module_state_text(modules.get("traffic", {}).get("state", module_state("traffic", raw.get("traffic")))),
            module_detail("traffic"),
        ],
        [
            "TLS analysis",
            _module_state_text(modules.get("tls", {}).get("state", module_state("tls", raw.get("tls")))),
            module_detail("tls"),
        ],
    ]

    story.append(make_table(executive_rows, [42 * mm, 34 * mm, 94 * mm]))

    if (isinstance(traffic_summary, Mapping) and traffic_summary.get("packet_count") is not None
            and modules.get("traffic", {}).get("state") in {"completed", "partial"}):
        packet_count = traffic_summary.get("packet_count")
        story.append(Spacer(1, 4 * mm))
        story.append(
            Paragraph(
                f"Traffic capture recorded {safe_text(packet_count)} packets.",
                styles["BodySmall"],
            )
        )

    if supported_tls:
        story.append(
            Paragraph(
                "Supported TLS versions: " + ", ".join(safe_text(item) for item in supported_tls) + ".",
                styles["BodySmall"],
            )
        )

    if severity_counts:
        severity_rows = [["Severity", "Count"]] + [
            [severity.title(), str(severity_counts.get(severity, 0))]
            for severity in ("high", "medium", "low", "info")
        ]
        story.append(Spacer(1, 4 * mm))
        story.append(make_table(severity_rows, [42 * mm, 34 * mm]))

    check_counts = summary.get("check_counts") if isinstance(summary, Mapping) else {}
    check_counts = check_counts if isinstance(check_counts, Mapping) else {}

    if check_counts:
        story.append(Spacer(1, 4 * mm))
        story.append(
            Paragraph("Check outcomes", styles["SubHeading"])
        )
        story.append(
            make_table(
                [["Status", "Count"]]
                + [[str(key).replace("_", " ").title(), str(value)] for key, value in sorted(check_counts.items())],
                [42 * mm, 34 * mm],
            )
        )

    # ------------------------------------------------------------------
    # Scope and methodology
    # ------------------------------------------------------------------

    story.append(Paragraph("2. Scope and Methodology", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "WebRecon can collect Nmap service discovery, targeted TShark TCP "
            "capture, OpenSSL TLS inspection and HTTP response evidence. The "
            "module states show which collectors ran. The assessment is not a complete penetration test or "
            "security audit.",
            styles["Body"],
        )
    )

    scope_rows = [
        ["Item", "Value"],
        ["Target", safe_text(target)],
        ["Target type", safe_text(assessment.get("target_kind"))],
        ["Nmap", "Completed" if scan_success else _module_state_text(modules.get("scan", {}).get("state", "not_run"))],
        ["Traffic capture", "Completed" if traffic_success else _module_state_text(modules.get("traffic", {}).get("state", "not_run"))],
        ["TLS analysis", "Completed" if tls_success else _module_state_text(modules.get("tls", {}).get("state", "not_run"))],
        ["Certificate source", safe_text(
            "Live target, primary handshake" if tls_summary.get("certificate_source") == "live"
            else tls_summary.get("certificate_source")
        )],
    ]

    story.append(make_table(scope_rows, [48 * mm, 122 * mm]))
    source = tls_summary.get("certificate_source")
    if source:
        notice = (
            "The certificate and negotiated parameters come from the same primary handshake."
            if source == "live"
            else "This historical record contains a local certificate. Its fields do not establish the live peer identity."
        )
        story.append(Paragraph(notice, styles["BodySmall"]))

    # ------------------------------------------------------------------
    # Network discovery
    # ------------------------------------------------------------------

    story.append(Paragraph("3. Network Discovery Results", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "This section shows recorded Nmap evidence for the authorised target.",
            styles["Body"],
        )
    )

    hosts = scan_summary.get("hosts") if isinstance(scan_summary, Mapping) else []
    hosts = hosts if isinstance(hosts, list) else []
    ports = scan_summary.get("ports") if isinstance(scan_summary, Mapping) else []
    ports = ports if isinstance(ports, list) else []

    if hosts:
        host_rows = [["Host", "State", "Latency", "Open ports"]]

        for host in hosts:
            if not isinstance(host, Mapping):
                continue

            host_rows.append(
                [
                    safe_text(host.get("address") or host.get("name")),
                    "Up" if host.get("up") is True else "Down" if host.get("up") is False else "Unknown",
                    safe_text(host.get("latency_seconds")),
                    str(host.get("open_port_count", 0)),
                ]
            )

        story.append(make_table(host_rows, [45 * mm, 30 * mm, 35 * mm, 30 * mm]))

    open_ports = [port for port in ports if isinstance(port, Mapping) and port.get("state") == "open"]

    if scan_summary.get("scanned_ports"):
        story.append(Paragraph(
            "Scanned TCP ports: " + ", ".join(map(str, scan_summary["scanned_ports"])), styles["BodySmall"]
        ))
    if scan_summary.get("state") == "failed":
        story.append(Paragraph("Scan failed. " + safe_text(scan_summary.get("error")), styles["BodySmall"]))
    elif scan_summary.get("state") == "completed" and scan_summary.get("parsed") and not open_ports:
        story.append(Paragraph("Scan completed with no open TCP ports reported.", styles["BodySmall"]))

    if open_ports:
        story.append(Paragraph("Open ports and services", styles["SubHeading"]))
        port_rows = [["Port", "Service", "Product / version details", "Host"]]

        for port in open_ports:
            port_rows.append(
                [
                    f"{port.get('port')}/{port.get('protocol')}",
                    safe_text(("/".join(filter(None, (port.get("tunnel"), port.get("service")))) or "unknown")
                              + (" (tentative)" if port.get("tentative") else "")),
                    Paragraph(safe_text(" · ".join(filter(None, (
                        port.get("product"), port.get("version"), port.get("extra_info")
                    ))) or None), styles["BodySmall"]),
                    safe_text(port.get("host_address") or port.get("host_name")),
                ]
            )

        story.append(make_table(port_rows, [28 * mm, 42 * mm, 62 * mm, 38 * mm]))

    warnings = scan_summary.get("warnings") if isinstance(scan_summary, Mapping) else []
    warnings = warnings if isinstance(warnings, list) else []

    for warning in warnings:
        story.append(Paragraph(f"Warning: {safe_text(warning)}", styles["BodySmall"]))

    if isinstance(scan_raw, Mapping) and isinstance(scan_raw.get("output"), str):
        story.append(Paragraph("Raw Nmap output", styles["SubHeading"]))
        story.append(Preformatted(scan_raw["output"][:12000], styles["CodeBlock"], maxLineLength=96))

    elif scan_raw is None:
        story.append(Paragraph("No Nmap output is available for this assessment.", styles["BodySmall"]))

    # ------------------------------------------------------------------
    # Traffic
    # ------------------------------------------------------------------

    story.append(Paragraph("4. Network Traffic Analysis", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "Current captures are restricted to the "
            "configured web-probe ports. UDP traffic such as DNS is outside the filter.",
            styles["Body"],
        )
    )

    if isinstance(traffic_summary, Mapping):
        packet_count = traffic_summary.get("packet_count")
        protocol_counts = traffic_summary.get("protocol_counts") or {}
        protocol_counts = protocol_counts if isinstance(protocol_counts, Mapping) else {}
        traffic_rows = [
            ["Metric", "Value"],
            ["Packet count", safe_text(packet_count)],
            ["DNS", safe_text(protocol_counts.get("DNS"))],
            ["TCP", safe_text(protocol_counts.get("TCP"))],
            ["HTTP", safe_text(protocol_counts.get("HTTP"))],
            ["HTTPS/TLS", safe_text(protocol_counts.get("HTTPS"))],
            ["Conversations", safe_text(traffic_summary.get("conversation_count"))],
        ]
        story.append(make_table(traffic_rows, [60 * mm, 110 * mm]))
        if protocol_counts and packet_count is not None and isinstance(traffic_summary.get("counts_note"), str):
            story.append(Paragraph(safe_text(traffic_summary["counts_note"]), styles["BodySmall"]))

        distribution = traffic_summary.get("protocol_distribution") or []

        if isinstance(distribution, list) and distribution:
            story.append(Paragraph("Protocol labels by packet", styles["SubHeading"]))
            dist_rows = [["Protocol", "Packets", "Share"]]

            for item in distribution:
                if not isinstance(item, Mapping):
                    continue

                dist_rows.append(
                    [
                        safe_text(item.get("protocol")),
                        str(item.get("count", 0)),
                        f"{float(item.get('share', 0)) * 100:.1f}%",
                    ]
                )

            story.append(make_table(dist_rows, [50 * mm, 40 * mm, 40 * mm]))

        conversations = traffic_summary.get("top_conversations") or []

        if isinstance(conversations, list) and conversations:
            story.append(Paragraph("Top conversations", styles["SubHeading"]))
            conv_rows = [["Source", "Destination", "Packets", "Protocols"]]

            for item in conversations[:10]:
                if not isinstance(item, Mapping):
                    continue

                conv_rows.append(
                    [
                        safe_text(item.get("source")),
                        safe_text(item.get("destination")),
                        str(item.get("packets", 0)),
                        safe_text(", ".join(item.get("protocols") or [])),
                    ]
                )

            story.append(make_table(conv_rows, [52 * mm, 52 * mm, 22 * mm, 44 * mm]))

    # ------------------------------------------------------------------
    # TLS
    # ------------------------------------------------------------------

    story.append(Paragraph("5. TLS Security Assessment", styles["SectionHeading"]))

    certificate = tls_summary.get("certificate") if isinstance(tls_summary, Mapping) else None
    certificate = certificate if isinstance(certificate, Mapping) else {}
    connection = tls_summary.get("connection") if isinstance(tls_summary, Mapping) else None
    connection = connection if isinstance(connection, Mapping) else {}
    protocols = tls_summary.get("protocols") if isinstance(tls_summary, Mapping) else None
    protocols = protocols if isinstance(protocols, list) else []

    cert_rows = [
        ["Property", "Observed value"],
        ["Subject", safe_text(certificate.get("subject"))],
        ["Issuer", safe_text(certificate.get("issuer"))],
        ["Valid from", safe_text(certificate.get("valid_from"))],
        ["Valid until", safe_text(certificate.get("valid_until"))],
        ["Validity state", safe_text(certificate.get("validity_state"))],
        ["Days remaining", safe_text(certificate.get("days_remaining"))],
        ["Serial number", safe_text(certificate.get("serial_number"))],
        ["SHA-256 fingerprint", safe_text(certificate.get("sha256_fingerprint"))],
        ["Public key", f"{safe_text(certificate.get('public_key_bits'))} bits ({safe_text(certificate.get('public_key_algorithm'))})"],
        ["Signature algorithm", safe_text(certificate.get("signature_algorithm"))],
        ["Subject alternative names", safe_text(", ".join(item.get("value", "") for item in (certificate.get("subject_alt_names") or []) if isinstance(item, Mapping)))],
        ["CA", safe_text(certificate.get("ca"))],
        ["Self-signed", safe_text(certificate.get("self_signed"))],
        ["Certificate source", safe_text(
            "Live target, primary handshake" if tls_summary.get("certificate_source") == "live"
            else tls_summary.get("certificate_source")
        )],
        ["Target identity", safe_text(certificate.get("identity"))],
    ]

    story.append(make_table(
        [cert_rows[0], *[(label, Paragraph(value, styles["BodySmall"])) for label, value in cert_rows[1:]]],
        [55 * mm, 115 * mm],
    ))

    connection_rows = [
        ["Property", "Observed value"],
        ["Host", safe_text(connection.get("host"))],
        ["Destination", safe_text(connection.get("destination_ip") or connection.get("connected_ip"))],
        ["Port", safe_text(connection.get("port"))],
        ["Collected at", safe_text(tls_summary.get("collected_at"))],
        ["OpenSSL peer verification", safe_text(connection.get("peer_verification"))],
        ["Verification detail", safe_text(connection.get("verification_detail"))],
        ["Failure reason", safe_text(tls_summary.get("failure_reason"))],
        ["Protocol", safe_text(connection.get("protocol"))],
        ["Cipher suite", safe_text(connection.get("cipher"))],
        ["Handshake", {True: "Completed", False: "Did not complete"}.get(connection.get("connected"), "Not available")],
    ]

    story.append(Paragraph("Live TLS connection", styles["SubHeading"]))
    story.append(make_table(connection_rows, [55 * mm, 115 * mm]))

    if protocols:
        story.append(Paragraph("TLS protocol compatibility", styles["SubHeading"]))
        protocol_rows = [["Version", "Result", "Negotiated protocol", "Cipher suite", "Reason"]]

        for item in protocols:
            if not isinstance(item, Mapping):
                continue

            protocol_rows.append(
                [
                    _plain_text(item.get("version")),
                    "Supported" if item.get("state") == "supported" else "Version rejected" if item.get("reason") == "protocol_rejected"
                    else "Not negotiated" if item.get("state") == "not_offered" else "Inconclusive",
                    _plain_text(item.get("protocol") if item.get("state") == "supported" else None),
                    _plain_text(item.get("cipher") if item.get("state") == "supported" else None),
                    _plain_text(item.get("reason")),
                ]
            )

        story.append(_literal_table(protocol_rows, [23 * mm, 31 * mm, 34 * mm, 46 * mm, 36 * mm], styles["BodySmall"]))

    # ------------------------------------------------------------------
    # Findings
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # HTTP security
    # ------------------------------------------------------------------

    story.append(Paragraph("6. HTTP Security Analysis", styles["SectionHeading"]))

    http_summary = analysis.get("http") if isinstance(analysis, Mapping) else None
    if not isinstance(http_summary, Mapping):
        http_summary = {"state": modules.get("http", {}).get("state", "not_run")}
    http_summary = http_evidence_view(redact_http_cookie_values(http_summary))
    http_raw = raw.get("http") if isinstance(raw, Mapping) else None
    http_raw = http_raw if isinstance(http_raw, Mapping) else {}

    # A header the collector checked and did not find is reported as absent.
    # Only a module that did not complete leaves the value unknown.
    headers_observed = http_summary.get("state") == "completed" and isinstance(http_summary.get("headers"), Mapping)

    def http_absent(value: object, *, checked: bool) -> str:
        if value is None:
            return "Absent from response" if checked else _plain_text(value)

        return "(empty)" if value == "" else _plain_text(value)

    http_rows = [
        ["Property", "Observed value"],
        ["Module state", _module_state_text(str(http_summary.get("state") or module_state("http", http_raw)))],
        ["Initial URL", _plain_text(http_summary.get("initial_url") or http_raw.get("initial_url"))],
        ["Final request URL" if "last_request_url" in http_summary or http_summary.get("state") == "completed"
         else "Last recorded URL", _plain_text(http_summary.get("last_request_url", http_summary.get("final_url")))],
        ["Response URL", _plain_text(http_summary.get("response_url"))],
        ["Status code", _plain_text(http_summary.get("status_code"))],
        ["Redirects", _plain_text(http_summary.get("redirect_count"))],
        ["Server", http_absent(http_summary.get("server"), checked=headers_observed and "server" in http_summary["headers"])],
        ["X-Powered-By", http_absent(http_summary.get("powered_by"), checked=headers_observed and "x-powered-by" in http_summary["headers"])],
        ["Allowed methods", http_summary["allowed_methods_text"]],
        ["OPTIONS status", _plain_text(http_summary.get("options_status"))],
        ["Response bytes", _plain_text(http_summary.get("response_bytes_read"))
         + (" (truncated)" if http_summary.get("truncated") is True else "")],
    ]

    story.append(_literal_table(http_rows, [55 * mm, 115 * mm], styles["BodySmall"]))

    if http_summary.get("redirect_loop"):
        story.append(Paragraph("A redirect loop was observed during HTTP collection.", styles["BodySmall"]))

    redirects = http_summary.get("redirects") or []

    if isinstance(redirects, list) and redirects:
        story.append(Paragraph("Redirect chain", styles["SubHeading"]))
        redirect_rows = [["Response URL", "Status", "Location", "Destination"]]

        for item in redirects:
            if not isinstance(item, Mapping):
                continue

            redirect_rows.append(
                [
                    Paragraph(safe_text(item.get("source_url")), styles["BodySmall"]),
                    str(item.get("status_code")),
                    Paragraph(safe_text(item.get("location")), styles["BodySmall"]),
                    Paragraph(safe_text(item.get("url")), styles["BodySmall"]),
                ]
            )

        story.append(make_table(redirect_rows, [56 * mm, 17 * mm, 41 * mm, 56 * mm], split_in_row=True))

    security_headers = http_summary.get("headers") or {}

    if isinstance(security_headers, Mapping) and security_headers:
        story.append(Paragraph("Security-relevant response headers", styles["SubHeading"]))
        header_rows = [["Header", "Value"]]

        for key, value in sorted(security_headers.items()):
            header_rows.append([_plain_text(key), http_absent(value, checked=headers_observed)])

        story.append(_literal_table(header_rows, [55 * mm, 115 * mm], styles["BodySmall"]))

    cookies = http_summary.get("cookies") or []

    if isinstance(cookies, list) and cookies:
        def cookie_flag(value):
            return {True: "Yes", False: "No"}[value] if type(value) is bool else "Not available"

        story.append(Paragraph("Cookie security attributes", styles["SubHeading"]))
        cookie_rows = [["Cookie", "Secure", "HttpOnly", "SameSite"]]

        for cookie in cookies:
            if not isinstance(cookie, Mapping):
                continue

            cookie_rows.append(
                [
                    _plain_text(cookie.get("name")),
                    cookie_flag(cookie.get("secure")),
                    cookie_flag(cookie.get("httponly")),
                    "Missing" if "samesite" in cookie and cookie["samesite"] is None else _plain_text(cookie.get("samesite")),
                ]
            )

        story.append(_literal_table(cookie_rows, [55 * mm, 30 * mm, 30 * mm, 55 * mm], styles["BodySmall"]))

    http_error = http_summary.get("collection_error") or http_summary.get("error") or http_raw.get("collection_error")
    if isinstance(http_error, str) and http_error:
        story.append(Paragraph(f"Collection error: {safe_text(http_error)}", styles["BodySmall"]))

    story.append(Paragraph("7. Security Findings", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "Only checks with direct evidence are reported as findings. "
            "Observations are listed separately and do not carry a severity.",
            styles["Body"],
        )
    )

    sorted_findings = sorted(
        [item for item in findings if isinstance(item, Mapping)],
        key=lambda item: SEVERITY_RANK.get(str(item.get("severity")).lower(), 0),
        reverse=True,
    )

    if not sorted_findings:
        story.append(Paragraph("No confirmed findings were produced by the implemented checks.", styles["Body"]))
    else:
        for index, finding in enumerate(sorted_findings, 1):
            severity = str(finding.get("severity") or "info").lower()
            color = _severity_color(severity)
            module = str(finding.get("module") or "unknown")
            affected = _affected_component(finding, target)
            evidence = finding.get("evidence")

            flowables = [
                Paragraph(f"{index}. {safe_text(finding.get('title'))}", styles["SubHeading"]),
                Paragraph(
                    f'<font color="{color}"><b>{escape(severity.upper())}</b></font>  \u00b7  {_module_label(module)}',
                    styles["BodySmall"],
                ),
                Paragraph("Description", styles["Label"]),
                Paragraph(safe_text(finding.get("description")), styles["Body"]),
                Paragraph("Affected component", styles["Label"]),
                Paragraph(safe_text(affected), styles["Body"]),
                Paragraph("Evidence", styles["Label"]),
                _evidence_table(evidence),
                Paragraph("Recommendation", styles["Label"]),
                Paragraph(safe_text(finding.get("recommendation")), styles["Body"]),
                Paragraph("Verification", styles["Label"]),
                Paragraph(safe_text(finding.get("verification")), styles["BodySmall"]),
                Spacer(1, 4 * mm),
            ]

            story.append(KeepTogether(flowables))

    # ------------------------------------------------------------------
    # Observations
    # ------------------------------------------------------------------

    story.append(Paragraph("8. Observations", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "Observations are notable facts. They are context, not confirmed "
            "vulnerabilities, and carry no severity.",
            styles["Body"],
        )
    )

    valid_observations = [item for item in observations if isinstance(item, Mapping)]

    if not valid_observations:
        story.append(Paragraph("No observations were recorded.", styles["BodySmall"]))
    else:
        for observation in valid_observations:
            flowables = [
                Paragraph(safe_text(observation.get("title")), styles["SubHeading"]),
                Paragraph(
                    f"{safe_text(observation.get('category'))} \u00b7 {_module_label(str(observation.get('module') or 'unknown'))}",
                    styles["BodySmall"],
                ),
                Paragraph(safe_text(observation.get("description")), styles["Body"]),
                Paragraph("Implication", styles["Label"]),
                Paragraph(safe_text(observation.get("implication")), styles["Body"]),
                Paragraph("Guidance", styles["Label"]),
                Paragraph(safe_text(observation.get("guidance")), styles["Body"]),
                Paragraph("Evidence", styles["Label"]),
                _evidence_table(observation.get("evidence")),
                Spacer(1, 4 * mm),
            ]

            story.append(KeepTogether(flowables))

    # ------------------------------------------------------------------
    # Remediation
    # ------------------------------------------------------------------

    story.append(Paragraph("9. Remediation Recommendations", styles["SectionHeading"]))

    recommendations = []

    for finding in sorted_findings:
        recommendation = finding.get("recommendation")

        if isinstance(recommendation, str) and recommendation.strip():
            recommendations.append(recommendation.strip())

    if not recommendations:
        story.append(Paragraph("No remediation recommendations were generated by the implemented checks.", styles["Body"]))
    else:
        for recommendation in dict.fromkeys(recommendations):
            story.append(Paragraph(f"\u2022  {safe_text(recommendation)}", styles["BulletItem"]))

    # ------------------------------------------------------------------
    # Coverage gaps
    # ------------------------------------------------------------------

    story.append(Paragraph("10. Coverage Gaps and Limitations", styles["SectionHeading"]))
    story.append(
        Paragraph(
            "The following items are not tested by WebRecon. Absence of a "
            "finding says nothing about them.",
            styles["Body"],
        )
    )

    if coverage_gaps:
        gap_rows = [["ID", "Module", "Gap"]]

        for gap in coverage_gaps:
            if not isinstance(gap, Mapping):
                continue

            gap_rows.append(
                [
                    safe_text(gap.get("id")),
                    _module_label(str(gap.get("module") or "unknown")),
                    safe_text(gap.get("description") or gap.get("title")),
                ]
            )

        story.append(make_table(gap_rows, [24 * mm, 34 * mm, 112 * mm]))

    status_counts = _status_counts(checks)

    if status_counts:
        story.append(Paragraph("Check status counts", styles["SubHeading"]))
        story.append(
            make_table(
                [["Status", "Count", "Meaning"]]
                + [
                    [
                        status.replace("_", " ").title(),
                        str(count),
                        safe_text(STATUS_DEFINITIONS.get(status, {}).get("definition")),
                    ]
                    for status, count in sorted(status_counts.items())
                ],
                [34 * mm, 18 * mm, 118 * mm],
            )
        )

    # ------------------------------------------------------------------
    # Technical appendix
    # ------------------------------------------------------------------

    story.append(PageBreak())
    story.append(Paragraph("11. Technical Appendix", styles["SectionHeading"]))

    story.append(Paragraph("Module timing and state", styles["SubHeading"]))
    timing_rows = [["Module", "State", "Started", "Completed", "Duration (s)"]]

    for name in MODULE_NAMES:
        module = modules.get(name) if isinstance(modules, Mapping) else None
        module = module if isinstance(module, Mapping) else {}
        timing_rows.append(
            [
                _module_label(name),
                _module_state_text(str(module.get("state") or module_state(name, raw.get(name)))),
                safe_text(module.get("started_at")),
                safe_text(module.get("completed_at")),
                safe_text(module.get("duration_seconds")),
            ]
        )

    story.append(make_table(timing_rows, [34 * mm, 28 * mm, 38 * mm, 38 * mm, 32 * mm]))

    story.append(Paragraph("Assessment identity", styles["SubHeading"]))
    identity_rows = [
        ["Field", "Value"],
        ["Assessment ID", safe_text(assessment.get("assessment_id"))],
        ["Target", safe_text(target)],
        ["Target type", safe_text(assessment.get("target_kind"))],
        ["Status", status],
        ["Complete", "Yes" if assessment.get("complete") is True else "No"],
        ["Engine version", safe_text(assessment.get("engine_version"))],
        ["Findings ID", safe_text(assessment.get("findings_id"))],
        ["As of", safe_text(as_of)],
    ]
    story.append(make_table(identity_rows, [48 * mm, 122 * mm]))

    nmap_hosts = scan_summary.get("hosts") if isinstance(scan_summary, Mapping) else []
    nmap_hosts = nmap_hosts if isinstance(nmap_hosts, list) else []

    if nmap_hosts:
        story.append(Paragraph("Nmap host details", styles["SubHeading"]))
        host_detail_rows = [["Host", "Up", "Latency (s)", "Open ports", "Not shown"]]

        for host in nmap_hosts:
            if not isinstance(host, Mapping):
                continue

            not_shown = host.get("not_shown") or []
            not_shown_text = ", ".join(
                f"{item.get('count')} {item.get('state')}" for item in not_shown if isinstance(item, Mapping)
            )

            host_detail_rows.append(
                [
                    safe_text(host.get("address") or host.get("name")),
                    "Yes" if host.get("up") is True else "No" if host.get("up") is False else "Unknown",
                    safe_text(host.get("latency_seconds")),
                    str(host.get("open_port_count", 0)),
                    safe_text(not_shown_text or "None"),
                ]
            )

        story.append(make_table(host_detail_rows, [34 * mm, 18 * mm, 28 * mm, 24 * mm, 66 * mm]))

    if isinstance(scan_raw, Mapping) and isinstance(scan_raw.get("output"), str):
        story.append(Paragraph("Raw Nmap output", styles["SubHeading"]))
        story.append(Preformatted(scan_raw["output"][:12000], styles["CodeBlock"], maxLineLength=96))

    tls_raw_cert = tls_raw.get("raw_certificate") if isinstance(tls_raw, Mapping) else None

    if isinstance(tls_raw_cert, str):
        story.append(Paragraph("Raw certificate text", styles["SubHeading"]))
        story.append(Preformatted(tls_raw_cert[:12000], styles["CodeBlock"], maxLineLength=96))

    document = SimpleDocTemplate(
        destination,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=22 * mm,
        title="WebRecon Security Assessment Report",
        author="WebRecon",
    )

    document.build(story, onFirstPage=_on_page, onLaterPages=_on_page)


def generate_report(*args, **kwargs):
    """Generate a PDF report.

    Supported forms:
    * ``generate_report(scan_result, traffic_result, tls_result)``
    * ``generate_report(assessment)``
    * ``generate_report(assessment_id="WRA-...")``
    * keyword forms such as ``assessment=``, ``scan_result=`` and
      ``output_path=``. Pass ``output_stream=`` to render to a caller-owned
      BytesIO without creating a report file.

    Raises ``ReportBackendUnavailable`` when the optional PDF renderer is not
    installed in the running interpreter, so callers can report a clear
    service-unavailable condition instead of a generic failure.
    """

    if not PDF_BACKEND_AVAILABLE:
        raise ReportBackendUnavailable(
            "The PDF rendering dependency (reportlab) is not installed in "
            "the Python environment running WebRecon"
            + (f": {PDF_BACKEND_ERROR}." if PDF_BACKEND_ERROR else ".")
        )

    assessment = kwargs.pop("assessment", None)
    assessment_id = kwargs.pop("assessment_id", None)
    target = kwargs.pop("target", None)
    meta = kwargs.pop("meta", None)
    as_of = kwargs.pop("as_of", None)
    scan_result = kwargs.pop("scan_result", None)
    traffic_result = kwargs.pop("traffic_result", None)
    tls_result = kwargs.pop("tls_result", None)
    http_result = kwargs.pop("http_result", None)
    output_path = kwargs.pop("output_path", None)
    output_stream = kwargs.pop("output_stream", None)
    report_path = kwargs.pop("report_path", None)
    destination = output_path or report_path
    if output_stream is not None and (not isinstance(output_stream, BytesIO) or destination is not None):
        raise ValueError("Supply a BytesIO stream or a path for PDF output.")

    if len(args) == 1 and isinstance(args[0], str) and ASSESSMENT_ID_RE.fullmatch(
        args[0]
    ):
        assessment_id = args[0]

    elif len(args) == 1:
        candidate = _assessment_view(args[0])

        if candidate and any(
            key in candidate
            for key in ("findings", "analysis", "modules", "assessment_id", "target", "as_of")
        ):
            assessment = args[0]
        else:
            scan_result = args[0]

    elif len(args) >= 1:
        if scan_result is None:
            scan_result = args[0]
        if len(args) >= 2 and traffic_result is None:
            traffic_result = args[1]
        if len(args) >= 3 and tls_result is None:
            tls_result = args[2]

    assessment_view, raw = _normalize_report_input(
        assessment=assessment,
        assessment_id=assessment_id,
        target=target,
        meta=meta,
        as_of=as_of,
        scan_result=scan_result,
        traffic_result=traffic_result,
        tls_result=tls_result,
        http_result=http_result,
    )

    if output_stream is not None:
        _build_pdf(output_stream, assessment_view, raw)
        return output_stream

    if destination is None:
        safe_id = safe_filename(assessment_view.get("assessment_id") or "current")
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        destination = REPORT_DIR / f"WebRecon_Report_{safe_id}_{timestamp}_{uuid4().hex}.pdf"

    destination = Path(destination)
    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    destination.parent.mkdir(parents=True, exist_ok=True)

    _build_pdf(str(destination), assessment_view, raw)

    return str(destination)
