import re
from pathlib import Path
from datetime import datetime

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak,
    Preformatted
)
from xml.sax.saxutils import escape


BASE_DIR = Path(__file__).resolve().parent.parent
REPORT_DIR = BASE_DIR / "reports"


def safe_text(value):
    """Safely format dynamic data for ReportLab paragraphs."""
    return escape(str(value if value is not None else "Not available"))


def make_table(data, widths=None):

    table = Table(data, colWidths=widths, repeatRows=1)

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTNAME", (0, 1), (-1, -1), "Helvetica"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#f1f5f9")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
    ]))

    return table


def generate_report(scan_result, traffic_result, tls_result):

    REPORT_DIR.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    report_path = REPORT_DIR / f"WebRecon_Report_{timestamp}.pdf"

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="CoverTitle",
        parent=styles["Title"],
        fontSize=25,
        leading=32,
        textColor=colors.HexColor("#0f172a"),
        alignment=TA_CENTER,
        spaceAfter=15
    ))

    styles.add(ParagraphStyle(
        name="SectionHeading",
        parent=styles["Heading1"],
        fontSize=15,
        textColor=colors.HexColor("#1d4ed8"),
        spaceBefore=14,
        spaceAfter=9
    ))

    styles.add(ParagraphStyle(
        name="SubHeading",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#334155"),
        spaceBefore=9,
        spaceAfter=6
    ))

    styles.add(ParagraphStyle(
        name="BodySmall",
        parent=styles["BodyText"],
        fontSize=8,
        leading=12,
        spaceAfter=5
    ))

    styles.add(ParagraphStyle(
        name="CodeBlock",
        fontName="Courier",
        fontSize=7,
        leading=9,
        backColor=colors.HexColor("#f1f5f9"),
        borderPadding=8
    ))

    story = []

    # ----------------------------------
    # COVER PAGE
    # ----------------------------------

    story.append(Spacer(1, 35 * mm))

    story.append(Paragraph(
        "WEBRECON",
        styles["CoverTitle"]
    ))

    story.append(Paragraph(
        "Web Server Discovery, Network Traffic Analysis "
        "and TLS Security Assessment",
        styles["Heading2"]
    ))

    story.append(Spacer(1, 15 * mm))

    story.append(Paragraph(
        "SECURITY ASSESSMENT REPORT",
        ParagraphStyle(
            "CoverSubtitle",
            parent=styles["Heading2"],
            alignment=TA_CENTER,
            textColor=colors.HexColor("#2563eb")
        )
    ))

    story.append(Spacer(1, 10 * mm))

    story.append(Paragraph(
        f"Generated: {datetime.now().strftime('%d %B %Y, %H:%M:%S')}",
        styles["BodyText"]
    ))

    story.append(Paragraph(
        "Assessment Target: 127.0.0.1",
        styles["BodyText"]
    ))

    story.append(Spacer(1, 20 * mm))

    story.append(Paragraph(
        "Assessment Tools: Nmap | TShark | OpenSSL",
        styles["BodyText"]
    ))

    story.append(PageBreak())

    # ----------------------------------
    # EXECUTIVE SUMMARY
    # ----------------------------------

    story.append(Paragraph(
        "1. Executive Summary",
        styles["SectionHeading"]
    ))

    packet_count = traffic_result.get("packet_count", 0)
    protocol_counts = traffic_result.get("protocol_counts", {})

    protocol_tests = tls_result.get("protocol_tests", [])

    supported_versions = [
        test["version"]
        for test in protocol_tests
        if test.get("supported")
    ]

    summary_data = [
        ["Assessment Area", "Result"],
        ["Nmap Service Discovery",
         "Completed" if scan_result.get("success") else "Failed"],
        ["Traffic Capture",
         f"{packet_count} packets captured"],
        ["DNS Packets", str(protocol_counts.get("DNS", 0))],
        ["TCP Packets", str(protocol_counts.get("TCP", 0))],
        ["HTTP Packets", str(protocol_counts.get("HTTP", 0))],
        ["HTTPS/TLS Packets", str(protocol_counts.get("HTTPS", 0))],
        ["Supported TLS Versions",
         ", ".join(supported_versions) if supported_versions else "None detected"]
    ]

    story.append(make_table(
        summary_data,
        [65 * mm, 105 * mm]
    ))

    # ----------------------------------
    # NMAP RESULTS
    # ----------------------------------

    story.append(Paragraph(
        "2. Web Service Discovery - Nmap",
        styles["SectionHeading"]
    ))

    if scan_result.get("success"):

        story.append(Paragraph(
            "Nmap was used to identify open ports and running services "
            "on the authorized local target.",
            styles["BodySmall"]
        ))

        nmap_output = scan_result.get("output", "No output available.")

        story.append(Preformatted(
            nmap_output[:12000],
            styles["CodeBlock"]
        ))

    else:

        story.append(Paragraph(
            f"Nmap scan failed: {safe_text(scan_result.get('error'))}",
            styles["BodySmall"]
        ))

    # ----------------------------------
    # NETWORK TRAFFIC
    # ----------------------------------

    story.append(Paragraph(
        "3. Network Traffic Analysis - TShark",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "TShark captured and analysed network packets generated "
        "during the local HTTP, HTTPS and DNS tests.",
        styles["BodySmall"]
    ))

    traffic_data = [
        ["Protocol", "Captured Packets"],
        ["DNS", str(protocol_counts.get("DNS", 0))],
        ["TCP", str(protocol_counts.get("TCP", 0))],
        ["HTTP", str(protocol_counts.get("HTTP", 0))],
        ["HTTPS/TLS", str(protocol_counts.get("HTTPS", 0))],
        ["Total", str(packet_count)]
    ]

    story.append(make_table(
        traffic_data,
        [85 * mm, 85 * mm]
    ))

    story.append(Paragraph(
        "DNS Queries",
        styles["SubHeading"]
    ))

    for query in traffic_result.get("dns_queries", [])[:15]:

        story.append(Paragraph(
            safe_text(query),
            styles["BodySmall"]
        ))

    story.append(Paragraph(
        "HTTP Requests",
        styles["SubHeading"]
    ))

    for request in traffic_result.get("http_requests", [])[:15]:

        story.append(Paragraph(
            safe_text(request),
            styles["BodySmall"]
        ))

    story.append(Paragraph(
        "HTTP Responses",
        styles["SubHeading"]
    ))

    for response in traffic_result.get("http_responses", [])[:15]:

        story.append(Paragraph(
            safe_text(response),
            styles["BodySmall"]
        ))

    # ----------------------------------
    # TLS CERTIFICATE ANALYSIS
    # ----------------------------------

    story.append(Paragraph(
        "4. TLS Certificate Assessment - OpenSSL",
        styles["SectionHeading"]
    ))

    certificate = tls_result.get("certificate", {})
    connection = tls_result.get("connection", {})

    certificate_data = [
        ["Certificate Property", "Observed Value"],
        ["Subject", safe_text(certificate.get("subject"))],
        ["Issuer", safe_text(certificate.get("issuer"))],
        ["Valid From", safe_text(certificate.get("valid_from"))],
        ["Valid Until", safe_text(certificate.get("valid_until"))],
        ["Serial Number", safe_text(certificate.get("serial_number"))],
        ["Public Key Size",
         safe_text(certificate.get("public_key_bits")) + " bits"],
        ["Signature Algorithm",
         safe_text(certificate.get("signature_algorithm"))],
        ["Subject Alternative Name",
         safe_text(certificate.get("subject_alt_name"))],
        ["Certificate Authority",
         "CA:" + safe_text(certificate.get("certificate_authority"))],
        ["Self Signed",
         str(certificate.get("self_signed"))],
        ["SHA-256 Fingerprint",
         safe_text(certificate.get("sha256_fingerprint"))]
    ]

    story.append(make_table(
        certificate_data,
        [55 * mm, 115 * mm]
    ))

    # ----------------------------------
    # LIVE TLS CONNECTION
    # ----------------------------------

    story.append(Paragraph(
        "5. Live TLS Connection",
        styles["SectionHeading"]
    ))

    connection_data = [
        ["Property", "Observed Value"],
        ["Host", safe_text(connection.get("host"))],
        ["Port", safe_text(connection.get("port"))],
        ["Protocol", safe_text(connection.get("protocol"))],
        ["Cipher Suite", safe_text(connection.get("cipher"))],
        ["Connection Status",
         "Connected" if connection.get("connected") else "Failed"]
    ]

    story.append(make_table(
        connection_data,
        [55 * mm, 115 * mm]
    ))

    # ----------------------------------
    # TLS VERSION COMPATIBILITY
    # ----------------------------------

    story.append(Paragraph(
        "6. TLS Protocol Compatibility",
        styles["SectionHeading"]
    ))

    compatibility_data = [
        ["TLS Version", "Supported", "Negotiated Protocol", "Cipher Suite"]
    ]

    for test in protocol_tests:

        compatibility_data.append([
            safe_text(test.get("version")),
            "Yes" if test.get("supported") else "No",
            safe_text(test.get("protocol")),
            safe_text(test.get("cipher"))
        ])

    if len(compatibility_data) == 1:
        compatibility_data.append([
            "Not available", "Unknown", "Unknown", "Unknown"
        ])

    story.append(make_table(
        compatibility_data,
        [30 * mm, 25 * mm, 45 * mm, 70 * mm]
    ))

    # ----------------------------------
    # SECURITY FINDINGS
    # ----------------------------------

    story.append(Paragraph(
        "7. Security Findings and Recommendations",
        styles["SectionHeading"]
    ))

    findings = []

    if certificate.get("self_signed"):
        findings.append((
            "Self-signed certificate",
            "The certificate is not trusted by default by external clients. "
            "For production deployment, use a certificate issued by a trusted CA."
        ))

    if certificate.get("certificate_authority") == "TRUE":
        findings.append((
            "CA:TRUE detected",
            "A server certificate should normally use CA:FALSE. "
            "Review the certificate extensions."
        ))

    try:
        key_size = int(certificate.get("public_key_bits", 0))

        if key_size < 2048:
            findings.append((
                "Weak public key",
                "The public key is smaller than 2048 bits. "
                "Use an appropriately strong key."
            ))

    except (ValueError, TypeError):
        pass

    if not connection.get("connected"):
        findings.append((
            "TLS connection failure",
            "The server did not establish a successful TLS connection. "
            "Investigate the server configuration."
        ))

    for test in protocol_tests:

        if not test.get("supported"):
            findings.append((
                f"{test.get('version')} unavailable",
                f"The server did not successfully negotiate {test.get('version')}. "
                "Review protocol compatibility requirements."
            ))

    if not findings:

        findings.append((
            "No listed configuration warnings detected",
            "The implemented checks did not identify any of the listed issues."
        ))

    findings_data = [
        ["Finding", "Recommendation"]
    ]

    for title, recommendation in findings:

        findings_data.append([
            safe_text(title),
            safe_text(recommendation)
        ])

    story.append(make_table(
        findings_data,
        [55 * mm, 115 * mm]
    ))

    # ----------------------------------
    # DISCLAIMER
    # ----------------------------------

    story.append(Spacer(1, 12 * mm))

    story.append(Paragraph(
        "8. Assessment Notes",
        styles["SectionHeading"]
    ))

    story.append(Paragraph(
        "This report documents results collected by WebRecon from its "
        "authorized local laboratory environment. Findings are based on "
        "the checks implemented in the application and do not constitute "
        "a complete security audit or penetration test.",
        styles["BodySmall"]
    ))

    # ----------------------------------
    # GENERATE PDF
    # ----------------------------------

    document = SimpleDocTemplate(
        str(report_path),
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="WebRecon Security Assessment Report",
        author="WebRecon"
    )

    document.build(story)

    return str(report_path)
