
import json
from datetime import datetime
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

NAVY = colors.HexColor("#10243A")
BLUE = colors.HexColor("#2563EB")
LIGHT = colors.HexColor("#F1F5F9")
GRAY = colors.HexColor("#64748B")

SEVERITY_COLORS = {
    "critical": colors.HexColor("#991B1B"),
    "high": colors.HexColor("#DC2626"),
    "medium": colors.HexColor("#B45309"),
    "low": colors.HexColor("#15803D"),
    "informational": colors.HexColor("#2563EB"),
}


def format_date(value):
    try:
        date = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        return date.strftime("%B %d, %Y | %H:%M:%S UTC")
    except (ValueError, TypeError):
        return str(value)


def page_footer(canvas, document):
    canvas.saveState()

    width, height = letter

    canvas.setStrokeColor(BLUE)
    canvas.setLineWidth(1.5)
    canvas.line(40, height - 30, width - 40, height - 30)

    canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
    canvas.setLineWidth(0.5)
    canvas.line(40, 43, width - 40, 43)

    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GRAY)

    canvas.drawString(
        40, 30,
        "CYBROT ThreatLens v0.4 | Investigation Report"
    )

    canvas.drawRightString(
        width - 40, 30,
        f"Page {document.page}"
    )

    canvas.restoreState()


def generate_report(record):
    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=40,
        leftMargin=40,
        topMargin=42,
        bottomMargin=55,
        title="CYBROT ThreatLens Investigation Report",
        author="CYBROT ThreatLens",
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="ReportTitle",
        fontName="Helvetica-Bold",
        fontSize=22,
        leading=26,
        textColor=NAVY,
        spaceAfter=4,
    ))

    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        fontSize=11,
        leading=14,
        textColor=GRAY,
        spaceAfter=12,
    ))

    styles.add(ParagraphStyle(
        name="SectionTitle",
        fontName="Helvetica-Bold",
        fontSize=12,
        leading=15,
        textColor=NAVY,
        spaceBefore=12,
        spaceAfter=6,
        keepWithNext=True,
    ))

    styles.add(ParagraphStyle(
        name="ReportBody",
        fontSize=9,
        leading=12,
        spaceAfter=3,
    ))

    styles.add(ParagraphStyle(
        name="TableHeader",
        fontName="Helvetica-Bold",
        fontSize=9,
        leading=12,
        textColor=colors.white,
    ))

    styles.add(ParagraphStyle(
        name="Disclaimer",
        fontSize=7.5,
        leading=10,
        textColor=GRAY,
        spaceBefore=8,
    ))

    elements = []

    def body(value):
        return Paragraph(
            escape(str(value)),
            styles["ReportBody"]
        )

    case_id = f"CYBROT-TL-{record['id']:04d}"
    module = str(record["module"])
    risk = str(record["risk"])
    score = record["score"]

    severity_color = SEVERITY_COLORS.get(
        risk.lower().strip(), GRAY
    )

    try:
        findings = json.loads(record["findings"])
    except (ValueError, TypeError):
        findings = []

    if not isinstance(findings, list):
        findings = [findings]

    # REPORT HEADER

    elements.append(
        Paragraph("CYBROT ThreatLens", styles["ReportTitle"])
    )

    elements.append(Paragraph(
        "Cybersecurity Threat Investigation Report",
        styles["ReportSubtitle"]
    ))

    # CASE INFORMATION

    details = [
        ["Case ID", body(case_id)],
        ["Investigation Module", body(module)],
        ["Date (UTC)", body(format_date(record["created_at"]))],
        ["Risk Score", body(f"{score}/100")],
        ["Threat Level", risk.upper()],
        ["Assessment Method", body("Automated rule-based analysis")],
    ]

    details_table = Table(
        details,
        colWidths=[145, 375]
    )

    details_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), NAVY),
        ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("BACKGROUND", (1, 0), (1, -1), LIGHT),
        ("BACKGROUND", (1, 4), (1, 4), severity_color),
        ("TEXTCOLOR", (1, 4), (1, 4), colors.white),
        ("FONTNAME", (1, 4), (1, 4), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("GRID", (0, 0), (-1, -1), 0.4,
         colors.HexColor("#CBD5E1")),
    ]))

    elements.append(details_table)
    indicator = record.get("indicator") or ""

    if indicator:
        elements.append(Spacer(1, 8))

        elements.append(body(
            f"Investigated Indicator(s): {indicator}"
        ))

    # EXECUTIVE SUMMARY

    elements.append(Paragraph(
        "1. Executive Summary",
        styles["SectionTitle"]
    ))

    summary = (
        f"The {module} module identified "
        f"{len(findings)} investigation findings. "
        f"The assessment produced a risk score of "
        f"{score}/100 and a threat classification of {risk}. "
        "The results should be reviewed by an investigator "
        "before determining whether malicious activity occurred."
    )

    elements.append(body(summary))

    # INVESTIGATION FINDINGS

    elements.append(Paragraph(
        "2. Investigation Findings",
        styles["SectionTitle"]
    ))

    if findings:
        rows = [[
            Paragraph("No.", styles["TableHeader"]),
            Paragraph("Finding", styles["TableHeader"]),
            Paragraph("Risk Points", styles["TableHeader"]),
        ]]

        for index, finding in enumerate(findings, start=1):

            if isinstance(finding, dict):
                normalized = {
                    str(k).lower().strip(): v
                    for k, v in finding.items()
                }

                description = normalized.get(
                    "finding",
                    normalized.get(
                        "indicator",
                        normalized.get("category", str(finding))
                    )
                )
                if normalized.get("evidence"):
                    description = (
                        f"{description} | Evidence: "
                        f"{normalized['evidence']}"
                    )
                if "matches" in normalized:
                    description = (
                        f"{description}: "
                        f"{normalized['matches']}"
                    )

                points = normalized.get(
                    "risk points",
                    normalized.get(
                        "points",
                        normalized.get("score", "-")
                    )
                )

            else:
                description = str(finding)
                points = "-"

            rows.append([
                body(index),
                body(description),
                body(points),
            ])

        findings_table = Table(
            rows,
            colWidths=[35, 405, 80],
            repeatRows=1,
        )

        findings_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, LIGHT]),
            ("GRID", (0, 0), (-1, -1), 0.4,
             colors.HexColor("#CBD5E1")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))

        elements.append(findings_table)

    else:
        elements.append(body(
            "No matching indicators were identified."
        ))
    # THREAT INTELLIGENCE

    elements.append(Paragraph(
        "3. VirusTotal Threat Intelligence",
        styles["SectionTitle"]
    ))

    try:
        intelligence = json.loads(
            record.get("intelligence") or "{}"
        )
    except (ValueError, TypeError):
        intelligence = {}

    intelligence_rows = []

    if isinstance(intelligence, dict):

        for key, value in intelligence.items():

            if isinstance(value, list):

                for item in value:

                    if isinstance(item, dict):
                        intelligence_rows.append(item)

        if not intelligence_rows and "malicious" in intelligence:
            intelligence_rows.append(intelligence)

    elif isinstance(intelligence, list):
        intelligence_rows = [
            item for item in intelligence
            if isinstance(item, dict)
        ]

    if intelligence_rows:

        headers = [
            "Indicator",
            "Type",
            "Malicious",
            "Suspicious",
            "Harmless",
            "Undetected"
        ]

        intel_table_rows = [[
            Paragraph(
                heading,
                styles["TableHeader"]
            )
            for heading in headers
        ]]

        for item in intelligence_rows:

            normalized = {
                str(k).lower().strip(): v
                for k, v in item.items()
            }

            intel_table_rows.append([
                body(normalized.get("indicator", indicator or "N/A")),
                body(normalized.get("type", "N/A")),
                body(normalized.get("malicious", "N/A")),
                body(normalized.get("suspicious", "N/A")),
                body(normalized.get("harmless", "N/A")),
                body(normalized.get("undetected", "N/A")),
            ])

        intel_table = Table(
            intel_table_rows,
            colWidths=[160, 55, 70, 80, 70, 85],
            repeatRows=1
        )

        intel_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),

            ("ROWBACKGROUNDS", (0, 1), (-1, -1),
             [colors.white, LIGHT]),

            ("GRID", (0, 0), (-1, -1), 0.4,
             colors.HexColor("#CBD5E1")),

            ("VALIGN", (0, 0), (-1, -1), "TOP"),

            ("TOPPADDING", (0, 0), (-1, -1), 6),

            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))

        elements.append(intel_table)

        elements.append(Paragraph(
            "Source: VirusTotal reputation data. "
            "Undetected does not mean safe. "
            "Results require independent validation.",
            styles["Disclaimer"]
        ))

    else:

        elements.append(body(
            "No external threat intelligence was "
            "stored for this investigation."
        ))
    # RECOMMENDED ACTIONS

    elements.append(Paragraph(
        "4. Recommended Actions",
        styles["SectionTitle"]
    ))

    recommendations = [
        "Verify suspicious sources independently.",
        "Avoid opening suspicious links or attachments.",
        "Preserve relevant evidence for further investigation.",
        "Protect credentials and sensitive information.",
        "Escalate suspicious activity to the security team.",
    ]

    for index, action in enumerate(recommendations, start=1):
        elements.append(body(f"{index}. {action}"))

    # ASSESSMENT LIMITATIONS

    elements.append(Paragraph(
        "5. Assessment Limitations",
        styles["SectionTitle"]
    ))

    elements.append(Paragraph(
        "CYBROT ThreatLens is a research and development "
        "prototype. Risk scores are based on automated "
        "heuristic rules and do not represent a verified "
        "probability of malicious activity. A low score "
        "does not guarantee safety. Independent validation "
        "is required.",
        styles["Disclaimer"]
    ))

    document.build(
        elements,
        onFirstPage=page_footer,
        onLaterPages=page_footer,
    )

    buffer.seek(0)
    return buffer.getvalue()
