"""MODULE 7: Professional PDF Vulnerability Assessment Report Generator."""

from __future__ import annotations

import io
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#dc2626"),
    "High": colors.HexColor("#ea580c"),
    "Medium": colors.HexColor("#d97706"),
    "Low": colors.HexColor("#2563eb"),
    "Informational": colors.HexColor("#475569"),
}


def _safe_para(text: Any, style: ParagraphStyle) -> Paragraph:
    """Escape XML special characters so arbitrary service banners cannot break ReportLab."""
    raw = "" if text is None else str(text)
    escaped = escape(raw).replace("\n", "<br/>")
    return Paragraph(escaped, style)


def generate_pdf_report_bytes(scan_detail: dict[str, Any]) -> bytes:
    """Render a complete, structured PDF VAPT report into an in-memory byte buffer."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=f"NetShield VAPT Report - Scan #{scan_detail['id']}",
        author="NetShield Network VAPT Platform",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "NetShieldTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "NetShieldH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#0f4c81"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "NetShieldBody",
        parent=styles["BodyText"],
        fontSize=8.8,
        leading=12,
        textColor=colors.HexColor("#1e293b"),
    )
    cell_style = ParagraphStyle(
        "NetShieldCell",
        parent=styles["BodyText"],
        fontSize=8,
        leading=10.5,
        textColor=colors.HexColor("#0f172a"),
    )
    header_cell_style = ParagraphStyle(
        "NetShieldHeaderCell",
        parent=styles["BodyText"],
        fontSize=8.2,
        leading=10.5,
        textColor=colors.white,
        fontName="Helvetica-Bold",
    )

    story: list[Any] = []
    summary = scan_detail.get("summary") or {}
    sev_counts = summary.get("severity_counts") or {}

    # 1. Cover Header & Authorized Target Metadata
    story.append(_safe_para("NetShield – Network Vulnerability Assessment Report", title_style))
    story.append(
        _safe_para(
            "Authorized Defensive Security Assessment | Non-Exploitative Audit Evidence",
            body_style,
        )
    )
    story.append(Spacer(1, 0.35 * cm))

    meta_rows = [
        [_safe_para("Field", header_cell_style), _safe_para("Value", header_cell_style)],
        [_safe_para("Project Name", cell_style), _safe_para("NetShield Network VAPT", cell_style)],
        [_safe_para("Scan ID & Type", cell_style), _safe_para(f"#{scan_detail['id']} ({scan_detail['scan_type']})", cell_style)],
        [_safe_para("Authorized Target", cell_style), _safe_para(f"{scan_detail['normalized_target']} [{scan_detail['scope_label']}]", cell_style)],
        [_safe_para("Authorization Confirmed", cell_style), _safe_para(f"Yes (Confirmed by {scan_detail.get('authorized_by', 'local-operator')})", cell_style)],
        [_safe_para("Scan Engine", cell_style), _safe_para(scan_detail.get("engine_used", "unknown"), cell_style)],
        [_safe_para("Started / Completed", cell_style), _safe_para(f"{scan_detail.get('started_at', '-')}  ->  {scan_detail.get('completed_at') or '-'}", cell_style)],
        [_safe_para("Status", cell_style), _safe_para(str(scan_detail.get("status", "-")).upper(), cell_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[5.0 * cm, 13.0 * cm])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)

    # 2. Overall Security Summary
    story.append(_safe_para("1. Executive Security Summary", h2_style))
    summary_rows = [
        [
            _safe_para("Active Hosts", header_cell_style),
            _safe_para("Open Ports", header_cell_style),
            _safe_para("Services", header_cell_style),
            _safe_para("Critical", header_cell_style),
            _safe_para("High", header_cell_style),
            _safe_para("Medium", header_cell_style),
            _safe_para("Low", header_cell_style),
            _safe_para("Info", header_cell_style),
        ],
        [
            _safe_para(summary.get("active_hosts", 0), cell_style),
            _safe_para(summary.get("open_ports", 0), cell_style),
            _safe_para(summary.get("services_detected", 0), cell_style),
            _safe_para(sev_counts.get("Critical", 0), cell_style),
            _safe_para(sev_counts.get("High", 0), cell_style),
            _safe_para(sev_counts.get("Medium", 0), cell_style),
            _safe_para(sev_counts.get("Low", 0), cell_style),
            _safe_para(sev_counts.get("Informational", 0), cell_style),
        ],
    ]
    sum_table = Table(summary_rows, colWidths=[2.25 * cm] * 8)
    sum_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f4c81")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(sum_table)
    story.append(Spacer(1, 0.25 * cm))
    story.append(
        _safe_para(
            "Methodology Note: Open ports alone are classified strictly as Informational unless "
            "service banner/version evidence indicates a confirmed misconfiguration or CVE version match.",
            body_style,
        )
    )

    # 3. Discovered Hosts
    story.append(_safe_para("2. Discovered Hosts", h2_style))
    hosts = scan_detail.get("hosts") or []
    if hosts:
        host_rows = [
            [
                _safe_para("IP Address", header_cell_style),
                _safe_para("Hostname", header_cell_style),
                _safe_para("Status", header_cell_style),
                _safe_para("MAC / Vendor", header_cell_style),
            ]
        ]
        for h in hosts:
            mac_vendor = " ".join(x for x in (h.get("mac_address"), h.get("vendor")) if x) or "-"
            host_rows.append(
                [
                    _safe_para(h.get("ip_address", ""), cell_style),
                    _safe_para(h.get("hostname") or "-", cell_style),
                    _safe_para(h.get("status", "up"), cell_style),
                    _safe_para(mac_vendor, cell_style),
                ]
            )
        ht = Table(host_rows, colWidths=[3.8 * cm, 4.8 * cm, 2.2 * cm, 7.2 * cm])
        ht.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(ht)
    else:
        story.append(_safe_para("No active hosts recorded in this scan.", body_style))

    # 4. Open Ports & Detected Services
    story.append(_safe_para("3. Open Ports & Detected Services", h2_style))
    open_ports = [p for p in (scan_detail.get("ports") or []) if p.get("state") == "open"]
    if open_ports:
        port_rows = [
            [
                _safe_para("Host", header_cell_style),
                _safe_para("Port/Proto", header_cell_style),
                _safe_para("Service", header_cell_style),
                _safe_para("Product & Version", header_cell_style),
                _safe_para("Exposure Category", header_cell_style),
            ]
        ]
        for p in open_ports:
            prod_ver = " ".join(x for x in (p.get("product"), p.get("version")) if x) or (p.get("banner") or "-")
            port_rows.append(
                [
                    _safe_para(p.get("ip_address", ""), cell_style),
                    _safe_para(f"{p['port_number']}/{p['protocol']}", cell_style),
                    _safe_para(p.get("service_name") or "unknown", cell_style),
                    _safe_para(prod_ver, cell_style),
                    _safe_para(p.get("exposure_category", "General"), cell_style),
                ]
            )
        pt = Table(port_rows, colWidths=[3.2 * cm, 2.5 * cm, 2.5 * cm, 5.2 * cm, 4.6 * cm])
        pt.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("PADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(pt)
    else:
        story.append(_safe_para("No open ports detected in this scan.", body_style))

    # 5. Vulnerability Details & Remediation Recommendations
    story.append(_safe_para("4. Vulnerability Findings & Remediation Guidance", h2_style))
    vulns = scan_detail.get("vulnerabilities") or []
    if vulns:
        for idx, v in enumerate(vulns, start=1):
            sev = v.get("severity", "Informational")
            sev_color = SEVERITY_COLORS.get(sev, colors.HexColor("#475569"))
            cve_label = v.get("cve_id") or "No CVE Mapped"
            cvss_label = f"CVSS {v['cvss_score']}" if v.get("cvss_score") is not None else "N/A"
            port_label = f"{v['ip_address']}:{v['port_number']}/{v['protocol']}" if v.get("port_number") else v["ip_address"]

            finding_rows = [
                [
                    _safe_para(f"Finding #{idx}: {v['title']}", header_cell_style),
                    _safe_para(f"{sev.upper()} | {v.get('confidence', '')}", header_cell_style),
                ],
                [
                    _safe_para("Target / Reference", cell_style),
                    _safe_para(f"{port_label} | {cve_label} ({cvss_label})", cell_style),
                ],
                [
                    _safe_para("Evidence", cell_style),
                    _safe_para(v.get("evidence", ""), cell_style),
                ],
                [
                    _safe_para("Severity Reason", cell_style),
                    _safe_para(v.get("severity_reason", ""), cell_style),
                ],
                [
                    _safe_para("Issue & Danger", cell_style),
                    _safe_para(f"{v.get('issue_meaning', '')} {v.get('why_dangerous', '')}", cell_style),
                ],
                [
                    _safe_para("Potential Impact", cell_style),
                    _safe_para(v.get("potential_impact", ""), cell_style),
                ],
                [
                    _safe_para("How to Fix", cell_style),
                    _safe_para(v.get("remediation_steps", ""), cell_style),
                ],
                [
                    _safe_para("How to Verify", cell_style),
                    _safe_para(v.get("verification_steps", ""), cell_style),
                ],
            ]
            ft = Table(finding_rows, colWidths=[3.8 * cm, 14.2 * cm])
            ft.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), sev_color),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("PADDING", (0, 0), (-1, -1), 5),
                    ]
                )
            )
            story.append(ft)
            story.append(Spacer(1, 0.3 * cm))
    else:
        story.append(
            _safe_para(
                "No vulnerability findings recorded (scan may be Discovery/Port-only or zero open ports exposed).",
                body_style,
            )
        )

    doc.build(story)
    return buffer.getvalue()
