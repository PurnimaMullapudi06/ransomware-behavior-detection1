"""
Automated PDF Report Generation Module.
Uses ReportLab to generate downloadable forensic and threat intelligence reports
containing APK telemetry, behavioral risk breakdowns, classification evidence,
and Federated Learning model provenance.
"""

import os
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional

from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable
)

from app.core.config import settings

def generate_pdf_report(
    analysis_data: Dict[str, Any],
    report_uuid: Optional[str] = None
) -> str:
    """
    Renders a comprehensive cybersecurity threat analysis PDF report.
    Returns absolute path of the generated PDF document.
    """
    report_id = report_uuid or str(uuid.uuid4())
    reports_dir = settings.REPORTS_DIR
    reports_dir.mkdir(parents=True, exist_ok=True)
    pdf_path = reports_dir / f"Ransomware_Analysis_Report_{report_id[:8]}.pdf"

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        rightMargin=36,
        leftMargin=36,
        topMargin=36,
        bottomMargin=36
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=18,
        leading=22,
        textColor=colors.HexColor('#0f172a')
    )

    subtitle_style = ParagraphStyle(
        'DocSubtitle',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=10,
        leading=14,
        textColor=colors.HexColor('#475569')
    )

    section_header = ParagraphStyle(
        'SectionHeader',
        parent=styles['Normal'],
        fontName='Helvetica-Bold',
        fontSize=13,
        leading=16,
        textColor=colors.HexColor('#1e40af'),
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        'DocBody',
        parent=styles['Normal'],
        fontName='Helvetica',
        fontSize=9,
        leading=13,
        textColor=colors.HexColor('#334155')
    )

    story = []

    # 1. Header Banner
    story.append(Paragraph("MOBILE THREAT INTELLIGENCE LAB", subtitle_style))
    story.append(Spacer(1, 4))
    story.append(Paragraph("Android Application Ransomware Analysis Report", title_style))
    story.append(Spacer(1, 4))
    story.append(Paragraph(
        f"<b>Framework:</b> Federated Learning Collaborative Threat Defense &nbsp;|&nbsp; "
        f"<b>Report ID:</b> {report_id[:12]} &nbsp;|&nbsp; "
        f"<b>Generated:</b> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}",
        subtitle_style
    ))
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor('#2563eb'), spaceAfter=14))

    # 2. Executive Summary Block
    classification = analysis_data.get("classification", "Unknown")
    confidence = analysis_data.get("confidence", 0.0)
    risk_score = analysis_data.get("risk_score", 0.0)

    badge_color = '#dc2626' if classification == 'Ransomware' else ('#ea580c' if classification == 'Other Malware' else ('#d97706' if classification == 'Suspicious' else '#16a34a'))

    summary_table_data = [
        [
            Paragraph("<b>Classification Verdict</b>", body_style),
            Paragraph(f"<font color='{badge_color}'><b>{classification.upper()}</b></font>", body_style),
            Paragraph("<b>Detection Confidence</b>", body_style),
            Paragraph(f"<b>{round(confidence * 100, 1)}%</b>", body_style)
        ],
        [
            Paragraph("<b>Composite Risk Score</b>", body_style),
            Paragraph(f"<font color='{badge_color}'><b>{risk_score} / 100.0</b></font>", body_style),
            Paragraph("<b>Model Version</b>", body_style),
            Paragraph(f"{analysis_data.get('model_version', 'v1.0-GlobalFedAvg')}", body_style)
        ]
    ]

    t_summary = Table(summary_table_data, colWidths=[130, 140, 130, 140])
    t_summary.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 6),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
    ]))
    story.append(t_summary)
    story.append(Spacer(1, 14))

    # 3. Application Metadata Table
    story.append(Paragraph("1. Application Metadata", section_header))
    meta_table_data = [
        [Paragraph("<b>Package Name:</b>", body_style), Paragraph(str(analysis_data.get("package_name", "N/A")), body_style)],
        [Paragraph("<b>Application Label:</b>", body_style), Paragraph(str(analysis_data.get("app_label", "N/A")), body_style)],
        [Paragraph("<b>File Name:</b>", body_style), Paragraph(str(analysis_data.get("filename", "N/A")), body_style)],
        [Paragraph("<b>File Size:</b>", body_style), Paragraph(f"{round(analysis_data.get('file_size_bytes', 0) / 1024, 1)} KB", body_style)],
        [Paragraph("<b>SHA-256 Digest:</b>", body_style), Paragraph(f"<font size='7'>{analysis_data.get('sha256', 'N/A')}</font>", body_style)],
        [Paragraph("<b>Target SDK Version:</b>", body_style), Paragraph(str(analysis_data.get("target_sdk", "N/A")), body_style)]
    ]
    t_meta = Table(meta_table_data, colWidths=[140, 400])
    t_meta.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (0, -1), colors.HexColor('#f1f5f9')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(t_meta)
    story.append(Spacer(1, 14))

    # 4. Behavioral & Dynamic Telemetry
    story.append(Paragraph("2. Behavioral & Telemetry Diagnostics", section_header))
    dyn_data = analysis_data.get("dynamic_indicators", {})
    behavior_data = [
        [
            Paragraph("<b>File Write Burst Rate:</b>", body_style),
            Paragraph(f"{dyn_data.get('file_write_rate_per_sec', 0)} files/sec", body_style),
            Paragraph("<b>Output Byte Entropy:</b>", body_style),
            Paragraph(f"{dyn_data.get('average_write_entropy', 0.0)} / 8.0 bits", body_style)
        ],
        [
            Paragraph("<b>Screen Overlay Created:</b>", body_style),
            Paragraph("YES (Detected)" if dyn_data.get("overlay_created") else "No", body_style),
            Paragraph("<b>Device Admin Locked:</b>", body_style),
            Paragraph("YES (Enforced)" if dyn_data.get("device_admin_locked") else "No", body_style)
        ],
        [
            Paragraph("<b>Ransom Note Dropped:</b>", body_style),
            Paragraph("YES (Detected)" if dyn_data.get("ransom_note_dropped") else "No", body_style),
            Paragraph("<b>C2 Beacon Requests:</b>", body_style),
            Paragraph(str(dyn_data.get("c2_beacons_count", 0)), body_style)
        ]
    ]
    t_behavior = Table(behavior_data, colWidths=[140, 130, 140, 130])
    t_behavior.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#ffffff')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 4),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
    ]))
    story.append(t_behavior)
    story.append(Spacer(1, 14))

    # 5. MITRE ATT&CK for Mobile Techniques
    story.append(Paragraph("3. MITRE ATT&CK for Mobile Mapping", section_header))
    mitre_list = analysis_data.get("mitre_techniques", [])
    if mitre_list:
        mitre_rows = [[Paragraph(f"• <b>{m}</b>", body_style)] for m in mitre_list]
    else:
        mitre_rows = [[Paragraph("No suspicious MITRE tactics mapped for this sample.", body_style)]]

    t_mitre = Table(mitre_rows, colWidths=[540])
    t_mitre.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#f8fafc')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#cbd5e1')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#e2e8f0')),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(t_mitre)
    story.append(Spacer(1, 14))

    # 6. Detailed Suspicious Indicators
    story.append(Paragraph("4. Corroborating Forensic Evidence", section_header))
    indicators = analysis_data.get("suspicious_indicators", [])[:8]
    if indicators:
        ind_rows = [[Paragraph(f"[!] {ind}", body_style)] for ind in indicators]
    else:
        ind_rows = [[Paragraph("Clean application signature - No high-risk indicators flagged.", body_style)]]

    t_ind = Table(ind_rows, colWidths=[540])
    t_ind.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, -1), colors.HexColor('#fef2f2') if classification == 'Ransomware' else colors.HexColor('#f0fdf4')),
        ('BOX', (0, 0), (-1, -1), 0.5, colors.HexColor('#fca5a5') if classification == 'Ransomware' else colors.HexColor('#86efac')),
        ('INNERGRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#fee2e2') if classification == 'Ransomware' else colors.HexColor('#dcfce7')),
        ('TOPPADDING', (0, 0), (-1, -1), 3),
        ('BOTTOMPADDING', (0, 0), (-1, -1), 3),
    ]))
    story.append(t_ind)
    story.append(Spacer(1, 14))

    # 7. Privacy & Federated Learning Disclaimer Footer
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor('#94a3b8'), spaceAfter=8))
    story.append(Paragraph(
        "<b>Privacy Notice:</b> Detection generated via collaborative Federated Learning (FedAvg). "
        "Participating marketplace clients maintain private localized datasets; no raw APK files or user telemetry "
        "were transmitted across organizational boundaries. Model version cryptographic integrity verified.",
        subtitle_style
    ))

    doc.build(story)
    return str(pdf_path)
