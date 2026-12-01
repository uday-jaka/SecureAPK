import io
from datetime import datetime
from typing import Any, Dict, List
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.services.plain_summary import (
    build_multi_apk_plain_summary,
    build_single_apk_plain_summary,
)


def _safe(value: Any, default: str = "N/A") -> str:
    """Escape text safely for ReportLab Paragraph XML."""
    if value is None or value == "":
        return default
    return escape(str(value))


def _table_style(header_bg=colors.HexColor("#1e293b")) -> TableStyle:
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), header_bg),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
        ("ALIGN", (0, 0), (-1, -1), "LEFT"),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
    ])


_VERDICT_COLORS = {
    "safe": (colors.HexColor("#ecfdf5"), colors.HexColor("#059669"), colors.HexColor("#065f46")),
    "caution": (colors.HexColor("#fffbeb"), colors.HexColor("#d97706"), colors.HexColor("#92400e")),
    "high": (colors.HexColor("#fef2f2"), colors.HexColor("#dc2626"), colors.HexColor("#991b1b")),
    "critical": (colors.HexColor("#fef2f2"), colors.HexColor("#991b1b"), colors.HexColor("#7f1d1d")),
}


class PDFReportGenerator:
    def __init__(self):
        self.styles = getSampleStyleSheet()
        self.styles.add(
            ParagraphStyle(
                name="Subtitle",
                parent=self.styles["Heading2"],
                textColor=colors.HexColor("#334155"),
                spaceAfter=8,
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="Alert",
                parent=self.styles["Normal"],
                textColor=colors.darkred,
                backColor=colors.HexColor("#ffe6e6"),
                borderWidth=1,
                borderColor=colors.red,
                borderPadding=5,
                spaceBefore=10,
                spaceAfter=10,
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="Cell",
                parent=self.styles["Normal"],
                fontSize=8.5,
                leading=11,
            )
        )
        self.styles.add(
            ParagraphStyle(
                name="BulletPlain",
                parent=self.styles["Normal"],
                fontSize=9.5,
                leading=13,
                leftIndent=12,
                spaceAfter=4,
            )
        )

    def _cell(self, value: Any, default: str = "N/A") -> Paragraph:
        return Paragraph(_safe(value, default), self.styles["Cell"])

    # ── Single APK: Concise 2-Page Plain-English Safety Report ────────────────
    def generate_single_apk_report(self, data: Dict[str, Any]) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=48,
            bottomMargin=36,
        )

        summary = data.get("plain_summary") or build_single_apk_plain_summary(data)
        manifest = data.get("manifest") or {}
        pkg = manifest.get("package") or "Unknown App"
        ver_name = manifest.get("version_name") or "N/A"
        ver_code = manifest.get("version_code") or "N/A"

        story: List = []

        # Compact Header (Page 1)
        story.append(Paragraph("SecureAPK Safety Report", self.styles["Title"]))
        story.append(
            Paragraph(
                f"<b>App Package:</b> {_safe(pkg)} &nbsp;|&nbsp; "
                f"<b>Version:</b> {_safe(ver_name)} ({_safe(ver_code)}) &nbsp;|&nbsp; "
                f"<b>Checked:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.18 * inch))

        # Final Verdict Box
        bg, border, fg = _VERDICT_COLORS.get(
            summary.get("verdict_level", "safe"),
            _VERDICT_COLORS["safe"],
        )
        verdict_box = Table(
            [
                [
                    Paragraph(
                        f"<font size='13'><b>FINAL DECISION: {_safe(summary.get('verdict'))}</b></font><br/>"
                        f"<font size='10'>Risk Score: <b>{_safe(summary.get('score'))}/10</b> "
                        f"(Risk Level: {_safe(summary.get('severity_label'))})</font><br/><br/>"
                        f"{_safe(summary.get('verdict_headline'))}",
                        ParagraphStyle(
                            "VerdictText",
                            parent=self.styles["Normal"],
                            textColor=fg,
                            leading=14,
                        ),
                    )
                ]
            ],
            colWidths=[7.0 * inch],
        )
        verdict_box.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 1.5, border),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
            ])
        )
        story.append(verdict_box)
        story.append(Spacer(1, 0.2 * inch))

        # Why This Rating?
        story.append(Paragraph("Why Did It Get This Score?", self.styles["Heading2"]))
        for reason in summary.get("reasons", []):
            story.append(Paragraph(f"• {_safe(reason)}", self.styles["BulletPlain"]))
        story.append(Spacer(1, 0.16 * inch))

        # Quick Safety Checklist
        story.append(Paragraph("Quick Privacy & Safety Check", self.styles["Heading2"]))
        checks = summary.get("safety_checks", [])
        if checks:
            chk_rows = [["What We Checked", "Result", "Safety Status"]]
            for c in checks:
                chk_rows.append([
                    self._cell(c.get("label")),
                    self._cell(c.get("status")),
                    self._cell("OK" if c.get("safe") else "Review"),
                ])
            chk_table = Table(chk_rows, colWidths=[2.8 * inch, 2.4 * inch, 1.8 * inch])
            chk_table.setStyle(_table_style())
            story.append(chk_table)

        story.append(PageBreak())

        # Page 2: Concise App & Permissions Reference
        story.append(Paragraph("App & Permission Details", self.styles["Heading1"]))

        app_rows = [
            ["Package Name", self._cell(pkg)],
            ["Version", self._cell(f"{ver_name} (Code: {ver_code})")],
            [
                "Android Compatibility",
                self._cell(
                    f"Min SDK {manifest.get('min_sdk', 'N/A')} / Target SDK {manifest.get('target_sdk', 'N/A')}"
                ),
            ],
        ]
        app_table = Table(app_rows, colWidths=[2.0 * inch, 5.0 * inch])
        app_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ])
        )
        story.append(app_table)
        story.append(Spacer(1, 0.18 * inch))

        # Permissions with plain-English meaning
        perm_items = summary.get("permission_items", [])
        story.append(Paragraph(f"Permissions Requested ({len(perm_items)})", self.styles["Heading2"]))
        if perm_items:
            perm_rows = [["Permission", "What It Means", "Risk"]]
            perm_style = ParagraphStyle(
                "PermCell",
                parent=self.styles["Cell"],
                fontSize=7.5,
                leading=10,
            )
            for p in perm_items[:25]:
                perm_rows.append([
                    Paragraph(_safe(p.get("short_name") or p.get("name")), perm_style),
                    self._cell(p.get("plain_meaning")),
                    self._cell(p.get("risk")),
                ])
            pt = Table(perm_rows, colWidths=[2.65 * inch, 3.55 * inch, 0.8 * inch])
            pt.setStyle(_table_style())
            story.append(pt)
            if len(perm_items) > 25:
                story.append(
                    Paragraph(
                        f"Showing top 25 of {len(perm_items)} permissions.",
                        self.styles["Normal"],
                    )
                )
        else:
            story.append(Paragraph("This app does not request any special permissions.", self.styles["Normal"]))

        story.append(Spacer(1, 0.18 * inch))

        # Concise Technical Summary (useful for analysts, short for users)
        comps = data.get("components") or {}
        act_c = len(comps.get("activities", []))
        srv_c = len(comps.get("services", []))
        rcv_c = len(comps.get("receivers", []))
        prv_c = len(comps.get("providers", []))
        total_comps = act_c + srv_c + rcv_c + prv_c
        sdks = (data.get("sdk_findings") or {}).get("findings", [])
        sdk_names = ", ".join(s.get("sdk_name", "") for s in sdks) if sdks else "None detected"
        code_icc_count = len((data.get("code_icc") or {}).get("evidence", []))
        sec_signals = (data.get("security_findings") or {}).get("signals", [])
        risk = data.get("risk_assessment") or {}

        story.append(Paragraph("Technical Analysis Breakdown", self.styles["Heading2"]))
        tech_rows = [
            ["Components", self._cell(f"{total_comps} total (Activities: {act_c}, Services: {srv_c}, Receivers: {rcv_c}, Providers: {prv_c})")],
            ["Risk Sub-Scores (/10)", self._cell(f"Security: {risk.get('security_score', 0)} | Privacy: {risk.get('privacy_score', 0)} | Exposure: {risk.get('exposure_score', 0)} | Privilege: {risk.get('privilege_score', 0)}")],
            ["Third-Party SDKs", self._cell(sdk_names)],
            ["App Behavior & Checks", self._cell(f"{code_icc_count} internal intent call(s); {len(sec_signals)} manifest exposure check(s) reviewed")],
        ]
        tech_table = Table(tech_rows, colWidths=[2.0 * inch, 5.0 * inch])
        tech_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
            ])
        )
        story.append(tech_table)
        story.append(Spacer(1, 0.12 * inch))
        story.append(
            Paragraph(
                "<i>Note: SecureAPK performs static inspection only — the APK was never installed or executed. "
                "Static analysis cannot observe hidden behaviors that are downloaded or decrypted only at runtime.</i>",
                self.styles["Normal"],
            )
        )

        doc.build(story, onFirstPage=self.add_page_number, onLaterPages=self.add_page_number)
        pdf = buffer.getvalue()
        buffer.close()
        return pdf

    # ── Multi-APK Report (Compact Dual-Layer: Plain Verdict + Technical ICC) ──
    def _create_multi_exec_summary(self, data: Dict[str, Any]) -> List:
        story = []
        summary = data.get("plain_summary") or build_multi_apk_plain_summary(data)
        apps = data.get("applications") or []
        graph = data.get("graph") or {}
        chains = data.get("chains") or []
        candidates = data.get("privilege_candidates") or []

        story.append(Paragraph("SecureAPK Multi-APK Safety & ICC Report", self.styles["Title"]))
        story.append(
            Paragraph(
                f"<b>Apps Analyzed:</b> {len(apps)} &nbsp;|&nbsp; "
                f"<b>Generated:</b> {datetime.now().strftime('%Y-%m-%d %H:%M')}",
                self.styles["Normal"],
            )
        )
        story.append(Spacer(1, 0.16 * inch))

        bg, border, fg = _VERDICT_COLORS.get(
            summary.get("verdict_level", "safe"),
            _VERDICT_COLORS["safe"],
        )
        verdict_box = Table(
            [
                [
                    Paragraph(
                        f"<font size='13'><b>CROSS-APP VERDICT: {_safe(summary.get('verdict'))}</b></font><br/>"
                        f"<font size='10'>Highest App Risk: <b>{_safe(summary.get('highest_app_risk'))}/10</b> &nbsp;|&nbsp; "
                        f"Escalation Candidates: <b>{len(candidates)}</b></font><br/><br/>"
                        f"{_safe(summary.get('verdict_headline'))}",
                        ParagraphStyle(
                            "MultiVerdictText",
                            parent=self.styles["Normal"],
                            textColor=fg,
                            leading=14,
                        ),
                    )
                ]
            ],
            colWidths=[7.0 * inch],
        )
        verdict_box.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 1.5, border),
                ("TOPPADDING", (0, 0), (-1, -1), 12),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 12),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("RIGHTPADDING", (0, 0), (-1, -1), 14),
            ])
        )
        story.append(verdict_box)
        story.append(Spacer(1, 0.16 * inch))

        story.append(Paragraph("Key Takeaways", self.styles["Heading2"]))
        for reason in summary.get("reasons", []):
            story.append(Paragraph(f"• {_safe(reason)}", self.styles["BulletPlain"]))
        story.append(Spacer(1, 0.15 * inch))

        if apps and any(isinstance(a, dict) and a.get("package_name") for a in apps):
            story.append(Paragraph("Analyzed Applications", self.styles["Heading2"]))
            table_data = [["#", "Package Name", "Components", "Permissions", "Risk (/10)", "Severity"]]
            for idx, a in enumerate(apps, 1):
                table_data.append([
                    self._cell(str(idx)),
                    self._cell(a.get("package_name", "N/A")),
                    self._cell(str(a.get("components_count", "N/A"))),
                    self._cell(str(a.get("permissions_count", "N/A"))),
                    self._cell(str(a.get("risk_score", "N/A"))),
                    self._cell(a.get("severity_label", "UNKNOWN")),
                ])
            t = Table(
                table_data,
                colWidths=[0.45 * inch, 2.55 * inch, 1.0 * inch, 1.0 * inch, 0.95 * inch, 1.05 * inch],
            )
            t.setStyle(_table_style())
            story.append(t)

            apps_with_reasons = [a for a in apps if isinstance(a, dict) and a.get("summary_reason")]
            if apps_with_reasons:
                story.append(Spacer(1, 0.14 * inch))
                story.append(Paragraph("Individual App Highlights", self.styles["Heading2"]))
                for a in apps_with_reasons:
                    story.append(
                        Paragraph(
                            f"• <b>{_safe(a.get('package_name'))}</b> ({_safe(a.get('risk_score'))}/10 — "
                            f"{_safe(a.get('verdict', a.get('severity_label')))}): {_safe(a.get('summary_reason'))}",
                            self.styles["BulletPlain"],
                        )
                    )

        story.append(PageBreak())
        return story

    def _create_multi_apk_graph_summary(self, data: Dict[str, Any]) -> List:
        story = []
        graph = data.get("graph") or {}
        edges = graph.get("edges") or []
        story.append(Paragraph("Technical Cross-App ICC Graph", self.styles["Heading1"]))
        nodes = graph.get("nodes") or []
        nodes_count = graph.get("nodes_count", len(nodes))
        story.append(
            Paragraph(
                f"Component Nodes: {nodes_count} &nbsp;|&nbsp; Static ICC Edges: {len(edges)} "
                f"(Cross-App: {graph.get('cross_app_edges_count', 0)}) &nbsp;|&nbsp; "
                f"External / System Intents (Outside Batch): {graph.get('unresolved_outbound_count', 0)}",
                self.styles["Normal"],
            )
        )

        if edges:
            story.append(Spacer(1, 0.1 * inch))
            table_data = [["Source", "Target", "Action / Match", "Scope"]]
            for e in edges[:30]:
                table_data.append([
                    self._cell(e.get("source", "")),
                    self._cell(e.get("target", "")),
                    self._cell(e.get("intent_action") or e.get("manifest_matching_evidence") or "Explicit"),
                    self._cell("Cross-App" if e.get("is_cross_app") else "Intra-App"),
                ])
            t = Table(table_data, colWidths=[2.1 * inch, 2.1 * inch, 1.8 * inch, 1.0 * inch])
            t.setStyle(_table_style())
            story.append(t)

        story.append(Spacer(1, 0.16 * inch))
        return story

    def _create_multi_apk_chains(self, data: Dict[str, Any]) -> List:
        story = []
        story.append(Paragraph("Higher-Order Chains & Privilege Escalation", self.styles["Heading2"]))
        chains = data.get("chains") or []
        candidates = data.get("privilege_candidates") or []

        story.append(Paragraph(f"Discovered {len(chains)} ICC chain(s).", self.styles["Normal"]))
        for i, chain in enumerate(chains[:15]):
            hops = chain.get("hops") or chain.get("packages") or chain.get("apps") or []
            steps = " -> ".join(str(x) for x in hops)
            story.append(
                Paragraph(
                    f"<b>Chain #{i + 1} (Order {_safe(chain.get('order'))}):</b> {_safe(steps, 'N/A')}",
                    self.styles["Normal"],
                )
            )

        story.append(Spacer(1, 0.14 * inch))
        story.append(Paragraph("Structural Privilege-Escalation Candidates", self.styles["Heading2"]))

        if candidates:
            story.append(
                Paragraph(
                    "These represent static structural paths where one app could reach an unlocked component in a higher-privileged app. They require runtime confirmation.",
                    self.styles["Alert"],
                )
            )
            for cand in candidates:
                cand_id = cand.get("candidate_id") or cand.get("id") or ""
                src = cand.get("source_package") or cand.get("source_app") or "N/A"
                tgt_pkg = cand.get("target_privileged_package") or cand.get("target_app") or ""
                tgt_comp = cand.get("target_privileged_component") or cand.get("target_component") or "N/A"
                perms = cand.get("relevant_requested_permissions") or []

                story.append(Paragraph(f"Candidate {_safe(cand_id, '')}", self.styles["Heading3"]))
                story.append(Paragraph(f"<b>Summary:</b> {_safe(src)} can trigger unlocked component {_safe(tgt_comp)} in {_safe(tgt_pkg or 'target app')}.", self.styles["Normal"]))
                if perms:
                    story.append(Paragraph(f"<b>Elevated Permissions:</b> {_safe(', '.join(perms))}", self.styles["Normal"]))
                story.append(Paragraph(f"<b>Technical Reasoning:</b> {_safe(cand.get('reasoning'))}", self.styles["Normal"]))
                story.append(Spacer(1, 0.08 * inch))
        else:
            story.append(Paragraph("No privilege escalation candidates found.", self.styles["Normal"]))

        story.append(Spacer(1, 0.14 * inch))
        return story

    def _create_limitations(self, data: Dict[str, Any]) -> List:
        story = []
        story.append(
            Paragraph(
                "<i>Note: Static analysis inspects APK files without running them and cannot prove runtime exploitability.</i>",
                self.styles["Normal"],
            )
        )
        return story

    def add_page_number(self, canvas, doc):
        page_num = canvas.getPageNumber()
        text = f"Page {page_num}"
        canvas.drawRightString(7.5 * inch, 0.4 * inch, text)

    def generate_multi_apk_report(self, data: Dict[str, Any]) -> bytes:
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=54,
            leftMargin=54,
            topMargin=48,
            bottomMargin=36,
        )

        story = []
        story.extend(self._create_multi_exec_summary(data))
        story.extend(self._create_multi_apk_graph_summary(data))
        story.extend(self._create_multi_apk_chains(data))
        story.extend(self._create_limitations(data))

        doc.build(story, onFirstPage=self.add_page_number, onLaterPages=self.add_page_number)
        pdf = buffer.getvalue()
        buffer.close()
        return pdf
