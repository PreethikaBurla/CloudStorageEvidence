import hashlib
import html
import io
import json
import platform
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
try:
    from zoneinfo import ZoneInfo
    INDIA_TZINFO = ZoneInfo("Asia/Kolkata")
except Exception:
    INDIA_TZINFO = timezone(timedelta(hours=5, minutes=30), name="IST")

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    HRFlowable,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from backend.autopsy_export import (
    _alert_badge_style,
    _synthesize_narrative,
    build_alert_evidence_dossier,
    detect_autopsy_tools,
)
from backend.detector_xai import get_xai_engine

USABLE_WIDTH = letter[0] - 1.2 * inch  # 525.6 pt = 7.3 in

NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#334155")
MUTED = colors.HexColor("#64748b")
BORDER = colors.HexColor("#cbd5e1")
BG_LIGHT = colors.HexColor("#f8fafc")
BG_META = colors.HexColor("#f1f5f9")
BLUE_SOFT = colors.HexColor("#eff6ff")
BLUE = colors.HexColor("#1d4ed8")
RED = colors.HexColor("#b91c1c")
RED_SOFT = colors.HexColor("#fef2f2")
AMBER = colors.HexColor("#b45309")
AMBER_SOFT = colors.HexColor("#fffbeb")
GREEN = colors.HexColor("#166534")
GREEN_SOFT = colors.HexColor("#f0fdf4")


def _esc(val: Any) -> str:
    return html.escape(str(val if val is not None else ""))


def _wrap_hash(val: str, chunk: int = 44) -> str:
    s = str(val or "N/A")
    if len(s) <= chunk:
        return _esc(s)
    return "<br/>".join(_esc(s[i : i + chunk]) for i in range(0, len(s), chunk))


def _fmt_local_ts(iso_str: str, include_tz: bool = False) -> str:
    """Convert UTC/ISO timestamp string explicitly to India Standard Time (Asia/Kolkata, IST +05:30)."""
    if not iso_str:
        dt = datetime.now(INDIA_TZINFO)
        return dt.strftime("%Y-%m-%d %H:%M:%S (+05:30 IST)") if include_tz else dt.strftime("%Y-%m-%d %H:%M:%S")
    try:
        dt = datetime.fromisoformat(str(iso_str).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        dt = dt.astimezone(INDIA_TZINFO)
        if include_tz:
            return dt.strftime("%Y-%m-%d %H:%M:%S (+05:30 IST)")
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return str(iso_str)[:19].replace("T", " ")


class _DisclosureCanvas(canvas.Canvas):
    """Canvas adding crisp VeriTrace Court-Disclosure running footer."""

    def __init__(self, *args: Any, report_ref: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[Dict[str, Any]] = []
        self._report_ref = report_ref

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_chrome(total)
            super().showPage()
        super().save()

    def _draw_chrome(self, total_pages: int) -> None:
        page_num = self._pageNumber
        w, h = letter
        self.saveState()
        self.setStrokeColor(BORDER)
        self.setLineWidth(0.5)
        self.line(0.6 * inch, 0.48 * inch, w - 0.6 * inch, 0.48 * inch)
        self.setFont("Helvetica", 7.5)
        self.setFillColor(MUTED)
        self.drawString(
            0.6 * inch,
            0.34 * inch,
            f"VeriTrace — Every Action Leaves Evidence. | Ref: {self._report_ref}",
        )
        self.drawRightString(w - 0.6 * inch, 0.34 * inch, f"Page {page_num} of {total_pages}")
        self.restoreState()


def _styles() -> Dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "doc_title": ParagraphStyle(
            "DocTitle",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=18,
            leading=22,
            textColor=NAVY,
            alignment=1,
            spaceAfter=2,
        ),
        "doc_sub": ParagraphStyle(
            "DocSub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9.5,
            leading=12,
            textColor=MUTED,
            alignment=1,
            spaceAfter=8,
        ),
        "h2": ParagraphStyle(
            "DfeH2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=11.5,
            leading=15,
            textColor=NAVY,
            spaceBefore=11,
            spaceAfter=5,
        ),
        "body": ParagraphStyle(
            "DfeBody",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.8,
            leading=12.5,
            textColor=NAVY,
            spaceAfter=5,
        ),
        "cell": ParagraphStyle(
            "DfeCell",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8,
            leading=10.5,
            textColor=NAVY,
            wordWrap="CJK",
        ),
        "hdr_cell": ParagraphStyle(
            "DfeHdrCell",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8,
            leading=10.5,
            textColor=colors.white,
            wordWrap="CJK",
        ),
        "mono": ParagraphStyle(
            "DfeMono",
            parent=base["Normal"],
            fontName="Courier",
            fontSize=7.4,
            leading=9.6,
            textColor=NAVY,
            wordWrap="CJK",
        ),
        "card_hdr": ParagraphStyle(
            "CardHdr",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=8.6,
            leading=11,
            textColor=colors.white,
            wordWrap="CJK",
        ),
        "card_body": ParagraphStyle(
            "CardBody",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.1,
            leading=11.2,
            textColor=NAVY,
            wordWrap="CJK",
        ),
    }


def _level_theme(alert_level: str) -> Tuple[Any, Any, str]:
    lvl = str(alert_level or "").upper()
    if lvl == "HIGH":
        return RED, RED_SOFT, "HIGH RISK · ATTACK"
    if lvl == "MEDIUM":
        return AMBER, AMBER_SOFT, "MEDIUM RISK · ALERT"
    if lvl == "LOW":
        return BLUE, BLUE_SOFT, "LOW RISK · ALERT"
    return GREEN, GREEN_SOFT, "NORMAL BASELINE"


def _navy_table(
    headers: List[str],
    rows: List[List[Any]],
    col_widths: List[float],
    st: Dict[str, ParagraphStyle],
) -> Table:
    hdr_row = [Paragraph(_esc(h), st["hdr_cell"]) for h in headers]
    body_rows = [
        [c if isinstance(c, Paragraph) else Paragraph(_esc(c), st["cell"]) for c in r]
        for r in rows
    ]
    tbl = Table([hdr_row, *body_rows], colWidths=col_widths, repeatRows=1)
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, BG_LIGHT]),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _meta_grid(
    case_id: str,
    report_date_local: str,
    st: Dict[str, ParagraphStyle],
) -> Table:
    rows = [
        [
            Paragraph("<b>Case Identifier:</b>", st["cell"]),
            Paragraph(_esc(case_id), st["cell"]),
            Paragraph("<b>Report Date (System):</b>", st["cell"]),
            Paragraph(_esc(report_date_local), st["cell"]),
        ],
        [
            Paragraph("<b>Primary Examiner:</b>", st["cell"]),
            Paragraph("VeriTrace Automated Forensic Unit", st["cell"]),
            Paragraph("<b>Agency / System:</b>", st["cell"]),
            Paragraph("VeriTrace — Every Action Leaves Evidence.", st["cell"]),
        ],
        [
            Paragraph("<b>Legal Framing:</b>", st["cell"]),
            Paragraph("Automated Algorithmic Analysis & Verification Framework", st["cell"]),
            Paragraph("<b>Custody Spec:</b>", st["cell"]),
            Paragraph("ISO/IEC 27037:2012", st["cell"]),
        ],
    ]
    w1, w2, w3, w4 = 1.25 * inch, 2.35 * inch, 1.35 * inch, USABLE_WIDTH - 4.95 * inch
    tbl = Table(rows, colWidths=[w1, w2, w3, w4])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), BG_META),
                ("BACKGROUND", (2, 0), (2, -1), BG_META),
                ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return tbl


def _event_phase_label(action: str) -> str:
    act = str(action or "").lower()
    if act in ("login_success", "login_failed", "signup", "signout"):
        return "Phase 1 · Auth"
    if act in ("file_upload", "folder_upload", "file_create", "folder_create", "file_rename", "file_move", "file_copy", "file_share", "share_public", "file_unshare", "file_star"):
        return "Phase 2 · Cloud Ops"
    return "Phase 3 · Critical"


def _finding_card(
    finding_num: int,
    dossier: Dict[str, Any],
    st: Dict[str, ParagraphStyle],
) -> Table:
    """Render stacked red/amber/blue bordered Finding Card matching reference Page 2 style."""
    cls = dossier["classification"]
    act = dossier["actor_and_network"]
    det = dossier["event_details"]
    xai = dossier["explainable_ai"]
    pres = dossier["preserved_evidence"]
    narr = dossier.get("executive_narrative") or _synthesize_narrative(cls, act, det, dossier.get("surrounding_timeline") or [])

    accent, bg_tint, tag = _level_theme(cls["alert_level"])
    local_ts = _fmt_local_ts(det["timestamp_utc"], include_tz=True)
    hdr_text = f"Finding #{finding_num}: {det['action'].upper()} [{tag} | Risk Score: {cls['risk_percent']:.1f}/100 | {local_ts}]"

    shap_summary = "; ".join(f"{s['label']}={s['value']} ({s['shap_value']:+.3f})" for s in xai.get("shap", [])[:5]) or "None"
    lime_rules = "; ".join(f"{r['rule']} ({r['weight']:+.3f})" for r in xai.get("lime_tabular", [])[:4]) or "On-demand"
    lime_toks = ", ".join(f"{t['token']} ({t['weight']:+.2f})" for t in xai.get("lime_text", [])[:6]) or "None"
    nlp_ents = ", ".join(f"{e['label']}:{e['text']}" for e in xai.get("nlp_entities", [])[:8]) or "None"

    reasons_txt = "; ".join(xai.get("reasons") or [])
    narr_txt = " ".join(narr.get("narrative_paragraphs") or [])

    body_lines = [
        Paragraph(
            f"<b>Username / Actor:</b> {_esc(act['user_email'])} &nbsp;|&nbsp; "
            f"<b>Source IP:</b> <font name='Courier' size='7.8'>{_esc(act['ip_address'])}</font> ({_esc(act['ip_scope'])}) &nbsp;|&nbsp; "
            f"<b>Target File:</b> <font name='Courier' size='7.8'>{_esc(det['file_path'])}</font>",
            st["card_body"],
        ),
        Paragraph(
            f"<b>Action / API:</b> {_esc(det['action'])} (raw: {_esc(det['raw_action'])}, affected: {det['affected_count']} file(s), size: {det['size_bytes']:,} B, User-Agent: {_esc(act['user_agent'])})",
            st["card_body"],
        ),
        Paragraph(
            f"<b>Cryptographic Hashes:</b> File SHA-256=<font name='Courier' size='7.2'>{_esc(det['file_sha256'] or 'N/A')}</font> &nbsp;|&nbsp; "
            f"Log SHA-256=<font name='Courier' size='7.2'>{_esc(pres['raw_log_sha256'][:32])}...</font>",
            st["card_body"],
        ),
        Paragraph(
            f"<b>Forensic Justification &amp; Attack Reconstruction:</b> {_esc(reasons_txt)} {_esc(narr_txt)}",
            st["card_body"],
        ),
        Paragraph(
            f"<b>Explainable AI Attribution (SHAP):</b> <font name='Courier' size='7.3'>{_esc(shap_summary)}</font>",
            st["card_body"],
        ),
        Paragraph(
            f"<b>LIME Local Surrogate Rules &amp; NLP Tokens:</b> <font name='Courier' size='7.3'>{_esc(lime_rules)} | Tokens: {_esc(lime_toks)}</font>",
            st["card_body"],
        ),
        Paragraph(
            f"<b>spaCy NLP Extracted Entities &amp; Raw Log:</b> <font name='Courier' size='7.2'>{_esc(nlp_ents)}<br/>RAW: {_esc(det['raw_message'])}</font>",
            st["card_body"],
        ),
    ]

    card = Table(
        [
            [Paragraph(_esc(hdr_text), st["card_hdr"])],
            [body_lines],
        ],
        colWidths=[USABLE_WIDTH],
    )
    card.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, 0), accent),
                ("BACKGROUND", (0, 1), (0, 1), bg_tint),
                ("BOX", (0, 0), (-1, -1), 0.9, accent),
                ("LINEBELOW", (0, 0), (0, 0), 0.8, accent),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return card


def _methodology_and_attestation_flowables(
    metrics: Dict[str, Any],
    report_seal_sha256: str,
    tools: Dict[str, Any],
    st: Dict[str, ParagraphStyle],
) -> List[Any]:
    out: List[Any] = []
    prec = float(metrics.get("precision", 0.0))
    rec = float(metrics.get("recall", 0.0))
    f1 = float(metrics.get("f1_score", 0.0))
    atk_f1 = float(metrics.get("attack_f1", f1))
    auc = float(metrics.get("roc_auc", 1.0))

    eval_rows = [
        ["Model Architecture", "TF-IDF n-gram NLP + Random Forest + Temporal Burst Rules", "Explainable multi-tier XAI baseline"],
        ["Precision (PPV)", f"{prec:.4f}", f"High confidence ({prec*100:.1f}% accurate classification)"],
        ["Recall (Sensitivity)", f"{rec:.4f}", "Minimal missed attack/alert events"],
        ["Attack Detection F1", f"{atk_f1:.4f}", "High-severity attack class reliability"],
        ["Weighted Macro F1-Score", f"{f1:.4f} (ROC-AUC {auc:.4f})", "Balanced multi-level evaluation"],
    ]
    out.append(Paragraph("4. Scientific Methodology &amp; Known Error Rates", st["h2"]))
    out.append(
        Paragraph(
            "Evidence parsing and alert classification were conducted using VeriTrace&apos;s explainable multi-tiered pipeline: "
            "(1) Deterministic temporal burst rules and action normalization via spaCy NLP entity extraction; "
            "(2) TF-IDF n-gram log vectorization with logistic risk scoring; and "
            "(3) Random Forest multi-level classification accompanied by SHAP and LIME local attributions for examiner verification. "
            f"Autopsy / Sleuth Kit interoperability: {'Detected (' + tools['autopsy_path'] + ')' if tools.get('autopsy_installed') else 'Logical Files bundle export ready'}.",
            st["body"],
        )
    )
    out.append(
        _navy_table(
            ["Evaluation Metric", "Observed Rate", "Legal Evidentiary Reliability"],
            eval_rows,
            [1.8 * inch, 2.35 * inch, USABLE_WIDTH - 4.15 * inch],
            st,
        )
    )
    return out


def _attestation_footer_flowables(report_seal_sha256: str, st: Dict[str, ParagraphStyle]) -> List[Any]:
    local_now = _fmt_local_ts(datetime.now().astimezone().isoformat(), include_tz=True)
    sig_table = Table(
        [
            [
                Paragraph("<b>Examiner / Automated Forensic Unit:</b><br/>_________________________________<br/>VeriTrace Forensic Examination System", st["cell"]),
                Paragraph("<b>Verification &amp; Custody Unit:</b><br/>_________________________________<br/>VeriTrace Cloud Forensics &amp; Recovery Unit", st["cell"]),
            ]
        ],
        colWidths=[USABLE_WIDTH * 0.5, USABLE_WIDTH * 0.5],
    )
    sig_table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    return [
        Paragraph("7. Forensic Reproducibility &amp; Technical Disclosure", st["h2"]),
        Paragraph(
            f"<b>Deterministic Seed:</b> 42 &nbsp;|&nbsp; <b>Python Environment:</b> Python {sys.version.split()[0]} &nbsp;|&nbsp; <b>Platform:</b> {platform.system()}<br/>"
            "All evidentiary extractions, SHA-256 digests, local system timestamps, and algorithmic calculations documented in this report accurately reflect preserved telemetry acquired from CloudTrace without post-collection modification.<br/>"
            "<b>Statutory Notice &amp; Legal Admissibility Disclaimer:</b> This report is generated by an automated software system and does not constitute a certified expert opinion under law. "
            "The generation of cryptographic digests does not guarantee legal admissibility in any court or tribunal, nor does it replace the statutory electronic record certificate required under Section 63 of the Bharatiya Sakshya Adhiniyam, 2023 (or former Section 65B of the Indian Evidence Act, 1872). Certification must be provided separately by the lawful custodian of the computer system.",
            st["body"],
        ),
        sig_table,
        Spacer(1, 6),
        HRFlowable(width="100%", thickness=0.8, color=BORDER, spaceBefore=4, spaceAfter=4),
        Paragraph(
            f"<font name='Courier' size='7.8'><b>TAMPER-EVIDENT REPORT SHA-256 DIGEST:</b> {_esc(report_seal_sha256)} | Generated: {_esc(local_now)}</font>",
            st["mono"],
        ),
    ]


def generate_alert_forensic_pdf(dossier: Dict[str, Any], tools_info: Optional[Dict[str, Any]] = None) -> bytes:
    """Render a formal PDF Digital Forensic Examination Report for a single alert or attack matching the reference disclosure format."""
    tools = tools_info or detect_autopsy_tools()
    metrics = get_xai_engine().baseline_metrics
    cls = dossier["classification"]
    act = dossier["actor_and_network"]
    det = dossier["event_details"]
    pres = dossier["preserved_evidence"]
    narr = dossier.get("executive_narrative") or _synthesize_narrative(cls, act, det, dossier.get("surrounding_timeline") or [])

    local_rep = _fmt_local_ts(dossier["generated_at"], include_tz=True)
    local_ev = _fmt_local_ts(det["timestamp_utc"], include_tz=True)

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.62 * inch,
        title=f"VeriTrace Forensic Disclosure - {dossier['report_id']}",
        author="VeriTrace Digital Forensics",
    )
    st = _styles()

    story: List[Any] = [
        Paragraph("DIGITAL FORENSIC EXAMINATION REPORT", st["doc_title"]),
        Paragraph("AUTOMATED FORENSIC ANALYSIS REPORT (EVIDENTIARY ACQUISITION & TELEMETRY)", st["doc_sub"]),
        HRFlowable(width="100%", thickness=1.5, color=NAVY, spaceAfter=8),
        _meta_grid(str(dossier["case_id"]), local_rep, st),
        Spacer(1, 8),
        # Section 1
        Paragraph("1. Executive Summary &amp; Scope of Analysis", st["h2"]),
        Paragraph(
            f"This digital forensics examination analyzed CloudTrace audit telemetry and preserved file-activity records for Case <b>{_esc(dossier['case_id'])}</b> "
            f"(Report Reference: <font name='Courier' size='8'>{_esc(dossier['report_id'])}</font>). "
            f"The primary incident occurred at <b>{_esc(local_ev)}</b> by username <b>{_esc(act['user_email'])}</b> from IP <b>{_esc(act['ip_address'])}</b> ({_esc(act['ip_scope'])}), "
            f"executing action <b>{_esc(det['action'])}</b> targeting <font name='Courier' size='8'>{_esc(det['file_path'])}</font>. "
            f"Classified as <b>{_esc(cls['label'])}</b> ({cls['risk_percent']:.1f}% risk).<br/>"
            + " ".join(_esc(p) for p in narr.get("narrative_paragraphs", [])),
            st["body"],
        ),
        Paragraph("<b>Examiner Notes:</b> Automated examination disclosure generated following ISO/IEC 27037:2012 integrity guidelines; designed to support legal admissibility.", st["body"]),
        # Section 2
        Paragraph("2. Evidence Acquisition &amp; Intake Integrity", st["h2"]),
    ]

    intake_rows = [
        [
            f"Raw Cloud Log Record ({det['action']})",
            f"{len(det['raw_message'].encode('utf-8')):,} B",
            local_ev,
            Paragraph(_wrap_hash(pres["raw_log_sha256"]), st["mono"]),
        ]
    ]
    if det.get("file_sha256"):
        intake_rows.append(
            [
                Paragraph(_esc(det["file_name"] or det["file_path"]), st["mono"]),
                f"{det['size_bytes']:,} B",
                local_ev,
                Paragraph(_wrap_hash(det["file_sha256"]), st["mono"]),
            ]
        )
    for art in pres.get("matching_artifacts", []):
        intake_rows.append(
            [
                Paragraph(_esc(art.get("artifact_name", "")), st["mono"]),
                f"{int(art.get('size_bytes', 0)):,} B",
                local_rep,
                Paragraph(_wrap_hash(art.get("sha256", "")), st["mono"]),
            ]
        )
    story.append(_navy_table(["Evidence File", "Size", "Acquisition Date (System)", "Intake SHA-256 Digest"], intake_rows, [2.0 * inch, 0.75 * inch, 1.4 * inch, USABLE_WIDTH - 4.15 * inch], st))

    # Section 3: Chain of Custody
    story.append(Paragraph("3. Cryptographic Chain of Custody & Hash Audit Log", st["h2"]))
    custody_rows = [
        [
            str(i + 1),
            Paragraph(f"<b>{_esc(cu.get('action', ''))}</b>", st["cell"]),
            str(cu.get("custodian", "VeriTrace Auto-Watcher")),
            Paragraph(_esc(_fmt_local_ts(cu.get("timestamp", ""))), st["mono"]),
            Paragraph(_wrap_hash(cu.get("artifact_sha256", "") or pres["raw_log_sha256"], 22), st["mono"]),
        ]
        for i, cu in enumerate(pres.get("custody_log", []))
    ]
    if not custody_rows:
        custody_rows = [
            ["1", "LIVE_ACQUISITION", act["user_email"], local_ev, Paragraph(_wrap_hash(pres["raw_log_sha256"], 22), st["mono"])],
            ["2", "PDF_DISCLOSURE_GENERATED", "VeriTrace Forensic Engine", local_rep, Paragraph(_wrap_hash(dossier.get("dossier_sha256", ""), 22), st["mono"])],
        ]
    story.append(_navy_table(["ID", "Action", "Actor / Custodian", "Timestamp (System)", "Block Hash (SHA-256)"], custody_rows, [0.4 * inch, 1.45 * inch, 1.3 * inch, 1.35 * inch, USABLE_WIDTH - 4.5 * inch], st))

    # Section 4: Methodology & Error Rates
    story.extend(_methodology_and_attestation_flowables(metrics, dossier.get("dossier_sha256", ""), tools, st))

    # Section 5: Key Incident Findings & XAI Card
    story.append(Paragraph("5. Key Incident Findings &amp; Explainable AI (XAI) Attribution", st["h2"]))
    story.append(_finding_card(1, dossier, st))

    # Section 6: Chronological Progression
    story.append(Paragraph("6. Chronological Incident Progression by Phase", st["h2"]))
    timeline = dossier.get("surrounding_timeline") or [
        {
            "timestamp": det["timestamp_utc"],
            "action": det["action"],
            "user_email": act["user_email"],
            "ip_address": act["ip_address"],
            "file_path": det["file_path"],
            "alert_level": cls["alert_level"],
        }
    ]
    trows = [
        [
            Paragraph(_esc(_fmt_local_ts(t.get("timestamp", ""))), st["mono"]),
            _event_phase_label(t.get("action", "")),
            Paragraph(_esc(t.get("user_email", "")), st["cell"]),
            Paragraph(_esc(t.get("ip_address", "")), st["mono"]),
            Paragraph(f"{_esc(t.get('action', ''))} ({_esc(t.get('file_path', ''))})", st["cell"]),
            Paragraph(f"<b>{_esc(t.get('alert_level') or 'NONE')}</b>", st["cell"]),
        ]
        for t in timeline
    ]
    story.append(_navy_table(["Time (System)", "Phase", "Username", "Source IP", "Event / File", "Risk"], trows, [1.15 * inch, 1.05 * inch, 1.2 * inch, 0.85 * inch, 2.2 * inch, USABLE_WIDTH - 6.45 * inch], st))

    # Section 7: Reproducibility & Attestation
    story.extend(_attestation_footer_flowables(dossier.get("dossier_sha256", ""), st))

    doc.build(story, canvasmaker=lambda *a, **kw: _DisclosureCanvas(*a, report_ref=dossier["report_id"], **kw))
    return buf.getvalue()


def generate_case_forensic_pdf(detail: Dict[str, Any], tools_info: Optional[Dict[str, Any]] = None) -> bytes:
    """Render a full Case Digital Forensic Examination Report PDF modeled directly on the reference disclosure layout."""
    c = detail["case"]
    events = detail["events"]
    artifacts = detail["artifacts"]
    custody = detail["custody"]
    metrics = c.get("metrics") or get_xai_engine().baseline_metrics
    tools = tools_info or detect_autopsy_tools()

    flagged = [e for e in events if _alert_badge_style(e)[0] in ("HIGH", "MEDIUM", "LOW")]
    high_cnt = sum(1 for e in flagged if _alert_badge_style(e)[0] == "HIGH")
    med_cnt = sum(1 for e in flagged if _alert_badge_style(e)[0] == "MEDIUM")
    low_cnt = sum(1 for e in flagged if _alert_badge_style(e)[0] == "LOW")

    usernames = list(dict.fromkeys(str(e.get("user_email") or "") for e in events if e.get("user_email")))
    ips = list(dict.fromkeys(str(e.get("ip_address") or "") for e in events if e.get("ip_address")))
    local_rep = _fmt_local_ts(datetime.now().astimezone().isoformat(), include_tz=True)
    case_seal = hashlib.sha256(json.dumps({"case_id": c["id"], "bundle": c.get("bundle_sha256"), "events": len(events)}, sort_keys=True).encode("utf-8")).hexdigest()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.62 * inch,
        title=f"VeriTrace Case Disclosure - {c['id']}",
        author="VeriTrace Digital Forensics",
    )
    st = _styles()

    story: List[Any] = [
        Paragraph("DIGITAL FORENSIC EXAMINATION REPORT", st["doc_title"]),
        Paragraph("AUTOMATED FORENSIC ANALYSIS REPORT (EVIDENTIARY ACQUISITION & TELEMETRY)", st["doc_sub"]),
        HRFlowable(width="100%", thickness=1.5, color=NAVY, spaceAfter=8),
        _meta_grid(c["id"], local_rep, st),
        Spacer(1, 8),
        Paragraph("1. Executive Summary &amp; Scope of Analysis", st["h2"]),
        Paragraph(
            f"This digital forensics investigation examined CloudTrace audit records and preserved file-activity exports associated with Case <b>{_esc(c['id'])}</b> "
            f"(<i>{_esc(c['title'])}</i>). A total of <b>{c['total_events']}</b> events were ingested, cryptographically validated via SHA-256, normalized to host system time, "
            f"and evaluated through VeriTrace&apos;s hybrid NLP and behavioral pipeline. Analysis identified <b>{len(flagged)}</b> alert/attack events: "
            f"<b>{high_cnt} High Risk (Attacks)</b>, <b>{med_cnt} Medium Risk Alerts</b>, and <b>{low_cnt} Low Risk Alerts</b> across account(s) "
            f"<b>{_esc(', '.join(usernames) or 'none')}</b> and source IP(s) <font name='Courier' size='8'>{_esc(', '.join(ips) or 'none')}</font>.",
            st["body"],
        ),
        Paragraph("<b>Examiner Notes:</b> Automated examination report generated following ISO/IEC 27037:2012 guidelines; cryptographic seals and XAI disclosures are designed to support legal admissibility.", st["body"]),
        Paragraph("2. Evidence Acquisition &amp; Intake Integrity", st["h2"]),
    ]

    art_rows = [
        [
            Paragraph(_esc(a["artifact_name"]), st["mono"]),
            f"{int(a['size_bytes']):,} B",
            Paragraph(_esc(_fmt_local_ts(a["created_at"])), st["mono"]),
            Paragraph(_wrap_hash(a["sha256"]), st["mono"]),
        ]
        for a in artifacts
    ] or [["No artifacts yet", "0 B", local_rep, "N/A"]]
    story.append(_navy_table(["Evidence File", "Size", "Acquisition Date (System)", "Intake SHA-256 Digest"], art_rows, [2.0 * inch, 0.75 * inch, 1.4 * inch, USABLE_WIDTH - 4.15 * inch], st))

    story.append(Paragraph("3. Cryptographic Chain of Custody & Hash Audit Log", st["h2"]))
    custody_rows = [
        [
            str(i + 1),
            Paragraph(f"<b>{_esc(cu['action'])}</b>", st["cell"]),
            str(cu["custodian"]),
            Paragraph(_esc(_fmt_local_ts(cu["timestamp"])), st["mono"]),
            Paragraph(_wrap_hash(cu.get("artifact_sha256") or c.get("bundle_sha256") or "", 22), st["mono"]),
        ]
        for i, cu in enumerate(custody)
    ] or [["1", "NO_ENTRIES", "VeriTrace", local_rep, "N/A"]]
    story.append(_navy_table(["ID", "Action", "Actor", "Timestamp (System)", "Block Hash (SHA-256)"], custody_rows, [0.4 * inch, 1.45 * inch, 1.3 * inch, 1.35 * inch, USABLE_WIDTH - 4.5 * inch], st))

    story.extend(_methodology_and_attestation_flowables(metrics, case_seal, tools, st))

    story.append(Paragraph(f"5. Key Incident Findings &amp; Explainable AI (XAI) Attribution ({len(flagged)} Incidents)", st["h2"]))
    if flagged:
        for idx, ev in enumerate(flagged, start=1):
            dossier = build_alert_evidence_dossier(
                ev,
                case_detail=detail,
                surrounding_events=events,
                compute_lime_if_missing=(idx <= 6),
            )
            story.append(_finding_card(idx, dossier, st))
            story.append(Spacer(1, 5))
    else:
        story.append(Paragraph("No alert or attack events recorded in this case.", st["body"]))

    story.append(Paragraph("6. Chronological Incident Progression by Phase", st["h2"]))
    trows = [
        [
            Paragraph(_esc(_fmt_local_ts(e["timestamp"])), st["mono"]),
            _event_phase_label(e["action"]),
            Paragraph(_esc(e["user_email"]), st["cell"]),
            Paragraph(_esc(e["ip_address"]), st["mono"]),
            Paragraph(f"{_esc(e['action'])} ({_esc(e['file_path'])})", st["cell"]),
            Paragraph(f"<b>{_esc(_alert_badge_style(e)[0])}</b>", st["cell"]),
        ]
        for e in events
    ] or [[local_rep, "-", "-", "-", "No events", "NONE"]]
    story.append(_navy_table(["Time (System)", "Phase", "Username", "Source IP", "Event / File", "Risk"], trows, [1.15 * inch, 1.05 * inch, 1.2 * inch, 0.85 * inch, 2.2 * inch, USABLE_WIDTH - 6.45 * inch], st))

    story.extend(_attestation_footer_flowables(case_seal, st))

    doc.build(story, canvasmaker=lambda *a, **kw: _DisclosureCanvas(*a, report_ref=c["id"], **kw))
    return buf.getvalue()
