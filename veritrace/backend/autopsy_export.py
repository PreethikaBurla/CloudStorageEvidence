import csv
import hashlib
import html
import io
import json
import re
import shutil
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.collector import get_case_detail
from backend.config import (
    AUTOPSY_EXE,
    LOG2TIMELINE_EXE,
    TSK_LOGICAL_IMAGER_EXE,
    VAULT_DIR,
    get_db,
)
from backend.detector_xai import FEATURE_HUMAN_LABELS, FEATURE_NAMES, get_xai_engine


def detect_autopsy_tools() -> Dict[str, Any]:
    return {
        "autopsy_installed": AUTOPSY_EXE.exists(),
        "autopsy_path": str(AUTOPSY_EXE),
        "tsk_logical_imager_installed": TSK_LOGICAL_IMAGER_EXE.exists(),
        "tsk_logical_imager_path": str(TSK_LOGICAL_IMAGER_EXE),
        "log2timeline_installed": LOG2TIMELINE_EXE.exists(),
        "log2timeline_path": str(LOG2TIMELINE_EXE),
    }


def _to_epoch(iso_str: str) -> int:
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return int(dt.timestamp())
    except Exception:
        return int(datetime.now(timezone.utc).timestamp())


def _alert_badge_style(ev: Dict[str, Any]) -> Tuple[str, str, str, str, bool]:
    """Return (alert_level, badge_bg, badge_fg, display_label, is_attack) consistently."""
    lvl = str(ev.get("alert_level") or "").upper()
    if lvl not in ("HIGH", "MEDIUM", "LOW", "NONE"):
        pred_key = str(ev.get("prediction") or "normal").lower()
        if pred_key in ("high", "suspicious"):
            lvl = "HIGH"
        elif pred_key == "medium":
            lvl = "MEDIUM"
        elif pred_key == "low":
            lvl = "LOW"
        else:
            lvl = "NONE"

    if lvl == "HIGH":
        return ("HIGH", "#fee2e2", "#b91c1c", "HIGH · ATTACK", True)
    if lvl == "MEDIUM":
        return ("MEDIUM", "#fef3c7", "#b45309", "MEDIUM ALERT", False)
    if lvl == "LOW":
        return ("LOW", "#dbeafe", "#1d4ed8", "LOW ALERT", False)
    return ("NONE", "#dcfce7", "#166534", "NORMAL", False)


def _synthesize_narrative(
    classification: Dict[str, Any],
    actor_and_network: Dict[str, Any],
    event_details: Dict[str, Any],
    surrounding_timeline: List[Dict[str, Any]],
) -> Dict[str, Any]:
    usernames: List[str] = []
    ips: List[str] = []
    timestamps: List[str] = []
    for t in surrounding_timeline:
        u = str(t.get("user_email") or "").strip()
        if u and u not in usernames:
            usernames.append(u)
        ip = str(t.get("ip_address") or "").strip()
        if ip and ip not in ips:
            ips.append(ip)
        ts = str(t.get("timestamp") or "").strip()
        if ts:
            timestamps.append(ts)

    if actor_and_network.get("user_email") and actor_and_network["user_email"] not in usernames:
        usernames.insert(0, actor_and_network["user_email"])
    if actor_and_network.get("ip_address") and actor_and_network["ip_address"] not in ips:
        ips.insert(0, actor_and_network["ip_address"])
    if event_details.get("timestamp_utc") and event_details["timestamp_utc"] not in timestamps:
        timestamps.append(event_details["timestamp_utc"])
    timestamps.sort()

    prior = [t for t in surrounding_timeline if not t.get("is_current") and str(t.get("timestamp") or "") <= str(event_details.get("timestamp_utc") or "")]
    following = [t for t in surrounding_timeline if not t.get("is_current") and str(t.get("timestamp") or "") > str(event_details.get("timestamp_utc") or "")]

    paragraphs = [
        (
            f"On {event_details['timestamp_utc']}, cloud telemetry from CloudTrace recorded '{event_details['action']}' "
            f"(raw action: '{event_details['raw_action']}') by username/actor '{actor_and_network['user_email']}' "
            f"from source IP {actor_and_network['ip_address']} ({actor_and_network['ip_scope']}) via User-Agent '{actor_and_network['user_agent']}'."
        ),
        (
            f"The operation targeted '{event_details['file_path']}' affecting {event_details['affected_count']} file(s) "
            f"({event_details['size_bytes']} bytes; target file SHA-256: {event_details['file_sha256'] or 'N/A'}). "
            f"VeriTrace classified this event as {classification['label']} ({classification['risk_percent']:.1f}% confidence)."
        ),
    ]
    if prior:
        seq_str = "; ".join(f"{p.get('timestamp')} [{p.get('user_email')} @ {p.get('ip_address')}] -> {p.get('action')} ({p.get('file_path')})" for p in prior[-4:])
        paragraphs.append(f"Preceding activity leading into this incident: {seq_str}.")
    if following:
        post_str = "; ".join(f"{s.get('timestamp')} [{s.get('user_email')} @ {s.get('ip_address')}] -> {s.get('action')} ({s.get('file_path')})" for s in following[:4])
        paragraphs.append(f"Subsequent session activity recorded afterward: {post_str}.")

    return {
        "usernames": usernames or [actor_and_network.get("user_email", "unknown")],
        "ip_addresses": ips or [actor_and_network.get("ip_address", "unknown")],
        "window_start": timestamps[0] if timestamps else event_details.get("timestamp_utc", ""),
        "window_end": timestamps[-1] if timestamps else event_details.get("timestamp_utc", ""),
        "narrative_paragraphs": paragraphs,
    }


def _extract_details_text(ev: Dict[str, Any]) -> str:
    if ev.get("details"):
        return str(ev["details"])
    raw_msg = str(ev.get("raw_message") or "")
    m = re.search(r'details="([^"]*)"', raw_msg)
    return m.group(1) if m else ""


def build_alert_evidence_dossier(
    event: Dict[str, Any],
    case_detail: Optional[Dict[str, Any]] = None,
    surrounding_events: Optional[List[Dict[str, Any]]] = None,
    compute_lime_if_missing: bool = True,
) -> Dict[str, Any]:
    """Build a complete self-contained Forensic Evidence Dossier for a specific attack or alert."""
    ev = dict(event)
    raw_msg = str(ev.get("raw_message") or "")
    features = dict(ev.get("features") or {})

    lime_tabular = list(ev.get("lime_tabular") or [])
    lime_text = list(ev.get("lime_text") or [])
    if compute_lime_if_missing and (not lime_tabular or not lime_text):
        try:
            computed = get_xai_engine().explain_lime_single(features, raw_msg)
            if not lime_tabular:
                lime_tabular = computed.get("lime_tabular", [])
            if not lime_text:
                lime_text = computed.get("lime_text", [])
        except Exception:
            pass

    alert_level, _, _, display_label, is_attack = _alert_badge_style(ev)
    seq = int(ev.get("seq") or 0)
    raw_sha = hashlib.sha256(raw_msg.encode("utf-8")).hexdigest()
    case_meta = case_detail.get("case") if case_detail else None
    case_id = case_meta.get("id") if case_meta else ev.get("auto_case_id")

    # Gather surrounding chronological events (+/- 5 around seq or closest entries)
    timeline_source = surrounding_events
    if timeline_source is None and case_detail:
        timeline_source = case_detail.get("events", [])
    surrounding: List[Dict[str, Any]] = []
    if timeline_source:
        ordered = sorted(timeline_source, key=lambda x: (str(x.get("timestamp") or ""), int(x.get("seq") or 0)))
        actor = str(ev.get("user_email") or "").lower()
        target_pos = None
        for i, item in enumerate(ordered):
            if (ev.get("id") and item.get("id") == ev.get("id")) or (int(item.get("seq") or 0) == seq and item.get("timestamp") == ev.get("timestamp")):
                target_pos = i
                break
        if target_pos is not None:
            lo = max(0, target_pos - 5)
            hi = min(len(ordered), target_pos + 6)
            window_items = ordered[lo:hi]
        else:
            same_actor = [x for x in ordered if str(x.get("user_email") or "").lower() == actor]
            window_items = (same_actor or ordered)[-10:]

        for item in window_items:
            ilvl, _, _, ilbl, iatk = _alert_badge_style(item)
            surrounding.append(
                {
                    "seq": item.get("seq"),
                    "timestamp": item.get("timestamp"),
                    "user_email": item.get("user_email"),
                    "ip_address": item.get("ip_address"),
                    "action": item.get("action"),
                    "file_path": item.get("file_path"),
                    "alert_level": ilvl,
                    "label": ilbl,
                    "is_attack": iatk,
                    "risk_score": item.get("risk_score", 0.0),
                    "is_current": (ev.get("id") and item.get("id") == ev.get("id")) or (item.get("seq") == seq and item.get("timestamp") == ev.get("timestamp")),
                }
            )

    file_path = str(ev.get("file_path") or "none")
    file_name = Path(file_path).name if file_path and file_path != "none" else "none"
    matching_artifacts: List[Dict[str, Any]] = []
    custody_rows: List[Dict[str, Any]] = []
    if case_detail:
        for art in case_detail.get("artifacts", []):
            aname = str(art.get("artifact_name") or "")
            atype = str(art.get("artifact_type") or "")
            if atype in ("raw_logs", "normalized_csv") or (file_name != "none" and file_name.lower() in aname.lower()):
                matching_artifacts.append(art)
        custody_rows = list(case_detail.get("custody", []))[-12:]

    dossier: Dict[str, Any] = {
        "report_id": f"EVID-{case_id or 'LIVE'}-SEQ{seq}-{raw_sha[:8].upper()}",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "case_id": case_id or "LIVE-STREAM",
        "case_title": case_meta.get("title") if case_meta else "CloudTrace Real-Time Watch",
        "classification": {
            "alert_level": alert_level,
            "is_attack": is_attack,
            "label": display_label,
            "prediction": ev.get("prediction") or alert_level.lower(),
            "severity": ev.get("severity") or alert_level.lower(),
            "risk_score": round(float(ev.get("risk_score") or 0.0), 4),
            "risk_percent": round(float(ev.get("risk_score") or 0.0) * 100.0, 2),
        },
        "actor_and_network": {
            "user_email": ev.get("user_email") or "unknown",
            "ip_address": ev.get("ip_address") or "unknown",
            "ip_scope": ev.get("ip_scope") or "unknown",
            "user_agent": ev.get("user_agent") or "Unknown",
        },
        "event_details": {
            "event_id": ev.get("id") or f"seq-{seq}",
            "seq": seq,
            "timestamp_utc": ev.get("timestamp") or "",
            "action": ev.get("action") or "",
            "raw_action": ev.get("raw_action") or "",
            "status": ev.get("status") or "unknown",
            "file_path": file_path,
            "file_name": file_name,
            "affected_count": int(features.get("affected_count", ev.get("affected_count") or 1)),
            "size_bytes": int(ev.get("size_bytes") or 0),
            "file_sha256": ev.get("file_sha256") or "",
            "details": _extract_details_text(ev),
            "raw_message": raw_msg,
        },
        "explainable_ai": {
            "reasons": list(ev.get("reasons") or []),
            "behavioral_features": [
                {
                    "feature": fname,
                    "label": FEATURE_HUMAN_LABELS.get(fname, fname),
                    "value": round(float(features.get(fname, 0.0)), 4),
                }
                for fname in FEATURE_NAMES
            ],
            "shap": list(ev.get("shap") or []),
            "lime_tabular": lime_tabular,
            "lime_text": lime_text,
            "nlp_entities": list(ev.get("nlp_entities") or []),
        },
        "surrounding_timeline": surrounding,
        "preserved_evidence": {
            "raw_log_sha256": raw_sha,
            "bundle_sha256": case_meta.get("bundle_sha256") if case_meta else "",
            "matching_artifacts": matching_artifacts,
            "custody_log": custody_rows,
        },
        "legal_admissibility_note": (
            "This Forensic Evidence Report records SHA-256 cryptographic hashes, actor identities, IP addresses, "
            "UTC timestamps, chain-of-custody entries, and Explainable AI (SHAP & LIME) attributions designed to support "
            "legal admissibility. Formal court admissibility depends on applicable legal rules, chain-of-custody "
            "authentication, and judicial review."
        ),
    }
    dossier["executive_narrative"] = _synthesize_narrative(
        dossier["classification"],
        dossier["actor_and_network"],
        dossier["event_details"],
        dossier["surrounding_timeline"],
    )
    seal_bytes = json.dumps(dossier, sort_keys=True).encode("utf-8")
    dossier["dossier_sha256"] = hashlib.sha256(seal_bytes).hexdigest()
    return dossier


def _render_alert_dossier_html_fragment(dossier: Dict[str, Any], anchor_id: str = "") -> str:
    cls = dossier["classification"]
    act = dossier["actor_and_network"]
    det = dossier["event_details"]
    xai = dossier["explainable_ai"]
    pres = dossier["preserved_evidence"]
    lvl, bg, fg, lbl, is_atk = _alert_badge_style(
        {"alert_level": cls["alert_level"], "prediction": cls["prediction"]}
    )

    shap_rows = "".join(
        f"""<tr>
          <td>{html.escape(s.get('label', s.get('feature', '')))}</td>
          <td><code>{s.get('value', 0)}</code></td>
          <td style="color:{'#b91c1c' if s.get('shap_value', 0) >= 0 else '#0369a1'};font-weight:700"><code>{s.get('shap_value', 0):+.4f}</code></td>
          <td>{html.escape(str(s.get('direction', '')).replace('_', ' '))}</td>
        </tr>"""
        for s in xai.get("shap", [])
    )
    lime_tab_rows = "".join(
        f"""<tr>
          <td><code>{html.escape(str(r.get('rule', '')))}</code></td>
          <td style="color:{'#b91c1c' if r.get('weight', 0) >= 0 else '#0369a1'};font-weight:700"><code>{r.get('weight', 0):+.4f}</code></td>
          <td>{html.escape(str(r.get('direction', '')).replace('_', ' '))}</td>
        </tr>"""
        for r in xai.get("lime_tabular", [])
    )
    lime_tok_badges = " ".join(
        f"""<span style="display:inline-block;padding:2px 8px;margin:2px;border-radius:99px;font-size:11.5px;background:{'#fee2e2' if t.get('weight', 0) >= 0 else '#e0f2fe'};color:{'#b91c1c' if t.get('weight', 0) >= 0 else '#0369a1'};font-weight:600"><code>{html.escape(str(t.get('token', '')))}</code> ({t.get('weight', 0):+.3f})</span>"""
        for t in xai.get("lime_text", [])
    )
    entity_badges = " ".join(
        f"""<span style="display:inline-block;padding:2px 8px;margin:2px;border-radius:6px;background:#f1f5f9;border:1px solid #cbd5e1;font-size:11.5px"><strong>{html.escape(str(en.get('label', '')))}:</strong> <code>{html.escape(str(en.get('text', '')))}</code></span>"""
        for en in xai.get("nlp_entities", [])
    )
    feat_rows = "".join(
        f"<tr><td>{html.escape(bf['label'])}</td><td><code>{html.escape(bf['feature'])}</code></td><td><strong>{bf['value']}</strong></td></tr>"
        for bf in xai.get("behavioral_features", [])
        if bf.get("value", 0) != 0 or bf["feature"] in ("deletes_5m", "downloads_5m", "failed_logins_5m", "affected_count", "nlp_text_risk_score")
    )
    reasons_li = "".join(f"<li>{html.escape(str(r))}</li>" for r in xai.get("reasons", []))

    timeline_html = ""
    if dossier.get("surrounding_timeline"):
        trows = "".join(
            f"""<tr style="{'background:#eff6ff;font-weight:600' if t.get('is_current') else ''}">
              <td>{'▶ ' if t.get('is_current') else ''}{t.get('seq')}</td>
              <td>{html.escape(str(t.get('timestamp', '')))}</td>
              <td>{html.escape(str(t.get('user_email', '')))}</td>
              <td><code>{html.escape(str(t.get('ip_address', '')))}</code></td>
              <td>{html.escape(str(t.get('action', '')))}</td>
              <td>{html.escape(str(t.get('file_path', '')))}</td>
              <td>{html.escape(str(t.get('label', '')))} ({float(t.get('risk_score', 0))*100:.0f}%)</td>
            </tr>"""
            for t in dossier["surrounding_timeline"]
        )
        timeline_html = f"""
        <h3>Correlated Surrounding Timeline</h3>
        <table>
          <thead><tr><th>#</th><th>Timestamp (UTC)</th><th>User</th><th>IP</th><th>Action</th><th>File</th><th>Alert Level</th></tr></thead>
          <tbody>{trows}</tbody>
        </table>"""

    art_html = ""
    if pres.get("matching_artifacts"):
        arows = "".join(
            f"<tr><td><code>{html.escape(str(a.get('artifact_name', '')))}</code></td><td>{html.escape(str(a.get('artifact_type', '')))}</td><td>{a.get('size_bytes', 0)}</td><td><code style='font-size:11px'>{html.escape(str(a.get('sha256', '')))}</code></td></tr>"
            for a in pres["matching_artifacts"]
        )
        art_html = f"""
        <h3>Preserved Vault Artifacts &amp; SHA-256 Digests</h3>
        <table>
          <thead><tr><th>Artifact</th><th>Type</th><th>Bytes</th><th>SHA-256 Digest</th></tr></thead>
          <tbody>{arows}</tbody>
        </table>"""

    return f"""
    <section {f'id="{html.escape(anchor_id)}"' if anchor_id else ''} style="border:1px solid #cbd5e1;border-radius:10px;padding:18px;margin:18px 0;background:#ffffff;page-break-inside:avoid">
      <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;border-bottom:1px solid #e2e8f0;padding-bottom:10px;margin-bottom:12px">
        <div>
          <strong style="font-size:15px">{html.escape(dossier['report_id'])}</strong>
          <div style="font-size:12px;color:#475569">Action: <strong>{html.escape(det['action'])}</strong> (raw: <code>{html.escape(det['raw_action'])}</code>) &nbsp;|&nbsp; Time: <code>{html.escape(det['timestamp_utc'])}</code></div>
        </div>
        <span style="padding:4px 12px;border-radius:99px;background:{bg};color:{fg};font-weight:700;font-size:12.5px">
          {html.escape(lbl)} · {cls['risk_percent']:.1f}% {'(CONFIRMED ATTACK)' if is_atk else ''}
        </span>
      </div>

      <div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px;margin-bottom:12px;font-size:12.5px">
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px">
          <div><strong>Who Entered / Acted:</strong> {html.escape(act['user_email'])}</div>
          <div><strong>IP Address &amp; Scope:</strong> <code>{html.escape(act['ip_address'])}</code> ({html.escape(act['ip_scope'])})</div>
          <div><strong>User-Agent:</strong> {html.escape(act['user_agent'])}</div>
          <div><strong>Operation Status:</strong> {html.escape(det['status'])}</div>
        </div>
        <div style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;padding:10px">
          <div><strong>Target File / Path:</strong> <code>{html.escape(det['file_path'])}</code></div>
          <div><strong>Affected Count / Size:</strong> {det['affected_count']} file(s) &nbsp;|&nbsp; {det['size_bytes']} bytes</div>
          <div><strong>Target File SHA-256:</strong> <code style="font-size:11px;word-break:break-all">{html.escape(det['file_sha256'] or 'N/A (folder/auth event)')}</code></div>
          <div><strong>Raw Log Record SHA-256:</strong> <code style="font-size:11px;word-break:break-all">{html.escape(pres['raw_log_sha256'])}</code></div>
        </div>
      </div>

      <div style="background:{bg};border-left:4px solid {fg};padding:10px 12px;border-radius:6px;margin-bottom:12px">
        <strong>Detection Reasons &amp; Alert Justification:</strong>
        <ul style="margin:6px 0 0;padding-left:18px;font-size:12.5px">{reasons_li}</ul>
      </div>

      <h3>Behavioral Indicators &amp; 5-Minute Rolling Context</h3>
      <table>
        <thead><tr><th>Indicator</th><th>Feature Key</th><th>Observed Value</th></tr></thead>
        <tbody>{feat_rows}</tbody>
      </table>

      <h3>Explainable AI — SHAP Feature Attributions</h3>
      <table>
        <thead><tr><th>Feature</th><th>Value</th><th>SHAP Weight</th><th>Impact Direction</th></tr></thead>
        <tbody>{shap_rows}</tbody>
      </table>

      <h3>Explainable AI — LIME Local Surrogate Rules &amp; NLP Token Weights</h3>
      <table>
        <thead><tr><th>LIME Tabular Condition</th><th>Weight</th><th>Impact</th></tr></thead>
        <tbody>{lime_tab_rows or '<tr><td colspan="3">Computed on request</td></tr>'}</tbody>
      </table>
      <div style="margin:8px 0 12px"><strong>LIME NLP Token Weights:</strong> {lime_tok_badges or 'None'}</div>
      <div style="margin:8px 0 12px"><strong>spaCy NLP Entities:</strong> {entity_badges or 'None'}</div>

      {timeline_html}
      {art_html}

      <div><strong>Verbatim Raw Preserved Cloud Log:</strong></div>
      <pre style="background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;font-size:11.5px;white-space:pre-wrap;word-break:break-all">{html.escape(det['raw_message'])}</pre>
      <div style="font-size:11px;color:#475569;margin-top:6px">
        <strong>Dossier Seal SHA-256:</strong> <code>{html.escape(dossier.get('dossier_sha256', ''))}</code>
      </div>
    </section>"""


def render_single_alert_html_report(dossier: Dict[str, Any]) -> str:
    custody_rows = "".join(
        f"<tr><td>{html.escape(str(cu.get('timestamp', '')))}</td><td>{html.escape(str(cu.get('custodian', '')))}</td><td><strong>{html.escape(str(cu.get('action', '')))}</strong></td><td>{html.escape(str(cu.get('details', '')))}</td><td><code style='font-size:11px'>{html.escape(str(cu.get('artifact_sha256', '')))}</code></td></tr>"
        for cu in dossier.get("preserved_evidence", {}).get("custody_log", [])
    )
    custody_section = ""
    if custody_rows:
        custody_section = f"""
        <h2>Chain of Custody Records</h2>
        <table>
          <thead><tr><th>Timestamp (UTC)</th><th>Custodian</th><th>Action</th><th>Details</th><th>Artifact SHA-256</th></tr></thead>
          <tbody>{custody_rows}</tbody>
        </table>"""

    body_fragment = _render_alert_dossier_html_fragment(dossier)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>VeriTrace Forensic Evidence Report — {html.escape(dossier['report_id'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.5; background: #f8fafc; }}
  h1, h2, h3 {{ color: #0f172a; }}
  .note {{ background: #eff6ff; border-left: 4px solid #2563eb; padding: 12px 16px; border-radius: 6px; margin: 14px 0; font-size: 13px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 12.5px; background: #fff; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 7px 9px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
  .print-btn {{ padding: 8px 14px; border-radius: 8px; background: #0f172a; color: #fff; border: none; cursor: pointer; font-weight: 600; }}
  @media print {{ .no-print {{ display: none; }} body {{ margin: 12px; background: #fff; }} }}
</style>
</head>
<body>
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px">
    <div>
      <h1 style="margin:0 0 4px">Forensic Evidence Report — {html.escape(dossier['classification']['label'])}</h1>
      <div style="font-size:13px;color:#475569">
        <strong>Report ID:</strong> {html.escape(dossier['report_id'])} &nbsp;|&nbsp;
        <strong>Case:</strong> {html.escape(str(dossier['case_id']))} &nbsp;|&nbsp;
        <strong>Generated (UTC):</strong> {html.escape(dossier['generated_at'])}
      </div>
    </div>
    <button class="print-btn no-print" onclick="window.print()">Print / Save PDF</button>
  </div>

  <div class="note">
    <strong>Legal Admissibility &amp; Integrity Framing:</strong> {html.escape(dossier['legal_admissibility_note'])}
  </div>

  {body_fragment}
  {custody_section}
</body>
</html>"""


def render_html_forensic_report(detail: Dict[str, Any]) -> str:
    c = detail["case"]
    events = detail["events"]
    artifacts = detail["artifacts"]
    custody = detail["custody"]
    metrics = c.get("metrics") or {}

    high_alerts = [e for e in events if _alert_badge_style(e)[0] == "HIGH"]
    med_alerts = [e for e in events if _alert_badge_style(e)[0] == "MEDIUM"]
    low_alerts = [e for e in events if _alert_badge_style(e)[0] == "LOW"]
    all_flagged = [e for e in events if _alert_badge_style(e)[0] in ("HIGH", "MEDIUM", "LOW")]

    rows_html = ""
    for e in events:
        lvl, badge_bg, badge_fg, badge_lbl, _ = _alert_badge_style(e)
        shap_top = ", ".join(f"{s['label']} ({s['shap_value']:+.3f})" for s in e["shap"][:3])
        dossier_link = (
            f'<br><a href="#incident-{e["seq"]}" style="font-size:11px;color:#2563eb;font-weight:600">Open Alert Dossier ↓</a>'
            if lvl != "NONE"
            else ""
        )
        rows_html += f"""
        <tr>
          <td>{e['seq']}</td>
          <td>{html.escape(e['timestamp'])}</td>
          <td>{html.escape(e['user_email'])}</td>
          <td><code>{html.escape(e['ip_address'])}</code></td>
          <td><strong>{html.escape(e['action'])}</strong></td>
          <td>{html.escape(e['file_path'])}</td>
          <td><code style="font-size:11px">{html.escape((e['file_sha256'] or 'none')[:16])}</code></td>
          <td><span style="padding:2px 8px;border-radius:99px;background:{badge_bg};color:{badge_fg};font-weight:600">{html.escape(badge_lbl)} ({e['risk_score']*100:.1f}%)</span>{dossier_link}</td>
          <td>{html.escape('; '.join(e['reasons']))}<br><small style="color:#475569">SHAP: {html.escape(shap_top)}</small></td>
        </tr>
        """

    incident_dossiers_html = "".join(
        _render_alert_dossier_html_fragment(
            build_alert_evidence_dossier(
                ev,
                case_detail=detail,
                surrounding_events=events,
                compute_lime_if_missing=(idx < 5),
            ),
            anchor_id=f"incident-{ev['seq']}",
        )
        for idx, ev in enumerate(all_flagged)
    )

    art_html = "".join(
        f"<tr><td>{html.escape(a['artifact_name'])}</td><td>{html.escape(a['artifact_type'])}</td><td>{a['size_bytes']}</td><td><code style='font-size:11px'>{html.escape(a['sha256'])}</code></td></tr>"
        for a in artifacts
    )

    custody_html = "".join(
        f"<tr><td>{html.escape(cu['timestamp'])}</td><td>{html.escape(cu['custodian'])}</td><td><strong>{html.escape(cu['action'])}</strong></td><td>{html.escape(cu['details'])}</td></tr>"
        for cu in custody
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>VeriTrace Report — {html.escape(c['id'])}</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; }}
  h1, h2 {{ color: #0f172a; }}
  .note {{ background: #eff6ff; border-left: 4px solid #2563eb; padding: 12px 16px; border-radius: 6px; margin: 16px 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }}
  .card {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 14px; }}
  table {{ width: 100%; border-collapse: collapse; margin: 14px 0 26px; font-size: 12.5px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
  <h1>Cloud Digital Forensics &amp; Explainable AI Report</h1>
  <p><strong>Case ID:</strong> {html.escape(c['id'])} &nbsp;|&nbsp; <strong>Title:</strong> {html.escape(c['title'])} &nbsp;|&nbsp; <strong>Target Account:</strong> {html.escape(c['target_account'])} &nbsp;|&nbsp; <strong>Generated:</strong> {datetime.now(timezone.utc).isoformat()}</p>

  <div class="note">
    <strong>Evidence Integrity &amp; Admissibility Framing:</strong> This report records SHA-256 cryptographic hashes, actor identities, IP addresses, timestamps, and chain-of-custody records designed to support legal admissibility. Explainable AI (SHAP and LIME) highlights why events were flagged for investigator verification; formal court admissibility depends on applicable legal rules, chain-of-custody verification, and judicial review.
  </div>

  <div class="grid">
    <div class="card"><div>Total Events Analyzed</div><h2>{c['total_events']}</h2></div>
    <div class="card"><div>Flagged Alerts / Attacks</div><h2 style="color:#b91c1c">{len(high_alerts)} High · {len(med_alerts)} Med · {len(low_alerts)} Low</h2></div>
    <div class="card"><div>Model Precision / Recall / F1</div><h2>{metrics.get('precision', 0):.3f} / {metrics.get('recall', 0):.3f} / {metrics.get('f1_score', 0):.3f}</h2></div>
    <div class="card"><div>Custody Bundle SHA-256</div><code style="font-size:11px;word-break:break-all">{html.escape(c.get('bundle_sha256') or '')}</code></div>
  </div>

  <h2>1. Chronological Forensic Timeline &amp; XAI Reasoning</h2>
  <table>
    <thead>
      <tr><th>#</th><th>Timestamp (UTC)</th><th>User</th><th>IP Address</th><th>Action</th><th>Target File</th><th>File SHA-256</th><th>Verdict</th><th>Reasons &amp; SHAP</th></tr>
    </thead>
    <tbody>{rows_html}</tbody>
  </table>

  <h2>2. Individual Alert &amp; Attack Forensic Evidence Dossiers ({len(all_flagged)})</h2>
  {incident_dossiers_html or '<p style="color:#475569">No alert or attack events recorded in this case.</p>'}

  <h2>3. Preserved Evidence Artifacts &amp; SHA-256 Hashes</h2>
  <table>
    <thead><tr><th>Artifact</th><th>Type</th><th>Bytes</th><th>SHA-256 Digest</th></tr></thead>
    <tbody>{art_html}</tbody>
  </table>

  <h2>4. Chain of Custody Log</h2>
  <table>
    <thead><tr><th>Timestamp (UTC)</th><th>Custodian</th><th>Action</th><th>Details</th></tr></thead>
    <tbody>{custody_html}</tbody>
  </table>
</body>
</html>"""


def build_autopsy_bundle(case_id: str, user_email: Optional[str] = None) -> Dict[str, Any]:
    """Export logs, Sleuth Kit bodyfile, hashsets, preserved files, and per-alert XAI reports for Autopsy examination."""
    detail = get_case_detail(case_id, user_email=user_email)
    case_dir = VAULT_DIR / case_id
    bundle_dir = case_dir / "autopsy_bundle"
    if bundle_dir.exists():
        shutil.rmtree(bundle_dir)

    logs_dir = bundle_dir / "logs"
    hashes_dir = bundle_dir / "hashes"
    files_dir = bundle_dir / "cloud_files"
    reports_dir = bundle_dir / "reports"
    alerts_reports_dir = reports_dir / "alerts"
    for d in (logs_dir, hashes_dir, files_dir, reports_dir, alerts_reports_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Copy raw_cloud_logs & normalized_events
    if (case_dir / "raw_cloud_logs.jsonl").exists():
        shutil.copy2(case_dir / "raw_cloud_logs.jsonl", logs_dir / "raw_cloud_logs.jsonl")
    if (case_dir / "normalized_events.csv").exists():
        shutil.copy2(case_dir / "normalized_events.csv", logs_dir / "normalized_timeline.csv")

    # Copy preserved cloud files & evidence sidecars
    src_files = case_dir / "cloud_files"
    if src_files.exists():
        for item in src_files.iterdir():
            if item.is_file():
                shutil.copy2(item, files_dir / item.name)

    # Generate Sleuth Kit 3.x MACB bodyfile (compatible with Autopsy / mactime)
    from backend.report_pdf import generate_alert_forensic_pdf, generate_case_forensic_pdf

    bodyfile_lines: List[str] = []
    sha256_lines: List[str] = []
    md5_lines: List[str] = []
    all_events = detail["events"]
    lime_bundle_count = 0
    tools_info = detect_autopsy_tools()
    for idx, ev in enumerate(all_events, start=1):
        ep = _to_epoch(ev["timestamp"])
        path_clean = (ev["file_path"] or "cloud_auth").replace("|", "_")
        meta_label = f"{path_clean} [actor={ev['user_email']} ip={ev['ip_address']} action={ev['action']} verdict={ev['prediction']}]"
        bodyfile_lines.append(
            f"0|{meta_label}|{10000 + idx}|r/rrwxrwxrwx|0|0|{ev['size_bytes']}|{ep}|{ep}|{ep}|{ep}"
        )
        if ev.get("file_sha256"):
            sha256_lines.append(ev["file_sha256"])
        lvl = _alert_badge_style(ev)[0]
        if lvl in ("HIGH", "MEDIUM", "LOW"):
            safe_act = re.sub(r"[^a-zA-Z0-9_-]", "_", str(ev.get("action") or "alert"))
            allow_lime = lime_bundle_count < 8
            if allow_lime and (not ev.get("lime_tabular") or not ev.get("lime_text")):
                lime_bundle_count += 1
            dossier = build_alert_evidence_dossier(
                ev,
                case_detail=detail,
                surrounding_events=all_events,
                compute_lime_if_missing=allow_lime,
            )
            (alerts_reports_dir / f"alert_seq{ev['seq']}_{safe_act}.html").write_text(
                render_single_alert_html_report(dossier),
                encoding="utf-8",
            )
            (alerts_reports_dir / f"alert_seq{ev['seq']}_{safe_act}.json").write_text(
                json.dumps(dossier, indent=2),
                encoding="utf-8",
            )
            (alerts_reports_dir / f"alert_seq{ev['seq']}_{safe_act}.pdf").write_bytes(
                generate_alert_forensic_pdf(dossier, tools_info=tools_info)
            )

    for item in files_dir.iterdir():
        if item.is_file() and not item.name.endswith(".evidence.json"):
            data = item.read_bytes()
            md5_lines.append(hashlib.md5(data).hexdigest())
            sha256_lines.append(hashlib.sha256(data).hexdigest())

    (logs_dir / "sleuthkit_bodyfile.txt").write_text("\n".join(bodyfile_lines) + "\n", encoding="utf-8")
    (hashes_dir / "sha256_hashset.txt").write_text("\n".join(sorted(set(sha256_lines))) + "\n", encoding="utf-8")
    (hashes_dir / "md5_hashset.txt").write_text("\n".join(sorted(set(md5_lines))) + "\n", encoding="utf-8")

    report_html = render_html_forensic_report(detail)
    (reports_dir / "forensic_xai_report.html").write_text(report_html, encoding="utf-8")
    (reports_dir / "forensic_examination_disclosure.pdf").write_bytes(
        generate_case_forensic_pdf(detail, tools_info=tools_info)
    )

    readme = f"""CloudTrace -> Autopsy / Sleuth Kit Evidence Bundle
Case ID: {case_id}
Bundle Directory: {bundle_dir}

How to Load into Autopsy ({AUTOPSY_EXE}):
1. Open Autopsy -> New Case -> Add Data Source -> "Logical Files".
2. Select the folder: {bundle_dir}
3. Enable Ingest Modules: "Hash Lookup" (import hashes/sha256_hashset.txt or hashes/md5_hashset.txt) and "Keyword Search".
4. Open Autopsy -> Tools -> Timeline or import logs/sleuthkit_bodyfile.txt / logs/normalized_timeline.csv.
5. Inspect reports/forensic_examination_disclosure.pdf and per-alert disclosures in reports/alerts/.
6. Export Autopsy's Timeline CSV or Hash Hits CSV and upload it back into VeriTrace -> Autopsy Validation to compute Precision, Recall, and F1 cross-validation scores.
"""
    (bundle_dir / "AUTOPSY_INSTRUCTIONS.txt").write_text(readme, encoding="utf-8")

    zip_path = case_dir / f"autopsy_evidence_{case_id}.zip"
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for file_path in bundle_dir.rglob("*"):
            if file_path.is_file():
                zf.write(file_path, arcname=file_path.relative_to(bundle_dir))

    zip_sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    conn.execute(
        "INSERT INTO custody_log (id, case_id, timestamp, custodian, action, details, artifact_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            str(uuid.uuid4()),
            case_id,
            now,
            "Autopsy Bundle Exporter",
            "EXPORTED_AUTOPSY",
            f"Generated Autopsy Logical Files, Sleuth Kit bodyfile, and per-alert evidence reports ZIP ({zip_path.name})",
            zip_sha,
        ),
    )
    conn.commit()
    conn.close()

    return {
        "case_id": case_id,
        "bundle_dir": str(bundle_dir),
        "zip_path": str(zip_path),
        "zip_name": zip_path.name,
        "zip_sha256": zip_sha,
        "bodyfile_entries": len(bodyfile_lines),
        "hashset_count": len(set(sha256_lines)),
        "tools": detect_autopsy_tools(),
    }


def validate_against_autopsy_csv(case_id: str, csv_text: str, user_email: Optional[str] = None) -> Dict[str, Any]:
    """Cross-validate VeriTrace flagged items/events against an exported Autopsy CSV (Timeline or Hash Lookup)."""
    detail = get_case_detail(case_id, user_email=user_email)
    events = detail["events"]

    reader = csv.DictReader(io.StringIO(csv_text))
    autopsy_rows = list(reader)
    if not autopsy_rows:
        raise ValueError("Uploaded Autopsy CSV contains no data rows.")

    autopsy_hashes = set()
    autopsy_names = set()
    autopsy_suspicious_tokens = set()

    for row in autopsy_rows:
        joined = " ".join(str(v or "") for v in row.values()).lower()
        for col, val in row.items():
            v = str(val or "").strip()
            if not v:
                continue
            cl = (col or "").lower()
            if "sha256" in cl or (len(v) == 64 and all(ch in "0123456789abcdefABCDEF" for ch in v)):
                autopsy_hashes.add(v.lower())
            if any(k in cl for k in ("name", "file", "path", "description", "source")):
                autopsy_names.add(Path(v).name.lower())
            if any(flag in joined for flag in ("suspicious", "flagged", "alert", "deleted", "unallocated", "hit", "notable")):
                autopsy_suspicious_tokens.add(Path(v).name.lower())

    y_true: List[int] = []
    y_pred: List[int] = []
    matched_artifacts = []

    for ev in events:
        pred_bin = 1 if ev.get("prediction") in ("high", "medium", "suspicious") else 0
        sha = (ev.get("file_sha256") or "").lower()
        fname = Path(ev.get("file_path") or "").name.lower()

        corroborated_by_autopsy = (
            (sha and sha in autopsy_hashes)
            or (fname and fname in autopsy_names)
            or (fname and fname in autopsy_suspicious_tokens)
        )
        true_bin = 1 if (
            corroborated_by_autopsy
            and (
                ev["action"] in (
                    "file_delete",
                    "file_delete_permanent",
                    "bin_empty",
                    "file_modify_content",
                    "file_modify",
                    "file_download",
                    "batch_download",
                    "folder_zip_download",
                    "login_failed",
                    "share_public",
                    "public_link_download",
                    "file_share",
                    "file_copy",
                )
                or pred_bin == 1
            )
        ) else 0
        if ev["action"] == "login_failed":
            true_bin = 1

        y_true.append(true_bin)
        y_pred.append(pred_bin)
        if corroborated_by_autopsy:
            matched_artifacts.append(
                {
                    "seq": ev["seq"],
                    "file": ev["file_path"],
                    "sha256": ev.get("file_sha256"),
                    "cloud_verdict": ev["prediction"],
                    "autopsy_matched": True,
                }
            )

    tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
    tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "case_id": case_id,
        "autopsy_rows_parsed": len(autopsy_rows),
        "matched_events_count": len(matched_artifacts),
        "matched_samples": matched_artifacts[:25],
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }
