import csv
import hashlib
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import urllib.request
import urllib.parse

from backend.config import CLOUDDRIVE_URL, RETRIEVED_BACKUPS_DIR, VAULT_DIR, get_db, get_watch_config
from backend.detector_xai import get_xai_engine
from backend.nlp_parser import normalize_structured_log, parse_unstructured_log_lines


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _http_get_json(url: str) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=15) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _http_download_bytes(url: str) -> Optional[bytes]:
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            return resp.read()
    except Exception:
        return None


def _persist_case_records(
    case_id: str,
    title: str,
    target_account: str,
    source_type: str,
    raw_lines: List[str],
    analyzed: List[Dict[str, Any]],
    preserved_files: List[Dict[str, Any]],
    custodian: str = "Forensic Investigator",
    metrics: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    case_dir = VAULT_DIR / case_id
    files_dir = case_dir / "cloud_files"
    files_dir.mkdir(parents=True, exist_ok=True)

    # 1. Write raw logs artifact + SHA-256
    raw_path = case_dir / "raw_cloud_logs.jsonl"
    raw_bytes = ("\n".join(raw_lines) + ("\n" if raw_lines else "")).encode("utf-8")
    raw_path.write_bytes(raw_bytes)
    raw_sha = sha256_bytes(raw_bytes)

    # 2. Write normalized timeline CSV artifact + SHA-256
    norm_path = case_dir / "normalized_events.csv"
    with norm_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(
            [
                "seq",
                "timestamp",
                "user",
                "ip_address",
                "ip_scope",
                "action",
                "file",
                "file_sha256",
                "size_bytes",
                "status",
                "prediction",
                "risk_score",
                "severity",
                "reasons",
            ]
        )
        for ev in analyzed:
            writer.writerow(
                [
                    ev["seq"],
                    ev["timestamp"],
                    ev["user_email"],
                    ev["ip_address"],
                    ev["ip_scope"],
                    ev["action"],
                    ev["file_path"],
                    ev["file_sha256"],
                    ev["size_bytes"],
                    ev["status"],
                    ev["prediction"],
                    ev["risk_score"],
                    ev["severity"],
                    "; ".join(ev["reasons"]),
                ]
            )
    norm_sha = sha256_file(norm_path)

    artifacts: List[Dict[str, Any]] = [
        {
            "id": str(uuid.uuid4()),
            "name": "raw_cloud_logs.jsonl",
            "type": "raw_logs",
            "relative_path": "raw_cloud_logs.jsonl",
            "size_bytes": len(raw_bytes),
            "sha256": raw_sha,
        },
        {
            "id": str(uuid.uuid4()),
            "name": "normalized_events.csv",
            "type": "normalized_csv",
            "relative_path": "normalized_events.csv",
            "size_bytes": norm_path.stat().st_size,
            "sha256": norm_sha,
        },
    ]

    # 3. Save preserved cloud files + per-file evidence sidecars showing who entered/modified with IP & timestamps
    events_by_file: Dict[str, List[Dict[str, Any]]] = {}
    for ev in analyzed:
        fp = ev.get("file_path") or ""
        if fp and fp != "none":
            events_by_file.setdefault(fp, []).append(ev)

    for pf in preserved_files:
        safe_name = pf["name"].replace("/", "_").replace("\\", "_")
        dest = files_dir / f"{pf['id'][:8]}_{safe_name}"
        dest.write_bytes(pf["bytes"])
        file_sha = sha256_bytes(pf["bytes"])
        artifacts.append(
            {
                "id": str(uuid.uuid4()),
                "name": dest.name,
                "type": "cloud_file",
                "relative_path": f"cloud_files/{dest.name}",
                "size_bytes": len(pf["bytes"]),
                "sha256": file_sha,
            }
        )

        # Write evidence sidecar inside preserved bundle recording who entered/modified with IP & timestamps
        history = events_by_file.get(pf.get("pathString", ""), [])
        sidecar = {
            "file_id": pf["id"],
            "file_name": pf["name"],
            "path": pf.get("pathString"),
            "owner_email": pf.get("ownerEmail"),
            "last_modified_by": pf.get("lastModifiedByEmail"),
            "last_modified_ip": pf.get("lastModifiedIp"),
            "last_modified_at": pf.get("modifiedAt"),
            "preserved_sha256": file_sha,
            "cloud_db_sha256": pf.get("dbSha256"),
            "integrity_match": file_sha == pf.get("dbSha256"),
            "access_and_modification_history": [
                {
                    "timestamp": h["timestamp"],
                    "user": h["user_email"],
                    "ip_address": h["ip_address"],
                    "action": h["action"],
                    "status": h["status"],
                    "prediction": h["prediction"],
                }
                for h in history
            ],
        }
        sidecar_path = files_dir / f"{pf['id'][:8]}_{safe_name}.evidence.json"
        sidecar_bytes = json.dumps(sidecar, indent=2).encode("utf-8")
        sidecar_path.write_bytes(sidecar_bytes)
        artifacts.append(
            {
                "id": str(uuid.uuid4()),
                "name": sidecar_path.name,
                "type": "file_evidence_sidecar",
                "relative_path": f"cloud_files/{sidecar_path.name}",
                "size_bytes": len(sidecar_bytes),
                "sha256": sha256_bytes(sidecar_bytes),
            }
        )

    manifest_bytes = json.dumps(artifacts, indent=2).encode("utf-8")
    (case_dir / "sha256_manifest.json").write_bytes(manifest_bytes)
    bundle_sha = sha256_bytes(manifest_bytes)

    suspicious_count = sum(1 for e in analyzed if e.get("alert_level") in ("HIGH", "MEDIUM", "LOW") or e.get("prediction") in ("high", "medium", "low", "suspicious"))
    normal_count = len(analyzed) - suspicious_count

    conn = get_db()
    conn.execute(
        """
        INSERT INTO cases (
            id, title, target_account, source_type, created_at,
            total_events, suspicious_events, normal_events, bundle_sha256, chain_valid, metrics_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
        """,
        (
            case_id,
            title,
            target_account,
            source_type,
            now,
            len(analyzed),
            suspicious_count,
            normal_count,
            bundle_sha,
            json.dumps(metrics) if metrics else None,
        ),
    )

    for art in artifacts:
        conn.execute(
            """
            INSERT INTO evidence_artifacts (id, case_id, artifact_name, artifact_type, relative_path, size_bytes, sha256, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (art["id"], case_id, art["name"], art["type"], art["relative_path"], art["size_bytes"], art["sha256"], now),
        )

    for ev in analyzed:
        conn.execute(
            """
            INSERT INTO analyzed_events (
                id, case_id, seq, timestamp, user_email, ip_address, ip_scope,
                action, raw_action, file_path, file_sha256, size_bytes, status, user_agent,
                raw_message, nlp_entities_json, features_json, prediction, risk_score,
                severity, reasons_json, shap_json, lime_tabular_json, lime_text_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                case_id,
                ev["seq"],
                ev["timestamp"],
                ev["user_email"],
                ev["ip_address"],
                ev["ip_scope"],
                ev["action"],
                ev["raw_action"],
                ev["file_path"],
                ev["file_sha256"],
                ev["size_bytes"],
                ev["status"],
                ev["user_agent"],
                ev["raw_message"],
                json.dumps(ev["nlp_entities"]),
                json.dumps(ev["features"]),
                ev["prediction"],
                ev["risk_score"],
                ev["severity"],
                json.dumps(ev["reasons"]),
                json.dumps(ev["shap"]),
                json.dumps(ev["lime_tabular"]),
                json.dumps(ev["lime_text"]),
            ),
        )

    custody_entries = [
        ("COLLECTED", f"Collected {len(analyzed)} log events and {len(preserved_files)} preserved cloud files from {source_type}", raw_sha),
        ("HASH_PRESERVED", f"Recorded SHA-256 hashes for {len(artifacts)} forensic artifacts (manifest sha256={bundle_sha[:16]}...)", bundle_sha),
        ("ANALYZED_XAI", f"Executed spaCy NLP normalization, Random Forest scoring, SHAP & LIME explanations ({suspicious_count} suspicious flagged)", norm_sha),
    ]
    for act, det, h in custody_entries:
        conn.execute(
            "INSERT INTO custody_log (id, case_id, timestamp, custodian, action, details, artifact_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), case_id, now, custodian, act, det, h),
        )

    conn.commit()
    conn.close()
    return {"case_id": case_id, "bundle_sha256": bundle_sha}


def collect_from_cloudtrace(
    target_email: str = "all",
    title: Optional[str] = None,
    custodian: str = "Lead Forensic Investigator",
) -> Dict[str, Any]:
    cfg = get_watch_config()
    cloud_url = cfg["cloud_url"] or CLOUDDRIVE_URL
    qs = urllib.parse.urlencode({"email": target_email, "limit": 2000})
    export_data = _http_get_json(f"{cloud_url}/api/forensics/export?{qs}")

    logs = export_data.get("logs", [])
    items = export_data.get("items", [])
    normalized = [normalize_structured_log(r, idx + 1) for idx, r in enumerate(logs)]

    engine = get_xai_engine()
    analyzed = engine.analyze_events(normalized, max_lime_events=3)

    preserved_files: List[Dict[str, Any]] = []
    for item in items:
        if item.get("isFolder"):
            continue
        raw_bytes = _http_download_bytes(f"{cloud_url}/api/forensics/file/{urllib.parse.quote(item['id'])}")
        if raw_bytes is not None:
            preserved_files.append({**item, "bytes": raw_bytes})

    raw_lines = [json.dumps(r) for r in logs]
    case_id = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
    case_title = title or f"CloudTrace Forensic Capture ({target_email})"

    _persist_case_records(
        case_id=case_id,
        title=case_title,
        target_account=target_email,
        source_type="cloudtrace_live",
        raw_lines=raw_lines,
        analyzed=analyzed,
        preserved_files=preserved_files,
        custodian=custodian,
        metrics=engine.baseline_metrics,
    )

    return get_case_detail(case_id)


def _resolve_event_account_email(scored_event: Dict[str, Any], raw_payload: Optional[Dict[str, Any]] = None) -> str:
    raw = raw_payload or {}
    actor = str(raw.get("actorEmail") or scored_event.get("user_email") or "").strip().lower()
    owner = str(raw.get("ownerEmail") or scored_event.get("account_email") or "").strip().lower()
    if actor == "public-link@external" and owner:
        return owner
    return actor or owner or "unknown"


def record_live_suspicious_evidence(scored_event: Dict[str, Any], raw_payload: Dict[str, Any]) -> str:
    """Automatically preserve digital evidence per CloudTrace account whenever live monitoring flags an alert/attack."""
    today_tag = datetime.now().astimezone().strftime("%Y%m%d")
    account_email = _resolve_event_account_email(scored_event, raw_payload)
    acct_slug = hashlib.sha256(account_email.encode("utf-8")).hexdigest()[:6].upper()
    case_id = f"LIVE-WATCH-{today_tag}-{acct_slug}"
    case_dir = VAULT_DIR / case_id
    files_dir = case_dir / "cloud_files"
    files_dir.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat()
    cfg = get_watch_config()
    cloud_url = cfg["cloud_url"] or CLOUDDRIVE_URL

    conn = get_db()
    existing_case = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not existing_case:
        engine = get_xai_engine()
        conn.execute(
            """
            INSERT INTO cases (
                id, title, target_account, source_type, created_at,
                total_events, suspicious_events, normal_events, bundle_sha256, chain_valid, metrics_json
            ) VALUES (?, ?, ?, 'live_watch_auto', ?, 0, 0, 0, '', 1, ?)
            """,
            (
                case_id,
                f"Live CloudTrace Security Watch — {account_email} ({today_tag})",
                account_email,
                now,
                json.dumps(engine.baseline_metrics),
            ),
        )
        conn.execute(
            "INSERT INTO custody_log (id, case_id, timestamp, custodian, action, details, artifact_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (str(uuid.uuid4()), case_id, now, "VeriTrace Auto-Watcher", "WATCH_ARMED", "Started real-time CloudTrace evidence capture", ""),
        )

    # Append raw event line & update artifact hash
    raw_path = case_dir / "raw_cloud_logs.jsonl"
    with raw_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(raw_payload) + "\n")
    raw_sha = sha256_file(raw_path)

    # Write CSV snapshot
    norm_path = case_dir / "normalized_events.csv"
    write_header = not norm_path.exists()
    with norm_path.open("a", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        if write_header:
            w.writerow(["seq", "timestamp", "user", "ip_address", "action", "file", "file_sha256", "prediction", "risk_score", "reasons"])
        w.writerow([
            scored_event["seq"],
            scored_event["timestamp"],
            scored_event["user_email"],
            scored_event["ip_address"],
            scored_event["action"],
            scored_event["file_path"],
            scored_event.get("file_sha256", ""),
            scored_event["prediction"],
            scored_event["risk_score"],
            "; ".join(scored_event.get("reasons", [])),
        ])
    norm_sha = sha256_file(norm_path)

    # Upsert raw_cloud_logs & normalized_events artifacts
    for art_name, art_type, rel_p, fp, digest in [
        ("raw_cloud_logs.jsonl", "raw_logs", "raw_cloud_logs.jsonl", raw_path, raw_sha),
        ("normalized_events.csv", "normalized_csv", "normalized_events.csv", norm_path, norm_sha),
    ]:
        row = conn.execute(
            "SELECT id FROM evidence_artifacts WHERE case_id = ? AND artifact_name = ?",
            (case_id, art_name),
        ).fetchone()
        sz = fp.stat().st_size
        if row:
            conn.execute(
                "UPDATE evidence_artifacts SET size_bytes = ?, sha256 = ?, created_at = ? WHERE id = ?",
                (sz, digest, now, row["id"]),
            )
        else:
            conn.execute(
                "INSERT INTO evidence_artifacts (id, case_id, artifact_name, artifact_type, relative_path, size_bytes, sha256, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), case_id, art_name, art_type, rel_p, sz, digest, now),
            )

    # If event targets an itemId still present in cloud storage, preserve its binary + evidence sidecar
    item_id = raw_payload.get("itemId") or raw_payload.get("item_id")
    if item_id:
        raw_bytes = _http_download_bytes(f"{cloud_url}/api/forensics/file/{urllib.parse.quote(str(item_id))}")
        fname = Path(scored_event.get("file_path") or "evidence_file").name or "evidence_file"
        safe_name = fname.replace("/", "_").replace("\\", "_")
        if raw_bytes is not None:
            dest = files_dir / f"{str(item_id)[:8]}_{safe_name}"
            dest.write_bytes(raw_bytes)
            fsha = sha256_bytes(raw_bytes)
            art_row = conn.execute(
                "SELECT id FROM evidence_artifacts WHERE case_id = ? AND artifact_name = ?",
                (case_id, dest.name),
            ).fetchone()
            if art_row:
                conn.execute("UPDATE evidence_artifacts SET size_bytes=?, sha256=?, created_at=? WHERE id=?", (len(raw_bytes), fsha, now, art_row["id"]))
            else:
                conn.execute(
                    "INSERT INTO evidence_artifacts (id, case_id, artifact_name, artifact_type, relative_path, size_bytes, sha256, created_at) VALUES (?, ?, ?, 'cloud_file', ?, ?, ?, ?)",
                    (str(uuid.uuid4()), case_id, dest.name, f"cloud_files/{dest.name}", len(raw_bytes), fsha, now),
                )

        sidecar_path = files_dir / f"{str(item_id)[:8]}_{safe_name}.evidence.json"
        existing_sc = []
        if sidecar_path.exists():
            try:
                existing_sc = json.loads(sidecar_path.read_text(encoding="utf-8")).get("incidents", [])
            except Exception:
                existing_sc = []
        existing_sc.append({
            "timestamp": scored_event["timestamp"],
            "actor": scored_event["user_email"],
            "ip_address": scored_event["ip_address"],
            "action": scored_event["action"],
            "alert_level": scored_event.get("alert_level"),
            "is_attack": scored_event.get("is_attack", False),
            "file_sha256": scored_event.get("file_sha256"),
            "risk_score": scored_event["risk_score"],
            "reasons": scored_event["reasons"],
        })
        sc_bytes = json.dumps({"item_id": item_id, "file": scored_event["file_path"], "incidents": existing_sc}, indent=2).encode("utf-8")
        sidecar_path.write_bytes(sc_bytes)
        sc_sha = sha256_bytes(sc_bytes)
        sc_row = conn.execute("SELECT id FROM evidence_artifacts WHERE case_id = ? AND artifact_name = ?", (case_id, sidecar_path.name)).fetchone()
        if sc_row:
            conn.execute("UPDATE evidence_artifacts SET size_bytes=?, sha256=?, created_at=? WHERE id=?", (len(sc_bytes), sc_sha, now, sc_row["id"]))
        else:
            conn.execute(
                "INSERT INTO evidence_artifacts (id, case_id, artifact_name, artifact_type, relative_path, size_bytes, sha256, created_at) VALUES (?, ?, ?, 'file_evidence_sidecar', ?, ?, ?, ?)",
                (str(uuid.uuid4()), case_id, sidecar_path.name, f"cloud_files/{sidecar_path.name}", len(sc_bytes), sc_sha, now),
            )

    # Insert analyzed event into case
    conn.execute(
        """
        INSERT INTO analyzed_events (
            id, case_id, seq, timestamp, user_email, account_email, ip_address, ip_scope,
            action, raw_action, file_path, file_sha256, size_bytes, status, user_agent,
            raw_message, nlp_entities_json, features_json, prediction, risk_score,
            severity, reasons_json, shap_json, lime_tabular_json, lime_text_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            str(uuid.uuid4()),
            case_id,
            scored_event["seq"],
            scored_event["timestamp"],
            scored_event["user_email"],
            account_email,
            scored_event["ip_address"],
            scored_event["ip_scope"],
            scored_event["action"],
            scored_event["raw_action"],
            scored_event["file_path"],
            scored_event.get("file_sha256", ""),
            scored_event.get("size_bytes", 0),
            scored_event["status"],
            scored_event.get("user_agent", ""),
            scored_event["raw_message"],
            json.dumps(scored_event["nlp_entities"]),
            json.dumps(scored_event["features"]),
            scored_event["prediction"],
            scored_event["risk_score"],
            scored_event["severity"],
            json.dumps(scored_event["reasons"]),
            json.dumps(scored_event["shap"]),
            json.dumps(scored_event["lime_tabular"]),
            json.dumps(scored_event["lime_text"]),
        ),
    )

    bundle_sha = sha256_bytes((raw_sha + "|" + norm_sha).encode("utf-8"))
    conn.execute(
        "UPDATE cases SET total_events = total_events + 1, suspicious_events = suspicious_events + 1, bundle_sha256 = ? WHERE id = ?",
        (bundle_sha, case_id),
    )
    lvl_tag = scored_event.get("alert_level") or scored_event["prediction"].upper()
    conn.execute(
        "INSERT INTO custody_log (id, case_id, timestamp, custodian, action, details, artifact_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            str(uuid.uuid4()),
            case_id,
            now,
            "VeriTrace Auto-Watcher",
            "AUTO_EVIDENCE_CAPTURED",
            f"[{lvl_tag}] Flagged {scored_event['action']} by {scored_event['user_email']} from {scored_event['ip_address']} ({scored_event['risk_score']*100:.1f}% risk)",
            raw_sha,
        ),
    )
    conn.commit()
    conn.close()
    try:
        if scored_event.get("action") in ("file_delete", "file_trash", "file_delete_permanent", "bin_empty"):
            backup_deleted_files_from_event(scored_event, raw_payload, auto_case_id=case_id)
    except Exception:
        pass
    return case_id


def _save_retrieved_backup_record(
    *,
    source_item_id: Optional[str],
    file_name: str,
    original_path: str,
    mime_type: str,
    raw_bytes: bytes,
    owner_email: str,
    deleted_by: str,
    ip_address: str,
    deleted_at: str,
    delete_action: str,
    case_id: Optional[str],
    item_created_at: Optional[str] = None,
) -> Dict[str, Any]:
    RETRIEVED_BACKUPS_DIR.mkdir(parents=True, exist_ok=True)
    digest = sha256_bytes(raw_bytes)
    now = datetime.now(timezone.utc).isoformat()
    safe_name = (Path(file_name or "deleted_file").name or "deleted_file").replace("/", "_").replace("\\", "_")
    backup_id = str(uuid.uuid4())
    rel_name = f"{backup_id[:8]}_{safe_name}"

    conn = get_db()
    existing = None
    if source_item_id and len(str(source_item_id)) > 8:
        existing = conn.execute(
            "SELECT * FROM retrieved_files WHERE source_item_id = ? AND sha256 = ? AND file_name = ?",
            (str(source_item_id), digest, safe_name),
        ).fetchone()
    if not existing:
        existing = conn.execute(
            "SELECT * FROM retrieved_files WHERE sha256 = ? AND original_path = ? AND file_name = ?",
            (digest, original_path or safe_name, safe_name),
        ).fetchone()
    if not existing:
        existing = conn.execute(
            "SELECT * FROM retrieved_files WHERE sha256 = ? AND file_name = ? AND ABS(julianday(deleted_at) - julianday(?)) < 1.0",
            (digest, safe_name, deleted_at or now),
        ).fetchone()

    if existing:
        local_rel = existing["local_rel_path"]
        dest = RETRIEVED_BACKUPS_DIR / local_rel
        if not dest.exists():
            dest.write_bytes(raw_bytes)
        prev_action = str(existing["delete_action"] or "")
        next_action = delete_action or prev_action
        next_deleted_at = existing["deleted_at"]
        # Never regress an exact deletion timestamp (or overwrite permanent delete with generic sync)
        if deleted_at and (not next_deleted_at or str(deleted_at) > str(next_deleted_at)):
            next_deleted_at = deleted_at
        if prev_action in ("file_delete_permanent", "bin_empty") and next_action == "file_trash":
            next_action = prev_action
        conn.execute(
            """
            UPDATE retrieved_files
            SET delete_action = ?, deleted_at = ?, backed_up_at = ?, deleted_by = ?, ip_address = ?, case_id = COALESCE(?, case_id), item_created_at = COALESCE(?, item_created_at)
            WHERE id = ?
            """,
            (next_action, next_deleted_at, now, deleted_by, ip_address, case_id, item_created_at, existing["id"]),
        )
        row = conn.execute("SELECT * FROM retrieved_files WHERE id = ?", (existing["id"],)).fetchone()
        conn.commit()
        conn.close()
        return dict(row)

    dest = RETRIEVED_BACKUPS_DIR / rel_name
    dest.write_bytes(raw_bytes)
    conn.execute(
        """
        INSERT INTO retrieved_files (
            id, source_item_id, file_name, original_path, mime_type, size_bytes, sha256,
            owner_email, deleted_by, ip_address, deleted_at, backed_up_at, delete_action, case_id, item_created_at, local_rel_path
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            backup_id,
            str(source_item_id) if source_item_id else None,
            safe_name,
            original_path or safe_name,
            mime_type or "application/octet-stream",
            len(raw_bytes),
            digest,
            owner_email or deleted_by,
            deleted_by or "unknown",
            ip_address or "127.0.0.1",
            deleted_at or now,
            now,
            delete_action or "file_delete",
            case_id,
            item_created_at,
            rel_name,
        ),
    )
    row = conn.execute("SELECT * FROM retrieved_files WHERE id = ?", (backup_id,)).fetchone()
    conn.commit()
    conn.close()
    return dict(row)


def backup_deleted_files_from_event(
    scored_event: Dict[str, Any],
    raw_payload: Dict[str, Any],
    auto_case_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Fetch deleted CloudTrace files (single, permanent, folder, or Bin empty) and store persistent backups in VeriTrace."""
    cfg = get_watch_config()
    cloud_url = (cfg.get("cloud_url") or CLOUDDRIVE_URL).rstrip("/")
    targets = list(raw_payload.get("deletedItems") or [])

    if not targets:
        item_id = raw_payload.get("itemId") or raw_payload.get("item_id")
        if item_id:
            targets = [
                {
                    "id": str(item_id),
                    "name": Path(scored_event.get("file_path") or raw_payload.get("fileName") or "deleted_file").name,
                    "filePath": scored_event.get("file_path") or raw_payload.get("filePath") or "",
                    "mimeType": raw_payload.get("mimeType") or "application/octet-stream",
                    "ownerEmail": raw_payload.get("actorEmail") or scored_event.get("user_email") or "",
                }
            ]

    saved: List[Dict[str, Any]] = []
    for t in targets:
        tid = t.get("id")
        if not tid:
            continue
        raw_bytes = _http_download_bytes(f"{cloud_url}/api/forensics/file/{urllib.parse.quote(str(tid))}")
        if raw_bytes is None and auto_case_id:
            fname = Path(t.get("name") or t.get("filePath") or "").name.replace("/", "_").replace("\\", "_")
            if fname:
                local_art = VAULT_DIR / auto_case_id / "cloud_files" / f"{str(tid)[:8]}_{fname}"
                if local_art.exists():
                    raw_bytes = local_art.read_bytes()
        if raw_bytes is None:
            continue
        rec = _save_retrieved_backup_record(
            source_item_id=str(tid),
            file_name=t.get("name") or Path(t.get("filePath") or "deleted_file").name,
            original_path=t.get("filePath") or scored_event.get("file_path") or "",
            mime_type=t.get("mimeType") or "application/octet-stream",
            raw_bytes=raw_bytes,
            owner_email=(t.get("ownerEmail") or raw_payload.get("ownerEmail") or scored_event.get("user_email") or "").lower(),
            deleted_by=(scored_event.get("user_email") or raw_payload.get("actorEmail") or "unknown").lower(),
            ip_address=scored_event.get("ip_address") or raw_payload.get("ipAddress") or "127.0.0.1",
            deleted_at=scored_event.get("timestamp") or raw_payload.get("timestamp") or datetime.now(timezone.utc).isoformat(),
            delete_action=raw_payload.get("action") or scored_event.get("raw_action") or scored_event.get("action") or "file_delete",
            case_id=auto_case_id,
            item_created_at=t.get("createdAt") or raw_payload.get("itemCreatedAt"),
        )
        saved.append(rec)
    return saved


def sync_deleted_backups_from_cases_and_cloud(user_email: Optional[str] = None) -> int:
    """Backfill retrieved backups for captured deletion events or trashed files belonging to the target CloudTrace account."""
    added = 0
    acct = (user_email or "").strip().lower()
    conn = get_db()
    if acct and acct != "all":
        rows = conn.execute(
            """
            SELECT ae.case_id, ae.timestamp, ae.user_email, ae.account_email, ae.ip_address, ae.action, ae.raw_action,
                   ae.file_path, ae.file_sha256, ea.artifact_name, ea.relative_path
            FROM analyzed_events ae
            LEFT JOIN evidence_artifacts ea
              ON ea.case_id = ae.case_id AND ea.artifact_type = 'cloud_file'
              AND ea.sha256 = ae.file_sha256 AND ae.file_sha256 != ''
            WHERE ae.action IN ('file_delete', 'file_trash', 'file_delete_permanent', 'bin_empty')
              AND (LOWER(ae.user_email) = ? OR LOWER(COALESCE(ae.account_email, '')) = ?)
            ORDER BY ae.timestamp DESC
            """,
            (acct, acct),
        ).fetchall()
    else:
        rows = conn.execute(
            """
            SELECT ae.case_id, ae.timestamp, ae.user_email, ae.account_email, ae.ip_address, ae.action, ae.raw_action,
                   ae.file_path, ae.file_sha256, ea.artifact_name, ea.relative_path
            FROM analyzed_events ae
            LEFT JOIN evidence_artifacts ea
              ON ea.case_id = ae.case_id AND ea.artifact_type = 'cloud_file'
              AND ea.sha256 = ae.file_sha256 AND ae.file_sha256 != ''
            WHERE ae.action IN ('file_delete', 'file_trash', 'file_delete_permanent', 'bin_empty')
            ORDER BY ae.timestamp DESC
            """
        ).fetchall()
    conn.close()

    for r in rows:
        fname = Path(r["file_path"] or "deleted_file").name
        fpath = r["file_path"] or fname
        fsha = r["file_sha256"] or ""
        if fsha:
            conn_chk = get_db()
            already = conn_chk.execute(
                "SELECT 1 FROM retrieved_files WHERE sha256 = ? AND (original_path = ? OR file_name = ?)",
                (fsha, fpath, fname),
            ).fetchone()
            conn_chk.close()
            if already:
                continue
        raw_bytes = None
        source_id = None
        if r["relative_path"]:
            cand = VAULT_DIR / r["case_id"] / r["relative_path"]
            if cand.exists():
                raw_bytes = cand.read_bytes()
        if raw_bytes is not None:
            owner_val = str(r["account_email"] or r["user_email"] or "").lower()
            _save_retrieved_backup_record(
                source_item_id=source_id,
                file_name=fname,
                original_path=fpath,
                mime_type="application/octet-stream",
                raw_bytes=raw_bytes,
                owner_email=owner_val,
                deleted_by=str(r["user_email"] or "unknown").lower(),
                ip_address=r["ip_address"] or "127.0.0.1",
                deleted_at=r["timestamp"],
                delete_action=r["raw_action"] or r["action"],
                case_id=r["case_id"],
            )
            added += 1

    cfg = get_watch_config()
    if cfg.get("connected"):
        cloud_url = (cfg.get("cloud_url") or CLOUDDRIVE_URL).rstrip("/")
        query_email = urllib.parse.quote(acct if acct else "all")
        try:
            exp = _http_get_json(f"{cloud_url}/api/forensics/export?email={query_email}&limit=500")
            for item in exp.get("items", []):
                if item.get("isTrashed") and not item.get("isFolder"):
                    tid = str(item.get("id") or "")
                    db_sha = str(item.get("dbSha256") or item.get("diskSha256") or "")
                    ipath = item.get("pathString") or item.get("name") or ""
                    conn_chk = get_db()
                    already = conn_chk.execute(
                        "SELECT 1 FROM retrieved_files WHERE source_item_id = ? OR (sha256 != '' AND sha256 = ? AND original_path = ?)",
                        (tid, db_sha, ipath),
                    ).fetchone()
                    conn_chk.close()
                    if already:
                        continue
                    raw_bytes = _http_download_bytes(f"{cloud_url}/api/forensics/file/{urllib.parse.quote(tid)}")
                    if raw_bytes is not None:
                        del_ts = item.get("trashedAt") or item.get("modifiedAt") or datetime.now(timezone.utc).isoformat()
                        _save_retrieved_backup_record(
                            source_item_id=tid,
                            file_name=item.get("name") or "deleted_file",
                            original_path=ipath,
                            mime_type=item.get("mimeType") or "application/octet-stream",
                            raw_bytes=raw_bytes,
                            owner_email=(item.get("ownerEmail") or "").lower(),
                            deleted_by=(item.get("lastModifiedByEmail") or item.get("ownerEmail") or "unknown").lower(),
                            ip_address=item.get("lastModifiedIp") or "127.0.0.1",
                            deleted_at=del_ts,
                            delete_action="file_trash",
                            case_id=f"LIVE-WATCH-{datetime.now().astimezone().strftime('%Y%m%d')}",
                            item_created_at=item.get("createdAt"),
                        )
                        added += 1
        except Exception:
            pass
    return added


def list_retrieved_files(user_email: Optional[str] = None) -> List[Dict[str, Any]]:
    acct = (user_email or "").strip().lower()
    sync_deleted_backups_from_cases_and_cloud(acct or None)
    conn = get_db()
    if acct and acct != "all":
        rows = conn.execute(
            """
            SELECT * FROM retrieved_files
            WHERE LOWER(COALESCE(owner_email, '')) = ? OR LOWER(deleted_by) = ?
            ORDER BY backed_up_at DESC, deleted_at DESC
            """,
            (acct, acct),
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM retrieved_files ORDER BY backed_up_at DESC, deleted_at DESC").fetchall()
    conn.close()
    out: List[Dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        fp = RETRIEVED_BACKUPS_DIR / d["local_rel_path"]
        d["disk_exists"] = fp.exists()
        out.append(d)
    return out


def get_retrieved_file(backup_id: str, user_email: Optional[str] = None) -> Optional[Dict[str, Any]]:
    conn = get_db()
    row = conn.execute("SELECT * FROM retrieved_files WHERE id = ?", (backup_id,)).fetchone()
    conn.close()
    if not row:
        return None
    d = dict(row)
    if user_email and user_email.strip().lower() != "all":
        acct = user_email.strip().lower()
        if str(d.get("owner_email") or "").lower() != acct and str(d.get("deleted_by") or "").lower() != acct:
            return None
    d["disk_path"] = RETRIEVED_BACKUPS_DIR / d["local_rel_path"]
    return d


def delete_retrieved_file(backup_id: str, user_email: Optional[str] = None) -> bool:
    rec = get_retrieved_file(backup_id, user_email=user_email)
    if not rec:
        return False
    try:
        if rec["disk_path"].exists():
            rec["disk_path"].unlink()
    except Exception:
        pass
    conn = get_db()
    conn.execute("DELETE FROM retrieved_files WHERE id = ?", (backup_id,))
    conn.commit()
    conn.close()
    return True


def collect_from_raw_text(
    raw_text: str,
    title: str = "Uploaded Log Analysis",
    target_account: str = "custom_logs",
    custodian: str = "Lead Forensic Investigator",
) -> Dict[str, Any]:
    normalized = parse_unstructured_log_lines(raw_text)
    engine = get_xai_engine()
    analyzed = engine.analyze_events(normalized)
    raw_lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    case_id = f"CASE-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"

    _persist_case_records(
        case_id=case_id,
        title=title,
        target_account=target_account,
        source_type="uploaded_raw_logs",
        raw_lines=raw_lines,
        analyzed=analyzed,
        preserved_files=[],
        custodian=custodian,
        metrics=engine.baseline_metrics,
    )
    return get_case_detail(case_id)


def list_cases(user_email: Optional[str] = None) -> List[Dict[str, Any]]:
    acct = (user_email or "").strip().lower()
    conn = get_db()
    rows = conn.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()
    out = []
    for r in rows:
        d = dict(r)
        if acct and acct != "all":
            total_u = conn.execute(
                """
                SELECT COUNT(*) FROM analyzed_events
                WHERE case_id = ? AND (LOWER(user_email) = ? OR LOWER(COALESCE(account_email, '')) = ?)
                """,
                (d["id"], acct, acct),
            ).fetchone()[0]
            if total_u == 0 and str(d.get("target_account") or "").lower() != acct:
                continue
            norm_u = conn.execute(
                """
                SELECT COUNT(*) FROM analyzed_events
                WHERE case_id = ? AND lower(prediction) = 'normal'
                  AND (LOWER(user_email) = ? OR LOWER(COALESCE(account_email, '')) = ?)
                """,
                (d["id"], acct, acct),
            ).fetchone()[0]
            d["total_events"] = total_u
            d["normal_events"] = norm_u
            d["suspicious_events"] = total_u - norm_u
            d["target_account"] = acct
        if d.get("metrics_json"):
            d["metrics"] = json.loads(d["metrics_json"])
        out.append(d)
    conn.close()
    return out


def get_case_detail(case_id: str, user_email: Optional[str] = None) -> Dict[str, Any]:
    acct = (user_email or "").strip().lower()
    conn = get_db()
    case_row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
    if not case_row:
        conn.close()
        raise KeyError(f"Case {case_id} not found")

    all_artifacts = [
        dict(r)
        for r in conn.execute("SELECT * FROM evidence_artifacts WHERE case_id = ? ORDER BY artifact_type, artifact_name", (case_id,)).fetchall()
    ]
    all_custody = [
        dict(r)
        for r in conn.execute("SELECT * FROM custody_log WHERE case_id = ? ORDER BY timestamp ASC", (case_id,)).fetchall()
    ]
    if acct and acct != "all":
        ev_rows = conn.execute(
            """
            SELECT * FROM analyzed_events
            WHERE case_id = ? AND (LOWER(user_email) = ? OR LOWER(COALESCE(account_email, '')) = ?)
            ORDER BY seq ASC
            """,
            (case_id, acct, acct),
        ).fetchall()
    else:
        ev_rows = conn.execute("SELECT * FROM analyzed_events WHERE case_id = ? ORDER BY seq ASC", (case_id,)).fetchall()
    conn.close()

    if acct and acct != "all" and len(ev_rows) == 0 and str(case_row["target_account"] or "").lower() != acct:
        raise KeyError(f"Case {case_id} not accessible for account {acct}")

    events = []
    level_lookup = {"high": ("HIGH", True), "suspicious": ("HIGH", True), "medium": ("MEDIUM", False), "low": ("LOW", False)}
    for r in ev_rows:
        pred_val = str(r["prediction"] or "normal").lower()
        alvl, is_atk = level_lookup.get(pred_val, ("NONE", False))
        acct_val = ""
        try:
            acct_val = r["account_email"] or ""
        except Exception:
            acct_val = ""
        events.append(
            {
                "id": r["id"],
                "seq": r["seq"],
                "timestamp": r["timestamp"],
                "user_email": r["user_email"],
                "account_email": acct_val or r["user_email"],
                "ip_address": r["ip_address"],
                "ip_scope": r["ip_scope"],
                "action": r["action"],
                "raw_action": r["raw_action"],
                "file_path": r["file_path"],
                "file_sha256": r["file_sha256"],
                "size_bytes": r["size_bytes"],
                "status": r["status"],
                "user_agent": r["user_agent"],
                "raw_message": r["raw_message"],
                "nlp_entities": json.loads(r["nlp_entities_json"]),
                "features": json.loads(r["features_json"]),
                "alert_level": alvl,
                "is_attack": is_atk,
                "prediction": pred_val,
                "risk_score": r["risk_score"],
                "severity": r["severity"],
                "reasons": json.loads(r["reasons_json"]),
                "shap": json.loads(r["shap_json"]),
                "lime_tabular": json.loads(r["lime_tabular_json"]),
                "lime_text": json.loads(r["lime_text_json"]),
            }
        )

    if acct and acct != "all":
        event_hashes = {str(e.get("file_sha256") or "") for e in events if e.get("file_sha256")}
        event_fnames = {Path(str(e.get("file_path") or "")).name for e in events if e.get("file_path")}
        artifacts = []
        for a in all_artifacts:
            atype = a.get("artifact_type")
            if atype in ("raw_logs", "normalized_csv"):
                artifacts.append(a)
            elif str(a.get("sha256") or "") in event_hashes or any(fn and fn in str(a.get("artifact_name") or "") for fn in event_fnames):
                artifacts.append(a)
        custody = [
            cu for cu in all_custody
            if cu.get("action") in ("WATCH_ARMED", "COLLECTED", "HASH_PRESERVED", "ANALYZED_XAI", "INTEGRITY_VERIFIED")
            or acct in str(cu.get("details") or "").lower()
            or "@" not in str(cu.get("details") or "")
        ]
    else:
        artifacts = all_artifacts
        custody = all_custody

    case_dict = dict(case_row)
    if case_dict.get("metrics_json"):
        case_dict["metrics"] = json.loads(case_dict["metrics_json"])
    else:
        case_dict["metrics"] = get_xai_engine().baseline_metrics
    if acct and acct != "all":
        case_dict["target_account"] = acct
        case_dict["total_events"] = len(events)
        case_dict["normal_events"] = sum(1 for e in events if e.get("alert_level") == "NONE")
        case_dict["suspicious_events"] = len(events) - case_dict["normal_events"]
    case_dict["high_events"] = sum(1 for e in events if e.get("alert_level") == "HIGH")
    case_dict["medium_events"] = sum(1 for e in events if e.get("alert_level") == "MEDIUM")
    case_dict["low_events"] = sum(1 for e in events if e.get("alert_level") == "LOW")

    return {
        "case": case_dict,
        "artifacts": artifacts,
        "custody": custody,
        "events": events,
    }


def get_user_seen_keys(user_email: str) -> Dict[str, List[str]]:
    acct = (user_email or "").strip().lower()
    if not acct:
        return {"alerts": [], "retrieved": []}
    conn = get_db()
    rows = conn.execute(
        "SELECT section, item_key FROM veritrace_seen_items WHERE user_email = ?",
        (acct,),
    ).fetchall()
    conn.close()
    res: Dict[str, List[str]] = {"alerts": [], "retrieved": []}
    for r in rows:
        sec = r["section"]
        if sec in res:
            res[sec].append(r["item_key"])
    return res


def mark_user_seen_keys(user_email: str, section: str, keys: List[str]) -> Dict[str, List[str]]:
    acct = (user_email or "").strip().lower()
    if section not in ("alerts", "retrieved"):
        return get_user_seen_keys(acct)
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    for k in keys:
        if k:
            conn.execute(
                "INSERT OR IGNORE INTO veritrace_seen_items (user_email, section, item_key, seen_at) VALUES (?, ?, ?, ?)",
                (acct, section, str(k), now),
            )
    conn.commit()
    conn.close()
    return get_user_seen_keys(acct)


def verify_case_integrity(case_id: str, user_email: Optional[str] = None) -> Dict[str, Any]:
    detail = get_case_detail(case_id, user_email=user_email)
    case_dir = VAULT_DIR / case_id
    results = []
    all_valid = True

    for art in detail["artifacts"]:
        fp = case_dir / art["relative_path"]
        if not fp.exists():
            all_valid = False
            results.append({**art, "current_sha256": None, "status": "MISSING"})
            continue
        current_sha = sha256_file(fp)
        ok = current_sha == art["sha256"]
        if not ok:
            all_valid = False
        results.append({**art, "current_sha256": current_sha, "status": "UNCHANGED" if ok else "TAMPERED"})

    now = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    conn.execute("UPDATE cases SET chain_valid = ? WHERE id = ?", (1 if all_valid else 0, case_id))
    conn.execute(
        "INSERT INTO custody_log (id, case_id, timestamp, custodian, action, details, artifact_sha256) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            str(uuid.uuid4()),
            case_id,
            now,
            "Automated Integrity Verifier",
            "INTEGRITY_VERIFIED",
            f"Re-hashed {len(results)} preserved artifacts: {'ALL UNCHANGED' if all_valid else 'TAMPERING DETECTED'}",
            detail["case"]["bundle_sha256"],
        ),
    )
    conn.commit()
    conn.close()

    return {"case_id": case_id, "all_valid": all_valid, "verified_at": now, "artifacts": results}
