import os
import time
import asyncio
import json
import threading
import queue
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from backend.auth import (
    SESSION_COOKIE_NAME,
    SESSION_TTL_DAYS,
    authenticate_user,
    create_session_token,
    delete_session_token,
    delete_user_account,
    extract_token,
    get_session_user,
    register_user,
    require_veritrace_user,
    sanitize_user,
    update_user_profile,
)
from backend.autopsy_export import (
    build_alert_evidence_dossier,
    build_autopsy_bundle,
    detect_autopsy_tools,
    render_html_forensic_report,
    render_single_alert_html_report,
    validate_against_autopsy_csv,
)
from backend.report_pdf import generate_alert_forensic_pdf, generate_case_forensic_pdf
from backend.collector import (
    backup_deleted_files_from_event,
    collect_from_cloudtrace,
    collect_from_raw_text,
    delete_retrieved_file,
    get_case_detail,
    get_retrieved_file,
    get_user_seen_keys,
    list_cases,
    list_retrieved_files,
    mark_user_seen_keys,
    record_live_suspicious_evidence,
    verify_case_integrity,
)
from backend.config import (
    CLOUDDRIVE_URL,
    DIST_DIR,
    VAULT_DIR,
    get_watch_config,
    init_db,
    set_watch_config,
)
from backend.detector_xai import get_xai_engine
from backend.nlp_parser import get_nlp, normalize_structured_log

init_db()
app = FastAPI(title="VeriTrace — Every Action Leaves Evidence.")

allowed_origins = [
    o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000,http://localhost:4000,http://127.0.0.1:4000").split(",") if o.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class CollectRequest(BaseModel):
    target_email: str = "all"
    title: Optional[str] = None
    custodian: str = "Lead Forensic Investigator"


class RawLogsRequest(BaseModel):
    raw_text: str
    title: str = "Uploaded Log Analysis"
    target_account: str = "custom_logs"
    custodian: str = "Lead Forensic Investigator"


class AutopsyValidateBody(BaseModel):
    csv_text: str


class LimeExplainBody(BaseModel):
    features: Dict[str, float]
    raw_message: str


class CloudWatchToggleBody(BaseModel):
    enabled: bool
    cloud_url: Optional[str] = None
    target_account: Optional[str] = None


class AlertReportRequest(BaseModel):
    event: Dict[str, Any]
    case_id: Optional[str] = None
    surrounding_events: Optional[List[Dict[str, Any]]] = None



# Simple in-memory rate limiter for auth routes
_AUTH_RATE_LIMITS: Dict[str, List[float]] = {}
_AUTH_RATE_LIMIT_LOCK = threading.Lock()

def _check_rate_limit(key: str, max_attempts: int = 10, window_secs: float = 60.0) -> None:
    now = time.time()
    with _AUTH_RATE_LIMIT_LOCK:
        attempts = _AUTH_RATE_LIMITS.setdefault(key, [])
        # keep only timestamps in the current window
        valid = [t for t in attempts if now - t < window_secs]
        if len(valid) >= max_attempts:
            raise HTTPException(status_code=429, detail="Too many attempts. Please try again later.")
        valid.append(now)
        _AUTH_RATE_LIMITS[key] = valid

def _verify_cloudtrace_credentials(email: str, password: str) -> Dict[str, Any]:
    cfg = get_watch_config()
    cloud_url = (cfg.get("cloud_url") or CLOUDDRIVE_URL).rstrip("/")
    url = f"{cloud_url}/api/auth/verify-cloudtrace"
    payload = json.dumps({"email": email, "password": password}).encode("utf-8")
    hdrs = {
        "Content-Type": "application/json",
        "X-Forensics-Key": FORENSICS_API_KEY,
    }
    req = urllib.request.Request(url, data=payload, headers=hdrs, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data
    except urllib.error.HTTPError as err:
        err_msg = "Invalid CloudTrace credentials."
        try:
            err_data = json.loads(err.read().decode("utf-8"))
            err_msg = err_data.get("error", err_msg)
        except Exception:
            pass
        raise HTTPException(status_code=401, detail=err_msg)
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Unable to reach CloudTrace service: {exc}")


class SignUpBody(BaseModel):
    name: str
    email: str
    password: str
    cloudtrace_email: str
    cloudtrace_password: str


class SignInBody(BaseModel):
    email: str
    password: str


class ProfileUpdateBody(BaseModel):
    name: Optional[str] = None
    avatarColor: Optional[str] = None


class DeleteAccountBody(BaseModel):
    password: str


class MarkSeenBody(BaseModel):
    section: str
    keys: List[str]


# Background Cloud Watcher state (one active daemon thread watching CloudTrace when armed)
_WATCH_STOP_EVENT: Optional[threading.Event] = None
_WATCH_SUBSCRIBERS: "dict[queue.Queue[str], str]" = {}
_WATCH_SUBSCRIBERS_LOCK = threading.Lock()


def _sync_cloud_watch_state(enabled: bool, cloud_url: str) -> bool:
    try:
        req = urllib.request.Request(
            f"{cloud_url.rstrip('/')}/api/forensics/watch",
            data=json.dumps({"enabled": enabled}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status == 200
    except Exception:
        return False


def _broadcast_watcher_sse(
    event_name: str,
    payload: Any,
    target_emails: Optional[set] = None,
) -> None:
    msg = f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"
    allowed = {str(e).strip().lower() for e in target_emails if e} if target_emails else None
    with _WATCH_SUBSCRIBERS_LOCK:
        for q, sub_email in list(_WATCH_SUBSCRIBERS.items()):
            if allowed is not None and sub_email not in allowed:
                continue
            try:
                q.put_nowait(msg)
            except Exception:
                pass


def _start_cloud_watcher() -> None:
    global _WATCH_STOP_EVENT
    _stop_cloud_watcher()
    stop_evt = threading.Event()
    _WATCH_STOP_EVENT = stop_evt

    def _worker() -> None:
        engine = get_xai_engine()
        cfg = get_watch_config()
        cloud_url = (cfg.get("cloud_url") or CLOUDDRIVE_URL).rstrip("/")
        recent_by_account: Dict[str, List[Dict[str, Any]]] = {}
        try:
            with urllib.request.urlopen(f"{cloud_url}/api/forensics/export?email=all&limit=80", timeout=5) as snap:
                snap_data = json.loads(snap.read().decode("utf-8"))
                for i, r in enumerate(snap_data.get("logs", [])):
                    norm = normalize_structured_log(r, int(r.get("seq") or (i + 1)))
                    acct = str(r.get("ownerEmail") or r.get("actorEmail") or "unknown").lower()
                    if r.get("actorEmail") != "public-link@external":
                        acct = str(r.get("actorEmail") or acct).lower()
                    recent_by_account.setdefault(acct, []).append(norm)
                    recent_by_account[acct] = recent_by_account[acct][-60:]
        except Exception:
            recent_by_account = {}

        while not stop_evt.is_set():
            try:
                req = urllib.request.Request(f"{cloud_url}/api/forensics/events")
                with urllib.request.urlopen(req, timeout=65) as resp:
                    event_name = "message"
                    for raw_line in resp:
                        if stop_evt.is_set():
                            break
                        line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        if line.startswith("event:"):
                            event_name = line[6:].strip()
                        elif line.startswith("data:") and event_name == "forensic_event":
                            try:
                                payload = json.loads(line[5:].strip())
                                actor = str(payload.get("actorEmail") or "").strip().lower()
                                owner = str(payload.get("ownerEmail") or actor).strip().lower()
                                acct_key = owner if actor == "public-link@external" and owner else (actor or owner)
                                norm = normalize_structured_log(payload, int(payload.get("seq") or 1))
                                ctx_list = recent_by_account.setdefault(acct_key, [])
                                ctx_list.append(norm)
                                recent_by_account[acct_key] = ctx_list[-60:]
                                scored = engine.analyze_latest_event(recent_by_account[acct_key], compute_lime=False)
                                scored["account_email"] = acct_key
                                auto_case_id = None
                                if scored.get("alert_level") in ("HIGH", "MEDIUM", "LOW"):
                                    auto_case_id = record_live_suspicious_evidence(scored, payload)
                                    scored["auto_case_id"] = auto_case_id
                                target_set = {acct_key}
                                if actor and actor != "public-link@external":
                                    target_set.add(actor)
                                if scored.get("action") in ("file_delete", "file_trash", "file_delete_permanent", "bin_empty") or payload.get("deletedItems"):
                                    saved_backups = backup_deleted_files_from_event(scored, payload, auto_case_id=auto_case_id)
                                    if saved_backups:
                                        _broadcast_watcher_sse("retrieved_backup", {"files": saved_backups}, target_emails=target_set)
                                _broadcast_watcher_sse("forensic_alert", scored, target_emails=target_set)
                            except Exception:
                                pass
            except Exception:
                if not stop_evt.is_set():
                    stop_evt.wait(2.0)

    threading.Thread(target=_worker, daemon=True).start()


def _stop_cloud_watcher() -> None:
    global _WATCH_STOP_EVENT
    if _WATCH_STOP_EVENT is not None:
        _WATCH_STOP_EVENT.set()
        _WATCH_STOP_EVENT = None


@app.on_event("startup")
def _warmup() -> None:
    get_nlp()
    get_xai_engine()
    cfg = get_watch_config()
    if cfg["connected"]:
        _sync_cloud_watch_state(True, cfg["cloud_url"])
        _start_cloud_watcher()
    else:
        _sync_cloud_watch_state(False, cfg["cloud_url"])


@app.get("/api/health")
def health() -> Dict[str, Any]:
    engine = get_xai_engine()
    cfg = get_watch_config()
    cloud_url = cfg["cloud_url"] or CLOUDDRIVE_URL
    cloud_online = False
    cloud_watching = False
    try:
        with urllib.request.urlopen(f"{cloud_url}/api/forensics/watch", timeout=3) as resp:
            if resp.status == 200:
                cloud_online = True
                wdata = json.loads(resp.read().decode("utf-8"))
                cloud_watching = bool(wdata.get("monitoringEnabled"))
    except Exception:
        cloud_online = False

    return {
        "ok": True,
        "service": "VeriTrace",
        "tagline": "Every Action Leaves Evidence.",
        "cloud_url": cloud_url,
        "cloud_online": cloud_online,
        "watch_connected": cfg["connected"],
        "cloud_monitoring_active": cloud_watching,
        "connected_at": cfg["connected_at"],
        "target_account": cfg["target_account"],
        "autopsy": detect_autopsy_tools(),
        "baseline_metrics": engine.baseline_metrics,
    }


@app.post("/api/auth/signup", status_code=201)
def api_auth_signup(request: Request, body: SignUpBody, response: Response):
    client_ip = request.client.host if request.client else "127.0.0.1"
    _check_rate_limit(f"signup:{client_ip}", max_attempts=5, window_secs=60.0)

    # Prove CloudTrace ownership by verifying against CloudTrace server
    ct_info = _verify_cloudtrace_credentials(body.cloudtrace_email, body.cloudtrace_password)
    cloud_user_id = ct_info.get("cloudUserId")
    if not cloud_user_id:
        raise HTTPException(status_code=400, detail="Could not bind CloudTrace user ID.")

    user = register_user(body.name, body.email, body.password, cloud_user_id=cloud_user_id)
    token = create_session_token(user["id"])
    is_prod = os.environ.get("APP_ENV") == "production"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_prod,
        samesite="strict" if is_prod else "lax",
        path="/",
        max_age=SESSION_TTL_DAYS * 86400,
    )
    return {"user": user, "token": token}


@app.post("/api/auth/signin")
def api_auth_signin(request: Request, body: SignInBody, response: Response):
    client_ip = request.client.host if request.client else "127.0.0.1"
    _check_rate_limit(f"signin:{client_ip}", max_attempts=10, window_secs=60.0)
    user = authenticate_user(body.email, body.password)
    token = create_session_token(user["id"])
    is_prod = os.environ.get("APP_ENV") == "production"
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        secure=is_prod,
        samesite="strict" if is_prod else "lax",
        path="/",
        max_age=SESSION_TTL_DAYS * 86400,
    )
    return {"user": user, "token": token}


@app.post("/api/auth/signout")
def api_auth_signout(request: Request, response: Response):
    delete_session_token(extract_token(request))
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/auth/me")
def api_auth_me(request: Request):
    row = get_session_user(request)
    if not row:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return {"user": sanitize_user(row)}


@app.patch("/api/auth/profile")
def api_auth_profile(body: ProfileUpdateBody, user: Dict[str, Any] = Depends(require_veritrace_user)):
    updated = update_user_profile(user["id"], body.name, body.avatarColor)
    return {"user": updated}


@app.delete("/api/auth/account")
def api_auth_delete_account(
    body: DeleteAccountBody,
    response: Response,
    user: Dict[str, Any] = Depends(require_veritrace_user),
):
    delete_user_account(user, body.password)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
    return {"ok": True}


@app.get("/api/cloud/watch")
def get_cloud_watch(_user: Dict[str, Any] = Depends(require_veritrace_user)):
    cfg = get_watch_config()
    return cfg


@app.post("/api/cloud/watch")
def toggle_cloud_watch(body: CloudWatchToggleBody, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    cfg = get_watch_config()
    cloud_url = (body.cloud_url or cfg["cloud_url"] or CLOUDDRIVE_URL).rstrip("/")
    target_acc = body.target_account if body.target_account is not None else cfg["target_account"]

    synced = _sync_cloud_watch_state(body.enabled, cloud_url)
    if body.enabled and not synced:
        raise HTTPException(
            status_code=503,
            detail="Cannot connect to the CloudTrace account right now. Ensure CloudTrace is running.",
        )

    new_cfg = set_watch_config(body.enabled, cloud_url=cloud_url, target_account=target_acc)
    if body.enabled:
        _start_cloud_watcher()
    else:
        _stop_cloud_watcher()
    _broadcast_watcher_sse("watch_status", new_cfg)
    return new_cfg


@app.get("/api/cloud/accounts")
def cloud_accounts(_user: Dict[str, Any] = Depends(require_veritrace_user)) -> Dict[str, Any]:
    cfg = get_watch_config()
    cloud_url = (cfg["cloud_url"] or CLOUDDRIVE_URL).rstrip("/")
    try:
        with urllib.request.urlopen(f"{cloud_url}/api/forensics/accounts", timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Cannot reach CloudTrace account service: {exc}")


@app.get("/api/user/seen")
def api_get_seen(_user: Dict[str, Any] = Depends(require_veritrace_user)):
    return get_user_seen_keys(_user["email"])


@app.post("/api/user/mark-seen")
def api_mark_seen(body: MarkSeenBody, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    return mark_user_seen_keys(_user["email"], body.section, body.keys)


@app.get("/api/cloud/live")
def cloud_live_snapshot(email: str = "all", limit: int = 120, _user: Dict[str, Any] = Depends(require_veritrace_user)) -> Dict[str, Any]:
    cfg = get_watch_config()
    acct_email = _user["email"].strip().lower()
    if not cfg["connected"]:
        return {
            "connected": False,
            "accountEmail": acct_email,
            "cloudOnline": True,
            "events": [],
            "items": [],
            "totalEvents": 0,
            "suspiciousCount": 0,
            "chainVerification": {"chainValid": True, "verifiedCount": 0},
            "message": "Cloud monitoring is OFF. Toggle 'Connect to Cloud' to monitor your CloudTrace account.",
        }

    cloud_url = (cfg["cloud_url"] or CLOUDDRIVE_URL).rstrip("/")
    try:
        qs_email = urllib.parse.quote(acct_email)
        with urllib.request.urlopen(
            f"{cloud_url}/api/forensics/export?email={qs_email}&limit={limit}",
            timeout=10,
        ) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Cannot reach CloudTrace account service: {exc}")

    logs = data.get("logs", [])
    normalized = [normalize_structured_log(r, int(r.get("seq") or (idx + 1))) for idx, r in enumerate(logs)]
    engine = get_xai_engine()
    analyzed = engine.analyze_events(normalized, max_lime_events=1)
    for ev in analyzed:
        ev["account_email"] = acct_email
    high_attacks = [e for e in analyzed if e.get("alert_level") == "HIGH"]
    medium_alerts = [e for e in analyzed if e.get("alert_level") == "MEDIUM"]
    low_alerts = [e for e in analyzed if e.get("alert_level") == "LOW"]

    return {
        "connected": True,
        "accountEmail": acct_email,
        "collectedAt": data.get("collectedAt"),
        "cloudOnline": True,
        "chainVerification": data.get("chainVerification"),
        "items": data.get("items", []),
        "events": list(reversed(analyzed)),  # newest first for live monitor
        "totalEvents": len(analyzed),
        "suspiciousCount": len(high_attacks) + len(medium_alerts),
        "attackCount": len(high_attacks),
        "mediumCount": len(medium_alerts),
        "lowCount": len(low_alerts),
    }


@app.get("/api/monitor/stream")
async def monitor_stream(_user: Dict[str, Any] = Depends(require_veritrace_user)):
    """Real-time SSE stream relaying alerts & backups strictly for the logged-in VeriTrace account."""
    q: "queue.Queue[str]" = queue.Queue(maxsize=200)
    sub_email = _user["email"].strip().lower()
    with _WATCH_SUBSCRIBERS_LOCK:
        _WATCH_SUBSCRIBERS[q] = sub_email

    async def event_gen():
        cfg = get_watch_config()
        yield f"event: watch_status\ndata: {json.dumps(cfg)}\n\n"
        try:
            while True:
                try:
                    msg = q.get_nowait()
                    yield msg
                except queue.Empty:
                    await asyncio.sleep(0.3)
        finally:
            with _WATCH_SUBSCRIBERS_LOCK:
                _WATCH_SUBSCRIBERS.pop(q, None)

    return StreamingResponse(event_gen(), media_type="text/event-stream")


@app.post("/api/xai/explain")
def api_xai_explain(body: LimeExplainBody, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    engine = get_xai_engine()
    return engine.explain_lime_single(body.features, body.raw_message)


@app.get("/api/retrieved-files")
def api_list_retrieved_files(_user: Dict[str, Any] = Depends(require_veritrace_user)):
    files = list_retrieved_files(user_email=_user["email"])
    total_bytes = sum(int(f.get("size_bytes") or 0) for f in files)
    return {"files": files, "count": len(files), "totalBytes": total_bytes}


@app.get("/api/retrieved-files/{backup_id}/download")
def api_download_retrieved_file(backup_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    rec = get_retrieved_file(backup_id, user_email=_user["email"])
    if not rec or not rec["disk_path"].exists():
        raise HTTPException(status_code=404, detail="Backed-up file not found.")
    safe_name = urllib.parse.quote(rec["file_name"], safe="")
    return FileResponse(
        path=str(rec["disk_path"]),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{rec["file_name"]}"; filename*=UTF-8\'\'{safe_name}',
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.delete("/api/retrieved-files/{backup_id}")
def api_delete_retrieved_file(backup_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    ok = delete_retrieved_file(backup_id, user_email=_user["email"])
    if not ok:
        raise HTTPException(status_code=404, detail="Backed-up file record not found.")
    return {"ok": True}


@app.get("/api/cases")
def api_list_cases(_user: Dict[str, Any] = Depends(require_veritrace_user)):
    return {"cases": list_cases(user_email=_user["email"])}


@app.post("/api/cases/collect")
def api_collect_case(req: CollectRequest, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    cfg = get_watch_config()
    if not cfg["connected"]:
        raise HTTPException(
            status_code=400,
            detail="Cloud Watch is OFF. Click 'Connect to Cloud' first to monitor and record evidence.",
        )
    try:
        return collect_from_cloudtrace(
            target_email=_user["email"].strip().lower(),
            title=req.title,
            custodian=req.custodian,
        )
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc))


@app.post("/api/cases/parse-logs")
def api_parse_raw_logs(req: RawLogsRequest, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    if not req.raw_text.strip():
        raise HTTPException(status_code=400, detail="Raw log text cannot be empty.")
    return collect_from_raw_text(
        raw_text=req.raw_text,
        title=req.title,
        target_account=_user["email"].strip().lower(),
        custodian=req.custodian,
    )


@app.get("/api/cases/{case_id}")
def api_get_case(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        return get_case_detail(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")


@app.post("/api/cases/{case_id}/verify")
def api_verify_case(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        return verify_case_integrity(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")


@app.post("/api/cases/{case_id}/autopsy-export")
def api_autopsy_export(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        return build_autopsy_bundle(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")


@app.get("/api/cases/{case_id}/autopsy-zip")
def api_autopsy_zip(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        build_autopsy_bundle(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    zip_path = VAULT_DIR / case_id / f"autopsy_evidence_{case_id}.zip"
    return FileResponse(
        path=str(zip_path),
        media_type="application/zip",
        filename=f"autopsy_evidence_{case_id}.zip",
    )


@app.post("/api/cases/{case_id}/autopsy-validate")
async def api_autopsy_validate(
    case_id: str,
    file: Optional[UploadFile] = File(default=None),
    _user: Dict[str, Any] = Depends(require_veritrace_user),
):
    if file is None:
        raise HTTPException(status_code=400, detail="Please upload an Autopsy CSV export file.")
    raw = await file.read()
    text = raw.decode("utf-8", errors="replace")
    try:
        return validate_against_autopsy_csv(case_id, text, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/cases/{case_id}/autopsy-validate-text")
def api_autopsy_validate_text(case_id: str, body: AutopsyValidateBody, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        return validate_against_autopsy_csv(case_id, body.csv_text, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.get("/api/cases/{case_id}/report.html")
def api_report_html(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        detail = get_case_detail(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    html_str = render_html_forensic_report(detail)
    return HTMLResponse(
        content=html_str,
        headers={"Content-Disposition": f'inline; filename="forensic_report_{case_id}.html"'},
    )


def _resolve_alert_dossier_from_body(body: AlertReportRequest, user_email: Optional[str] = None) -> Dict[str, Any]:
    case_detail = None
    cid = body.case_id or body.event.get("auto_case_id")
    if cid:
        try:
            case_detail = get_case_detail(str(cid), user_email=user_email)
        except KeyError:
            case_detail = None
    surrounding = body.surrounding_events
    if surrounding is None and case_detail is not None:
        surrounding = case_detail.get("events", [])
    return build_alert_evidence_dossier(body.event, case_detail=case_detail, surrounding_events=surrounding)


def _resolve_case_alert_dossier(case_id: str, event_ref: str, user_email: Optional[str] = None) -> Dict[str, Any]:
    detail = get_case_detail(case_id, user_email=user_email)
    events = detail.get("events", [])
    target = None
    for ev in events:
        if str(ev.get("id")) == event_ref or str(ev.get("seq")) == event_ref:
            target = ev
            break
    if target is None:
        raise KeyError(f"Event {event_ref} not found in case {case_id}")
    return build_alert_evidence_dossier(target, case_detail=detail, surrounding_events=events)


@app.post("/api/alerts/report")
def api_alert_report_json_inline(body: AlertReportRequest, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    return _resolve_alert_dossier_from_body(body, user_email=_user["email"])


@app.post("/api/alerts/report.html")
def api_alert_report_html_post(body: AlertReportRequest, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    dossier = _resolve_alert_dossier_from_body(body, user_email=_user["email"])
    html_str = render_single_alert_html_report(dossier)
    return HTMLResponse(
        content=html_str,
        headers={"Content-Disposition": f'inline; filename="{dossier["report_id"]}.html"'},
    )


@app.post("/api/alerts/report.pdf")
def api_alert_report_pdf_post(body: AlertReportRequest, download: bool = False, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    dossier = _resolve_alert_dossier_from_body(body, user_email=_user["email"])
    pdf_bytes = generate_alert_forensic_pdf(dossier, tools_info=detect_autopsy_tools())
    disp = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disp}; filename="VeriTrace_ForensicReport_{str(dossier.get("alert_level") or "ALERT").upper()}_{str(dossier.get("timestamp") or "")[:10] or "report"}.pdf"'},
    )


@app.post("/api/alerts/report.json")
def api_alert_report_json_download(body: AlertReportRequest, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    dossier = _resolve_alert_dossier_from_body(body, user_email=_user["email"])
    return JSONResponse(
        content=dossier,
        headers={"Content-Disposition": f'attachment; filename="{dossier["report_id"]}.json"'},
    )


@app.get("/api/cases/{case_id}/events/{event_ref}/report.html")
def api_case_event_report_html(case_id: str, event_ref: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        dossier = _resolve_case_alert_dossier(case_id, event_ref, user_email=_user["email"])
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    html_str = render_single_alert_html_report(dossier)
    return HTMLResponse(
        content=html_str,
        headers={"Content-Disposition": f'inline; filename="{dossier["report_id"]}.html"'},
    )


@app.get("/api/cases/{case_id}/events/{event_ref}/report.pdf")
def api_case_event_report_pdf(case_id: str, event_ref: str, download: bool = False, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        dossier = _resolve_case_alert_dossier(case_id, event_ref, user_email=_user["email"])
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    pdf_bytes = generate_alert_forensic_pdf(dossier, tools_info=detect_autopsy_tools())
    disp = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disp}; filename="VeriTrace_ForensicReport_{str(dossier.get("alert_level") or "ALERT").upper()}_{str(dossier.get("timestamp") or "")[:10] or "report"}.pdf"'},
    )


@app.get("/api/cases/{case_id}/events/{event_ref}/report.json")
def api_case_event_report_json(case_id: str, event_ref: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        dossier = _resolve_case_alert_dossier(case_id, event_ref, user_email=_user["email"])
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    return JSONResponse(
        content=dossier,
        headers={"Content-Disposition": f'attachment; filename="{dossier["report_id"]}.json"'},
    )


@app.get("/api/cases/{case_id}/report.pdf")
def api_case_report_pdf(case_id: str, download: bool = False, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        detail = get_case_detail(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    pdf_bytes = generate_case_forensic_pdf(detail, tools_info=detect_autopsy_tools())
    disp = "attachment" if download else "inline"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'{disp}; filename="VeriTrace_CaseReport_{case_id}_{datetime.now().astimezone().strftime("%Y-%m-%d")}.pdf"'},
    )


@app.get("/api/cases/{case_id}/report.json")
def api_report_json(case_id: str, _user: Dict[str, Any] = Depends(require_veritrace_user)):
    try:
        detail = get_case_detail(case_id, user_email=_user["email"])
    except KeyError:
        raise HTTPException(status_code=404, detail="Case not found")
    return JSONResponse(
        content=detail,
        headers={"Content-Disposition": f'attachment; filename="forensic_evidence_{case_id}.json"'},
    )


if DIST_DIR.exists():
    app.mount("/assets", StaticFiles(directory=str(DIST_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def spa_fallback(full_path: str):
        try:
            target = (DIST_DIR / full_path).resolve()
            if str(target).startswith(str(DIST_DIR.resolve())) and target.is_file():
                return FileResponse(str(target))
        except Exception:
            pass
        return FileResponse(str(DIST_DIR / "index.html"))
