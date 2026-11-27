import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import spacy
from spacy.language import Language

# Load spaCy English model once and augment with forensic EntityRuler
_NLP: Optional[Language] = None

ACTION_ALIASES = {
    "login_success": "login_success",
    "signin": "login_success",
    "signed_in": "login_success",
    "login_failed": "login_failed",
    "failed_login": "login_failed",
    "auth_failed": "login_failed",
    "signup": "signup",
    "signout": "signout",
    "logout": "signout",
    "file_upload": "file_upload",
    "upload": "file_upload",
    "folder_upload": "folder_upload",
    "file_create": "file_create",
    "create_file": "file_create",
    "folder_create": "folder_create",
    "folder_baseline": "file_upload",
    "file_download": "file_download",
    "download": "file_download",
    "batch_download": "batch_download",
    "folder_zip_download": "folder_zip_download",
    "file_preview": "file_preview",
    "file_star": "file_star",
    "file_edit": "file_modify_content",
    "edit": "file_modify_content",
    "modify": "file_modify_content",
    "file_modify": "file_modify_content",
    "file_modify_content": "file_modify_content",
    "file_rename": "file_rename",
    "rename": "file_rename",
    "file_move": "file_move",
    "move": "file_move",
    "file_rename_move": "file_rename",
    "file_copy": "file_copy",
    "copy": "file_copy",
    "file_trash": "file_delete",
    "trash": "file_delete",
    "file_delete": "file_delete",
    "file_restore": "file_restore",
    "restore": "file_restore",
    "file_delete_permanent": "file_delete_permanent",
    "delete_forever": "file_delete_permanent",
    "bin_empty": "bin_empty",
    "empty_bin": "bin_empty",
    "share_user": "file_share",
    "share": "file_share",
    "unshare_user": "file_unshare",
    "share_public_enable": "share_public",
    "share_public_disable": "share_public_disable",
    "public_link_access": "public_link_access",
    "public_link_download": "public_link_download",
    "quota_exceeded_attempt": "quota_exceeded",
}

SENSITIVE_KEYWORDS = (
    "secret",
    "password",
    "passwd",
    "credential",
    "token",
    "apikey",
    "api_key",
    ".env",
    ".key",
    ".pem",
    "budget",
    "salary",
    "payroll",
    "financial",
    "backup",
    "snapshot",
    "database",
    ".db",
    ".sql",
    "confidential",
    "private",
    "admin",
    "roadmap",
)


def get_nlp() -> Language:
    global _NLP
    if _NLP is not None:
        return _NLP
    try:
        # Use en_core_web_sm tokenizer/vocab without heavy news-NER CNN so log parsing runs in milliseconds
        nlp = spacy.load(
            "en_core_web_sm",
            disable=["tok2vec", "tagger", "parser", "attribute_ruler", "lemmatizer", "ner"],
        )
    except Exception:
        nlp = spacy.blank("en")

    if "entity_ruler" not in nlp.pipe_names:
        ruler = nlp.add_pipe("entity_ruler")
        patterns = [
            {"label": "IPV4_ADDR", "pattern": [{"TEXT": {"REGEX": r"^(?:\d{1,3}\.){3}\d{1,3}$"}}]},
            {"label": "EMAIL_ACTOR", "pattern": [{"TEXT": {"REGEX": r"^[^\s@|]+@[^\s@|]+\.[^\s@|]+$"}}]},
            {"label": "SHA256_HASH", "pattern": [{"TEXT": {"REGEX": r"^[a-fA-F0-9]{64}$"}}]},
            {
                "label": "TIMESTAMP",
                "pattern": [{"TEXT": {"REGEX": r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?$"}}],
            },
            {
                "label": "FORENSIC_ACTION",
                "pattern": [
                    {
                        "LOWER": {
                            "IN": [
                                "login_failed",
                                "login_success",
                                "file_download",
                                "batch_download",
                                "folder_zip_download",
                                "file_upload",
                                "folder_upload",
                                "file_edit",
                                "file_rename",
                                "file_move",
                                "file_copy",
                                "file_trash",
                                "file_delete_permanent",
                                "bin_empty",
                                "share_public_enable",
                                "public_link_download",
                                "quota_exceeded_attempt",
                                "deleted",
                                "modified",
                                "downloaded",
                                "uploaded",
                                "shared",
                            ]
                        }
                    }
                ],
            },
        ]
        ruler.add_patterns(patterns)

    _NLP = nlp
    return _NLP


def classify_ip_scope(ip_str: str) -> str:
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip())
        if ip_obj.is_loopback:
            return "loopback"
        if ip_obj.is_private:
            return "private_lan"
        return "external_public"
    except Exception:
        return "unknown"


def normalize_timestamp(ts_str: str) -> str:
    if not ts_str:
        return datetime.now(timezone.utc).isoformat()
    cleaned = ts_str.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return ts_str


def canonicalize_action(raw_action: str) -> str:
    key = (raw_action or "").strip().lower()
    if key in ACTION_ALIASES:
        return ACTION_ALIASES[key]
    if "fail" in key and ("login" in key or "auth" in key or "sign" in key):
        return "login_failed"
    if "login" in key or "signin" in key:
        return "login_success"
    if "empty" in key and "bin" in key:
        return "bin_empty"
    if "permanent" in key or "erase" in key or "purge" in key:
        return "file_delete_permanent"
    if "delet" in key or "trash" in key or "remov" in key:
        return "file_delete"
    if "batch" in key and "download" in key:
        return "batch_download"
    if "zip" in key and "download" in key:
        return "folder_zip_download"
    if "download" in key or "export" in key:
        return "file_download"
    if "renam" in key:
        return "file_rename"
    if key == "move" or "file_move" in key:
        return "file_move"
    if "copy" in key or "duplicat" in key:
        return "file_copy"
    if "edit" in key or "modif" in key or "updat" in key or "tamper" in key:
        return "file_modify_content"
    if "star" in key:
        return "file_star"
    if "upload" in key:
        return "file_upload"
    if "public" in key and "share" in key:
        return "share_public"
    if "share" in key:
        return "file_share"
    return key or "unknown_action"


def extract_affected_count(raw_log: Dict[str, Any], details: str, raw_message: str) -> int:
    val = raw_log.get("affectedCount") or raw_log.get("affected_count") or raw_log.get("count")
    if isinstance(val, (int, float)) and val >= 1:
        return int(val)
    text = f"{details} {raw_message}"
    m = re.search(r"(?:count=|affected=)(\d+)", text, re.IGNORECASE)
    if not m:
        m = re.search(r"\b(\d+)\s+(?:files?|items?)\b", text, re.IGNORECASE)
    if m:
        try:
            return max(1, int(m.group(1)))
        except Exception:
            pass
    return 1


def extract_nlp_entities(raw_text: str) -> List[Dict[str, str]]:
    nlp = get_nlp()
    doc = nlp(raw_text[:2000])
    seen = set()
    entities: List[Dict[str, str]] = []

    def add_ent(label: str, text: str) -> None:
        cleaned = text.strip()
        if not cleaned:
            return
        if label == "EMAIL_ACTOR" and "=" in cleaned:
            cleaned = cleaned.split("=", 1)[1]
        key = (label, cleaned)
        if key not in seen:
            seen.add(key)
            entities.append({"label": label, "text": cleaned})

    for ent in doc.ents:
        # Filter out generic statistical NER artifacts containing key=value pipes
        if ent.label_ in ("PERSON", "ORG", "GPE", "PRODUCT", "CARDINAL") and ("=" in ent.text or "|" in ent.text):
            continue
        add_ent(ent.label_, ent.text)

    for match in re.findall(r'file="([^"]+)"', raw_text):
        add_ent("FILE_PATH", match)

    for match in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw_text):
        add_ent("IPV4_ADDR", match)

    for match in re.findall(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", raw_text):
        add_ent("EMAIL_ACTOR", match)

    return entities[:20]


def normalize_structured_log(raw_log: Dict[str, Any], seq_fallback: int = 1) -> Dict[str, Any]:
    """Normalize a log object collected from NimbusDrive into common forensic schema."""
    timestamp = normalize_timestamp(str(raw_log.get("timestamp") or ""))
    user_email = str(raw_log.get("actorEmail") or raw_log.get("actor_email") or raw_log.get("user") or "unknown@local").lower()
    ip_address = str(raw_log.get("ipAddress") or raw_log.get("ip_address") or "127.0.0.1").strip()
    raw_action = str(raw_log.get("action") or "unknown").strip()
    action = canonicalize_action(raw_action)
    file_path = str(raw_log.get("filePath") or raw_log.get("file_path") or raw_log.get("fileName") or raw_log.get("file") or "none").strip()
    file_sha256 = str(raw_log.get("fileSha256") or raw_log.get("file_sha256") or "")
    size_bytes = int(raw_log.get("sizeBytes") or raw_log.get("size_bytes") or 0)
    status = str(raw_log.get("status") or "success").lower()
    user_agent = str(raw_log.get("userAgent") or raw_log.get("user_agent") or "Unknown")
    details = str(raw_log.get("details") or "")

    raw_message = str(raw_log.get("rawMessage") or raw_log.get("raw_message") or "").strip()
    if not raw_message:
        raw_message = (
            f"{timestamp} | actor={user_email} | ip={ip_address} | action={raw_action} | "
            f'file="{file_path}" | size={size_bytes} | sha256={file_sha256 or "none"} | status={status} | details="{details}"'
        )

    affected_count = extract_affected_count(raw_log, details, raw_message)
    entities = extract_nlp_entities(raw_message)
    return {
        "id": str(raw_log.get("id") or f"evt-{seq_fallback}"),
        "seq": int(raw_log.get("seq") or seq_fallback),
        "timestamp": timestamp,
        "user_email": user_email,
        "ip_address": ip_address,
        "ip_scope": classify_ip_scope(ip_address),
        "action": action,
        "raw_action": raw_action,
        "file_path": file_path,
        "file_sha256": file_sha256,
        "size_bytes": size_bytes,
        "affected_count": affected_count,
        "status": status,
        "user_agent": user_agent,
        "details": details,
        "raw_message": raw_message,
        "nlp_entities": entities,
    }


def parse_unstructured_log_lines(raw_text: str) -> List[Dict[str, Any]]:
    """Parse arbitrary raw/unstructured cloud text log lines using NLP & regex extraction."""
    lines = [ln.strip() for ln in raw_text.splitlines() if ln.strip()]
    normalized: List[Dict[str, Any]] = []

    ts_regex = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
    ip_regex = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    email_regex = re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}")
    sha_regex = re.compile(r"\b[a-fA-F0-9]{64}\b")
    file_regex = re.compile(
        r'(?:file=?"([^"]+)"|(/[\w./\- ]+\.[A-Za-z0-9]{1,8})|\b[\w\-]+\.(?:pdf|csv|txt|md|json|js|py|zip|png|jpg|svg|db|sql|env|key|docx|xlsx)\b)',
        re.IGNORECASE,
    )
    size_regex = re.compile(r"(?:size=|bytes=)(\d+)", re.IGNORECASE)

    for idx, line in enumerate(lines, start=1):
        ts_m = ts_regex.search(line)
        ip_m = ip_regex.search(line)
        em_m = email_regex.search(line)
        sha_m = sha_regex.search(line)
        size_m = size_regex.search(line)

        file_path = "none"
        fm = file_regex.search(line)
        if fm:
            file_path = next((g for g in fm.groups() if g), fm.group(0))

        action_match = re.search(r"action=([a-zA-Z0-9_]+)", line)
        raw_action = action_match.group(1) if action_match else ""
        if not raw_action:
            lower = line.lower()
            if "failed" in lower and ("login" in lower or "auth" in lower or "password" in lower):
                raw_action = "login_failed"
            elif "login" in lower or "signed in" in lower:
                raw_action = "login_success"
            elif "empty bin" in lower or "emptied bin" in lower:
                raw_action = "bin_empty"
            elif "permanent" in lower or "purged" in lower or "erased" in lower:
                raw_action = "file_delete_permanent"
            elif "delet" in lower or "trash" in lower or "removed" in lower:
                raw_action = "file_trash"
            elif "batch" in lower and "download" in lower:
                raw_action = "batch_download"
            elif "zip" in lower and "download" in lower:
                raw_action = "folder_zip_download"
            elif "download" in lower or "exported" in lower:
                raw_action = "file_download"
            elif "renam" in lower:
                raw_action = "file_rename"
            elif "moved file" in lower or "moved folder" in lower or 'moved "' in lower:
                raw_action = "file_move"
            elif "copi" in lower or "copy" in lower:
                raw_action = "file_copy"
            elif "modif" in lower or "edited" in lower or "tamper" in lower:
                raw_action = "file_edit"
            elif "upload" in lower:
                raw_action = "file_upload"
            elif "public" in lower and "share" in lower:
                raw_action = "share_public_enable"
            elif "share" in lower:
                raw_action = "share_user"
            else:
                raw_action = "unknown_event"

        status = "failed" if ("status=failed" in line.lower() or "denied" in line.lower() or "failed" in raw_action) else "success"
        if "blocked" in line.lower():
            status = "blocked"

        normalized.append(
            normalize_structured_log(
                {
                    "id": f"parsed-{idx}",
                    "seq": idx,
                    "timestamp": ts_m.group(0) if ts_m else datetime.now(timezone.utc).isoformat(),
                    "actorEmail": em_m.group(0) if em_m else "unknown@external",
                    "ipAddress": ip_m.group(0) if ip_m else "0.0.0.0",
                    "action": raw_action,
                    "filePath": file_path,
                    "fileSha256": sha_m.group(0) if sha_m else "",
                    "sizeBytes": int(size_m.group(1)) if size_m else 0,
                    "status": status,
                    "rawMessage": line,
                },
                seq_fallback=idx,
            )
        )
    return normalized
