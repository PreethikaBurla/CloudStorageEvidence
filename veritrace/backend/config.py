import os
import sqlite3
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.environ.get("VERITRACE_DATA_DIR")) if os.environ.get("VERITRACE_DATA_DIR") else (BASE_DIR / "data")
VAULT_DIR = Path(os.environ.get("VERITRACE_VAULT_DIR")) if os.environ.get("VERITRACE_VAULT_DIR") else (BASE_DIR / "evidence_vault")
RETRIEVED_BACKUPS_DIR = VAULT_DIR / "retrieved_backups"
DB_PATH = DATA_DIR / "forensics.db"
DIST_DIR = BASE_DIR / "dist"

_hostport = os.environ.get("CLOUDDRIVE_HOSTPORT", "").strip()
CLOUDDRIVE_URL = os.environ.get("CLOUDDRIVE_URL") or (f"http://{_hostport}" if _hostport else "http://localhost:3000")
CLOUDDRIVE_DIR = Path(
    os.environ.get(
        "CLOUDDRIVE_DIR",
        r"C:\Users\Preethika Burla\.gemini\antigravity\scratch\clouddrive",
    )
)

AUTOPSY_EXE = Path(r"C:\Program Files\Autopsy-4.23.1\bin\autopsy64.exe")
TSK_LOGICAL_IMAGER_EXE = Path(
    r"C:\Program Files\Autopsy-4.23.1\autopsy\tsk_logical_imager\tsk_logical_imager.exe"
)
LOG2TIMELINE_EXE = Path(
    r"C:\Program Files\Autopsy-4.23.1\autopsy\plaso\plaso-20180818-amd64\log2timeline.exe"
)

DATA_DIR.mkdir(parents=True, exist_ok=True)
VAULT_DIR.mkdir(parents=True, exist_ok=True)
RETRIEVED_BACKUPS_DIR.mkdir(parents=True, exist_ok=True)


def get_db() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_db()
    conn.executescript(
        """
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS cases (
            id TEXT PRIMARY KEY,
            title TEXT NOT NULL,
            target_account TEXT NOT NULL,
            source_type TEXT NOT NULL,
            created_at TEXT NOT NULL,
            total_events INTEGER NOT NULL DEFAULT 0,
            suspicious_events INTEGER NOT NULL DEFAULT 0,
            normal_events INTEGER NOT NULL DEFAULT 0,
            bundle_sha256 TEXT,
            chain_valid INTEGER NOT NULL DEFAULT 1,
            metrics_json TEXT
        );

        CREATE TABLE IF NOT EXISTS evidence_artifacts (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            artifact_name TEXT NOT NULL,
            artifact_type TEXT NOT NULL,
            relative_path TEXT NOT NULL,
            size_bytes INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS analyzed_events (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            seq INTEGER NOT NULL,
            timestamp TEXT NOT NULL,
            user_email TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            ip_scope TEXT NOT NULL,
            action TEXT NOT NULL,
            raw_action TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_sha256 TEXT,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            user_agent TEXT,
            raw_message TEXT NOT NULL,
            nlp_entities_json TEXT NOT NULL,
            features_json TEXT NOT NULL,
            prediction TEXT NOT NULL,
            risk_score REAL NOT NULL,
            severity TEXT NOT NULL,
            reasons_json TEXT NOT NULL,
            shap_json TEXT NOT NULL,
            lime_tabular_json TEXT NOT NULL,
            lime_text_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS custody_log (
            id TEXT PRIMARY KEY,
            case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            timestamp TEXT NOT NULL,
            custodian TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL,
            artifact_sha256 TEXT
        );

        CREATE TABLE IF NOT EXISTS monitor_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS retrieved_files (
            id TEXT PRIMARY KEY,
            source_item_id TEXT,
            file_name TEXT NOT NULL,
            original_path TEXT NOT NULL,
            mime_type TEXT,
            size_bytes INTEGER NOT NULL DEFAULT 0,
            sha256 TEXT,
            owner_email TEXT,
            deleted_by TEXT NOT NULL,
            ip_address TEXT NOT NULL,
            deleted_at TEXT NOT NULL,
            backed_up_at TEXT NOT NULL,
            delete_action TEXT NOT NULL,
            case_id TEXT,
            item_created_at TEXT,
            local_rel_path TEXT NOT NULL,
            UNIQUE(source_item_id, sha256, file_name)
        );

        CREATE TABLE IF NOT EXISTS veritrace_users (
            id TEXT PRIMARY KEY,
            name TEXT NOT NULL,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            avatar_color TEXT NOT NULL DEFAULT '#1d4ed8',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS veritrace_sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES veritrace_users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS veritrace_seen_items (
            user_email TEXT NOT NULL,
            section TEXT NOT NULL,
            item_key TEXT NOT NULL,
            seen_at TEXT NOT NULL,
            PRIMARY KEY (user_email, section, item_key)
        );

        CREATE INDEX IF NOT EXISTS idx_events_case_seq ON analyzed_events(case_id, seq);
        CREATE INDEX IF NOT EXISTS idx_events_case_pred ON analyzed_events(case_id, prediction);
        CREATE INDEX IF NOT EXISTS idx_retrieved_backed_up ON retrieved_files(backed_up_at DESC);
        CREATE INDEX IF NOT EXISTS idx_seen_user_section ON veritrace_seen_items(user_email, section);
        """
    )
    try:
        conn.execute("ALTER TABLE analyzed_events ADD COLUMN account_email TEXT")
    except Exception:
        pass
    conn.commit()
    conn.close()


def get_watch_config() -> dict:
    conn = get_db()
    rows = conn.execute("SELECT key, value, updated_at FROM monitor_settings").fetchall()
    conn.close()
    cfg = {r["key"]: (r["value"], r["updated_at"]) for r in rows}
    return {
        "connected": cfg.get("connected", ("0", None))[0] == "1",
        "connected_at": cfg.get("connected", ("0", None))[1],
        "cloud_url": cfg.get("cloud_url", (CLOUDDRIVE_URL, None))[0],
        "target_account": cfg.get("target_account", ("all", None))[0],
    }


def set_watch_config(connected: bool, cloud_url: str = None, target_account: str = None) -> dict:
    from datetime import datetime, timezone
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    conn.execute(
        "INSERT INTO monitor_settings (key, value, updated_at) VALUES ('connected', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
        ("1" if connected else "0", now),
    )
    if cloud_url is not None:
        conn.execute(
            "INSERT INTO monitor_settings (key, value, updated_at) VALUES ('cloud_url', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (cloud_url.rstrip("/"), now),
        )
    if target_account is not None:
        conn.execute(
            "INSERT INTO monitor_settings (key, value, updated_at) VALUES ('target_account', ?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
            (target_account, now),
        )
    conn.commit()
    conn.close()
    return get_watch_config()
