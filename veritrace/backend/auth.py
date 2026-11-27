import hashlib
import hmac
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from fastapi import HTTPException, Request

from backend.config import get_db

SESSION_COOKIE_NAME = "veritrace_session"
SESSION_TTL_DAYS = 7
AVATAR_COLORS = [
    "#1d4ed8",
    "#0f172a",
    "#059669",
    "#dc2626",
    "#7c3aed",
    "#0284c7",
    "#d97706",
]


def hash_password(password: str) -> str:
    salt = os.urandom(16).hex()
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
    return f"{salt}:{derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not stored_hash or ":" not in stored_hash:
        return False
    salt, key_hex = stored_hash.split(":", 1)
    try:
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=16384, r=8, p=1, dklen=64)
        expected = bytes.fromhex(key_hex)
    except Exception:
        return False
    return hmac.compare_digest(derived, expected)


def sanitize_user(row: Any) -> Optional[Dict[str, Any]]:
    if not row:
        return None
    return {
        "id": row["id"],
        "name": row["name"],
        "email": row["email"],
        "avatarColor": row["avatar_color"],
        "createdAt": row["created_at"],
    }


def extract_token(request: Request) -> Optional[str]:
    cookie_tok = request.cookies.get(SESSION_COOKIE_NAME)
    if cookie_tok:
        return cookie_tok
    auth_hdr = request.headers.get("authorization") or ""
    if auth_hdr.startswith("Bearer "):
        return auth_hdr[7:].strip()
    return None


def get_session_user(request: Request) -> Optional[Dict[str, Any]]:
    token = extract_token(request)
    if not token:
        return None
    now = datetime.now(timezone.utc).isoformat()
    conn = get_db()
    row = conn.execute(
        """
        SELECT u.*
        FROM veritrace_sessions s
        JOIN veritrace_users u ON u.id = s.user_id
        WHERE s.token = ? AND s.expires_at > ?
        """,
        (token, now),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def require_veritrace_user(request: Request) -> Dict[str, Any]:
    user = get_session_user(request)
    if not user:
        raise HTTPException(status_code=401, detail="Authentication required")
    return user


def create_session_token(user_id: str) -> str:
    token = secrets.token_hex(32)
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=SESSION_TTL_DAYS)
    conn = get_db()
    conn.execute(
        "INSERT INTO veritrace_sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
        (token, user_id, now.isoformat(), expires.isoformat()),
    )
    conn.commit()
    conn.close()
    return token


def register_user(name: str, email: str, password: str) -> Dict[str, Any]:
    clean_name = name.strip()
    clean_email = email.strip().lower()
    if len(clean_name) < 2:
        raise HTTPException(status_code=400, detail="Please enter your full name (at least 2 characters).")
    if not re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", clean_email):
        raise HTTPException(status_code=400, detail="Please enter a valid email address.")
    if len(password) < 6:
        raise HTTPException(status_code=400, detail="Password must be at least 6 characters long.")

    conn = get_db()
    existing = conn.execute("SELECT id FROM veritrace_users WHERE LOWER(email) = ?", (clean_email,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=409, detail="An account with this email already exists.")

    user_id = str(uuid.uuid4())
    pw_hash = hash_password(password)
    color = AVATAR_COLORS[secrets.randbelow(len(AVATAR_COLORS))]
    now = datetime.now(timezone.utc).isoformat()
    conn.execute(
        """
        INSERT INTO veritrace_users (id, name, email, password_hash, avatar_color, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (user_id, clean_name, clean_email, pw_hash, color, now),
    )
    row = conn.execute("SELECT * FROM veritrace_users WHERE id = ?", (user_id,)).fetchone()
    conn.commit()
    conn.close()
    return sanitize_user(row)


def authenticate_user(email: str, password: str) -> Dict[str, Any]:
    clean_email = email.strip().lower()
    if not clean_email or not password:
        raise HTTPException(status_code=400, detail="Email and password are required.")
    conn = get_db()
    row = conn.execute("SELECT * FROM veritrace_users WHERE LOWER(email) = ?", (clean_email,)).fetchone()
    conn.close()
    if not row or not verify_password(password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    return sanitize_user(row)


def delete_session_token(token: Optional[str]) -> None:
    if not token:
        return
    conn = get_db()
    conn.execute("DELETE FROM veritrace_sessions WHERE token = ?", (token,))
    conn.commit()
    conn.close()


def update_user_profile(user_id: str, name: Optional[str], avatar_color: Optional[str]) -> Dict[str, Any]:
    conn = get_db()
    current = conn.execute("SELECT * FROM veritrace_users WHERE id = ?", (user_id,)).fetchone()
    if not current:
        conn.close()
        raise HTTPException(status_code=404, detail="User not found.")
    next_name = (name if name is not None else current["name"]).strip()
    if len(next_name) < 2:
        conn.close()
        raise HTTPException(status_code=400, detail="Name must be at least 2 characters.")
    next_color = avatar_color or current["avatar_color"]
    conn.execute(
        "UPDATE veritrace_users SET name = ?, avatar_color = ? WHERE id = ?",
        (next_name, next_color, user_id),
    )
    updated = conn.execute("SELECT * FROM veritrace_users WHERE id = ?", (user_id,)).fetchone()
    conn.commit()
    conn.close()
    return sanitize_user(updated)


def delete_user_account(user_row: Dict[str, Any], password: str) -> None:
    if not password:
        raise HTTPException(status_code=400, detail="Please enter your password to confirm account deletion.")
    if not verify_password(password, user_row["password_hash"]):
        raise HTTPException(status_code=401, detail="Incorrect password. Account was not deleted.")
    conn = get_db()
    conn.execute("DELETE FROM veritrace_sessions WHERE user_id = ?", (user_row["id"],))
    conn.execute("DELETE FROM veritrace_seen_items WHERE LOWER(user_email) = LOWER(?)", (user_row["email"],))
    conn.execute("DELETE FROM veritrace_users WHERE id = ?", (user_row["id"],))
    conn.commit()
    conn.close()
