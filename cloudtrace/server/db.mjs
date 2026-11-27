import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { DATA_DIR, STORAGE_DIR, DB_PATH, TEN_GB_BYTES } from './constants.mjs';

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(STORAGE_DIR, { recursive: true });

export const db = new DatabaseSync(DB_PATH);

db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    avatar_color TEXT NOT NULL DEFAULT '#1a73e8',
    quota_bytes INTEGER NOT NULL DEFAULT ${TEN_GB_BYTES},
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS items (
    id TEXT PRIMARY KEY,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    parent_id TEXT REFERENCES items(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    is_folder INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    extension TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'other',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    storage_key TEXT,
    sha256 TEXT,
    source TEXT NOT NULL DEFAULT 'web_upload',
    is_starred INTEGER NOT NULL DEFAULT 0,
    is_trashed INTEGER NOT NULL DEFAULT 0,
    trashed_root INTEGER NOT NULL DEFAULT 0,
    trashed_at TEXT,
    original_parent_id TEXT,
    public_share_token TEXT UNIQUE,
    public_share_enabled INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    modified_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_items_owner_parent ON items(owner_id, parent_id, is_trashed);
  CREATE INDEX IF NOT EXISTS idx_items_owner_trashed ON items(owner_id, is_trashed, trashed_root);
  CREATE INDEX IF NOT EXISTS idx_items_owner_starred ON items(owner_id, is_starred, is_trashed);
  CREATE INDEX IF NOT EXISTS idx_items_owner_modified ON items(owner_id, modified_at);

  CREATE TABLE IF NOT EXISTS shares (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES items(id) ON DELETE CASCADE,
    owner_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    shared_with_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    permission TEXT NOT NULL DEFAULT 'view',
    created_at TEXT NOT NULL,
    UNIQUE(item_id, shared_with_user_id)
  );

  CREATE TABLE IF NOT EXISTS activities (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    item_id TEXT,
    item_name TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_activities_user ON activities(user_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS forensic_logs (
    id TEXT PRIMARY KEY,
    seq INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    user_id TEXT,
    actor_email TEXT NOT NULL,
    actor_name TEXT,
    ip_address TEXT NOT NULL,
    user_agent TEXT,
    action TEXT NOT NULL,
    item_id TEXT,
    file_name TEXT,
    file_path TEXT,
    mime_type TEXT,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    file_sha256 TEXT,
    status TEXT NOT NULL DEFAULT 'success',
    details TEXT,
    raw_message TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_forensic_seq ON forensic_logs(seq DESC);
  CREATE INDEX IF NOT EXISTS idx_forensic_actor ON forensic_logs(actor_email, timestamp DESC);

  CREATE TABLE IF NOT EXISTS forensic_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
`);

for (const colSql of [
  'ALTER TABLE items ADD COLUMN last_modified_by_email TEXT',
  'ALTER TABLE items ADD COLUMN last_modified_ip TEXT',
  'ALTER TABLE forensic_logs ADD COLUMN deleted_items_json TEXT',
]) {
  try {
    db.exec(colSql);
  } catch {
    // column already exists
  }
}

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, storedHash) {
  const [salt, keyHex] = (storedHash || '').split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

export function getUserStorageUsage(userId) {
  const row = db.prepare(`
    SELECT
      COALESCE(SUM(CASE WHEN is_folder = 0 AND is_trashed = 0 THEN size_bytes ELSE 0 END), 0) AS active_bytes,
      COALESCE(SUM(CASE WHEN is_folder = 0 AND is_trashed = 1 THEN size_bytes ELSE 0 END), 0) AS trashed_bytes,
      COALESCE(SUM(CASE WHEN is_folder = 0 THEN size_bytes ELSE 0 END), 0) AS total_used_bytes,
      COALESCE(SUM(CASE WHEN is_folder = 0 AND is_trashed = 0 THEN 1 ELSE 0 END), 0) AS active_file_count,
      COALESCE(SUM(CASE WHEN is_folder = 1 AND is_trashed = 0 THEN 1 ELSE 0 END), 0) AS active_folder_count,
      COALESCE(SUM(CASE WHEN is_trashed = 1 AND trashed_root = 1 THEN 1 ELSE 0 END), 0) AS trashed_item_count
    FROM items
    WHERE owner_id = ?
  `).get(userId);

  const byCategory = db.prepare(`
    SELECT category,
      COALESCE(SUM(size_bytes), 0) AS bytes,
      COUNT(*) AS count
    FROM items
    WHERE owner_id = ? AND is_folder = 0 AND is_trashed = 0
    GROUP BY category
  `).all(userId);

  const user = db.prepare('SELECT quota_bytes FROM users WHERE id = ?').get(userId);
  const quotaBytes = user ? user.quota_bytes : TEN_GB_BYTES;

  return {
    quotaBytes,
    usedBytes: row.total_used_bytes,
    activeBytes: row.active_bytes,
    trashedBytes: row.trashed_bytes,
    freeBytes: Math.max(0, quotaBytes - row.total_used_bytes),
    activeFileCount: row.active_file_count,
    activeFolderCount: row.active_folder_count,
    trashedItemCount: row.trashed_item_count,
    byCategory,
  };
}

export function getFolderRecursiveSize(folderId, ownerId, includeTrashed = false) {
  const trashFilter = includeTrashed ? '' : 'AND is_trashed = 0';
  const row = db.prepare(`
    WITH RECURSIVE descendants(id, is_folder, size_bytes, is_trashed) AS (
      SELECT id, is_folder, size_bytes, is_trashed FROM items WHERE parent_id = ? AND owner_id = ?
      UNION ALL
      SELECT i.id, i.is_folder, i.size_bytes, i.is_trashed
      FROM items i
      JOIN descendants d ON i.parent_id = d.id
      WHERE i.owner_id = ?
    )
    SELECT COALESCE(SUM(CASE WHEN is_folder = 0 ${trashFilter} THEN size_bytes ELSE 0 END), 0) AS total_bytes,
           COALESCE(SUM(CASE WHEN is_folder = 0 ${trashFilter} THEN 1 ELSE 0 END), 0) AS file_count
    FROM descendants
  `).get(folderId, ownerId, ownerId);
  return {
    totalBytes: row?.total_bytes ?? 0,
    fileCount: row?.file_count ?? 0,
  };
}

export function buildItemPath(item, ownerId) {
  const parts = [];
  let cursor = item.parent_id;
  const visited = new Set();
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const parent = db.prepare('SELECT id, name, parent_id FROM items WHERE id = ? AND owner_id = ?').get(cursor, ownerId);
    if (!parent) break;
    parts.unshift({ id: parent.id, name: parent.name });
    cursor = parent.parent_id;
  }
  return [{ id: null, name: 'My Drive' }, ...parts];
}

export function logActivity(userId, itemId, itemName, action, details = '') {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  db.prepare(`
    INSERT INTO activities (id, user_id, item_id, item_name, action, details, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(id, userId, itemId || null, itemName, action, details, now);
  return { id, user_id: userId, item_id: itemId, item_name: itemName, action, details, created_at: now };
}
