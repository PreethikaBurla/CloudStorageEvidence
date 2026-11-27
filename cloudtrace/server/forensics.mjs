import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import { db, buildItemPath } from './db.mjs';
import { DATA_DIR, STORAGE_DIR } from './constants.mjs';

const AUDIT_JSONL_PATH = path.join(DATA_DIR, 'evidence_audit.jsonl');
const DELETED_STAGING_DIR = path.join(DATA_DIR, 'deleted_staging');
fs.mkdirSync(DELETED_STAGING_DIR, { recursive: true });
const forensicClients = new Set();

export function buildDeletedItemDescriptor(item, ownerEmail = '') {
  if (!item || item.is_folder === 1) return null;
  let filePath = item.name;
  try {
    const crumbs = buildItemPath(item, item.owner_id);
    filePath = `${crumbs.map((c) => c.name).join('/')}/${item.name}`;
  } catch {
    filePath = item.name;
  }
  return {
    id: item.id,
    name: item.name,
    filePath,
    mimeType: item.mime_type || 'application/octet-stream',
    sizeBytes: Number(item.size_bytes || 0),
    fileSha256: item.sha256 || '',
    ownerEmail: ownerEmail || '',
    createdAt: item.created_at || null,
  };
}

export function stageDeletedFileBackup(item, ownerEmail = '') {
  if (!isMonitoringEnabled() || !item || item.is_folder === 1 || !item.storage_key) {
    return null;
  }
  const srcPath = path.join(STORAGE_DIR, item.storage_key);
  if (!fs.existsSync(srcPath)) return null;
  try {
    fs.mkdirSync(DELETED_STAGING_DIR, { recursive: true });
    const destBin = path.join(DELETED_STAGING_DIR, item.id);
    const destMeta = path.join(DELETED_STAGING_DIR, `${item.id}.meta.json`);
    fs.copyFileSync(srcPath, destBin);
    const desc = buildDeletedItemDescriptor(item, ownerEmail);
    fs.writeFileSync(destMeta, JSON.stringify(desc, null, 2));
    return desc;
  } catch {
    return null;
  }
}

export function isMonitoringEnabled() {
  try {
    const row = db.prepare("SELECT value FROM forensic_settings WHERE key = 'monitoring_enabled'").get();
    return row?.value === '1';
  } catch {
    return false;
  }
}

export function getWatchStatus() {
  const row = db.prepare("SELECT value, updated_at FROM forensic_settings WHERE key = 'monitoring_enabled'").get();
  return {
    monitoringEnabled: row?.value === '1',
    updatedAt: row?.updated_at || null,
  };
}

export function setMonitoringEnabled(enabled) {
  const now = new Date().toISOString();
  const val = enabled ? '1' : '0';
  db.prepare(`
    INSERT INTO forensic_settings (key, value, updated_at)
    VALUES ('monitoring_enabled', ?, ?)
    ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
  `).run(val, now);
  const status = { monitoringEnabled: Boolean(enabled), updatedAt: now };
  if (forensicClients.size > 0) {
    const payload = `event: watch_status\ndata: ${JSON.stringify(status)}\n\n`;
    for (const c of forensicClients) {
      try {
        c.write(payload);
      } catch {}
    }
  }
  return status;
}

export function extractClientIp(req) {
  if (!req) return '127.0.0.1';
  const fwd = req.headers?.['x-forwarded-for'];
  let ip = Array.isArray(fwd)
    ? fwd[0]
    : typeof fwd === 'string' && fwd.trim()
    ? fwd.split(',')[0].trim()
    : req.ip || req.socket?.remoteAddress || '127.0.0.1';

  if (ip === '::1' || ip === '::ffff:127.0.0.1') ip = '127.0.0.1';
  else if (ip.startsWith('::ffff:')) ip = ip.slice(7);
  return ip;
}

function computeEntryHash(prevHash, fields) {
  const canonical = [
    prevHash,
    fields.timestamp,
    fields.actorEmail,
    fields.ipAddress,
    fields.action,
    fields.filePath || '',
    fields.fileSha256 || '',
    fields.status || 'success',
    String(fields.sizeBytes || 0),
  ].join('|');
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function writePerFileEvidenceSidecar(item, entry) {
  if (!item?.storage_key) return;
  const sidecarPath = path.join(STORAGE_DIR, `${item.storage_key}.evidence.json`);
  let existing = null;
  try {
    if (fs.existsSync(sidecarPath)) {
      existing = JSON.parse(fs.readFileSync(sidecarPath, 'utf8'));
    }
  } catch {
    existing = null;
  }

  const record = existing || {
    fileId: item.id,
    fileName: entry.fileName || item.name,
    ownerId: item.owner_id,
    createdAt: item.created_at,
    createdBy: entry.actorEmail,
    createdIp: entry.ipAddress,
    evidenceTrail: [],
  };

  record.fileName = entry.fileName || item.name;
  record.currentSha256 = entry.fileSha256 || item.sha256 || null;
  if (['file_create', 'file_upload', 'folder_upload', 'file_edit', 'file_rename', 'file_move'].includes(entry.action)) {
    record.lastModifiedBy = entry.actorEmail;
    record.lastModifiedIp = entry.ipAddress;
    record.lastModifiedAt = entry.timestamp;
  }

  record.evidenceTrail.push({
    timestamp: entry.timestamp,
    actorEmail: entry.actorEmail,
    actorName: entry.actorName,
    ipAddress: entry.ipAddress,
    userAgent: entry.userAgent,
    action: entry.action,
    filePath: entry.filePath,
    sizeBytes: entry.sizeBytes,
    fileSha256: entry.fileSha256,
    status: entry.status,
    details: entry.details,
    entryHash: entry.entryHash,
  });

  try {
    fs.mkdirSync(path.dirname(sidecarPath), { recursive: true });
    fs.writeFileSync(sidecarPath, JSON.stringify(record, null, 2));
  } catch {
    // Ignore if file was already unlinked
  }
}

export function recordForensicEvent({
  req = null,
  user = null,
  actorEmail = '',
  actorName = '',
  action,
  item = null,
  fileName = '',
  filePath = '',
  mimeType = '',
  sizeBytes = 0,
  fileSha256 = '',
  status = 'success',
  details = '',
  deletedItems = null,
  timestamp = null,
  forceRecord = false,
}) {
  if (!forceRecord && !isMonitoringEnabled()) {
    return null;
  }
  const ts = timestamp || new Date().toISOString();
  const ipAddress = extractClientIp(req);
  const userAgent = String(req?.headers?.['user-agent'] || 'CloudTrace-Client').slice(0, 200);
  const resolvedEmail = (actorEmail || user?.email || 'anonymous@unknown').toLowerCase();
  const resolvedName = actorName || user?.name || resolvedEmail;
  const resolvedUserId = user?.id || item?.owner_id || null;
  let resolvedOwnerEmail = (user?.email || resolvedEmail).toLowerCase();
  if (item?.owner_id) {
    try {
      const ownerRow = db.prepare('SELECT email FROM users WHERE id = ?').get(item.owner_id);
      if (ownerRow?.email) resolvedOwnerEmail = ownerRow.email.toLowerCase();
    } catch {}
  }
  const resolvedFileName = fileName || item?.name || '';
  const resolvedMime = mimeType || item?.mime_type || '';
  const resolvedSize = Number(sizeBytes ?? item?.size_bytes ?? 0);
  const resolvedSha = fileSha256 || item?.sha256 || '';

  let resolvedPath = filePath;
  if (!resolvedPath && item) {
    try {
      const crumbs = buildItemPath(item, item.owner_id);
      resolvedPath = `${crumbs.map((c) => c.name).join('/')}/${resolvedFileName}`;
    } catch {
      resolvedPath = resolvedFileName;
    }
  } else if (!resolvedPath && resolvedFileName) {
    resolvedPath = resolvedFileName;
  }

  const rawMessage = [
    ts,
    `actor=${resolvedEmail}`,
    `ip=${ipAddress}`,
    `action=${action}`,
    resolvedPath ? `file="${resolvedPath}"` : 'file=none',
    `size=${resolvedSize}`,
    resolvedSha ? `sha256=${resolvedSha}` : 'sha256=none',
    `status=${status}`,
    details ? `details="${details}"` : '',
    `ua="${userAgent}"`,
  ]
    .filter(Boolean)
    .join(' | ');

  const last = db.prepare('SELECT seq, entry_hash FROM forensic_logs ORDER BY seq DESC LIMIT 1').get();
  const seq = (last?.seq || 0) + 1;
  const prevHash = last?.entry_hash || '0'.repeat(64);
  const entryHash = computeEntryHash(prevHash, {
    timestamp: ts,
    actorEmail: resolvedEmail,
    ipAddress,
    action,
    filePath: resolvedPath,
    fileSha256: resolvedSha,
    status,
    sizeBytes: resolvedSize,
  });

  const deletedJson = Array.isArray(deletedItems) && deletedItems.length > 0 ? JSON.stringify(deletedItems) : null;
  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO forensic_logs (
      id, seq, timestamp, user_id, actor_email, actor_name, ip_address, user_agent,
      action, item_id, file_name, file_path, mime_type, size_bytes, file_sha256,
      status, details, raw_message, prev_hash, entry_hash, deleted_items_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    seq,
    ts,
    resolvedUserId,
    resolvedEmail,
    resolvedName,
    ipAddress,
    userAgent,
    action,
    item?.id || null,
    resolvedFileName,
    resolvedPath,
    resolvedMime,
    resolvedSize,
    resolvedSha,
    status,
    details,
    rawMessage,
    prevHash,
    entryHash,
    deletedJson
  );

  const eventObj = {
    id,
    seq,
    timestamp: ts,
    userId: resolvedUserId,
    actorEmail: resolvedEmail,
    actorName: resolvedName,
    ownerEmail: resolvedOwnerEmail,
    ipAddress,
    userAgent,
    action,
    itemId: item?.id || null,
    fileName: resolvedFileName,
    filePath: resolvedPath,
    mimeType: resolvedMime,
    sizeBytes: resolvedSize,
    fileSha256: resolvedSha,
    status,
    details,
    deletedItems: Array.isArray(deletedItems) ? deletedItems : [],
    rawMessage,
    prevHash,
    entryHash,
  };

  try {
    fs.appendFileSync(AUDIT_JSONL_PATH, `${JSON.stringify(eventObj)}\n`);
  } catch {
    // ignore append failure
  }

  if (item?.storage_key) {
    writePerFileEvidenceSidecar(item, eventObj);
  }

  if (forensicClients.size > 0) {
    const ssePayload = `event: forensic_event\ndata: ${JSON.stringify(eventObj)}\n\n`;
    for (const clientRes of forensicClients) {
      try {
        clientRes.write(ssePayload);
      } catch {
        // ignore disconnected monitor
      }
    }
  }

  return eventObj;
}

export function backfillInitialForensicBaseline() {
  // Recording is gated strictly by the Connect to Cloud watch switch; no passive backfill on startup.
}

export function verifyForensicChain() {
  const rows = db.prepare('SELECT * FROM forensic_logs ORDER BY seq ASC').all();
  let expectedPrev = '0'.repeat(64);
  for (const r of rows) {
    if (r.prev_hash !== expectedPrev) {
      return { chainValid: false, verifiedCount: r.seq - 1, totalCount: rows.length, brokenAtSeq: r.seq };
    }
    const recomputed = computeEntryHash(r.prev_hash, {
      timestamp: r.timestamp,
      actorEmail: r.actor_email,
      ipAddress: r.ip_address,
      action: r.action,
      filePath: r.file_path,
      fileSha256: r.file_sha256,
      status: r.status,
      sizeBytes: r.size_bytes,
    });
    if (recomputed !== r.entry_hash) {
      return { chainValid: false, verifiedCount: r.seq - 1, totalCount: rows.length, brokenAtSeq: r.seq };
    }
    expectedPrev = r.entry_hash;
  }
  return { chainValid: true, verifiedCount: rows.length, totalCount: rows.length, brokenAtSeq: null };
}

function formatLogRow(r) {
  return {
    id: r.id,
    seq: r.seq,
    timestamp: r.timestamp,
    userId: r.user_id,
    actorEmail: r.actor_email,
    actorName: r.actor_name,
    ownerEmail: (r.owner_email || r.actor_email || '').toLowerCase(),
    ipAddress: r.ip_address,
    userAgent: r.user_agent,
    action: r.action,
    itemId: r.item_id,
    fileName: r.file_name,
    filePath: r.file_path,
    mimeType: r.mime_type,
    sizeBytes: r.size_bytes,
    fileSha256: r.file_sha256,
    status: r.status,
    details: r.details,
    deletedItems: r.deleted_items_json ? JSON.parse(r.deleted_items_json) : [],
    rawMessage: r.raw_message,
    prevHash: r.prev_hash,
    entryHash: r.entry_hash,
  };
}

export function createForensicsRouter() {
  const router = express.Router();

  router.get('/events', (req, res) => {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream',
      'Cache-Control': 'no-cache, no-transform',
      Connection: 'keep-alive',
      'X-Accel-Buffering': 'no',
    });
    res.write(`event: connected\ndata: ${JSON.stringify({ service: 'CloudTrace-Forensics', timestamp: new Date().toISOString() })}\n\n`);
    forensicClients.add(res);
    const heartbeat = setInterval(() => {
      try {
        res.write(':ping\n\n');
      } catch {
        clearInterval(heartbeat);
      }
    }, 20000);
    req.on('close', () => {
      clearInterval(heartbeat);
      forensicClients.delete(res);
    });
  });

  router.get('/watch', (_req, res) => {
    res.json(getWatchStatus());
  });

  router.post('/watch', (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    const status = setMonitoringEnabled(enabled);
    res.json(status);
  });

  router.get('/accounts', (_req, res) => {
    const accounts = db
      .prepare('SELECT id, name, email, quota_bytes AS quotaBytes, created_at AS createdAt FROM users ORDER BY created_at DESC')
      .all();
    res.json({ accounts });
  });

  router.get('/export', (req, res) => {
    const email = req.query.email ? String(req.query.email).trim().toLowerCase() : '';
    const since = req.query.since ? String(req.query.since) : '';
    const limit = Math.min(5000, Math.max(1, Number(req.query.limit || 2000)));

    let sql = `
      SELECT fl.*, u.email AS owner_email
      FROM forensic_logs fl
      LEFT JOIN users u ON u.id = fl.user_id
      WHERE 1=1
    `;
    const params = [];
    if (email && email !== 'all') {
      sql += " AND (LOWER(fl.actor_email) = ? OR (LOWER(fl.actor_email) = 'public-link@external' AND LOWER(COALESCE(u.email, '')) = ?))";
      params.push(email, email);
    }
    if (since) {
      sql += ' AND fl.timestamp >= ?';
      params.push(since);
    }
    sql += ' ORDER BY fl.seq DESC LIMIT ?';
    params.push(limit);

    const logRows = db.prepare(sql).all(...params).reverse();
    const logs = logRows.map(formatLogRow);

    let itemSql = `
      SELECT i.*, u.email AS owner_email, u.name AS owner_name
      FROM items i
      JOIN users u ON u.id = i.owner_id
    `;
    const itemParams = [];
    if (email && email !== 'all') {
      itemSql += ' WHERE LOWER(u.email) = ?';
      itemParams.push(email);
    }
    itemSql += ' ORDER BY i.modified_at DESC';
    const itemRows = db.prepare(itemSql).all(...itemParams);

    const items = itemRows.map((item) => {
      let diskSha256 = null;
      let integrityStatus = item.is_folder === 1 ? 'folder' : 'missing';
      if (item.is_folder === 0 && item.storage_key) {
        const dp = path.join(STORAGE_DIR, item.storage_key);
        if (fs.existsSync(dp)) {
          const buf = fs.readFileSync(dp);
          diskSha256 = crypto.createHash('sha256').update(buf).digest('hex');
          integrityStatus = diskSha256 === item.sha256 ? 'verified' : 'tampered';
        }
      }
      const crumbs = buildItemPath(item, item.owner_id);
      return {
        id: item.id,
        name: item.name,
        isFolder: item.is_folder === 1,
        ownerEmail: item.owner_email,
        ownerName: item.owner_name,
        pathString: `${crumbs.map((c) => c.name).join('/')}/${item.name}`,
        mimeType: item.mime_type,
        sizeBytes: item.size_bytes,
        dbSha256: item.sha256,
        diskSha256,
        integrityStatus,
        source: item.source,
        isTrashed: item.is_trashed === 1,
        trashedAt: item.trashed_at || null,
        createdAt: item.created_at,
        modifiedAt: item.modified_at,
        lastModifiedByEmail: item.last_modified_by_email || item.owner_email,
        lastModifiedIp: item.last_modified_ip || '127.0.0.1',
      };
    });

    const accounts = db
      .prepare('SELECT id, name, email, quota_bytes AS quotaBytes, created_at AS createdAt FROM users')
      .all();

    const chainVerification = verifyForensicChain();
    const bundlePayload = {
      collectedAt: new Date().toISOString(),
      service: 'CloudTrace',
      ...getWatchStatus(),
      filterEmail: email || 'all',
      accounts,
      logs,
      items,
      chainVerification,
    };
    const bundleSha256 = crypto
      .createHash('sha256')
      .update(JSON.stringify({ logs, items }))
      .digest('hex');

    res.json({ ...bundlePayload, bundleSha256 });
  });

  router.get('/file/:itemId', (req, res) => {
    const safeId = String(req.params.itemId || '').replace(/[^A-Za-z0-9_-]/g, '');
    const item = db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.itemId);
    if (item && item.is_folder === 0 && item.storage_key) {
      const diskPath = path.join(STORAGE_DIR, item.storage_key);
      if (fs.existsSync(diskPath)) {
        res.setHeader('Content-Type', item.mime_type || 'application/octet-stream');
        res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(item.name)}`);
        fs.createReadStream(diskPath).pipe(res);
        return;
      }
    }
    const stagedBin = path.join(DELETED_STAGING_DIR, safeId);
    const stagedMeta = path.join(DELETED_STAGING_DIR, `${safeId}.meta.json`);
    if (safeId && fs.existsSync(stagedBin)) {
      let meta = { name: safeId, mimeType: 'application/octet-stream' };
      try {
        if (fs.existsSync(stagedMeta)) {
          meta = JSON.parse(fs.readFileSync(stagedMeta, 'utf8'));
        }
      } catch {}
      res.setHeader('Content-Type', meta.mimeType || 'application/octet-stream');
      res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(meta.name || safeId)}`);
      fs.createReadStream(stagedBin).pipe(res);
      return;
    }
    return res.status(404).json({ error: 'File not found in cloud storage.' });
  });

  router.get('/file/:itemId/evidence', (req, res) => {
    const item = db.prepare('SELECT * FROM items WHERE id = ?').get(req.params.itemId);
    if (!item) return res.status(404).json({ error: 'Item not found.' });
    const trail = db
      .prepare('SELECT * FROM forensic_logs WHERE item_id = ? ORDER BY seq ASC')
      .all(item.id)
      .map(formatLogRow);
    res.json({ itemId: item.id, name: item.name, currentSha256: item.sha256, trail });
  });

  return router;
}
