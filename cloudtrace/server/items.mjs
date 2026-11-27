import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import express from 'express';
import multer from 'multer';
import { ZipArchive } from 'archiver';
import mime from 'mime-types';
import {
  db,
  getUserStorageUsage,
  getFolderRecursiveSize,
  buildItemPath,
  logActivity,
} from './db.mjs';
import {
  STORAGE_DIR,
  DATA_DIR,
  TEN_GB_BYTES,
  categorizeItem,
  isTextEditable,
} from './constants.mjs';
import { requireAuth } from './auth.mjs';
import { addSseClient, emitToUser, emitToUsers, getClientCount } from './realtime.mjs';
import { buildDeletedItemDescriptor, extractClientIp, recordForensicEvent, stageDeletedFileBackup } from './forensics.mjs';

const TMP_DIR = path.join(DATA_DIR, 'tmp');
fs.mkdirSync(TMP_DIR, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: (_req, _file, cb) => cb(null, TMP_DIR),
    filename: (_req, _file, cb) => cb(null, `${crypto.randomUUID()}.upload`),
  }),
  limits: {
    fileSize: TEN_GB_BYTES,
    files: 500,
  },
});

function safeUnlink(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // ignore
  }
}

function cleanupTempFiles(files = []) {
  for (const f of files) {
    safeUnlink(f.path);
  }
}

function decodeMulterName(name) {
  if (!name) return 'file';
  if ([...name].every((ch) => ch.charCodeAt(0) <= 255) && /[\x80-\xff]/.test(name)) {
    try {
      const decoded = Buffer.from(name, 'latin1').toString('utf8');
      if (!decoded.includes('\uFFFD')) return decoded;
    } catch {
      // ignore
    }
  }
  return name;
}

function sanitizeFileName(rawName) {
  let name = String(rawName || 'untitled').trim();
  // Strip any accidental path separators or null bytes
  name = name.replace(/[\\/:\0*?"<>|]/g, '_');
  if (!name || name === '.' || name === '..') return 'untitled';
  return name.slice(0, 220);
}

function ensureUniqueName(ownerId, parentId, desiredName, excludeId = null) {
  const clean = sanitizeFileName(desiredName);
  const ext = path.extname(clean);
  const base = ext ? clean.slice(0, -ext.length) : clean;

  const exists = (candidate) => {
    const row = parentId
      ? db.prepare(`
          SELECT id FROM items
          WHERE owner_id = ? AND parent_id = ? AND is_trashed = 0 AND LOWER(name) = LOWER(?)
          ${excludeId ? 'AND id != ?' : ''}
        `).get(...(excludeId ? [ownerId, parentId, candidate, excludeId] : [ownerId, parentId, candidate]))
      : db.prepare(`
          SELECT id FROM items
          WHERE owner_id = ? AND parent_id IS NULL AND is_trashed = 0 AND LOWER(name) = LOWER(?)
          ${excludeId ? 'AND id != ?' : ''}
        `).get(...(excludeId ? [ownerId, candidate, excludeId] : [ownerId, candidate]));
    return Boolean(row);
  };

  if (!exists(clean)) return clean;
  let counter = 1;
  while (counter < 1000) {
    const candidate = `${base} (${counter})${ext}`;
    if (!exists(candidate)) return candidate;
    counter += 1;
  }
  return `${base} (${Date.now()})${ext}`;
}

function computeFileSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

function getSharedUserIdsForItem(itemId) {
  const rows = db.prepare('SELECT shared_with_user_id FROM shares WHERE item_id = ?').all(itemId);
  return rows.map((r) => r.shared_with_user_id);
}

function getAccessibleItem(itemId, userId) {
  const item = db.prepare('SELECT * FROM items WHERE id = ?').get(itemId);
  if (!item) return null;
  if (item.owner_id === userId) {
    return { item, permission: 'owner' };
  }

  // Direct share or inherited from shared ancestor folder
  let cursor = item.id;
  const visited = new Set();
  while (cursor && !visited.has(cursor)) {
    visited.add(cursor);
    const share = db
      .prepare('SELECT permission FROM shares WHERE item_id = ? AND shared_with_user_id = ?')
      .get(cursor, userId);
    if (share) {
      return { item, permission: share.permission };
    }
    const node = db.prepare('SELECT parent_id FROM items WHERE id = ?').get(cursor);
    cursor = node?.parent_id || null;
  }
  return null;
}

function enrichItem(row, viewerUserId, quotaBytes = TEN_GB_BYTES, includeTrashedChildren = false) {
  const isFolder = row.is_folder === 1;
  let sizeBytes = row.size_bytes;
  let childCount = 0;

  if (isFolder) {
    const stats = getFolderRecursiveSize(row.id, row.owner_id, includeTrashedChildren);
    sizeBytes = stats.totalBytes;
    childCount = stats.fileCount;
  }

  const breadcrumbs = buildItemPath(row, row.owner_id);
  const pathString = breadcrumbs.map((b) => b.name).join(' / ');

  const shareCountRow = db
    .prepare('SELECT COUNT(*) AS cnt FROM shares WHERE item_id = ?')
    .get(row.id);

  const owner = db.prepare('SELECT id, name, email, avatar_color FROM users WHERE id = ?').get(row.owner_id);

  return {
    id: row.id,
    ownerId: row.owner_id,
    ownerName: owner?.name || 'User',
    ownerEmail: owner?.email || '',
    ownerColor: owner?.avatar_color || '#1a73e8',
    isOwner: row.owner_id === viewerUserId,
    parentId: row.parent_id,
    name: row.name,
    isFolder,
    mimeType: row.mime_type,
    extension: row.extension,
    category: row.category,
    sizeBytes,
    childCount,
    percentOfQuota: quotaBytes > 0 ? Number(((sizeBytes / quotaBytes) * 100).toFixed(4)) : 0,
    sha256: row.sha256,
    source: row.source,
    isStarred: row.is_starred === 1,
    isTrashed: row.is_trashed === 1,
    trashedRoot: row.trashed_root === 1,
    trashedAt: row.trashed_at,
    originalParentId: row.original_parent_id,
    publicShareToken: row.public_share_token,
    publicShareEnabled: row.public_share_enabled === 1,
    sharedWithCount: shareCountRow?.cnt || 0,
    createdAt: row.created_at,
    modifiedAt: row.modified_at,
    pathString,
    breadcrumbs,
    isTextEditable: !isFolder && isTextEditable(row.name, row.mime_type),
  };
}

function applyModifiedFilter(items, modified, modifiedFrom, modifiedTo) {
  if (!modified || modified === 'any') return items;
  const now = new Date();
  let start = null;
  let end = null;

  if (modified === 'today') {
    start = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  } else if (modified === '7d') {
    start = new Date(now.getTime() - 7 * 86400000);
  } else if (modified === '30d') {
    start = new Date(now.getTime() - 30 * 86400000);
  } else if (modified === 'year') {
    start = new Date(now.getFullYear(), 0, 1);
  } else if (modified === 'custom') {
    if (modifiedFrom) start = new Date(`${modifiedFrom}T00:00:00.000Z`);
    if (modifiedTo) end = new Date(`${modifiedTo}T23:59:59.999Z`);
  }

  return items.filter((item) => {
    const t = new Date(item.modifiedAt).getTime();
    if (start && !Number.isNaN(start.getTime()) && t < start.getTime()) return false;
    if (end && !Number.isNaN(end.getTime()) && t > end.getTime()) return false;
    return true;
  });
}

function sortItems(items, sortBy = 'name', sortDir = 'asc', foldersFirst = true) {
  const dir = sortDir === 'desc' ? -1 : 1;
  return [...items].sort((a, b) => {
    if (foldersFirst && a.isFolder !== b.isFolder) {
      return a.isFolder ? -1 : 1;
    }
    let cmp = 0;
    if (sortBy === 'size_bytes') {
      cmp = a.sizeBytes - b.sizeBytes;
    } else if (sortBy === 'created_at') {
      cmp = new Date(a.createdAt).getTime() - new Date(b.createdAt).getTime();
    } else if (sortBy === 'modified_at') {
      cmp = new Date(a.modifiedAt).getTime() - new Date(b.modifiedAt).getTime();
    } else if (sortBy === 'trashed_at') {
      cmp = new Date(a.trashedAt || 0).getTime() - new Date(b.trashedAt || 0).getTime();
    } else {
      cmp = a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true });
    }
    if (cmp !== 0) return cmp * dir;
    return a.name.localeCompare(b.name, undefined, { sensitivity: 'base', numeric: true });
  });
}

function getAllDescendantIds(rootId, ownerId) {
  const rows = db.prepare(`
    WITH RECURSIVE descendants(id, storage_key, is_folder) AS (
      SELECT id, storage_key, is_folder FROM items WHERE id = ? AND owner_id = ?
      UNION ALL
      SELECT i.id, i.storage_key, i.is_folder
      FROM items i
      JOIN descendants d ON i.parent_id = d.id
      WHERE i.owner_id = ?
    )
    SELECT id, storage_key, is_folder FROM descendants
  `).all(rootId, ownerId, ownerId);
  return rows;
}

function resolveOrCreateFolderPath(ownerId, baseParentId, folderSegments, folderCache) {
  let currentParentId = baseParentId || null;
  for (const rawSeg of folderSegments) {
    const seg = sanitizeFileName(rawSeg);
    const cacheKey = `${currentParentId || 'ROOT'}::${seg.toLowerCase()}`;
    if (folderCache.has(cacheKey)) {
      currentParentId = folderCache.get(cacheKey);
      continue;
    }

    const existing = currentParentId
      ? db.prepare(`
          SELECT id FROM items
          WHERE owner_id = ? AND parent_id = ? AND is_folder = 1 AND is_trashed = 0 AND LOWER(name) = LOWER(?)
        `).get(ownerId, currentParentId, seg)
      : db.prepare(`
          SELECT id FROM items
          WHERE owner_id = ? AND parent_id IS NULL AND is_folder = 1 AND is_trashed = 0 AND LOWER(name) = LOWER(?)
        `).get(ownerId, seg);

    if (existing) {
      folderCache.set(cacheKey, existing.id);
      currentParentId = existing.id;
    } else {
      const folderId = crypto.randomUUID();
      const now = new Date().toISOString();
      db.prepare(`
        INSERT INTO items (
          id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
          size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
          created_at, modified_at
        ) VALUES (?, ?, ?, ?, 1, 'inode/directory', '', 'folder', 0, NULL, NULL, 'folder_upload', 0, 0, 0, ?, ?)
      `).run(folderId, ownerId, currentParentId, seg, now, now);
      folderCache.set(cacheKey, folderId);
      currentParentId = folderId;
    }
  }
  return currentParentId;
}

function broadcastDriveChange(userId, action, extra = {}) {
  const storage = getUserStorageUsage(userId);
  emitToUser(userId, 'sync', { action, storage, ...extra });
}

function appendFolderToArchive(archive, parentFolderId, prefix) {
  let fileCount = 0;
  let totalBytes = 0;
  const children = db
    .prepare('SELECT * FROM items WHERE parent_id = ? AND is_trashed = 0')
    .all(parentFolderId);
  for (const child of children) {
    const entryPath = prefix ? `${prefix}/${child.name}` : child.name;
    if (child.is_folder === 1) {
      const sub = appendFolderToArchive(archive, child.id, entryPath);
      fileCount += sub.fileCount;
      totalBytes += sub.totalBytes;
    } else if (child.storage_key) {
      const diskPath = path.join(STORAGE_DIR, child.storage_key);
      if (fs.existsSync(diskPath)) {
        archive.file(diskPath, { name: entryPath });
        fileCount += 1;
        totalBytes += child.size_bytes || 0;
      }
    }
  }
  return { fileCount, totalBytes };
}

function countActiveFolderTreeFiles(folderId) {
  let fileCount = 0;
  let totalBytes = 0;
  const children = db
    .prepare('SELECT id, is_folder, storage_key, size_bytes FROM items WHERE parent_id = ? AND is_trashed = 0')
    .all(folderId);
  for (const child of children) {
    if (child.is_folder === 1) {
      const sub = countActiveFolderTreeFiles(child.id);
      fileCount += sub.fileCount;
      totalBytes += sub.totalBytes;
    } else if (child.storage_key) {
      fileCount += 1;
      totalBytes += child.size_bytes || 0;
    }
  }
  return { fileCount, totalBytes };
}

function streamFolderAsZip(folderId, folderName, res) {
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(folderName + '.zip')}`);
  const archive = new ZipArchive({ zlib: { level: 6 } });
  archive.on('error', (err) => {
    console.error('Zip error:', err);
    if (!res.headersSent) res.status(500).end();
  });
  archive.pipe(res);

  appendFolderToArchive(archive, folderId, folderName);
  archive.finalize();
}

export function createItemsRouter() {
  const router = express.Router();

  // Real-time Server-Sent Events endpoint
  router.get('/events', requireAuth, (req, res) => {
    addSseClient(req.user.id, req, res);
  });

  // Detailed storage summary & file breakdown
  router.get('/storage', requireAuth, (req, res) => {
    const userId = req.user.id;
    const storage = getUserStorageUsage(userId);
    const status = req.query.status || 'all'; // all | active | trashed
    const search = String(req.query.search || '').trim().toLowerCase();
    const type = req.query.type || 'all';
    const modified = req.query.modified || 'any';
    const modifiedFrom = req.query.modifiedFrom || '';
    const modifiedTo = req.query.modifiedTo || '';
    const source = req.query.source || 'all';
    const sortBy = req.query.sortBy || 'size_bytes';
    const sortDir = req.query.sortDir || 'desc';

    let sql = 'SELECT * FROM items WHERE owner_id = ? AND is_folder = 0';
    const params = [userId];

    if (status === 'active') {
      sql += ' AND is_trashed = 0';
    } else if (status === 'trashed') {
      sql += ' AND is_trashed = 1';
    }
    if (type && type !== 'all') {
      sql += ' AND category = ?';
      params.push(type);
    }
    if (source && source !== 'all') {
      sql += ' AND source = ?';
      params.push(source);
    }
    if (search) {
      sql += ' AND LOWER(name) LIKE ?';
      params.push(`%${search}%`);
    }

    const rows = db.prepare(sql).all(...params);
    let items = rows.map((r) => enrichItem(r, userId, storage.quotaBytes, true));
    items = applyModifiedFilter(items, modified, modifiedFrom, modifiedTo);
    items = sortItems(items, sortBy, sortDir, false);

    res.json({
      storage,
      items,
      totalCount: items.length,
    });
  });

  // List items across views (drive, recent, starred, bin, shared_with_me, shared_by_me, all)
  router.get('/items', requireAuth, (req, res) => {
    const userId = req.user.id;
    const view = req.query.view || 'drive';
    const parentId = req.query.parentId && req.query.parentId !== 'root' ? String(req.query.parentId) : null;
    const search = String(req.query.search || '').trim().toLowerCase();
    const type = req.query.type || 'all';
    const modified = req.query.modified || 'any';
    const modifiedFrom = req.query.modifiedFrom || '';
    const modifiedTo = req.query.modifiedTo || '';
    const source = req.query.source || 'all';
    const sortBy = req.query.sortBy || (view === 'recent' ? 'modified_at' : view === 'bin' ? 'trashed_at' : 'name');
    const sortDir = req.query.sortDir || (view === 'recent' || view === 'bin' ? 'desc' : 'asc');
    const foldersFirst = req.query.foldersFirst !== 'false';
    const hasFilter = Boolean(search) || type !== 'all' || modified !== 'any' || source !== 'all';
    const scope = req.query.scope || (search || (!parentId && hasFilter) ? 'all' : 'folder');

    const storage = getUserStorageUsage(userId);
    let rows = [];
    let breadcrumbs = [{ id: null, name: 'My Drive' }];
    let currentFolder = null;

    if (view === 'shared_with_me') {
      rows = db.prepare(`
        SELECT i.*, s.permission AS share_permission
        FROM shares s
        JOIN items i ON i.id = s.item_id
        WHERE s.shared_with_user_id = ? AND i.is_trashed = 0
      `).all(userId);
    } else if (view === 'shared_by_me') {
      rows = db.prepare(`
        SELECT DISTINCT i.*
        FROM items i
        LEFT JOIN shares s ON s.item_id = i.id
        WHERE i.owner_id = ? AND i.is_trashed = 0
          AND (s.id IS NOT NULL OR i.public_share_enabled = 1)
      `).all(userId);
    } else if (view === 'bin') {
      rows = db.prepare(`
        SELECT * FROM items
        WHERE owner_id = ? AND is_trashed = 1 AND trashed_root = 1
      `).all(userId);
    } else if (view === 'starred') {
      rows = db.prepare(`
        SELECT * FROM items
        WHERE owner_id = ? AND is_trashed = 0 AND is_starred = 1
      `).all(userId);
    } else if (view === 'recent') {
      rows = db.prepare(`
        SELECT * FROM items
        WHERE owner_id = ? AND is_trashed = 0 AND is_folder = 0
        ORDER BY modified_at DESC
        LIMIT 200
      `).all(userId);
    } else if (view === 'all' || (view === 'drive' && scope === 'all' && (search || type !== 'all' || modified !== 'any' || source !== 'all'))) {
      rows = db.prepare(`
        SELECT * FROM items
        WHERE owner_id = ? AND is_trashed = 0
      `).all(userId);
    } else {
      // Standard folder navigation in My Drive
      if (parentId) {
        const folderAccess = getAccessibleItem(parentId, userId);
        if (!folderAccess || !folderAccess.item.is_folder || folderAccess.item.is_trashed) {
          return res.status(404).json({ error: 'Folder not found' });
        }
        currentFolder = enrichItem(folderAccess.item, userId, storage.quotaBytes, false);
        breadcrumbs = [...buildItemPath(folderAccess.item, folderAccess.item.owner_id), { id: folderAccess.item.id, name: folderAccess.item.name }];
        rows = db.prepare(`
          SELECT * FROM items
          WHERE parent_id = ? AND is_trashed = 0
        `).all(parentId);
      } else {
        rows = db.prepare(`
          SELECT * FROM items
          WHERE owner_id = ? AND parent_id IS NULL AND is_trashed = 0
        `).all(userId);
      }
    }

    let items = rows.map((r) => ({
      ...enrichItem(r, userId, storage.quotaBytes, view === 'bin'),
      sharePermission: r.share_permission || (r.owner_id === userId ? 'owner' : 'view'),
    }));

    if (search) {
      items = items.filter((item) => item.name.toLowerCase().includes(search));
    }
    if (type && type !== 'all') {
      if (type === 'folder') {
        items = items.filter((item) => item.isFolder);
      } else {
        items = items.filter((item) => !item.isFolder && item.category === type);
      }
    }
    if (source && source !== 'all') {
      items = items.filter((item) => item.source === source);
    }
    items = applyModifiedFilter(items, modified, modifiedFrom, modifiedTo);
    items = sortItems(items, sortBy, sortDir, view === 'recent' ? false : foldersFirst);

    res.json({
      view,
      currentFolder,
      breadcrumbs,
      items,
      storage,
      totalCount: items.length,
      activeClients: getClientCount(userId),
    });
  });

  // Folder tree for Move modal & quick folder picker
  router.get('/folders/tree', requireAuth, (req, res) => {
    const folders = db.prepare(`
      SELECT id, parent_id AS parentId, name, created_at AS createdAt, modified_at AS modifiedAt
      FROM items
      WHERE owner_id = ? AND is_folder = 1 AND is_trashed = 0
      ORDER BY LOWER(name) ASC
    `).all(req.user.id);
    res.json({ folders });
  });

  // Create folder
  router.post('/folders', requireAuth, (req, res) => {
    const userId = req.user.id;
    const rawName = String(req.body?.name || '').trim();
    const parentId = req.body?.parentId || null;

    if (!rawName) {
      return res.status(400).json({ error: 'Folder name is required.' });
    }
    const name = sanitizeFileName(rawName);

    if (parentId) {
      const parent = db.prepare('SELECT id FROM items WHERE id = ? AND owner_id = ? AND is_folder = 1 AND is_trashed = 0').get(parentId, userId);
      if (!parent) {
        return res.status(404).json({ error: 'Destination folder not found.' });
      }
    }

    const dup = parentId
      ? db.prepare('SELECT id FROM items WHERE owner_id = ? AND parent_id = ? AND is_trashed = 0 AND LOWER(name) = LOWER(?)').get(userId, parentId, name)
      : db.prepare('SELECT id FROM items WHERE owner_id = ? AND parent_id IS NULL AND is_trashed = 0 AND LOWER(name) = LOWER(?)').get(userId, name);
    if (dup) {
      return res.status(409).json({ error: `A file or folder named "${name}" already exists here.` });
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    db.prepare(`
      INSERT INTO items (
        id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
        size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
        created_at, modified_at
      ) VALUES (?, ?, ?, ?, 1, 'inode/directory', '', 'folder', 0, NULL, NULL, 'created_in_app', 0, 0, 0, ?, ?)
    `).run(id, userId, parentId, name, now, now);

    const created = db.prepare('SELECT * FROM items WHERE id = ?').get(id);
    const storage = getUserStorageUsage(userId);
    const activity = logActivity(userId, id, name, 'create_folder', 'Created folder');
    recordForensicEvent({ req, user: req.user, action: 'folder_create', item: created, details: 'Created folder' });
    broadcastDriveChange(userId, 'create_folder', { itemId: id, parentId, activity });

    res.status(201).json({
      item: enrichItem(created, userId, storage.quotaBytes),
      storage,
    });
  });

  // Create new editable document/code file in cloud
  router.post('/files/create', requireAuth, (req, res) => {
    const userId = req.user.id;
    const rawName = String(req.body?.name || '').trim();
    const content = String(req.body?.content ?? '');
    const parentId = req.body?.parentId || null;

    if (!rawName) {
      return res.status(400).json({ error: 'File name is required.' });
    }
    if (parentId) {
      const parent = db.prepare('SELECT id FROM items WHERE id = ? AND owner_id = ? AND is_folder = 1 AND is_trashed = 0').get(parentId, userId);
      if (!parent) {
        return res.status(404).json({ error: 'Destination folder not found.' });
      }
    }

    const buf = Buffer.from(content, 'utf8');
    const usage = getUserStorageUsage(userId);
    if (usage.usedBytes + buf.length > usage.quotaBytes) {
      recordForensicEvent({
        req,
        user: req.user,
        action: 'quota_exceeded_attempt',
        fileName: rawName,
        sizeBytes: buf.length,
        status: 'blocked',
        details: 'Attempted file creation exceeding 10 GB quota',
      });
      return res.status(413).json({
        error: 'Storage quota exceeded (10 GB limit). Free up space or empty your Bin.',
        storage: usage,
      });
    }

    const finalName = ensureUniqueName(userId, parentId, rawName);
    const ext = path.extname(finalName).toLowerCase();
    const mimeType = mime.lookup(finalName) || 'text/plain';
    const category = categorizeItem(finalName, mimeType, false);
    const itemId = crypto.randomUUID();
    const userDir = path.join(STORAGE_DIR, userId);
    fs.mkdirSync(userDir, { recursive: true });
    const storageKey = `${userId}/${itemId}`;
    fs.writeFileSync(path.join(STORAGE_DIR, storageKey), buf);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const now = new Date().toISOString();
    const clientIp = extractClientIp(req);

    db.prepare(`
      INSERT INTO items (
        id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
        size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
        created_at, modified_at, last_modified_by_email, last_modified_ip
      ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, 'created_in_app', 0, 0, 0, ?, ?, ?, ?)
    `).run(itemId, userId, parentId, finalName, mimeType, ext, category, buf.length, storageKey, sha256, now, now, req.user.email, clientIp);

    const created = db.prepare('SELECT * FROM items WHERE id = ?').get(itemId);
    const storage = getUserStorageUsage(userId);
    const activity = logActivity(userId, itemId, finalName, 'create_file', `Created document (${buf.length} bytes)`);
    recordForensicEvent({
      req,
      user: req.user,
      action: 'file_create',
      item: created,
      sizeBytes: buf.length,
      fileSha256: sha256,
      details: `Created in-app file (${buf.length} bytes)`,
    });
    broadcastDriveChange(userId, 'create_file', { itemId, parentId, activity });

    res.status(201).json({
      item: enrichItem(created, userId, storage.quotaBytes),
      storage,
    });
  });

  // Upload any file(s) or nested folder structure
  router.post('/upload', requireAuth, (req, res, next) => {
    upload.array('files', 500)(req, res, (err) => {
      if (err) {
        return res.status(400).json({ error: err.message || 'Upload failed' });
      }
      next();
    });
  }, async (req, res) => {
    const userId = req.user.id;
    const files = req.files || [];
    if (files.length === 0) {
      return res.status(400).json({ error: 'No files were attached to the upload.' });
    }

    try {
      const parentId = req.body?.parentId && req.body.parentId !== 'null' ? String(req.body.parentId) : null;
      if (parentId) {
        const parent = db.prepare('SELECT id FROM items WHERE id = ? AND owner_id = ? AND is_folder = 1 AND is_trashed = 0').get(parentId, userId);
        if (!parent) {
          cleanupTempFiles(files);
          return res.status(404).json({ error: 'Target folder not found.' });
        }
      }

      const incomingTotal = files.reduce((sum, f) => sum + (f.size || 0), 0);
      const usage = getUserStorageUsage(userId);
      if (usage.usedBytes + incomingTotal > usage.quotaBytes) {
        cleanupTempFiles(files);
        recordForensicEvent({
          req,
          user: req.user,
          action: 'quota_exceeded_attempt',
          fileName: files.map((f) => f.originalname).join(', '),
          sizeBytes: incomingTotal,
          status: 'blocked',
          details: `Blocked upload exceeding 10 GB quota (${incomingTotal} bytes)`,
        });
        return res.status(413).json({
          error: 'Storage limit reached! This upload exceeds your 10 GB cloud quota.',
          neededBytes: incomingTotal,
          freeBytes: usage.freeBytes,
          storage: usage,
        });
      }

      let relativePaths = [];
      if (req.body?.relativePaths) {
        try {
          const parsed = JSON.parse(req.body.relativePaths);
          if (Array.isArray(parsed)) relativePaths = parsed;
        } catch {
          relativePaths = [];
        }
      }

      const explicitSource = req.body?.source;
      const folderCache = new Map();
      const userDir = path.join(STORAGE_DIR, userId);
      fs.mkdirSync(userDir, { recursive: true });

      const uploadedItems = [];
      for (let i = 0; i < files.length; i++) {
        const f = files[i];
        const relPath = typeof relativePaths[i] === 'string' ? relativePaths[i] : '';
        const cleanRelParts = relPath
          .replace(/\\/g, '/')
          .split('/')
          .map((s) => s.trim())
          .filter((s) => s && s !== '.' && s !== '..');

        let targetParentId = parentId;
        let originalFileName = decodeMulterName(f.originalname || 'file');
        let source = explicitSource === 'folder_upload' ? 'folder_upload' : 'web_upload';

        if (cleanRelParts.length > 1) {
          source = 'folder_upload';
          const folderParts = cleanRelParts.slice(0, -1);
          originalFileName = cleanRelParts[cleanRelParts.length - 1];
          targetParentId = resolveOrCreateFolderPath(userId, parentId, folderParts, folderCache);
        }

        const finalName = ensureUniqueName(userId, targetParentId, originalFileName);
        const ext = path.extname(finalName).toLowerCase();
        const detectedMime = f.mimetype && f.mimetype !== 'application/octet-stream'
          ? f.mimetype
          : mime.lookup(finalName) || 'application/octet-stream';
        const category = categorizeItem(finalName, detectedMime, false);

        const itemId = crypto.randomUUID();
        const storageKey = `${userId}/${itemId}`;
        const destPath = path.join(STORAGE_DIR, storageKey);
        fs.renameSync(f.path, destPath);
        const sha256 = await computeFileSha256(destPath);
        const now = new Date().toISOString();
        const clientIp = extractClientIp(req);

        db.prepare(`
          INSERT INTO items (
            id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
            size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
            created_at, modified_at, last_modified_by_email, last_modified_ip
          ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?)
        `).run(
          itemId,
          userId,
          targetParentId,
          finalName,
          detectedMime,
          ext,
          category,
          f.size,
          storageKey,
          sha256,
          source,
          now,
          now,
          req.user.email,
          clientIp
        );

        const row = db.prepare('SELECT * FROM items WHERE id = ?').get(itemId);
        uploadedItems.push(row);
        recordForensicEvent({
          req,
          user: req.user,
          action: source === 'folder_upload' ? 'folder_upload' : 'file_upload',
          item: row,
          sizeBytes: f.size,
          fileSha256: sha256,
          details: `Uploaded file via ${source}`,
        });
      }

      const newStorage = getUserStorageUsage(userId);
      const summaryName = uploadedItems.length === 1 ? uploadedItems[0].name : `${uploadedItems.length} files`;
      const activity = logActivity(
        userId,
        uploadedItems.length === 1 ? uploadedItems[0].id : null,
        summaryName,
        'upload',
        `Uploaded ${uploadedItems.length} item(s) (${incomingTotal} bytes)`
      );
      broadcastDriveChange(userId, 'upload', { count: uploadedItems.length, parentId, activity });

      res.status(201).json({
        items: uploadedItems.map((r) => enrichItem(r, userId, newStorage.quotaBytes)),
        storage: newStorage,
      });
    } catch (err) {
      cleanupTempFiles(files);
      console.error('Upload error:', err);
      res.status(500).json({ error: 'Upload failed while saving files.' });
    }
  });

  // Batch download selected items (multiple files / folders as one ZIP)
  router.get('/items/download-zip', requireAuth, (req, res) => {
    const rawIds = String(req.query.ids || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const uniqueIds = [...new Set(rawIds)];
    if (uniqueIds.length === 0) {
      return res.status(400).json({ error: 'No item IDs provided for batch download.' });
    }

    const resolved = [];
    for (const id of uniqueIds) {
      const access = getAccessibleItem(id, req.user.id);
      if (access && access.item) resolved.push(access.item);
    }
    if (resolved.length === 0) {
      return res.status(404).json({ error: 'No accessible items found to download.' });
    }

    const zipName =
      resolved.length === 1 && resolved[0].is_folder === 1
        ? `${resolved[0].name}.zip`
        : 'cloudtrace-selection.zip';

    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', `attachment; filename*=UTF-8''${encodeURIComponent(zipName)}`);

    const archive = new ZipArchive({ zlib: { level: 6 } });
    archive.on('error', (err) => {
      console.error('Batch zip error:', err);
      if (!res.headersSent) res.status(500).end();
    });
    archive.pipe(res);

    let totalFiles = 0;
    let totalBytes = 0;
    const usedNames = new Set();

    for (const item of resolved) {
      let entryName = item.name;
      if (usedNames.has(entryName)) {
        entryName = `${item.id.slice(0, 6)}_${item.name}`;
      }
      usedNames.add(entryName);

      if (item.is_folder === 1) {
        const sub = appendFolderToArchive(archive, item.id, entryName);
        totalFiles += sub.fileCount;
        totalBytes += sub.totalBytes;
      } else if (item.storage_key) {
        const diskPath = path.join(STORAGE_DIR, item.storage_key);
        if (fs.existsSync(diskPath)) {
          archive.file(diskPath, { name: entryName });
          totalFiles += 1;
          totalBytes += item.size_bytes || 0;
        }
      }
    }

    const effectiveCount = Math.max(totalFiles, resolved.length);
    recordForensicEvent({
      req,
      user: req.user,
      action: totalFiles === 1 && resolved.length === 1 && resolved[0].is_folder === 0 ? 'file_download' : 'batch_download',
      fileName: resolved.map((r) => r.name).slice(0, 5).join(', '),
      sizeBytes: totalBytes,
      details: `Batch downloaded ${effectiveCount} file(s) as ZIP (count=${effectiveCount})`,
    });

    archive.finalize();
  });

  // Get single item metadata
  router.get('/items/:id', requireAuth, (req, res) => {
    const access = getAccessibleItem(req.params.id, req.user.id);
    if (!access) return res.status(404).json({ error: 'Item not found' });
    const usage = getUserStorageUsage(req.user.id);
    const enriched = enrichItem(access.item, req.user.id, usage.quotaBytes, access.item.is_trashed === 1);
    const itemActivities = db
      .prepare('SELECT * FROM activities WHERE item_id = ? ORDER BY created_at DESC LIMIT 20')
      .all(access.item.id);

    res.json({
      item: { ...enriched, sharePermission: access.permission },
      activities: itemActivities,
    });
  });

  // Preview, stream (Range), download file, or ZIP-download folder
  router.get('/items/:id/content', requireAuth, (req, res) => {
    const access = getAccessibleItem(req.params.id, req.user.id);
    if (!access) return res.status(404).json({ error: 'File not found' });
    const item = access.item;
    const forceDownload = req.query.download === '1' || req.query.download === 'true';

    if (item.is_folder === 1) {
      if (!forceDownload) {
        return res.status(400).json({ error: 'Folders cannot be streamed directly; use download=1 for ZIP.' });
      }
      const zipStats = countActiveFolderTreeFiles(item.id);
      recordForensicEvent({
        req,
        user: req.user,
        action: 'folder_zip_download',
        item,
        sizeBytes: zipStats.totalBytes,
        details: `Exported folder archive "${item.name}" as ZIP (${zipStats.fileCount} file(s), count=${zipStats.fileCount})`,
      });
      streamFolderAsZip(item.id, item.name, res);
      return;
    }

    if (!item.storage_key) {
      return res.status(404).json({ error: 'File content missing on storage server' });
    }
    const diskPath = path.join(STORAGE_DIR, item.storage_key);
    if (!fs.existsSync(diskPath)) {
      return res.status(404).json({ error: 'File content missing on disk' });
    }

    const stat = fs.statSync(diskPath);
    const totalSize = stat.size;
    const contentType = item.mime_type || 'application/octet-stream';
    const dispType = forceDownload ? 'attachment' : 'inline';
    res.setHeader('Content-Disposition', `${dispType}; filename*=UTF-8''${encodeURIComponent(item.name)}`);
    res.setHeader('Accept-Ranges', 'bytes');

    const range = req.headers.range;
    if (forceDownload) {
      recordForensicEvent({
        req,
        user: req.user,
        action: 'file_download',
        item,
        sizeBytes: totalSize,
        fileSha256: item.sha256,
        details: 'Downloaded file directly',
      });
    } else if (!range || range.startsWith('bytes=0-')) {
      recordForensicEvent({
        req,
        user: req.user,
        action: 'file_preview',
        item,
        sizeBytes: totalSize,
        fileSha256: item.sha256,
        details: 'Opened file preview/stream',
      });
    }
    if (range) {
      const match = /bytes=(\d+)-(\d*)/.exec(range);
      if (match) {
        const start = Number(match[1]);
        const end = match[2] ? Math.min(Number(match[2]), totalSize - 1) : totalSize - 1;
        if (start >= totalSize || start > end) {
          res.status(416).setHeader('Content-Range', `bytes */${totalSize}`).end();
          return;
        }
        res.status(206);
        res.setHeader('Content-Range', `bytes ${start}-${end}/${totalSize}`);
        res.setHeader('Content-Length', end - start + 1);
        res.setHeader('Content-Type', contentType);
        fs.createReadStream(diskPath, { start, end }).pipe(res);
        return;
      }
    }

    res.setHeader('Content-Type', contentType);
    res.setHeader('Content-Length', totalSize);
    fs.createReadStream(diskPath).pipe(res);
  });

  // Update text/code file contents in place
  router.put('/items/:id/content', requireAuth, (req, res) => {
    const access = getAccessibleItem(req.params.id, req.user.id);
    if (!access) return res.status(404).json({ error: 'File not found' });
    if (access.permission !== 'owner' && access.permission !== 'edit') {
      return res.status(403).json({ error: 'You do not have edit permission for this file.' });
    }
    const item = access.item;
    if (item.is_folder === 1 || item.is_trashed === 1) {
      return res.status(400).json({ error: 'Cannot edit folder or trashed file.' });
    }

    const content = String(req.body?.content ?? '');
    const buf = Buffer.from(content, 'utf8');
    const ownerUsage = getUserStorageUsage(item.owner_id);
    const delta = buf.length - item.size_bytes;
    if (ownerUsage.usedBytes + delta > ownerUsage.quotaBytes) {
      return res.status(413).json({
        error: 'Storage quota exceeded (10 GB limit).',
        storage: ownerUsage,
      });
    }

    const diskPath = path.join(STORAGE_DIR, item.storage_key);
    fs.writeFileSync(diskPath, buf);
    const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
    const now = new Date().toISOString();
    const clientIp = extractClientIp(req);

    db.prepare(`
      UPDATE items
      SET size_bytes = ?, sha256 = ?, modified_at = ?, last_modified_by_email = ?, last_modified_ip = ?
      WHERE id = ?
    `).run(buf.length, sha256, now, req.user.email, clientIp, item.id);

    const updated = db.prepare('SELECT * FROM items WHERE id = ?').get(item.id);
    const storage = getUserStorageUsage(req.user.id);
    const activity = logActivity(req.user.id, item.id, item.name, 'edit', `Saved changes (${buf.length} bytes)`);
    recordForensicEvent({
      req,
      user: req.user,
      action: 'file_edit',
      item: updated,
      sizeBytes: buf.length,
      fileSha256: sha256,
      details: `Modified file content (${item.size_bytes} -> ${buf.length} bytes; prev sha256=${(item.sha256 || '').slice(0, 12)})`,
    });
    emitToUsers([item.owner_id, ...getSharedUserIdsForItem(item.id)], 'sync', {
      action: 'edit',
      itemId: item.id,
      activity,
    });

    res.json({
      item: enrichItem(updated, req.user.id, storage.quotaBytes),
      storage,
    });
  });

  // Rename, star/unstar, or move an item
  router.patch('/items/:id', requireAuth, (req, res) => {
    const userId = req.user.id;
    const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ?').get(req.params.id, userId);
    if (!item) return res.status(404).json({ error: 'Item not found' });

    const updates = [];
    const params = [];
    const pendingEvents = [];
    let newName = item.name;
    let newParentId = item.parent_id;
    let updateModified = false;

    if (req.body?.name !== undefined) {
      const candidate = sanitizeFileName(req.body.name);
      if (!candidate) return res.status(400).json({ error: 'Valid name is required.' });
      const dup = item.parent_id
        ? db.prepare('SELECT id FROM items WHERE owner_id = ? AND parent_id = ? AND is_trashed = 0 AND LOWER(name) = LOWER(?) AND id != ?').get(userId, item.parent_id, candidate, item.id)
        : db.prepare('SELECT id FROM items WHERE owner_id = ? AND parent_id IS NULL AND is_trashed = 0 AND LOWER(name) = LOWER(?) AND id != ?').get(userId, candidate, item.id);
      if (dup) {
        return res.status(409).json({ error: `An item named "${candidate}" already exists in this folder.` });
      }
      newName = candidate;
      const ext = item.is_folder ? '' : path.extname(candidate).toLowerCase();
      const mimeType = item.is_folder ? 'inode/directory' : (mime.lookup(candidate) || item.mime_type);
      const category = categorizeItem(candidate, mimeType, item.is_folder === 1);
      updates.push('name = ?', 'extension = ?', 'mime_type = ?', 'category = ?');
      params.push(candidate, ext, mimeType, category);
      pendingEvents.push({
        activityAction: 'rename',
        forensicAction: 'file_rename',
        detail: `Renamed "${item.name}" to "${candidate}"`,
      });
      updateModified = true;
    }

    if (req.body?.isStarred !== undefined) {
      const starredVal = req.body.isStarred ? 1 : 0;
      updates.push('is_starred = ?');
      params.push(starredVal);
      if (pendingEvents.length === 0) {
        pendingEvents.push({
          activityAction: starredVal ? 'star' : 'unstar',
          forensicAction: starredVal ? 'file_star' : 'file_unstar',
          detail: starredVal ? 'Added to Starred' : 'Removed from Starred',
        });
      }
    }

    if (req.body?.parentId !== undefined) {
      const targetParentId = req.body.parentId || null;
      if (targetParentId === item.id) {
        return res.status(400).json({ error: 'Cannot move a folder into itself.' });
      }
      if (targetParentId) {
        const targetFolder = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ? AND is_folder = 1 AND is_trashed = 0').get(targetParentId, userId);
        if (!targetFolder) {
          return res.status(404).json({ error: 'Destination folder not found.' });
        }
        // Prevent moving folder into its own descendant
        if (item.is_folder === 1) {
          const descendants = getAllDescendantIds(item.id, userId).map((d) => d.id);
          if (descendants.includes(targetParentId)) {
            return res.status(400).json({ error: 'Cannot move a folder into one of its subfolders.' });
          }
        }
      }
      newParentId = targetParentId;
      updates.push('parent_id = ?');
      params.push(targetParentId);
      const destName = targetParentId
        ? db.prepare('SELECT name FROM items WHERE id = ?').get(targetParentId)?.name || 'subfolder'
        : 'My Drive';
      pendingEvents.push({
        activityAction: 'move',
        forensicAction: 'file_move',
        detail: `Moved "${newName}" to "${destName}"`,
      });
      updateModified = true;
    }

    if (updates.length === 0) {
      return res.status(400).json({ error: 'No valid update fields supplied.' });
    }

    if (updateModified) {
      updates.push('modified_at = ?', 'last_modified_by_email = ?', 'last_modified_ip = ?');
      params.push(new Date().toISOString(), req.user.email, extractClientIp(req));
    }

    params.push(item.id);
    db.prepare(`UPDATE items SET ${updates.join(', ')} WHERE id = ?`).run(...params);

    const updated = db.prepare('SELECT * FROM items WHERE id = ?').get(item.id);
    const storage = getUserStorageUsage(userId);
    let lastActivity = null;
    for (const evInfo of pendingEvents) {
      lastActivity = logActivity(userId, item.id, newName, evInfo.activityAction, evInfo.detail);
      recordForensicEvent({
        req,
        user: req.user,
        action: evInfo.forensicAction,
        item: updated,
        details: evInfo.detail,
      });
    }
    const primaryAction = pendingEvents[pendingEvents.length - 1]?.activityAction || 'update';
    broadcastDriveChange(userId, primaryAction, { itemId: item.id, parentId: newParentId, activity: lastActivity });

    res.json({
      item: enrichItem(updated, userId, storage.quotaBytes),
      storage,
    });
  });

  // Duplicate / Make a copy
  router.post('/items/:id/copy', requireAuth, (req, res) => {
    const userId = req.user.id;
    const access = getAccessibleItem(req.params.id, userId);
    if (!access || access.item.is_folder === 1 || access.item.is_trashed === 1) {
      return res.status(404).json({ error: 'File not found or cannot be copied.' });
    }
    const src = access.item;
    const usage = getUserStorageUsage(userId);
    if (usage.usedBytes + src.size_bytes > usage.quotaBytes) {
      return res.status(413).json({
        error: 'Storage quota exceeded (10 GB limit). Cannot copy file.',
        storage: usage,
      });
    }

    const targetParentId = src.owner_id === userId ? src.parent_id : null;
    const newName = ensureUniqueName(userId, targetParentId, `Copy of ${src.name}`);
    const newId = crypto.randomUUID();
    const userDir = path.join(STORAGE_DIR, userId);
    fs.mkdirSync(userDir, { recursive: true });
    const newStorageKey = `${userId}/${newId}`;

    const srcPath = path.join(STORAGE_DIR, src.storage_key);
    const destPath = path.join(STORAGE_DIR, newStorageKey);
    if (!fs.existsSync(srcPath)) {
      return res.status(404).json({ error: 'Source file content missing.' });
    }
    fs.copyFileSync(srcPath, destPath);
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO items (
        id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
        size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
        created_at, modified_at
      ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, 0, 0, 0, ?, ?)
    `).run(
      newId,
      userId,
      targetParentId,
      newName,
      src.mime_type,
      src.extension,
      src.category,
      src.size_bytes,
      newStorageKey,
      src.sha256,
      src.owner_id === userId ? src.source : 'shared_copy',
      now,
      now
    );

    const created = db.prepare('SELECT * FROM items WHERE id = ?').get(newId);
    const storage = getUserStorageUsage(userId);
    const activity = logActivity(userId, newId, newName, 'copy', `Copied from "${src.name}"`);
    recordForensicEvent({
      req,
      user: req.user,
      action: 'file_copy',
      item: created,
      details: `Copied from "${src.name}"`,
    });
    broadcastDriveChange(userId, 'copy', { itemId: newId, activity });

    res.status(201).json({
      item: enrichItem(created, userId, storage.quotaBytes),
      storage,
    });
  });

  // Move to Bin (soft delete)
  router.post('/items/trash', requireAuth, (req, res) => {
    const userId = req.user.id;
    const ids = Array.isArray(req.body?.ids) ? req.body.ids : req.body?.id ? [req.body.id] : [];
    if (ids.length === 0) return res.status(400).json({ error: 'No item IDs provided.' });

    const now = new Date().toISOString();
    let count = 0;
    const names = [];

    for (const id of ids) {
      const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ? AND is_trashed = 0').get(id, userId);
      if (!item) continue;

      db.prepare(`
        UPDATE items
        SET is_trashed = 1, trashed_root = 1, trashed_at = ?, original_parent_id = parent_id
        WHERE id = ?
      `).run(now, item.id);

      let trashedFileCount = item.is_folder === 1 ? 0 : 1;
      const deletedItems = [];
      if (item.is_folder === 1) {
        const descendants = getAllDescendantIds(item.id, userId);
        for (const d of descendants) {
          if (d.is_folder === 0) {
            trashedFileCount += 1;
            const fullNode = db.prepare('SELECT * FROM items WHERE id = ?').get(d.id);
            if (fullNode) {
              const desc = stageDeletedFileBackup(fullNode, req.user.email) || buildDeletedItemDescriptor(fullNode, req.user.email);
              if (desc) deletedItems.push(desc);
            }
          }
          if (d.id === item.id) continue;
          db.prepare(`
            UPDATE items
            SET is_trashed = 1, trashed_root = 0, trashed_at = ?
            WHERE id = ? AND is_trashed = 0
          `).run(now, d.id);
        }
        if (trashedFileCount === 0) trashedFileCount = 1;
      } else {
        const desc = stageDeletedFileBackup(item, req.user.email) || buildDeletedItemDescriptor(item, req.user.email);
        if (desc) deletedItems.push(desc);
      }

      names.push(item.name);
      recordForensicEvent({
        req,
        user: req.user,
        action: 'file_trash',
        item,
        deletedItems,
        details:
          item.is_folder === 1
            ? `Moved folder tree to Bin (${trashedFileCount} file(s), count=${trashedFileCount})`
            : 'Moved file to Bin (count=1)',
      });
      count += 1;
    }

    const storage = getUserStorageUsage(userId);
    const label = names.length === 1 ? names[0] : `${names.length} items`;
    const activity = count > 0 ? logActivity(userId, ids.length === 1 ? ids[0] : null, label, 'trash', 'Moved to Bin') : null;
    broadcastDriveChange(userId, 'trash', { ids, activity });

    res.json({ ok: true, count, storage });
  });

  // Restore from Bin
  router.post('/items/restore', requireAuth, (req, res) => {
    const userId = req.user.id;
    const ids = Array.isArray(req.body?.ids) ? req.body.ids : req.body?.id ? [req.body.id] : [];
    if (ids.length === 0) return res.status(400).json({ error: 'No item IDs provided.' });

    let count = 0;
    const names = [];

    for (const id of ids) {
      const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ? AND is_trashed = 1 AND trashed_root = 1').get(id, userId);
      if (!item) continue;

      let restoreParentId = item.original_parent_id ?? item.parent_id;
      if (restoreParentId) {
        const parentOk = db
          .prepare('SELECT id FROM items WHERE id = ? AND owner_id = ? AND is_folder = 1 AND is_trashed = 0')
          .get(restoreParentId, userId);
        if (!parentOk) {
          restoreParentId = null;
        }
      }

      const restoredName = ensureUniqueName(userId, restoreParentId, item.name, item.id);

      db.prepare(`
        UPDATE items
        SET is_trashed = 0, trashed_root = 0, trashed_at = NULL, parent_id = ?, name = ?
        WHERE id = ?
      `).run(restoreParentId, restoredName, item.id);

      if (item.is_folder === 1) {
        const descendants = getAllDescendantIds(item.id, userId);
        for (const d of descendants) {
          if (d.id === item.id) continue;
          db.prepare(`
            UPDATE items
            SET is_trashed = 0, trashed_root = 0, trashed_at = NULL
            WHERE id = ? AND is_trashed = 1 AND trashed_root = 0
          `).run(d.id);
        }
      }

      names.push(restoredName);
      recordForensicEvent({
        req,
        user: req.user,
        action: 'file_restore',
        item: { ...item, name: restoredName, parent_id: restoreParentId },
        details: 'Restored item from Bin',
      });
      count += 1;
    }

    const storage = getUserStorageUsage(userId);
    const label = names.length === 1 ? names[0] : `${names.length} items`;
    const activity = count > 0 ? logActivity(userId, ids.length === 1 ? ids[0] : null, label, 'restore', 'Restored from Bin') : null;
    broadcastDriveChange(userId, 'restore', { ids, activity });

    res.json({ ok: true, count, storage });
  });

  // Permanently delete items (freeing disk space & quota)
  router.delete('/items/permanent', requireAuth, (req, res) => {
    const userId = req.user.id;
    const ids = Array.isArray(req.body?.ids) ? req.body.ids : req.body?.id ? [req.body.id] : [];
    if (ids.length === 0) return res.status(400).json({ error: 'No item IDs provided.' });

    let deletedFiles = 0;
    let freedBytes = 0;
    const names = [];

    for (const id of ids) {
      const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ?').get(id, userId);
      if (!item) continue;

      const allNodes = getAllDescendantIds(item.id, userId);
      let itemDeletedFiles = 0;
      let itemFreedBytes = 0;
      const deletedItems = [];
      for (const node of allNodes) {
        if (node.storage_key) {
          const row = db.prepare('SELECT * FROM items WHERE id = ?').get(node.id);
          if (row && row.is_folder === 0) {
            const desc = stageDeletedFileBackup(row, req.user.email) || buildDeletedItemDescriptor(row, req.user.email);
            if (desc) deletedItems.push(desc);
          }
          itemFreedBytes += row?.size_bytes || 0;
          safeUnlink(path.join(STORAGE_DIR, node.storage_key));
          safeUnlink(path.join(STORAGE_DIR, `${node.storage_key}.evidence.json`));
          itemDeletedFiles += 1;
        }
      }
      freedBytes += itemFreedBytes;
      deletedFiles += itemDeletedFiles;
      const effectiveCount = Math.max(1, itemDeletedFiles);
      recordForensicEvent({
        req,
        user: req.user,
        action: 'file_delete_permanent',
        item,
        deletedItems,
        sizeBytes: itemFreedBytes || item.size_bytes,
        fileSha256: item.sha256,
        details: `Permanently erased ${item.is_folder === 1 ? 'folder tree' : 'file'} (${effectiveCount} file(s), count=${effectiveCount}, ${itemFreedBytes} bytes)`,
      });
      db.prepare('DELETE FROM items WHERE id = ? AND owner_id = ?').run(item.id, userId);
      names.push(item.name);
    }

    const storage = getUserStorageUsage(userId);
    const label = names.length === 1 ? names[0] : `${names.length} items`;
    const activity = names.length > 0 ? logActivity(userId, null, label, 'delete_forever', `Permanently deleted (${freedBytes} bytes freed)`) : null;
    broadcastDriveChange(userId, 'delete_forever', { ids, freedBytes, activity });

    res.json({ ok: true, deletedFiles, freedBytes, storage });
  });

  // Empty entire Bin
  router.post('/bin/empty', requireAuth, (req, res) => {
    const userId = req.user.id;
    const trashedItems = db.prepare('SELECT * FROM items WHERE owner_id = ? AND is_trashed = 1').all(userId);

    let freedBytes = 0;
    let fileCount = 0;
    const deletedItems = [];
    for (const t of trashedItems) {
      if (t.is_folder === 0) fileCount += 1;
      if (t.storage_key) {
        if (t.is_folder === 0) {
          const desc = stageDeletedFileBackup(t, req.user.email) || buildDeletedItemDescriptor(t, req.user.email);
          if (desc) deletedItems.push(desc);
        }
        freedBytes += t.size_bytes || 0;
        safeUnlink(path.join(STORAGE_DIR, t.storage_key));
        safeUnlink(path.join(STORAGE_DIR, `${t.storage_key}.evidence.json`));
      }
    }
    const effectiveCount = fileCount || trashedItems.length;

    if (trashedItems.length > 0) {
      recordForensicEvent({
        req,
        user: req.user,
        action: 'bin_empty',
        fileName: trashedItems.map((t) => t.name).slice(0, 5).join(', '),
        deletedItems,
        sizeBytes: freedBytes,
        details: `Emptied entire Bin (${effectiveCount} file(s), count=${effectiveCount}, ${freedBytes} bytes freed)`,
      });
    }

    db.prepare('DELETE FROM items WHERE owner_id = ? AND is_trashed = 1').run(userId);
    const storage = getUserStorageUsage(userId);
    const activity = logActivity(userId, null, 'Bin', 'empty_bin', `Emptied Bin (${trashedItems.length} items, ${freedBytes} bytes freed)`);
    broadcastDriveChange(userId, 'empty_bin', { freedBytes, activity });

    res.json({ ok: true, count: trashedItems.length, freedBytes, storage });
  });

  // Share management
  router.get('/items/:id/shares', requireAuth, (req, res) => {
    const userId = req.user.id;
    const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ?').get(req.params.id, userId);
    if (!item) return res.status(404).json({ error: 'Item not found or you are not the owner.' });

    const shares = db.prepare(`
      SELECT s.id, s.permission, s.created_at AS createdAt, u.id AS userId, u.name, u.email, u.avatar_color AS avatarColor
      FROM shares s
      JOIN users u ON u.id = s.shared_with_user_id
      WHERE s.item_id = ?
      ORDER BY s.created_at DESC
    `).all(item.id);

    res.json({
      publicShareEnabled: item.public_share_enabled === 1,
      publicShareToken: item.public_share_token,
      shares,
    });
  });

  router.post('/items/:id/shares', requireAuth, (req, res) => {
    const userId = req.user.id;
    const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ?').get(req.params.id, userId);
    if (!item) return res.status(404).json({ error: 'Item not found or you are not the owner.' });

    if (req.body?.publicShareEnabled !== undefined) {
      const enabled = req.body.publicShareEnabled ? 1 : 0;
      const token = item.public_share_token || crypto.randomBytes(12).toString('hex');
      db.prepare('UPDATE items SET public_share_enabled = ?, public_share_token = ? WHERE id = ?').run(enabled, token, item.id);
      const activity = logActivity(userId, item.id, item.name, 'share', enabled ? 'Enabled public share link' : 'Disabled public share link');
      recordForensicEvent({
        req,
        user: req.user,
        action: enabled ? 'share_public_enable' : 'share_public_disable',
        item,
        details: enabled ? 'Enabled public share link' : 'Disabled public share link',
      });
      broadcastDriveChange(userId, 'share', { itemId: item.id, activity });
      return res.json({ publicShareEnabled: enabled === 1, publicShareToken: token });
    }

    const email = String(req.body?.email || '').trim().toLowerCase();
    const permission = req.body?.permission === 'edit' ? 'edit' : 'view';
    if (!email) return res.status(400).json({ error: 'Recipient email is required.' });
    if (email === req.user.email.toLowerCase()) {
      return res.status(400).json({ error: 'You already own this item.' });
    }

    const target = db.prepare('SELECT id, name, email, avatar_color FROM users WHERE LOWER(email) = ?').get(email);
    if (!target) {
      return res.status(404).json({ error: `No registered CloudTrace user found for "${email}".` });
    }

    const existing = db.prepare('SELECT id FROM shares WHERE item_id = ? AND shared_with_user_id = ?').get(item.id, target.id);
    if (existing) {
      db.prepare('UPDATE shares SET permission = ? WHERE id = ?').run(permission, existing.id);
    } else {
      db.prepare(`
        INSERT INTO shares (id, item_id, owner_id, shared_with_user_id, permission, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
      `).run(crypto.randomUUID(), item.id, userId, target.id, permission, new Date().toISOString());
    }

    const activity = logActivity(userId, item.id, item.name, 'share', `Shared with ${target.email} (${permission})`);
    recordForensicEvent({
      req,
      user: req.user,
      action: 'share_user',
      item,
      details: `Shared with ${target.email} (${permission})`,
    });
    broadcastDriveChange(userId, 'share', { itemId: item.id, activity });
    emitToUser(target.id, 'sync', { action: 'shared_with_you', itemId: item.id, from: req.user.name });

    res.status(201).json({ ok: true });
  });

  router.delete('/items/:id/shares/:shareId', requireAuth, (req, res) => {
    const userId = req.user.id;
    const item = db.prepare('SELECT * FROM items WHERE id = ? AND owner_id = ?').get(req.params.id, userId);
    if (!item) return res.status(404).json({ error: 'Item not found.' });

    const share = db.prepare('SELECT * FROM shares WHERE id = ? AND item_id = ?').get(req.params.shareId, item.id);
    if (share) {
      db.prepare('DELETE FROM shares WHERE id = ?').run(share.id);
      recordForensicEvent({
        req,
        user: req.user,
        action: 'unshare_user',
        item,
        details: `Revoked share permission (${share.shared_with_user_id})`,
      });
      emitToUser(share.shared_with_user_id, 'sync', { action: 'unshared', itemId: item.id });
      broadcastDriveChange(userId, 'unshare', { itemId: item.id });
    }
    res.json({ ok: true });
  });

  // Public share link access (no auth required)
  router.get('/public/:token', (req, res) => {
    const item = db.prepare(`
      SELECT i.*, u.name AS owner_name
      FROM items i
      JOIN users u ON u.id = i.owner_id
      WHERE i.public_share_token = ? AND i.public_share_enabled = 1 AND i.is_trashed = 0
    `).get(req.params.token);

    if (!item) return res.status(404).json({ error: 'Shared link is invalid or disabled.' });

    const sizeBytes = item.is_folder === 1 ? getFolderRecursiveSize(item.id, item.owner_id).totalBytes : item.size_bytes;
    res.json({
      id: item.id,
      name: item.name,
      isFolder: item.is_folder === 1,
      mimeType: item.mime_type,
      category: item.category,
      sizeBytes,
      ownerName: item.owner_name,
      createdAt: item.created_at,
      modifiedAt: item.modified_at,
    });
  });

  router.get('/public/:token/content', (req, res) => {
    const item = db.prepare(`
      SELECT * FROM items
      WHERE public_share_token = ? AND public_share_enabled = 1 AND is_trashed = 0
    `).get(req.params.token);

    if (!item) return res.status(404).json({ error: 'Shared link is invalid or disabled.' });
    const forceDownload = req.query.download === '1';
    recordForensicEvent({
      req,
      actorEmail: 'public-link@external',
      actorName: 'Public Share Link Visitor',
      action: forceDownload ? 'public_link_download' : 'public_link_access',
      item,
      details: `Accessed via public share token`,
    });

    if (item.is_folder === 1) {
      streamFolderAsZip(item.id, item.name, res);
      return;
    }

    const diskPath = path.join(STORAGE_DIR, item.storage_key || '');
    if (!fs.existsSync(diskPath)) return res.status(404).json({ error: 'File content missing.' });
    const dispType = forceDownload ? 'attachment' : 'inline';
    res.setHeader('Content-Type', item.mime_type || 'application/octet-stream');
    res.setHeader('Content-Disposition', `${dispType}; filename*=UTF-8''${encodeURIComponent(item.name)}`);
    fs.createReadStream(diskPath).pipe(res);
  });

  // Per-file exact action timeline (for File Info modal/drawer)
  router.get('/items/:id/timeline', requireAuth, (req, res) => {
    const access = getAccessibleItem(req.params.id, req.user.id);
    if (!access) {
      return res.status(404).json({ error: 'Item not found.' });
    }
    const item = access.item;
    const owner = db.prepare('SELECT id, name, email FROM users WHERE id = ?').get(item.owner_id);
    const actRows = db
      .prepare('SELECT id, item_id, item_name, action, details, created_at FROM activities WHERE item_id = ? ORDER BY created_at DESC LIMIT 100')
      .all(item.id);
    const forensicRows = db
      .prepare('SELECT id, timestamp, actor_email, ip_address, action, details FROM forensic_logs WHERE item_id = ? ORDER BY seq DESC LIMIT 100')
      .all(item.id);

    const timeline = [];
    const seenKeys = new Set();
    for (const f of forensicRows) {
      const k = `${String(f.timestamp).slice(0, 18)}|${f.action}`;
      seenKeys.add(k);
      timeline.push({
        id: f.id,
        action: f.action,
        details: f.details || f.action,
        actorEmail: f.actor_email,
        ipAddress: f.ip_address,
        timestamp: f.timestamp,
      });
    }
    for (const a of actRows) {
      const k = `${String(a.created_at).slice(0, 18)}|${a.action}`;
      if (seenKeys.has(k)) continue;
      timeline.push({
        id: a.id,
        action: a.action,
        details: a.details || a.action,
        actorEmail: owner?.email || req.user.email,
        ipAddress: item.last_modified_ip || '127.0.0.1',
        timestamp: a.created_at,
      });
    }

    timeline.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
    const hasOrigin = timeline.some((t) =>
      ['upload', 'file_upload', 'folder_upload', 'create_file', 'file_create', 'folder_create', 'create_folder', 'copy', 'file_copy'].includes(
        String(t.action).toLowerCase()
      )
    );
    if (!hasOrigin && item.created_at) {
      timeline.push({
        id: `${item.id}-created`,
        action: item.is_folder === 1 ? 'folder_create' : 'uploaded',
        details: `Created / uploaded "${item.name}"`,
        actorEmail: owner?.email || req.user.email,
        ipAddress: item.last_modified_ip || '127.0.0.1',
        timestamp: item.created_at,
      });
    }
    if (timeline.length === 1 && item.modified_at && item.modified_at !== item.created_at) {
      timeline.unshift({
        id: `${item.id}-modified`,
        action: 'modified',
        details: `Updated "${item.name}"`,
        actorEmail: item.last_modified_by_email || owner?.email || req.user.email,
        ipAddress: item.last_modified_ip || '127.0.0.1',
        timestamp: item.modified_at,
      });
    }

    res.json({
      item: enrichItem(item, req.user.id, req.user.quota_bytes),
      lastModifiedByEmail: item.last_modified_by_email || owner?.email || req.user.email,
      lastModifiedIp: item.last_modified_ip || '127.0.0.1',
      timeline,
    });
  });

  // Activity feed
  router.get('/activities', requireAuth, (req, res) => {
    const activities = db
      .prepare('SELECT * FROM activities WHERE user_id = ? ORDER BY created_at DESC LIMIT 40')
      .all(req.user.id);
    res.json({ activities });
  });

  return router;
}
