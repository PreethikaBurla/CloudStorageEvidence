import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { db, hashPassword, logActivity } from './db.mjs';
import { STORAGE_DIR, TEN_GB_BYTES, categorizeItem } from './constants.mjs';

function makeMinimalPdf(title, bodyText) {
  const safeTitle = title.replace(/[()\\]/g, '');
  const safeBody = bodyText.replace(/[()\\]/g, '');
  const stream = `BT /F1 18 Tf 50 740 Td (${safeTitle}) Tj 0 -32 Td /F1 12 Tf (${safeBody}) Tj ET`;
  const objs = [
    '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n',
    '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n',
    '3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj\n',
    `4 0 obj << /Length ${Buffer.byteLength(stream, 'utf8')} >> stream\n${stream}\nendstream endobj\n`,
    '5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n',
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = [0];
  for (const obj of objs) {
    offsets.push(Buffer.byteLength(pdf, 'utf8'));
    pdf += obj;
  }
  const xrefOffset = Buffer.byteLength(pdf, 'utf8');
  pdf += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= objs.length; i++) {
    pdf += `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  }
  pdf += `trailer << /Size ${objs.length + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  return Buffer.from(pdf, 'utf8');
}

function makeMinimalZip(filename, textContent) {
  const data = Buffer.from(textContent, 'utf8');
  const nameBuf = Buffer.from(filename, 'utf8');
  // CRC32 calculation
  let crc = 0xffffffff;
  for (let i = 0; i < data.length; i++) {
    crc ^= data[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  crc = (crc ^ 0xffffffff) >>> 0;

  const localHeader = Buffer.alloc(30 + nameBuf.length);
  localHeader.writeUInt32LE(0x04034b50, 0);
  localHeader.writeUInt16LE(20, 4);
  localHeader.writeUInt16LE(0, 6);
  localHeader.writeUInt16LE(0, 8);
  localHeader.writeUInt16LE(0, 10);
  localHeader.writeUInt16LE(0, 12);
  localHeader.writeUInt32LE(crc, 14);
  localHeader.writeUInt32LE(data.length, 18);
  localHeader.writeUInt32LE(data.length, 22);
  localHeader.writeUInt16LE(nameBuf.length, 26);
  localHeader.writeUInt16LE(0, 28);
  nameBuf.copy(localHeader, 30);

  const centralDir = Buffer.alloc(46 + nameBuf.length);
  centralDir.writeUInt32LE(0x02014b50, 0);
  centralDir.writeUInt16LE(20, 4);
  centralDir.writeUInt16LE(20, 6);
  centralDir.writeUInt16LE(0, 8);
  centralDir.writeUInt16LE(0, 10);
  centralDir.writeUInt16LE(0, 12);
  centralDir.writeUInt16LE(0, 14);
  centralDir.writeUInt32LE(crc, 16);
  centralDir.writeUInt32LE(data.length, 20);
  centralDir.writeUInt32LE(data.length, 24);
  centralDir.writeUInt16LE(nameBuf.length, 28);
  centralDir.writeUInt16LE(0, 30);
  centralDir.writeUInt16LE(0, 32);
  centralDir.writeUInt16LE(0, 34);
  centralDir.writeUInt16LE(0, 36);
  centralDir.writeUInt32LE(0, 38);
  centralDir.writeUInt32LE(0, 42);
  nameBuf.copy(centralDir, 46);

  const cdOffset = localHeader.length + data.length;
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(1, 8);
  eocd.writeUInt16LE(1, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(cdOffset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([localHeader, data, centralDir, eocd]);
}

function isoDaysAgo(days, hoursOffset = 0) {
  const d = new Date(Date.now() - days * 86400000 - hoursOffset * 3600000);
  return d.toISOString();
}

function insertFolder(ownerId, parentId, name, source, createdAt, modifiedAt, isStarred = 0) {
  const id = crypto.randomUUID();
  db.prepare(`
    INSERT INTO items (
      id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
      size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
      created_at, modified_at
    ) VALUES (?, ?, ?, ?, 1, 'inode/directory', '', 'folder', 0, NULL, NULL, ?, ?, 0, 0, ?, ?)
  `).run(id, ownerId, parentId, name, source, isStarred, createdAt, modifiedAt);
  return id;
}

function insertFile(ownerId, parentId, name, mimeType, buffer, opts = {}) {
  const id = crypto.randomUUID();
  const userDir = path.join(STORAGE_DIR, ownerId);
  fs.mkdirSync(userDir, { recursive: true });
  const storageKey = `${ownerId}/${id}`;
  fs.writeFileSync(path.join(STORAGE_DIR, storageKey), buffer);

  const ext = path.extname(name).toLowerCase();
  const category = categorizeItem(name, mimeType, false);
  const sha256 = crypto.createHash('sha256').update(buffer).digest('hex');
  const now = new Date().toISOString();
  const createdAt = opts.createdAt || now;
  const modifiedAt = opts.modifiedAt || createdAt;

  db.prepare(`
    INSERT INTO items (
      id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
      size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
      trashed_at, original_parent_id, created_at, modified_at
    ) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    ownerId,
    parentId,
    name,
    mimeType,
    ext,
    category,
    buffer.length,
    storageKey,
    sha256,
    opts.source || 'web_upload',
    opts.isStarred ? 1 : 0,
    opts.isTrashed ? 1 : 0,
    opts.trashedRoot ? 1 : 0,
    opts.trashedAt || null,
    opts.originalParentId ?? parentId,
    createdAt,
    modifiedAt
  );
  return id;
}

export function ensureSeedData() {
  const existingDemo = db.prepare('SELECT id FROM users WHERE email = ?').get('demo@nimbusdrive.app');
  if (existingDemo) return;

  const demoId = crypto.randomUUID();
  const alexId = crypto.randomUUID();
  const createdAt = isoDaysAgo(45);

  db.prepare(`
    INSERT INTO users (id, name, email, password_hash, avatar_color, quota_bytes, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(demoId, 'Demo User', 'demo@nimbusdrive.app', hashPassword('DemoDrive123!'), '#1a73e8', TEN_GB_BYTES, createdAt);

  db.prepare(`
    INSERT INTO users (id, name, email, password_hash, avatar_color, quota_bytes, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(alexId, 'Alex Rivera', 'alex@nimbusdrive.app', hashPassword('AlexDrive123!'), '#0b8043', TEN_GB_BYTES, createdAt);

  // Folders for Demo User
  const docsId = insertFolder(demoId, null, 'Documents', 'created_in_app', isoDaysAgo(25), isoDaysAgo(1), 1);
  const photosId = insertFolder(demoId, null, 'Photos & Design', 'folder_upload', isoDaysAgo(18), isoDaysAgo(3), 0);
  const projId = insertFolder(demoId, null, 'Engineering', 'folder_upload', isoDaysAgo(12), isoDaysAgo(0, 2), 1);
  const archId = insertFolder(demoId, null, 'Archives', 'web_upload', isoDaysAgo(34), isoDaysAgo(34), 0);

  // Root file
  insertFile(
    demoId,
    null,
    'Quick_Start_Guide.md',
    'text/markdown',
    Buffer.from(
      `# CloudTrace Workspace Guide\n\nWelcome to your **10 GB** real-time traceable cloud storage!\n\n- Filter files by **File Type**, **Modified Date**, or **Source**.\n- Sort by **Name (A-Z)**, **Date Uploaded**, **Date Modified**, or **Storage Occupied**.\n- Drag & drop files or entire folders straight onto CloudTrace.\n- Open the **Storage** page to inspect exact disk usage across your 10 GB quota.\n- Check the **Bin** to restore or permanently erase deleted items.\n`,
      'utf8'
    ),
    { source: 'system_sample', isStarred: true, createdAt: isoDaysAgo(10), modifiedAt: isoDaysAgo(0, 1) }
  );

  // Documents
  insertFile(
    demoId,
    docsId,
    'Q4_Product_Roadmap.md',
    'text/markdown',
    Buffer.from(
      `# Q4 Cloud Platform Roadmap\n\n## Milestones\n1. Real-time SSE sync across active browser tabs\n2. 10 GB per-account storage quota enforcement\n3. Streaming range requests for audio & video\n4. Granular filtering (Modified, Source, File Type)\n5. Folder ZIP export & Bin recovery\n`,
      'utf8'
    ),
    { source: 'created_in_app', isStarred: true, createdAt: isoDaysAgo(5), modifiedAt: isoDaysAgo(0, 4) }
  );

  insertFile(
    demoId,
    docsId,
    'Storage_Metrics_2026.csv',
    'text/csv',
    Buffer.from(
      `region,active_users,storage_gb,avg_upload_mbps,uptime_pct\nus-east,14200,8420.5,184.2,99.99\neu-west,9800,5120.1,162.8,99.98\nap-south,11400,6390.4,149.5,99.99\n`,
      'utf8'
    ),
    { source: 'web_upload', createdAt: isoDaysAgo(14), modifiedAt: isoDaysAgo(6) }
  );

  insertFile(
    demoId,
    docsId,
    'Architecture_Overview.pdf',
    'application/pdf',
    makeMinimalPdf('CloudTrace Architecture', 'Real-time Cloud Storage Server with 10 GB Quota and SQLite Metadata.'),
    { source: 'web_upload', createdAt: isoDaysAgo(20), modifiedAt: isoDaysAgo(20) }
  );

  // Photos & Design (real crisp SVG images so thumbnails & previews work immediately)
  const bannerSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="960" height="540" viewBox="0 0 960 540">
    <defs>
      <linearGradient id="bg" x1="0" y1="0" x2="1" y2="1">
        <stop offset="0%" stop-color="#0f172a"/>
        <stop offset="50%" stop-color="#1d4ed8"/>
        <stop offset="100%" stop-color="#0ea5e9"/>
      </linearGradient>
    </defs>
    <rect width="960" height="540" rx="24" fill="url(#bg)"/>
    <circle cx="760" cy="130" r="140" fill="rgba(255,255,255,0.08)"/>
    <circle cx="200" cy="430" r="180" fill="rgba(56,189,248,0.12)"/>
    <path d="M290 320h340a75 75 0 0 0 14-148.7A110 110 0 0 0 430 140a85 85 0 0 0-140 180Z" fill="rgba(255,255,255,0.92)"/>
    <text x="480" y="425" text-anchor="middle" font-family="system-ui,sans-serif" font-size="38" font-weight="700" fill="#ffffff">CloudTrace Cloud Architecture</text>
    <text x="480" y="468" text-anchor="middle" font-family="system-ui,sans-serif" font-size="20" fill="#bae6fd">10 GB Real-Time Traceable Storage</text>
  </svg>`;

  const iconSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
    <rect width="512" height="512" rx="112" fill="#1a73e8"/>
    <path d="M140 340h224a62 62 0 0 0 11-123A90 90 0 0 0 202 188a70 70 0 0 0-62 152Z" fill="#ffffff"/>
    <circle cx="356" cy="144" r="28" fill="#34a853"/>
  </svg>`;

  insertFile(demoId, photosId, 'Cloud_Banner_Hero.svg', 'image/svg+xml', Buffer.from(bannerSvg, 'utf8'), {
    source: 'folder_upload',
    isStarred: true,
    createdAt: isoDaysAgo(4),
    modifiedAt: isoDaysAgo(2),
  });
  insertFile(demoId, photosId, 'App_Icon_Vector.svg', 'image/svg+xml', Buffer.from(iconSvg, 'utf8'), {
    source: 'folder_upload',
    createdAt: isoDaysAgo(18),
    modifiedAt: isoDaysAgo(18),
  });

  // Engineering code files
  insertFile(
    demoId,
    projId,
    'storage-config.json',
    'application/json',
    Buffer.from(
      JSON.stringify(
        {
          service: 'nimbusdrive-storage',
          quotaGB: 10,
          quotaBytes: TEN_GB_BYTES,
          realtimeTransport: 'SSE',
          compression: 'zip-stream',
          regions: ['us-east-1', 'eu-central-1'],
        },
        null,
        2
      ),
      'utf8'
    ),
    { source: 'folder_upload', createdAt: isoDaysAgo(3), modifiedAt: isoDaysAgo(0, 2) }
  );

  insertFile(
    demoId,
    projId,
    'sync-client.js',
    'application/javascript',
    Buffer.from(
      `export function connectSyncStream(onUpdate) {\n  const es = new EventSource('/api/events');\n  es.addEventListener('sync', (e) => onUpdate(JSON.parse(e.data)));\n  return () => es.close();\n}\n`,
      'utf8'
    ),
    { source: 'created_in_app', createdAt: isoDaysAgo(2), modifiedAt: isoDaysAgo(0, 5) }
  );

  // Archive
  insertFile(
    demoId,
    archId,
    'backup-snapshot-2026.zip',
    'application/zip',
    makeMinimalZip('manifest.txt', 'CloudTrace Backup Snapshot - Verified SHA-256'),
    { source: 'web_upload', createdAt: isoDaysAgo(34), modifiedAt: isoDaysAgo(34) }
  );

  // Trashed item in Bin
  insertFile(
    demoId,
    docsId,
    'Deprecated_Migration_Notes.txt',
    'text/plain',
    Buffer.from('Old migration notes scheduled for cleanup. You can restore this file or permanently delete it to reclaim quota.', 'utf8'),
    {
      source: 'web_upload',
      isTrashed: true,
      trashedRoot: true,
      trashedAt: isoDaysAgo(2),
      originalParentId: docsId,
      createdAt: isoDaysAgo(28),
      modifiedAt: isoDaysAgo(12),
    }
  );

  // Shared item from Alex -> Demo
  const sharedFileId = insertFile(
    alexId,
    null,
    'Design_System_Guidelines.md',
    'text/markdown',
    Buffer.from(
      `# Shared Design System Guidelines\n\nShared by **Alex Rivera** (` + '`alex@nimbusdrive.app`' + `).\n\n- Primary brand accent: \`#1a73e8\`\n- Surface elevation: Clean layered cards\n- Typography: Inter / System Sans\n`,
      'utf8'
    ),
    { source: 'shared_copy', createdAt: isoDaysAgo(1), modifiedAt: isoDaysAgo(0, 6) }
  );

  db.prepare(`
    INSERT INTO shares (id, item_id, owner_id, shared_with_user_id, permission, created_at)
    VALUES (?, ?, ?, ?, 'edit', ?)
  `).run(crypto.randomUUID(), sharedFileId, alexId, demoId, isoDaysAgo(1));

  logActivity(demoId, null, 'Workspace', 'system_init', 'Initialized demo cloud workspace (10 GB quota)');
}
