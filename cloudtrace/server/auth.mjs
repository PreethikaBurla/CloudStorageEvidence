import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import {
  db,
  hashPassword,
  verifyPassword,
  getUserStorageUsage,
  logActivity,
} from './db.mjs';
import {
  TEN_GB_BYTES,
  SESSION_TTL_MS,
  SESSION_COOKIE_NAME,
  STORAGE_DIR,
} from './constants.mjs';
import { recordForensicEvent } from './forensics.mjs';

const AVATAR_COLORS = [
  '#1a73e8', '#0b8043', '#d93025', '#f29900', '#8e24aa', '#00897b', '#3949ab',
];

function sanitizeUser(user) {
  if (!user) return null;
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    avatarColor: user.avatar_color,
    quotaBytes: user.quota_bytes,
    createdAt: user.created_at,
  };
}

function createSession(userId, res) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = new Date();
  const expiresAt = new Date(now.getTime() + SESSION_TTL_MS);

  db.prepare(`
    INSERT INTO sessions (token, user_id, created_at, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(token, userId, now.toISOString(), expiresAt.toISOString());

  res.cookie(SESSION_COOKIE_NAME, token, {
    httpOnly: true,
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_MS,
  });

  return token;
}

export function extractToken(req) {
  const cookieToken = req.cookies?.[SESSION_COOKIE_NAME];
  if (cookieToken) return cookieToken;
  const auth = req.headers.authorization;
  if (auth && auth.startsWith('Bearer ')) {
    return auth.slice(7).trim();
  }
  if (req.query?.token && typeof req.query.token === 'string') {
    return req.query.token;
  }
  return null;
}

export function getSessionUser(req) {
  const token = extractToken(req);
  if (!token) return null;
  const row = db.prepare(`
    SELECT u.*
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ? AND s.expires_at > ?
  `).get(token, new Date().toISOString());
  return row || null;
}

export function requireAuth(req, res, next) {
  const user = getSessionUser(req);
  if (!user) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  req.user = user;
  next();
}

export function createWelcomeFile(userId) {
  const itemId = crypto.randomUUID();
  const userStorageDir = path.join(STORAGE_DIR, userId);
  fs.mkdirSync(userStorageDir, { recursive: true });
  const storageKey = `${userId}/${itemId}`;
  const filePath = path.join(STORAGE_DIR, storageKey);

  const content = `# Welcome to CloudTrace

Your traceable personal cloud storage workspace is ready with **10 GB** of real-time storage!

## What you can do here:
- **Upload any file or entire folders** using the **+ New** button or by dragging and dropping anywhere.
- **Create folders & editable documents** directly inside your browser.
- **Filter & Sort** files by File Type, Modified Date, Source, Alphabetical order, Date uploaded, Date modified, or Storage occupied.
- **Track Every File Change** across uploads, renames, moves, shares, and edits.
- **Inspect Storage** in the Storage tab to track how much of your 10 GB quota each file uses.
- **Recover deleted items** anytime from the **Bin** (or permanently delete them to free up quota).
`;

  const buf = Buffer.from(content, 'utf8');
  fs.writeFileSync(filePath, buf);
  const sha256 = crypto.createHash('sha256').update(buf).digest('hex');
  const now = new Date().toISOString();

  db.prepare(`
    INSERT INTO items (
      id, owner_id, parent_id, name, is_folder, mime_type, extension, category,
      size_bytes, storage_key, sha256, source, is_starred, is_trashed, trashed_root,
      created_at, modified_at
    ) VALUES (?, ?, NULL, ?, 0, 'text/markdown', '.md', 'document', ?, ?, ?, 'created_in_app', 0, 0, 0, ?, ?)
  `).run(itemId, userId, 'Welcome to CloudTrace.md', buf.length, storageKey, sha256, now, now);
}

export function createAuthRouter() {
  const router = express.Router();

  router.post('/signup', (req, res) => {
    const name = String(req.body?.name || '').trim();
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (name.length < 2) {
      return res.status(400).json({ error: 'Please enter your full name (at least 2 characters).' });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      return res.status(400).json({ error: 'Please enter a valid email address.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Password must be at least 6 characters long.' });
    }

    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(email);
    if (existing) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }

    const userId = crypto.randomUUID();
    const passwordHash = hashPassword(password);
    const avatarColor = AVATAR_COLORS[Math.floor(Math.random() * AVATAR_COLORS.length)];
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO users (id, name, email, password_hash, avatar_color, quota_bytes, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(userId, name, email, passwordHash, avatarColor, TEN_GB_BYTES, now);

    createWelcomeFile(userId);
    logActivity(userId, null, 'Account', 'signup', 'Provisioned CloudTrace workspace');

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(userId);
    recordForensicEvent({
      req,
      user,
      action: 'signup',
      fileName: 'Welcome to CloudTrace.md',
      status: 'success',
      details: 'New cloud account registered',
    });
    const token = createSession(userId, res);
    res.status(201).json({
      user: sanitizeUser(user),
      storage: getUserStorageUsage(userId),
      token,
    });
  });

  router.post('/signin', (req, res) => {
    const email = String(req.body?.email || '').trim().toLowerCase();
    const password = String(req.body?.password || '');

    if (!email || !password) {
      return res.status(400).json({ error: 'Email and password are required.' });
    }

    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user || !verifyPassword(password, user.password_hash)) {
      recordForensicEvent({
        req,
        actorEmail: email,
        actorName: user?.name || email,
        action: 'login_failed',
        status: 'failed',
        details: user ? 'Incorrect password attempt' : 'Login attempt for unknown email',
      });
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const token = createSession(user.id, res);
    recordForensicEvent({
      req,
      user,
      action: 'login_success',
      status: 'success',
      details: 'User authenticated via password sign-in',
    });
    res.json({
      user: sanitizeUser(user),
      storage: getUserStorageUsage(user.id),
      token,
    });
  });

  router.post('/demo', (req, res) => {
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get('demo@nimbusdrive.app');
    if (!user) {
      return res.status(404).json({ error: 'Demo account is not initialized.' });
    }
    const token = createSession(user.id, res);
    recordForensicEvent({
      req,
      user,
      action: 'login_success',
      status: 'success',
      details: 'Signed into demo workspace',
    });
    res.json({
      user: sanitizeUser(user),
      storage: getUserStorageUsage(user.id),
      token,
    });
  });

  router.post('/signout', (req, res) => {
    const token = extractToken(req);
    const currentUser = getSessionUser(req);
    if (token) {
      db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    }
    if (currentUser) {
      recordForensicEvent({
        req,
        user: currentUser,
        action: 'signout',
        status: 'success',
        details: 'User signed out',
      });
    }
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  });

  router.get('/me', (req, res) => {
    const user = getSessionUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Not authenticated' });
    }
    res.json({
      user: sanitizeUser(user),
      storage: getUserStorageUsage(user.id),
    });
  });

  router.patch('/profile', requireAuth, (req, res) => {
    const name = req.body?.name !== undefined ? String(req.body.name).trim() : req.user.name;
    const avatarColor = req.body?.avatarColor || req.user.avatar_color;

    if (name.length < 2) {
      return res.status(400).json({ error: 'Name must be at least 2 characters.' });
    }

    db.prepare('UPDATE users SET name = ?, avatar_color = ? WHERE id = ?').run(
      name,
      avatarColor,
      req.user.id
    );
    const updated = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    res.json({
      user: sanitizeUser(updated),
      storage: getUserStorageUsage(req.user.id),
    });
  });

  router.delete('/account', requireAuth, (req, res) => {
    const password = String(req.body?.password || '');
    if (!password) {
      return res.status(400).json({ error: 'Please enter your password to delete your account.' });
    }
    const currentUser = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
    if (!currentUser || !verifyPassword(password, currentUser.password_hash)) {
      return res.status(401).json({ error: 'Incorrect password. Account was not deleted.' });
    }

    const token = extractToken(req);
    if (token) {
      db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    }

    recordForensicEvent({
      req,
      user: currentUser,
      action: 'account_delete',
      status: 'success',
      details: `User permanently deleted CloudTrace account (${currentUser.email})`,
    });

    const userDir = path.join(STORAGE_DIR, currentUser.id);
    try {
      if (fs.existsSync(userDir)) {
        fs.rmSync(userDir, { recursive: true, force: true });
      }
    } catch {
      // ignore disk cleanup failures
    }

    db.prepare('DELETE FROM users WHERE id = ?').run(currentUser.id);
    res.clearCookie(SESSION_COOKIE_NAME, { path: '/' });
    res.json({ ok: true });
  });

  return router;
}
