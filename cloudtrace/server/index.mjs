import fs from 'node:fs';
import express from 'express';
import cookieParser from 'cookie-parser';
import path from 'node:path';
import { DIST_DIR } from './constants.mjs';
import { ensureSeedData } from './seed.mjs';
import { createAuthRouter } from './auth.mjs';
import { createItemsRouter } from './items.mjs';
import { createForensicsRouter, backfillInitialForensicBaseline } from './forensics.mjs';

const PORT = Number(process.env.PORT || 3000);

ensureSeedData();
backfillInitialForensicBaseline();

const app = express();
app.set('trust proxy', true);
app.use(cookieParser());
app.use(express.json({ limit: '25mb' }));

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, service: 'CloudTrace', time: new Date().toISOString() });
});

app.use('/api/auth', createAuthRouter());
app.use('/api/forensics', createForensicsRouter());
app.use('/api', createItemsRouter());

if (fs.existsSync(DIST_DIR)) {
  app.use(express.static(DIST_DIR, { dotfiles: 'allow' }));
  app.use((req, res, next) => {
    if (req.method !== 'GET' || req.path.startsWith('/api/')) return next();
    res.sendFile('index.html', { root: DIST_DIR, dotfiles: 'allow' });
  });
}

app.listen(PORT, () => {
  console.log(`CloudTrace Cloud Server running at http://localhost:${PORT}`);
});
