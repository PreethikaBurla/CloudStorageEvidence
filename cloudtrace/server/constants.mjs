import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const ROOT_DIR = path.resolve(__dirname, '..');
export const DATA_DIR = process.env.CLOUDDRIVE_DATA_DIR
  ? path.resolve(process.env.CLOUDDRIVE_DATA_DIR)
  : path.join(ROOT_DIR, 'data');
export const STORAGE_DIR = path.join(DATA_DIR, 'storage');
export const DB_PATH = path.join(DATA_DIR, 'clouddrive.db');
export const DIST_DIR = path.join(ROOT_DIR, 'dist');

// 10 GB quota (10 GiB = 10,737,418,240 bytes)
export const TEN_GB_BYTES = 10 * 1024 * 1024 * 1024;
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
export const SESSION_COOKIE_NAME = 'nimbus_session';

const DOCUMENT_EXTS = new Set([
  '.pdf', '.doc', '.docx', '.txt', '.rtf', '.odt', '.xls', '.xlsx', '.csv',
  '.ods', '.ppt', '.pptx', '.odp', '.md', '.markdown', '.epub', '.pages',
  '.numbers', '.key', '.tex', '.log',
]);

const IMAGE_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.svg', '.bmp', '.ico',
  '.tiff', '.tif', '.avif', '.heic', '.heif',
]);

const VIDEO_EXTS = new Set([
  '.mp4', '.webm', '.mkv', '.mov', '.avi', '.wmv', '.flv', '.m4v', '.3gp', '.ogv',
]);

const AUDIO_EXTS = new Set([
  '.mp3', '.wav', '.ogg', '.flac', '.aac', '.m4a', '.wma', '.opus', '.mid', '.midi',
]);

const ARCHIVE_EXTS = new Set([
  '.zip', '.rar', '.7z', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.iso', '.dmg', '.cab',
]);

const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.tsx', '.py', '.java', '.c', '.cpp',
  '.cc', '.h', '.hpp', '.cs', '.go', '.rs', '.rb', '.php', '.html', '.htm',
  '.css', '.scss', '.sass', '.less', '.json', '.xml', '.yaml', '.yml', '.sql',
  '.sh', '.bash', '.zsh', '.ps1', '.bat', '.cmd', '.env', '.toml', '.ini',
  '.conf', '.vue', '.svelte', '.dart', '.kt', '.swift', '.r',
]);

export function categorizeItem(name, mimeType = '', isFolder = false) {
  if (isFolder) return 'folder';
  const ext = path.extname(name || '').toLowerCase();
  const mime = (mimeType || '').toLowerCase();

  if (IMAGE_EXTS.has(ext) || mime.startsWith('image/')) return 'image';
  if (VIDEO_EXTS.has(ext) || mime.startsWith('video/')) return 'video';
  if (AUDIO_EXTS.has(ext) || mime.startsWith('audio/')) return 'audio';
  if (ARCHIVE_EXTS.has(ext) || /zip|tar|rar|7z|gzip|compressed/.test(mime)) return 'archive';
  if (CODE_EXTS.has(ext) || mime.includes('javascript') || mime.includes('json') || mime.includes('xml')) return 'code';
  if (
    DOCUMENT_EXTS.has(ext) ||
    mime === 'application/pdf' ||
    mime.includes('wordprocessing') ||
    mime.includes('spreadsheet') ||
    mime.includes('presentation') ||
    mime.startsWith('text/')
  ) {
    return 'document';
  }
  return 'other';
}

export const TEXT_EDITABLE_EXTS = new Set([
  '.txt', '.md', '.markdown', '.json', '.js', '.mjs', '.cjs', '.jsx',
  '.ts', '.tsx', '.py', '.html', '.htm', '.css', '.scss', '.csv', '.xml',
  '.yaml', '.yml', '.sql', '.sh', '.ps1', '.log', '.env', '.toml', '.ini',
  '.c', '.cpp', '.h', '.java', '.go', '.rs', '.rb', '.php', '.svg',
]);

export function isTextEditable(name, mimeType = '') {
  const ext = path.extname(name || '').toLowerCase();
  if (TEXT_EDITABLE_EXTS.has(ext)) return true;
  const mime = (mimeType || '').toLowerCase();
  return mime.startsWith('text/') || mime === 'application/json' || mime === 'application/xml';
}

export const ALLOWED_SOURCES = [
  'web_upload',
  'folder_upload',
  'created_in_app',
  'shared_copy',
  'system_sample',
];
