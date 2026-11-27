export const TEN_GB_BYTES = 10 * 1024 * 1024 * 1024;

export function formatBytes(bytes, decimals = 2) {
  const num = Number(bytes) || 0;
  if (num === 0) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(sizes.length - 1, Math.floor(Math.log(num) / Math.log(k)));
  const val = num / Math.pow(k, i);
  if (i === 0) return `${num} B`;
  const formatted = val % 1 === 0 ? val.toFixed(0) : Number(val.toFixed(decimals)).toString();
  return `${formatted} ${sizes[i]}`;
}

export function formatExactBytes(bytes) {
  return `${(Number(bytes) || 0).toLocaleString()} bytes`;
}

export const INDIA_TZ = 'Asia/Kolkata';

export function formatDateTime(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return (
    d.toLocaleString('en-IN', {
      timeZone: INDIA_TZ,
      day: '2-digit',
      month: 'short',
      year: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: true,
    }) + ' IST'
  );
}

export function formatShortDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  return d.toLocaleDateString('en-IN', {
    timeZone: INDIA_TZ,
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  });
}

export const SOURCE_META = {
  web_upload: { label: 'Web Upload', badgeColor: 'blue' },
  folder_upload: { label: 'Folder Upload', badgeColor: 'indigo' },
  created_in_app: { label: 'Created in Drive', badgeColor: 'emerald' },
  shared_copy: { label: 'Shared', badgeColor: 'purple' },
  system_sample: { label: 'Workspace Sample', badgeColor: 'slate' },
};

export function getSourceLabel(source) {
  return SOURCE_META[source]?.label || source || 'Web Upload';
}

export const CATEGORY_META = {
  folder: { label: 'Folder', color: '#5f6368', bg: '#eef2f6' },
  document: { label: 'Documents', color: '#1a73e8', bg: '#e8f0fe' },
  image: { label: 'Images', color: '#d93025', bg: '#fce8e6' },
  video: { label: 'Videos', color: '#e37400', bg: '#fef7e0' },
  audio: { label: 'Audio', color: '#9334e6', bg: '#f3e8fd' },
  archive: { label: 'Archives', color: '#795548', bg: '#efebe9' },
  code: { label: 'Code & Text', color: '#0b8043', bg: '#e6f4ea' },
  other: { label: 'Other Files', color: '#5f6368', bg: '#f1f3f4' },
};

export function getCategoryLabel(category) {
  return CATEGORY_META[category]?.label || 'Other Files';
}

export function buildQueryString(params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== '') {
      qs.set(k, String(v));
    }
  });
  return qs.toString();
}
