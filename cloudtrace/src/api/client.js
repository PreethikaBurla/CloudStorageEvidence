import { buildQueryString } from '../utils/format.js';

async function request(path, options = {}) {
  const res = await fetch(path, {
    credentials: 'include',
    headers: {
      ...(options.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(options.headers || {}),
    },
    ...options,
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { error: text || 'Unexpected server response' };
  }

  if (!res.ok) {
    const err = new Error(data?.error || `Request failed (${res.status})`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

export const api = {
  auth: {
    me: () => request('/api/auth/me'),
    signin: (payload) => request('/api/auth/signin', { method: 'POST', body: JSON.stringify(payload) }),
    signup: (payload) => request('/api/auth/signup', { method: 'POST', body: JSON.stringify(payload) }),
    demo: () => request('/api/auth/demo', { method: 'POST' }),
    signout: () => request('/api/auth/signout', { method: 'POST' }),
    deleteAccount: (password) =>
      request('/api/auth/account', { method: 'DELETE', body: JSON.stringify({ password }) }),
    updateProfile: (payload) => request('/api/auth/profile', { method: 'PATCH', body: JSON.stringify(payload) }),
  },
  items: {
    list: (params) => request(`/api/items?${buildQueryString(params)}`),
    get: (id) => request(`/api/items/${encodeURIComponent(id)}`),
    timeline: (id) => request(`/api/items/${encodeURIComponent(id)}/timeline`),
    folderTree: () => request('/api/folders/tree'),
    createFolder: (payload) => request('/api/folders', { method: 'POST', body: JSON.stringify(payload) }),
    createFile: (payload) => request('/api/files/create', { method: 'POST', body: JSON.stringify(payload) }),
    patch: (id, payload) => request(`/api/items/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(payload) }),
    copy: (id) => request(`/api/items/${encodeURIComponent(id)}/copy`, { method: 'POST' }),
    saveContent: (id, content) =>
      request(`/api/items/${encodeURIComponent(id)}/content`, {
        method: 'PUT',
        body: JSON.stringify({ content }),
      }),
    trash: (ids) => request('/api/items/trash', { method: 'POST', body: JSON.stringify({ ids }) }),
    restore: (ids) => request('/api/items/restore', { method: 'POST', body: JSON.stringify({ ids }) }),
    deletePermanent: (ids) =>
      request('/api/items/permanent', { method: 'DELETE', body: JSON.stringify({ ids }) }),
    emptyBin: () => request('/api/bin/empty', { method: 'POST' }),
    getShares: (id) => request(`/api/items/${encodeURIComponent(id)}/shares`),
    addShare: (id, payload) =>
      request(`/api/items/${encodeURIComponent(id)}/shares`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }),
    removeShare: (id, shareId) =>
      request(`/api/items/${encodeURIComponent(id)}/shares/${encodeURIComponent(shareId)}`, {
        method: 'DELETE',
      }),
    contentUrl: (id, download = false) =>
      `/api/items/${encodeURIComponent(id)}/content${download ? '?download=1' : ''}`,
    batchDownloadUrl: (ids) =>
      `/api/items/download-zip?ids=${encodeURIComponent((ids || []).join(','))}`,
    readText: async (id) => {
      const res = await fetch(`/api/items/${encodeURIComponent(id)}/content`, { credentials: 'include' });
      if (!res.ok) throw new Error('Failed to load file contents');
      return res.text();
    },
  },
  storage: {
    get: (params) => request(`/api/storage?${buildQueryString(params)}`),
  },
  activities: {
    list: () => request('/api/activities'),
  },
  publicShare: {
    get: (token) => request(`/api/public/${encodeURIComponent(token)}`),
    contentUrl: (token, download = false) =>
      `/api/public/${encodeURIComponent(token)}/content${download ? '?download=1' : ''}`,
  },
};

export function uploadBatchWithProgress({ files, relativePaths = [], parentId = null, source = 'web_upload', onProgress }) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const formData = new FormData();
    if (parentId) formData.append('parentId', parentId);
    formData.append('source', source);
    if (relativePaths.length > 0) {
      formData.append('relativePaths', JSON.stringify(relativePaths));
    }
    for (const file of files) {
      formData.append('files', file, file.name);
    }

    const startedAt = Date.now();
    xhr.upload.onprogress = (event) => {
      if (!event.lengthComputable) return;
      const elapsedSec = Math.max(0.1, (Date.now() - startedAt) / 1000);
      onProgress?.({
        loaded: event.loaded,
        total: event.total,
        percent: Math.round((event.loaded / event.total) * 100),
        bytesPerSec: Math.round(event.loaded / elapsedSec),
      });
    };

    xhr.onload = () => {
      let data = null;
      try {
        data = xhr.responseText ? JSON.parse(xhr.responseText) : null;
      } catch {
        data = { error: 'Invalid upload response' };
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        resolve(data);
      } else {
        const err = new Error(data?.error || `Upload failed (${xhr.status})`);
        err.status = xhr.status;
        err.data = data;
        reject(err);
      }
    };

    xhr.onerror = () => reject(new Error('Network error while uploading'));
    xhr.onabort = () => reject(new Error('Upload cancelled'));
    xhr.open('POST', '/api/upload');
    xhr.withCredentials = true;
    xhr.send(formData);
  });
}
