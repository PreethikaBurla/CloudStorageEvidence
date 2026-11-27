import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Cloud,
  Search,
  LayoutList,
  LayoutGrid,
  Info,
  Sun,
  Moon,
  Menu,
  X,
  UploadCloud,
  Trash2,
  Eye,
  Download,
  Share2,
  Star,
  Edit3,
  FolderInput,
  Copy,
  RotateCcw,
  AlertCircle,
  CheckCircle2,
  LogOut,
} from 'lucide-react';
import { api, uploadBatchWithProgress } from './api/client.js';
import { formatBytes, TEN_GB_BYTES } from './utils/format.js';
import { AuthPage } from './components/AuthPage.jsx';
import { PublicSharePage } from './components/PublicSharePage.jsx';
import { Sidebar } from './components/Sidebar.jsx';
import { FilterBar } from './components/FilterBar.jsx';
import { DriveItemsView } from './components/DriveItemsView.jsx';
import { StorageView } from './components/StorageView.jsx';
import { PreviewModal } from './components/PreviewModal.jsx';
import { DetailsDrawer } from './components/DetailsDrawer.jsx';
import { UploadTray } from './components/UploadTray.jsx';
import {
  NewFolderModal,
  NewDocumentModal,
  RenameModal,
  MoveModal,
  ShareModal,
  AccountModal,
  ConfirmModal,
} from './components/Modals.jsx';

async function readAllDirectoryEntries(dirReader) {
  const entries = [];
  while (true) {
    const batch = await new Promise((resolve, reject) => dirReader.readEntries(resolve, reject));
    if (!batch || batch.length === 0) break;
    entries.push(...batch);
  }
  return entries;
}

async function traverseEntry(entry, prefix = '') {
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
    const rel = prefix ? `${prefix}/${file.name}` : file.name;
    return [{ file, relativePath: rel }];
  }
  if (entry.isDirectory) {
    const reader = entry.createReader();
    const children = await readAllDirectoryEntries(reader);
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    const out = [];
    for (const child of children) {
      const nested = await traverseEntry(child, nextPrefix);
      out.push(...nested);
    }
    return out;
  }
  return [];
}

async function extractDroppedItems(dataTransfer) {
  const dtItems = Array.from(dataTransfer.items || []);
  const entries = dtItems.map((i) => i.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length > 0 && entries.some((e) => e.isDirectory)) {
    const results = [];
    for (const entry of entries) {
      const list = await traverseEntry(entry, '');
      results.push(...list);
    }
    return {
      files: results.map((r) => r.file),
      relativePaths: results.map((r) => r.relativePath),
      source: 'folder_upload',
    };
  }
  const files = Array.from(dataTransfer.files || []);
  return {
    files,
    relativePaths: [],
    source: 'web_upload',
  };
}

export default function App() {
  const [pathname, setPathname] = useState(() => window.location.pathname);
  const [authMode, setAuthMode] = useState(() =>
    window.location.pathname === '/signup' ? 'signup' : 'signin'
  );
  const [user, setUser] = useState(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [storage, setStorage] = useState(null);

  const [theme, setTheme] = useState(() => localStorage.getItem('nimbus_theme') || 'light');
  const [activeView, setActiveView] = useState('drive'); // drive | shared_with_me | shared_by_me | recent | starred | bin | storage
  const [currentParentId, setCurrentParentId] = useState(null);
  const [viewMode, setViewMode] = useState(() => localStorage.getItem('nimbus_view') || 'list');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');

  const [filters, setFilters] = useState({
    type: 'all',
    modified: 'any',
    modifiedFrom: '',
    modifiedTo: '',
    source: 'all',
    scope: '',
  });
  const [sort, setSort] = useState({
    sortBy: 'name',
    sortDir: 'asc',
    foldersFirst: true,
  });

  const [items, setItems] = useState([]);
  const [breadcrumbs, setBreadcrumbs] = useState([{ id: null, name: 'My Drive' }]);
  const [totalCount, setTotalCount] = useState(0);
  const [loadingItems, setLoadingItems] = useState(false);

  const [selectedIds, setSelectedIds] = useState([]);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [inspectorItem, setInspectorItem] = useState(null);
  const [activities, setActivities] = useState([]);

  const [liveConnected, setLiveConnected] = useState(false);
  const [activeClients, setActiveClients] = useState(1);
  const [refreshTrigger, setRefreshTrigger] = useState(0);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [uploads, setUploads] = useState([]);
  const [dragActive, setDragActive] = useState(false);
  const [toasts, setToasts] = useState([]);

  // Modals & context menu
  const [contextMenu, setContextMenu] = useState(null);
  const [previewItem, setPreviewItem] = useState(null);
  const [newFolderOpen, setNewFolderOpen] = useState(false);
  const [newDocOpen, setNewDocOpen] = useState(false);
  const [renameTarget, setRenameTarget] = useState(null);
  const [moveTargets, setMoveTargets] = useState(null);
  const [shareTarget, setShareTarget] = useState(null);
  const [accountOpen, setAccountOpen] = useState(false);
  const [confirmState, setConfirmState] = useState(null);

  const fileInputRef = useRef(null);
  const folderInputRef = useRef(null);
  const dragCounterRef = useRef(0);

  const notify = useCallback((message, type = 'info') => {
    const id = Math.random().toString(36).slice(2);
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    localStorage.setItem('nimbus_theme', theme);
  }, [theme]);

  useEffect(() => {
    localStorage.setItem('nimbus_view', viewMode);
  }, [viewMode]);

  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(searchInput.trim()), 200);
    return () => clearTimeout(t);
  }, [searchInput]);

  useEffect(() => {
    const onPopState = () => {
      const p = window.location.pathname;
      setPathname(p);
      if (p === '/signup') setAuthMode('signup');
      else if (p === '/signin') setAuthMode('signin');
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  // Check current session
  useEffect(() => {
    api.auth
      .me()
      .then((res) => {
        setUser(res.user);
        setStorage(res.storage);
      })
      .catch(() => {
        setUser(null);
      })
      .finally(() => setAuthChecking(false));
  }, []);

  // Real-time SSE connection
  useEffect(() => {
    if (!user) return undefined;
    const es = new EventSource('/api/events', { withCredentials: true });

    es.addEventListener('connected', (e) => {
      setLiveConnected(true);
      try {
        const payload = JSON.parse(e.data);
        if (payload.clientCount) setActiveClients(payload.clientCount);
      } catch {}
    });

    es.addEventListener('presence', (e) => {
      try {
        const payload = JSON.parse(e.data);
        if (payload.clientCount) setActiveClients(payload.clientCount);
      } catch {}
    });

    es.addEventListener('sync', (e) => {
      try {
        const payload = JSON.parse(e.data);
        if (payload.storage) setStorage(payload.storage);
      } catch {}
      setRefreshTrigger((n) => n + 1);
    });

    es.onerror = () => {
      setLiveConnected(false);
    };

    return () => {
      es.close();
      setLiveConnected(false);
    };
  }, [user?.id]);

  // Fetch items for current view
  useEffect(() => {
    if (!user || activeView === 'storage') return;
    let active = true;
    setLoadingItems(true);

    api.items
      .list({
        view: activeView,
        parentId: activeView === 'drive' ? currentParentId || 'root' : '',
        search: debouncedSearch,
        type: filters.type,
        modified: filters.modified,
        modifiedFrom: filters.modifiedFrom,
        modifiedTo: filters.modifiedTo,
        source: filters.source,
        scope: filters.scope,
        sortBy: sort.sortBy,
        sortDir: sort.sortDir,
        foldersFirst: sort.foldersFirst,
      })
      .then((res) => {
        if (!active) return;
        setItems(res.items || []);
        setBreadcrumbs(res.breadcrumbs || [{ id: null, name: 'My Drive' }]);
        setTotalCount(res.totalCount || 0);
        if (res.storage) setStorage(res.storage);
      })
      .catch((err) => {
        if (!active) return;
        if (err.status === 404 && currentParentId) {
          setCurrentParentId(null);
        }
      })
      .finally(() => {
        if (active) setLoadingItems(false);
      });

    return () => {
      active = false;
    };
  }, [
    user?.id,
    activeView,
    currentParentId,
    debouncedSearch,
    filters,
    sort,
    refreshTrigger,
  ]);

  // Fetch recent activities when inspector is open
  useEffect(() => {
    if (!user || !inspectorOpen) return;
    api.activities
      .list()
      .then((res) => setActivities(res.activities || []))
      .catch(() => {});
  }, [user?.id, inspectorOpen, refreshTrigger]);

  // Close context menu on outside click / Escape
  useEffect(() => {
    const onDown = () => setContextMenu(null);
    const onKey = (e) => {
      if (e.key === 'Escape') {
        setContextMenu(null);
        setSelectedIds([]);
      }
    };
    window.addEventListener('click', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('click', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, []);

  const switchAuthMode = (nextMode) => {
    setAuthMode(nextMode);
    const targetPath = nextMode === 'signup' ? '/signup' : '/signin';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
      setPathname(targetPath);
    }
  };

  const handleAuthSuccess = (res) => {
    setUser(res.user);
    setStorage(res.storage);
    setActiveView('drive');
    setCurrentParentId(null);
    if (window.location.pathname === '/signin' || window.location.pathname === '/signup') {
      window.history.pushState({}, '', '/');
      setPathname('/');
    }
    notify(`Signed in as ${res.user.name}`);
  };

  const handleSignOut = async () => {
    await api.auth.signout();
    setUser(null);
    setStorage(null);
    setItems([]);
    setAccountOpen(false);
    switchAuthMode('signin');
  };

  const handleDeleteAccount = async (password) => {
    await api.auth.deleteAccount(password);
    setUser(null);
    setStorage(null);
    setItems([]);
    setAccountOpen(false);
    switchAuthMode('signin');
    notify('Your CloudTrace account has been permanently deleted');
  };

  const handleNavigateView = (nextView) => {
    setActiveView(nextView);
    setSelectedIds([]);
    setInspectorItem(null);
    if (nextView === 'drive') {
      setSort({ sortBy: 'name', sortDir: 'asc', foldersFirst: true });
    } else if (nextView === 'recent') {
      setSort({ sortBy: 'modified_at', sortDir: 'desc', foldersFirst: false });
    } else if (nextView === 'bin') {
      setSort({ sortBy: 'trashed_at', sortDir: 'desc', foldersFirst: true });
    } else {
      setSort({ sortBy: 'name', sortDir: 'asc', foldersFirst: true });
    }
  };

  const startUpload = async (fileList, relativePaths = [], source = 'web_upload') => {
    const files = Array.from(fileList || []);
    if (files.length === 0) return;

    const batchId = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    const totalSize = files.reduce((acc, f) => acc + f.size, 0);
    const label =
      files.length === 1 ? files[0].name : `${files.length} files (${formatBytes(totalSize)})`;

    setUploads((prev) => [
      { id: batchId, label, loaded: 0, total: totalSize, percent: 0, bytesPerSec: 0, status: 'uploading' },
      ...prev,
    ]);

    const targetFolder = activeView === 'drive' ? currentParentId : null;
    try {
      const res = await uploadBatchWithProgress({
        files,
        relativePaths,
        parentId: targetFolder,
        source,
        onProgress: (p) => {
          setUploads((prev) =>
            prev.map((u) => (u.id === batchId ? { ...u, ...p } : u))
          );
        },
      });
      if (res.storage) setStorage(res.storage);
      setUploads((prev) =>
        prev.map((u) => (u.id === batchId ? { ...u, percent: 100, status: 'done' } : u))
      );
      setRefreshTrigger((n) => n + 1);
      notify(`Uploaded ${files.length === 1 ? `"${files[0].name}"` : `${files.length} items`}`);
    } catch (err) {
      setUploads((prev) =>
        prev.map((u) =>
          u.id === batchId ? { ...u, status: 'error', error: err.message } : u
        )
      );
      notify(err.message || 'Upload failed', 'error');
    }
  };

  const handleFileInputChange = (e) => {
    if (e.target.files?.length) {
      startUpload(e.target.files, [], 'web_upload');
    }
    e.target.value = '';
  };

  const handleFolderInputChange = (e) => {
    const files = Array.from(e.target.files || []);
    if (files.length > 0) {
      const relativePaths = files.map((f) => f.webkitRelativePath || f.name);
      startUpload(files, relativePaths, 'folder_upload');
    }
    e.target.value = '';
  };

  const handleWorkspaceDrop = async (e) => {
    if (e.dataTransfer.types.includes('application/x-nimbus-items')) return;
    e.preventDefault();
    dragCounterRef.current = 0;
    setDragActive(false);
    const extracted = await extractDroppedItems(e.dataTransfer);
    if (extracted.files.length > 0) {
      startUpload(extracted.files, extracted.relativePaths, extracted.source);
    }
  };

  const handleOpenItem = (item) => {
    if (item.isFolder) {
      setActiveView('drive');
      setCurrentParentId(item.id);
      setSelectedIds([]);
      setSearchInput('');
    } else {
      setInspectorItem(item);
      setPreviewItem(item);
    }
  };

  const handleDownload = (item) => {
    const url = api.items.contentUrl(item.id, true);
    const a = document.createElement('a');
    a.href = url;
    a.download = item.isFolder ? `${item.name}.zip` : item.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const handleDownloadBatch = (ids) => {
    if (!ids || ids.length === 0) return;
    if (ids.length === 1) {
      const one = items.find((i) => i.id === ids[0]);
      if (one) handleDownload(one);
      return;
    }
    const url = api.items.batchDownloadUrl(ids);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cloudtrace-selection.zip';
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const handleCreateFolder = async (name) => {
    try {
      const res = await api.items.createFolder({
        name,
        parentId: activeView === 'drive' ? currentParentId : null,
      });
      if (res.storage) setStorage(res.storage);
      setRefreshTrigger((n) => n + 1);
      notify(`Created folder "${name}"`);
    } catch (err) {
      notify(err.message || 'Failed to create folder', 'error');
      throw err;
    }
  };

  const handleCreateDocument = async (name, content) => {
    try {
      const res = await api.items.createFile({
        name,
        content,
        parentId: activeView === 'drive' ? currentParentId : null,
      });
      if (res.storage) setStorage(res.storage);
      setRefreshTrigger((n) => n + 1);
      notify(`Created "${res.item.name}"`);
    } catch (err) {
      notify(err.message || 'Failed to create file', 'error');
      throw err;
    }
  };

  const handleRename = async (id, newName) => {
    try {
      await api.items.patch(id, { name: newName });
      setRefreshTrigger((n) => n + 1);
      notify(`Renamed to "${newName}"`);
    } catch (err) {
      notify(err.message || 'Rename failed', 'error');
      throw err;
    }
  };

  const handleToggleStar = async (item) => {
    try {
      await api.items.patch(item.id, { isStarred: !item.isStarred });
      setRefreshTrigger((n) => n + 1);
      notify(item.isStarred ? `Removed "${item.name}" from Starred` : `Starred "${item.name}"`);
    } catch (err) {
      notify(err.message, 'error');
    }
  };

  const handleMoveItems = async (ids, targetParentId) => {
    try {
      for (const id of ids) {
        await api.items.patch(id, { parentId: targetParentId });
      }
      setSelectedIds([]);
      setRefreshTrigger((n) => n + 1);
      notify(`Moved ${ids.length === 1 ? 'item' : `${ids.length} items`}`);
    } catch (err) {
      notify(err.message || 'Move failed', 'error');
    }
  };

  const handleCopyItem = async (item) => {
    try {
      const res = await api.items.copy(item.id);
      if (res.storage) setStorage(res.storage);
      setRefreshTrigger((n) => n + 1);
      notify(`Created "${res.item.name}"`);
    } catch (err) {
      notify(err.message || 'Copy failed', 'error');
    }
  };

  const handleTrash = async (ids) => {
    try {
      const res = await api.items.trash(ids);
      if (res.storage) setStorage(res.storage);
      setSelectedIds([]);
      setRefreshTrigger((n) => n + 1);
      notify(`Moved ${ids.length === 1 ? 'item' : `${ids.length} items`} to Bin`);
    } catch (err) {
      notify(err.message || 'Failed to move to Bin', 'error');
    }
  };

  const handleRestore = async (ids) => {
    try {
      const res = await api.items.restore(ids);
      if (res.storage) setStorage(res.storage);
      setSelectedIds([]);
      setRefreshTrigger((n) => n + 1);
      notify(`Restored ${ids.length === 1 ? 'item' : `${ids.length} items`}`);
    } catch (err) {
      notify(err.message || 'Restore failed', 'error');
    }
  };

  const handleDeletePermanentPrompt = (ids) => {
    setConfirmState({
      title: 'Delete forever?',
      message: `Permanently delete ${ids.length === 1 ? 'this item' : `these ${ids.length} items`}? This cannot be undone and will immediately free up cloud storage.`,
      confirmLabel: 'Delete forever',
      onConfirm: async () => {
        const res = await api.items.deletePermanent(ids);
        if (res.storage) setStorage(res.storage);
        setSelectedIds([]);
        setRefreshTrigger((n) => n + 1);
        notify(`Permanently deleted (${formatBytes(res.freedBytes)} freed)`);
      },
    });
  };

  const handleEmptyBinPrompt = () => {
    setConfirmState({
      title: 'Empty Bin?',
      message: 'All files and folders in your Bin will be permanently erased, reclaiming all space they occupy in your 10 GB quota.',
      confirmLabel: 'Empty Bin',
      onConfirm: async () => {
        const res = await api.items.emptyBin();
        if (res.storage) setStorage(res.storage);
        setSelectedIds([]);
        setRefreshTrigger((n) => n + 1);
        notify(`Emptied Bin (${formatBytes(res.freedBytes)} reclaimed)`);
      },
    });
  };

  const openContextMenu = (e, item, fromButton = false) => {
    e.preventDefault();
    e.stopPropagation();
    setInspectorItem(item);
    const rect = fromButton ? e.currentTarget.getBoundingClientRect() : null;
    const rawX = rect ? rect.right - 200 : e.clientX;
    const rawY = rect ? rect.bottom + 4 : e.clientY;
    setContextMenu({
      item,
      x: Math.max(10, Math.min(rawX, window.innerWidth - 230)),
      y: Math.max(10, Math.min(rawY, window.innerHeight - 360)),
    });
  };

  // Public share route check
  if (pathname.startsWith('/share/')) {
    const token = pathname.slice('/share/'.length).split('/')[0];
    return (
      <PublicSharePage
        token={token}
        onBackToDrive={() => {
          window.history.pushState({}, '', '/');
          setPathname('/');
        }}
      />
    );
  }

  if (authChecking) {
    return (
      <div
        style={{
          height: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          gap: 12,
          color: 'var(--text-secondary)',
        }}
      >
        <Cloud size={28} color="var(--accent)" />
        <span style={{ fontSize: 16, fontWeight: 500 }}>Connecting to CloudTrace...</span>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthPage
        mode={authMode}
        onSwitchMode={switchAuthMode}
        onAuthSuccess={handleAuthSuccess}
      />
    );
  }

  const resetFilters = () => {
    setSearchInput('');
    setDebouncedSearch('');
    setFilters({ type: 'all', modified: 'any', modifiedFrom: '', modifiedTo: '', source: 'all', scope: '' });
  };

  const hasActiveFilterInSubfolder =
    activeView === 'drive' &&
    Boolean(currentParentId) &&
    (filters.type !== 'all' || filters.modified !== 'any' || filters.source !== 'all' || Boolean(debouncedSearch));

  return (
    <div className="app-shell">
      {/* Hidden native file & folder upload inputs */}
      <input
        ref={fileInputRef}
        type="file"
        multiple
        hidden
        onChange={handleFileInputChange}
      />
      <input
        ref={folderInputRef}
        type="file"
        multiple
        webkitdirectory=""
        directory=""
        hidden
        onChange={handleFolderInputChange}
      />

      {/* Top Navigation Bar */}
      <header className="topbar">
        <div className="topbar-left">
          <button
            type="button"
            className="icon-btn mobile-menu-btn"
            onClick={() => setMobileMenuOpen((o) => !o)}
            aria-label="Toggle sidebar"
          >
            <Menu size={20} />
          </button>

          <button
            type="button"
            className="brand-btn"
            onClick={() => {
              handleNavigateView('drive');
              setCurrentParentId(null);
            }}
          >
            <div
              style={{
                width: 34,
                height: 34,
                borderRadius: 10,
                background: 'linear-gradient(135deg, #4285f4, #1a73e8)',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
              }}
            >
              <Cloud size={20} color="#fff" />
            </div>
            <span>CloudTrace</span>
          </button>
        </div>

        <div className="search-wrap">
          <Search size={18} color="var(--text-muted)" />
          <input
            type="search"
            placeholder="Search in CloudTrace..."
            value={searchInput}
            onChange={(e) => setSearchInput(e.target.value)}
          />
          {searchInput && (
            <button
              type="button"
              className="icon-btn"
              style={{ width: 28, height: 28 }}
              onClick={() => setSearchInput('')}
              aria-label="Clear search"
            >
              <X size={16} />
            </button>
          )}
        </div>

        <div className="topbar-right">
          <div
            className={`live-pill ${liveConnected ? '' : 'offline'} hide-sm`}
            title={
              liveConnected
                ? `Real-time SSE connected (${activeClients} active browser session${activeClients > 1 ? 's' : ''})`
                : 'Reconnecting real-time sync...'
            }
          >
            <span className="live-dot" />
            <span>
              {liveConnected
                ? activeClients > 1
                  ? `Live · ${activeClients} tabs`
                  : 'Live Sync'
                : 'Syncing...'}
            </span>
          </div>

          <button
            type="button"
            className={`icon-btn ${inspectorOpen ? 'active' : ''}`}
            onClick={() => setInspectorOpen((v) => !v)}
            title="View details & activity"
            aria-label="Toggle details drawer"
          >
            <Info size={19} />
          </button>

          <button
            type="button"
            className="icon-btn"
            onClick={() => setTheme((t) => (t === 'light' ? 'dark' : 'light'))}
            title={theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode'}
            aria-label="Toggle theme"
          >
            {theme === 'light' ? <Moon size={19} /> : <Sun size={19} />}
          </button>

          <button
            type="button"
            className="avatar-btn"
            style={{ background: user.avatarColor || '#1a73e8' }}
            onClick={() => setAccountOpen(true)}
            title={`${user.name} (${user.email}) — Account & Delete Account`}
          >
            {user.name.charAt(0).toUpperCase()}
          </button>

          <button
            type="button"
            className="btn-secondary hide-sm"
            onClick={handleSignOut}
            style={{ padding: '6px 12px', fontSize: 13 }}
            title="Log out of CloudTrace"
          >
            <LogOut size={15} />
            <span>Log out</span>
          </button>
        </div>
      </header>

      {/* Main Content Body */}
      <div className="app-body">
        <Sidebar
          activeView={activeView}
          onNavigate={handleNavigateView}
          onNewFolder={() => setNewFolderOpen(true)}
          onNewDocument={() => setNewDocOpen(true)}
          onTriggerFileUpload={() => fileInputRef.current?.click()}
          onTriggerFolderUpload={() => folderInputRef.current?.click()}
          storage={storage}
          mobileOpen={mobileMenuOpen}
          onCloseMobile={() => setMobileMenuOpen(false)}
        />

        <main
          className="workspace"
          onDragEnter={(e) => {
            if (e.dataTransfer.types.includes('Files')) {
              dragCounterRef.current += 1;
              setDragActive(true);
            }
          }}
          onDragOver={(e) => {
            if (e.dataTransfer.types.includes('Files')) {
              e.preventDefault();
            }
          }}
          onDragLeave={() => {
            dragCounterRef.current = Math.max(0, dragCounterRef.current - 1);
            if (dragCounterRef.current === 0) setDragActive(false);
          }}
          onDrop={handleWorkspaceDrop}
        >
          {dragActive && (
            <div className="drop-overlay">
              <UploadCloud size={44} color="var(--accent)" />
              <strong style={{ fontSize: 18 }}>
                Drop files or folders to upload to{' '}
                {activeView === 'drive' && breadcrumbs.length > 0
                  ? breadcrumbs[breadcrumbs.length - 1].name
                  : 'My Drive'}
              </strong>
              <span style={{ fontSize: 13.5, color: 'var(--text-secondary)' }}>
                Supports any file type up to your 10 GB storage limit
              </span>
            </div>
          )}

          {activeView !== 'storage' && (
            <div className="workspace-header">
              <div className="header-top-row">
                <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>
                  {activeView === 'drive' && (
                    <span className="tabular">
                      {formatBytes(storage?.usedBytes || 0)} of{' '}
                      {formatBytes(storage?.quotaBytes || TEN_GB_BYTES, 0)} cloud storage used
                    </span>
                  )}
                  {activeView === 'bin' && (
                    <span className="tabular">
                      Bin holds {storage?.trashedItemCount || 0} deleted root item(s) occupying{' '}
                      {formatBytes(storage?.trashedBytes || 0)}
                    </span>
                  )}
                </div>

                <div className="view-controls">
                  <div className="segmented" role="group" aria-label="Layout view mode">
                    <button
                      type="button"
                      className={`seg-btn ${viewMode === 'list' ? 'active' : ''}`}
                      onClick={() => setViewMode('list')}
                      title="List view"
                    >
                      <LayoutList size={15} />
                      <span>List</span>
                    </button>
                    <button
                      type="button"
                      className={`seg-btn ${viewMode === 'grid' ? 'active' : ''}`}
                      onClick={() => setViewMode('grid')}
                      title="Grid view"
                    >
                      <LayoutGrid size={15} />
                      <span>Grid</span>
                    </button>
                  </div>
                </div>
              </div>

              <FilterBar
                filters={{ ...filters, search: debouncedSearch }}
                onChangeFilters={(patch) => setFilters((prev) => ({ ...prev, ...patch }))}
                onResetFilters={resetFilters}
                sort={sort}
                onChangeSort={(patch) => setSort((prev) => ({ ...prev, ...patch }))}
                showScopeToggle={hasActiveFilterInSubfolder}
                isBinView={activeView === 'bin'}
                totalCount={totalCount}
              />
            </div>
          )}

          <div className="workspace-scroll">
            {activeView === 'storage' ? (
              <StorageView
                storage={storage}
                refreshTrigger={refreshTrigger}
                globalSearch={debouncedSearch}
                onPreview={(item) => {
                  setInspectorItem(item);
                  setPreviewItem(item);
                }}
                onDownload={handleDownload}
                onTrash={handleTrash}
                onRestore={handleRestore}
                onDeletePermanent={handleDeletePermanentPrompt}
                onEmptyBin={handleEmptyBinPrompt}
                onSelectInspector={(item) => {
                  setInspectorItem(item);
                  setInspectorOpen(true);
                }}
              />
            ) : (
              <>
                {activeView === 'bin' && items.length > 0 && (
                  <div className="info-banner">
                    <span>
                      Deleted items stay in the Bin and continue counting toward your 10 GB storage until you
                      restore them or delete them forever.
                    </span>
                    <button type="button" className="btn-danger" onClick={handleEmptyBinPrompt}>
                      <Trash2 size={14} />
                      <span>Empty Bin</span>
                    </button>
                  </div>
                )}

                <DriveItemsView
                  view={activeView}
                  items={items}
                  breadcrumbs={breadcrumbs}
                  viewMode={viewMode}
                  selectedIds={selectedIds}
                  onToggleSelect={(id) =>
                    setSelectedIds((prev) =>
                      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
                    )
                  }
                  onSelectAll={() => setSelectedIds(items.map((i) => i.id))}
                  onClearSelection={() => setSelectedIds([])}
                  onSetSelectedIds={setSelectedIds}
                  onOpenItem={handleOpenItem}
                  onContextMenu={openContextMenu}
                  onToggleStar={handleToggleStar}
                  onDownload={handleDownload}
                  onDownloadBatch={handleDownloadBatch}
                  onShare={(item) => setShareTarget(item)}
                  onTrash={handleTrash}
                  onRestore={handleRestore}
                  onDeletePermanent={handleDeletePermanentPrompt}
                  onMoveSelected={(ids) => setMoveTargets(ids)}
                  onNavigateBreadcrumb={(folderId) => {
                    setCurrentParentId(folderId);
                    setSelectedIds([]);
                  }}
                  onMoveItems={handleMoveItems}
                  sort={sort}
                  onChangeSort={(patch) => setSort((prev) => ({ ...prev, ...patch }))}
                  loading={loadingItems}
                />
              </>
            )}
          </div>
        </main>

        {inspectorOpen && (
          <DetailsDrawer
            item={inspectorItem}
            activities={activities}
            refreshTrigger={refreshTrigger}
            onClose={() => setInspectorOpen(false)}
          />
        )}
      </div>

      {/* Context Menu */}
      {contextMenu && (
        <div
          className="context-menu"
          style={{ left: contextMenu.x, top: contextMenu.y }}
          onClick={(e) => e.stopPropagation()}
        >
          {contextMenu.item.isTrashed ? (
            <>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  const target = contextMenu.item;
                  setContextMenu(null);
                  handleRestore([target.id]);
                }}
              >
                <RotateCcw size={16} color="var(--accent)" />
                <span>Restore</span>
              </button>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setInspectorItem(contextMenu.item);
                  setInspectorOpen(true);
                  setContextMenu(null);
                }}
              >
                <Info size={16} />
                <span>File info</span>
              </button>
              <div className="dropdown-divider" />
              <button
                type="button"
                className="dropdown-item danger"
                onClick={() => {
                  const target = contextMenu.item;
                  setContextMenu(null);
                  handleDeletePermanentPrompt([target.id]);
                }}
              >
                <Trash2 size={16} />
                <span>Delete forever</span>
              </button>
            </>
          ) : (
            <>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  const target = contextMenu.item;
                  setContextMenu(null);
                  handleOpenItem(target);
                }}
              >
                <Eye size={16} />
                <span>{contextMenu.item.isFolder ? 'Open folder' : 'Preview'}</span>
              </button>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  const target = contextMenu.item;
                  setContextMenu(null);
                  handleDownload(target);
                }}
              >
                <Download size={16} />
                <span>{contextMenu.item.isFolder ? 'Download as ZIP' : 'Download'}</span>
              </button>
              {contextMenu.item.isOwner && (
                <>
                  <button
                    type="button"
                    className="dropdown-item"
                    onClick={() => {
                      setShareTarget(contextMenu.item);
                      setContextMenu(null);
                    }}
                  >
                    <Share2 size={16} />
                    <span>Share</span>
                  </button>
                  <button
                    type="button"
                    className="dropdown-item"
                    onClick={() => {
                      const target = contextMenu.item;
                      setContextMenu(null);
                      handleToggleStar(target);
                    }}
                  >
                    <Star size={16} />
                    <span>{contextMenu.item.isStarred ? 'Remove from Starred' : 'Add to Starred'}</span>
                  </button>
                  <div className="dropdown-divider" />
                  <button
                    type="button"
                    className="dropdown-item"
                    onClick={() => {
                      setRenameTarget(contextMenu.item);
                      setContextMenu(null);
                    }}
                  >
                    <Edit3 size={16} />
                    <span>Rename</span>
                  </button>
                  <button
                    type="button"
                    className="dropdown-item"
                    onClick={() => {
                      setMoveTargets([contextMenu.item.id]);
                      setContextMenu(null);
                    }}
                  >
                    <FolderInput size={16} />
                    <span>Move to</span>
                  </button>
                </>
              )}
              {!contextMenu.item.isFolder && (
                <button
                  type="button"
                  className="dropdown-item"
                  onClick={() => {
                    const target = contextMenu.item;
                    setContextMenu(null);
                    handleCopyItem(target);
                  }}
                >
                  <Copy size={16} />
                  <span>Make a copy</span>
                </button>
              )}
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setInspectorItem(contextMenu.item);
                  setInspectorOpen(true);
                  setContextMenu(null);
                }}
              >
                <Info size={16} />
                <span>File info</span>
              </button>
              {contextMenu.item.isOwner && (
                <>
                  <div className="dropdown-divider" />
                  <button
                    type="button"
                    className="dropdown-item danger"
                    onClick={() => {
                      const target = contextMenu.item;
                      setContextMenu(null);
                      handleTrash([target.id]);
                    }}
                  >
                    <Trash2 size={16} />
                    <span>Move to Bin</span>
                  </button>
                </>
              )}
            </>
          )}
        </div>
      )}

      {/* Modals */}
      {previewItem && (
        <PreviewModal
          item={previewItem}
          filesList={items}
          onSelectFile={(nextItem) => {
            setPreviewItem(nextItem);
            setInspectorItem(nextItem);
          }}
          onClose={() => setPreviewItem(null)}
          onDownload={handleDownload}
          onShare={(it) => setShareTarget(it)}
          onSavedContent={(res) => {
            if (res.item) setPreviewItem(res.item);
            if (res.storage) setStorage(res.storage);
            setRefreshTrigger((n) => n + 1);
          }}
          onNotify={notify}
        />
      )}

      {newFolderOpen && (
        <NewFolderModal onClose={() => setNewFolderOpen(false)} onSubmit={handleCreateFolder} />
      )}

      {newDocOpen && (
        <NewDocumentModal onClose={() => setNewDocOpen(false)} onSubmit={handleCreateDocument} />
      )}

      {renameTarget && (
        <RenameModal
          item={renameTarget}
          onClose={() => setRenameTarget(null)}
          onSubmit={handleRename}
        />
      )}

      {moveTargets && (
        <MoveModal
          itemIds={moveTargets}
          onClose={() => setMoveTargets(null)}
          onMove={handleMoveItems}
        />
      )}

      {shareTarget && (
        <ShareModal
          item={shareTarget}
          onClose={() => setShareTarget(null)}
          onNotify={notify}
        />
      )}

      {accountOpen && (
        <AccountModal
          user={user}
          storage={storage}
          onClose={() => setAccountOpen(false)}
          onProfileUpdated={(updatedUser) => {
            setUser(updatedUser);
            notify('Profile updated');
          }}
          onSignOut={handleSignOut}
          onDeleteAccount={handleDeleteAccount}
        />
      )}

      {confirmState && (
        <ConfirmModal
          title={confirmState.title}
          message={confirmState.message}
          confirmLabel={confirmState.confirmLabel}
          onClose={() => setConfirmState(null)}
          onConfirm={confirmState.onConfirm}
        />
      )}

      <UploadTray
        uploads={uploads}
        onDismissAll={() => setUploads([])}
        onDismissOne={(id) => setUploads((prev) => prev.filter((u) => u.id !== id))}
      />

      {/* Toast Notifications */}
      {toasts.length > 0 && (
        <div className="toast-stack" role="status" aria-live="polite">
          {toasts.map((t) => (
            <div key={t.id} className={`toast ${t.type === 'error' ? 'error' : ''}`}>
              {t.type === 'error' ? <AlertCircle size={17} /> : <CheckCircle2 size={17} color="#81c995" />}
              <span>{t.message}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
