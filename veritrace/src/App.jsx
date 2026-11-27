import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  Home,
  LayoutGrid,
  FileText,
  FolderKanban,
  Bell,
  Search,
  Activity,
  ArchiveRestore,
  HardDrive,
  Settings,
  HelpCircle,
  Power,
  RefreshCw,
  ShieldCheck,
  Download,
  LogOut,
  Trash2,
  Menu,
  X,
} from 'lucide-react';
import { VaultPanel } from './components/VaultPanel.jsx';
import { AutopsyPanel, MetricsPanel } from './components/AutopsyAndMetrics.jsx';
import { AlertReportModal } from './components/AlertReportModal.jsx';
import { AuthPage } from './components/AuthPage.jsx';
import { RetrievedFilesPanel } from './components/RetrievedFilesPanel.jsx';
import { AccountModal } from './components/AccountModal.jsx';
import { getAlertMeta, getEventAlertLevel, isAlertEvent } from './utils/alerts.js';
import { formatSystemTime, getSystemTimezoneLabel } from './utils/formatTime.js';

async function apiJson(url, opts = {}) {
  const res = await fetch(url, {
    credentials: 'include',
    headers: {
      ...(opts.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(opts.headers || {}),
    },
    ...opts,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    throw new Error(data?.detail || data?.error || `HTTP ${res.status}`);
  }
  return data;
}

const NAV_GROUPS = [
  {
    section: null,
    items: [
      { id: 'home', label: 'Home', icon: Home },
      { id: 'dashboards', label: 'Dashboards', icon: LayoutGrid },
      { id: 'overview', label: 'Overview', icon: FileText },
    ],
  },
  {
    section: 'INVESTIGATION',
    items: [
      { id: 'cases', label: 'Cases', icon: FolderKanban },
      { id: 'alerts', label: 'Alerts', icon: Bell, showAlertBadge: true },
      { id: 'activities', label: 'Activities', icon: Activity },
      { id: 'retrieved', label: 'Retrieved Files', icon: ArchiveRestore, showRetrievedBadge: true },
    ],
  },
  {
    section: 'MANAGE',
    items: [
      { id: 'autopsy', label: 'Autopsy Cases', icon: HardDrive },
      { id: 'settings', label: 'Settings', icon: Settings },
      { id: 'help', label: 'Help', icon: HelpCircle },
    ],
  },
];

const PAGE_META = {
  home: {
    title: 'Home · CloudTrace Live Activity',
    sub: 'Every Action Leaves Evidence. Real-time activity monitored from your connected CloudTrace account.',
  },
  dashboards: {
    title: 'Dashboards · Evaluation & Metrics',
    sub: 'Model Precision, Recall, F1 Score, Confusion Matrix, and CloudTrace verification metrics.',
  },
  overview: {
    title: 'Overview · Cloud Integrity Summary',
    sub: 'CloudTrace file integrity, last modifier tracking, and admissibility documentation.',
  },
  cases: {
    title: 'Investigation · Forensic Cases by Attack Type',
    sub: 'Grouped CloudTrace incidents with downloadable Court-Disclosure PDF Digital Forensic Examination Reports.',
  },
  alerts: {
    title: 'Investigation · CloudTrace Security Alerts',
    sub: 'Alerts generated exclusively from real activity performed inside your CloudTrace account.',
  },
  activities: {
    title: 'Activities · Evidence Vault & File Audit',
    sub: 'Who entered and modified CloudTrace files (username, IP, system timestamps, SHA-256) and Chain of Custody.',
  },
  retrieved: {
    title: 'Investigation · Retrieved CloudTrace Files',
    sub: 'Deleted CloudTrace files automatically backed up to VeriTrace with SHA-256 verification and download access.',
  },
  autopsy: {
    title: 'Manage · Autopsy Cases',
    sub: 'Export your captured CloudTrace evidence into a simple package to double-check inside Autopsy.',
  },
  settings: {
    title: 'Settings · CloudTrace Account Connection',
    sub: 'Manage live monitoring and forensic capture for your CloudTrace account.',
  },
  help: {
    title: 'Help · VeriTrace Methodology & Evidence Guide',
    sub: 'Every Action Leaves Evidence — how VeriTrace monitors CloudTrace and generates PDF Evidence Reports.',
  },
};

const ATTACK_CATEGORY_DEFS = [
  { id: 'all', label: 'All Case Incidents' },
  { id: 'content_modify', label: 'Content Modification Attacks' },
  { id: 'mass_delete', label: 'Mass Deletion Attacks (5+)' },
  { id: 'mass_download', label: 'Mass Download Attacks (5+)' },
  { id: 'brute_force', label: 'Failed Login / Brute-Force' },
  { id: 'sharing', label: 'Sharing & Public Link Alerts' },
  { id: 'copy', label: 'File Copy Alerts' },
  { id: 'small_delete', label: 'File Deletions (1–4)' },
  { id: 'small_download', label: 'File Downloads (1–4)' },
  { id: 'rename', label: 'File Renames' },
  { id: 'move', label: 'File Moves' },
  { id: 'normal', label: 'Normal Activity' },
];

function classifyCaseAttackCategory(ev) {
  const act = String(ev?.action || '').toLowerCase();
  const lvl = getEventAlertLevel(ev);

  if (act === 'file_modify_content' || act === 'file_modify' || act === 'file_edit') {
    return 'content_modify';
  }
  if (act === 'file_delete' || act === 'file_delete_permanent' || act === 'bin_empty') {
    return lvl === 'HIGH' ? 'mass_delete' : 'small_delete';
  }
  if (act === 'file_download' || act === 'batch_download' || act === 'folder_zip_download') {
    return lvl === 'HIGH' ? 'mass_download' : 'small_download';
  }
  if (act === 'login_failed') {
    return 'brute_force';
  }
  if (['file_share', 'file_unshare', 'share_public', 'public_link_download', 'public_link_access'].includes(act)) {
    return 'sharing';
  }
  if (act === 'file_copy') {
    return 'copy';
  }
  if (act === 'file_rename' || act === 'file_rename_move') {
    return 'rename';
  }
  if (act === 'file_move') {
    return 'move';
  }
  if (lvl === 'NONE') {
    return 'normal';
  }
  return 'small_delete';
}

function getAlertSeenKey(ev) {
  return String(ev?.raw_message || `${ev?.timestamp || ''}|${ev?.action || ''}|${ev?.file_path || ''}|${ev?.user_email || ''}`);
}

function getRetrievedSeenKey(f) {
  return String(f?.id || `${f?.file_name || ''}|${f?.sha256 || ''}|${f?.deleted_at || ''}`);
}

export default function App() {
  const [authMode, setAuthMode] = useState(() =>
    window.location.pathname === '/signup' ? 'signup' : 'signin'
  );
  const [user, setUser] = useState(null);
  const [authChecking, setAuthChecking] = useState(true);
  const [accountOpen, setAccountOpen] = useState(false);

  const [navId, setNavId] = useState('home');
  const navIdRef = useRef('home');
  useEffect(() => {
    navIdRef.current = navId;
  }, [navId]);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [health, setHealth] = useState(null);
  const [watchConnected, setWatchConnected] = useState(false);

  const [liveEvents, setLiveEvents] = useState([]);
  const [cloudItems, setCloudItems] = useState([]);
  const [retrievedFiles, setRetrievedFiles] = useState([]);
  const [loadingRetrieved, setLoadingRetrieved] = useState(false);
  const [seenAlertKeys, setSeenAlertKeys] = useState(() => new Set());
  const [seenRetrievedKeys, setSeenRetrievedKeys] = useState(() => new Set());
  const [seenLoaded, setSeenLoaded] = useState(false);
  const [liveMeta, setLiveMeta] = useState({
    totalEvents: 0,
    suspiciousCount: 0,
    attackCount: 0,
    mediumCount: 0,
    lowCount: 0,
    chainVerification: null,
  });

  const [cases, setCases] = useState([]);
  const [activeCaseId, setActiveCaseId] = useState('');
  const [caseDetail, setCaseDetail] = useState(null);
  const [caseAttackTab, setCaseAttackTab] = useState('all');

  const [verdictFilter, setVerdictFilter] = useState('all');
  const [searchFilter, setSearchFilter] = useState('');

  const [togglingWatch, setTogglingWatch] = useState(false);
  const [reportTargetEvent, setReportTargetEvent] = useState(null);
  const [toast, setToast] = useState(null);

  const localTzLabel = getSystemTimezoneLabel();

  const notify = useCallback((message, isError = false) => {
    setToast({ message, isError });
    setTimeout(() => setToast(null), 4500);
  }, []);

  useEffect(() => {
    const onPop = () => {
      const p = window.location.pathname;
      if (p === '/signup') setAuthMode('signup');
      else if (p === '/signin') setAuthMode('signin');
    };
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  useEffect(() => {
    apiJson('/api/auth/me')
      .then((res) => setUser(res.user || null))
      .catch(() => setUser(null))
      .finally(() => setAuthChecking(false));
  }, []);

  const switchAuthMode = (nextMode) => {
    setAuthMode(nextMode);
    const targetPath = nextMode === 'signup' ? '/signup' : '/signin';
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, '', targetPath);
    }
  };

  const loadRetrievedFiles = useCallback(() => {
    setLoadingRetrieved(true);
    apiJson('/api/retrieved-files')
      .then((res) => setRetrievedFiles(res.files || []))
      .catch(() => {})
      .finally(() => setLoadingRetrieved(false));
  }, []);

  const loadLiveSnapshot = useCallback(() => {
    if (!user?.email) return;
    apiJson(`/api/cloud/live?email=${encodeURIComponent(user.email)}&limit=200`)
      .then((live) => {
        setLiveEvents(live.events || []);
        setCloudItems(live.items || []);
        setLiveMeta({
          totalEvents: live.totalEvents || 0,
          suspiciousCount: live.suspiciousCount || 0,
          attackCount: live.attackCount || 0,
          mediumCount: live.mediumCount || 0,
          lowCount: live.lowCount || 0,
          chainVerification: live.chainVerification || null,
        });
      })
      .catch(() => {});
  }, [user?.email]);

  const refreshAll = useCallback(() => {
    if (!user) return;
    apiJson('/api/health')
      .then((h) => {
        setHealth(h);
        setWatchConnected(Boolean(h.watch_connected));
      })
      .catch(() => {});

    apiJson('/api/user/seen')
      .then((s) => {
        setSeenAlertKeys(new Set(s?.alerts || []));
        setSeenRetrievedKeys(new Set(s?.retrieved || []));
        setSeenLoaded(true);
      })
      .catch(() => setSeenLoaded(true));

    apiJson('/api/cases')
      .then((caseList) => {
        const list = caseList.cases || [];
        setCases(list);
        setActiveCaseId((prev) => (prev && list.some((c) => c.id === prev) ? prev : (list[0]?.id ?? '')));
      })
      .catch(() => {});

    loadLiveSnapshot();
    loadRetrievedFiles();
  }, [user, loadLiveSnapshot, loadRetrievedFiles]);

  useEffect(() => {
    if (user) refreshAll();
  }, [user, refreshAll]);

  useEffect(() => {
    if (!user || !activeCaseId) {
      setCaseDetail(null);
      return;
    }
    apiJson(`/api/cases/${encodeURIComponent(activeCaseId)}`)
      .then((res) => {
        setCaseDetail(res);
        setCaseAttackTab('all');
      })
      .catch(() => {});
  }, [user, activeCaseId]);

  useEffect(() => {
    if (!user) return undefined;
    let caseRefreshTimer = null;
    const es = new EventSource('/api/monitor/stream', { withCredentials: true });
    es.addEventListener('watch_status', (e) => {
      try {
        const st = JSON.parse(e.data);
        setWatchConnected(Boolean(st.connected));
      } catch {}
    });
    es.addEventListener('retrieved_backup', (e) => {
      try {
        const payload = JSON.parse(e.data);
        const backed = payload.files || [];
        if (backed.length > 0) {
          loadRetrievedFiles();
          notify(`Backed up ${backed.length} deleted CloudTrace file(s) to Retrieved Files`);
        }
      } catch {}
    });
    es.addEventListener('forensic_alert', (e) => {
      try {
        const ev = JSON.parse(e.data);
        const lvl = getEventAlertLevel(ev);
        const isAtk = lvl === 'HIGH';
        setLiveEvents((prev) => [ev, ...prev].slice(0, 200));
        setLiveMeta((prev) => ({
          ...prev,
          totalEvents: prev.totalEvents + 1,
          suspiciousCount: prev.suspiciousCount + (lvl === 'HIGH' || lvl === 'MEDIUM' ? 1 : 0),
          attackCount: (prev.attackCount || 0) + (isAtk ? 1 : 0),
          mediumCount: (prev.mediumCount || 0) + (lvl === 'MEDIUM' ? 1 : 0),
          lowCount: (prev.lowCount || 0) + (lvl === 'LOW' ? 1 : 0),
        }));
        if (ev.auto_case_id) {
          setActiveCaseId((prev) => prev || ev.auto_case_id);
          clearTimeout(caseRefreshTimer);
          caseRefreshTimer = setTimeout(() => {
            apiJson('/api/cases').then((c) => setCases(c.cases || [])).catch(() => {});
            apiJson(`/api/cases/${encodeURIComponent(ev.auto_case_id)}`).then((d) => setCaseDetail(d)).catch(() => {});
          }, 600);
        }
        if (lvl === 'HIGH' || lvl === 'MEDIUM') {
          notify(
            lvl === 'HIGH'
              ? `ATTACK DETECTED IN CLOUDTRACE (HIGH): ${ev.action} by ${ev.user_email} (${ev.ip_address})`
              : `MEDIUM ALERT IN CLOUDTRACE: ${ev.action} by ${ev.user_email} (${ev.ip_address})`,
            lvl === 'HIGH'
          );
        }
      } catch {}
    });
    return () => {
      clearTimeout(caseRefreshTimer);
      es.close();
    };
  }, [user, notify, loadRetrievedFiles]);

  const resetSessionWorkspaceState = () => {
    setNavId('home');
    setActiveCaseId('');
    setLiveEvents([]);
    setCloudItems([]);
    setRetrievedFiles([]);
    setCases([]);
    setCaseDetail(null);
    setSeenAlertKeys(new Set());
    setSeenRetrievedKeys(new Set());
    setSeenLoaded(false);
    setLiveMeta({
      totalEvents: 0,
      suspiciousCount: 0,
      attackCount: 0,
      mediumCount: 0,
      lowCount: 0,
      chainVerification: null,
    });
  };

  const handleAuthSuccess = (res) => {
    resetSessionWorkspaceState();
    setUser(res.user);
    if (window.location.pathname === '/signin' || window.location.pathname === '/signup') {
      window.history.pushState({}, '', '/');
    }
    notify(`Signed in as ${res.user.name} (${res.user.email})`);
  };

  const handleSignOut = async () => {
    await fetch('/api/auth/signout', { method: 'POST', credentials: 'include' }).catch(() => {});
    resetSessionWorkspaceState();
    setUser(null);
    setAccountOpen(false);
    switchAuthMode('signin');
  };

  const handleDeleteAccount = async (password) => {
    await apiJson('/api/auth/account', {
      method: 'DELETE',
      body: JSON.stringify({ password }),
    });
    resetSessionWorkspaceState();
    setUser(null);
    setAccountOpen(false);
    switchAuthMode('signin');
    notify('Your VeriTrace account has been permanently deleted');
  };

  const handleRemoveRetrievedBackup = async (backup) => {
    try {
      await apiJson(`/api/retrieved-files/${encodeURIComponent(backup.id)}`, { method: 'DELETE' });
      setRetrievedFiles((prev) => prev.filter((f) => f.id !== backup.id));
      notify(`Removed backup record for "${backup.file_name}"`);
    } catch (err) {
      notify(err.message || 'Failed to remove backup', true);
    }
  };

  const handleToggleCloudWatch = async (nextEnabled) => {
    setTogglingWatch(true);
    try {
      const res = await apiJson('/api/cloud/watch', {
        method: 'POST',
        body: JSON.stringify({
          enabled: nextEnabled,
          target_account: 'all',
        }),
      });
      setWatchConnected(Boolean(res.connected));
      if (nextEnabled) {
        loadLiveSnapshot();
        loadRetrievedFiles();
        notify('Connected to CloudTrace account — Every action is now monitored & preserved.');
      } else {
        setLiveEvents([]);
        setCloudItems([]);
        setLiveMeta({ totalEvents: 0, suspiciousCount: 0, attackCount: 0, mediumCount: 0, lowCount: 0, chainVerification: null });
        notify('Disconnected from CloudTrace account — Activity will NOT be monitored or recorded.');
      }
      apiJson('/api/health').then((h) => setHealth(h)).catch(() => {});
    } catch (err) {
      notify(err.message, true);
    } finally {
      setTogglingWatch(false);
    }
  };

  const handleVerifyIntegrity = async (caseId) => {
    const res = await apiJson(`/api/cases/${encodeURIComponent(caseId)}/verify`, { method: 'POST' });
    const updated = await apiJson(`/api/cases/${encodeURIComponent(caseId)}`);
    setCaseDetail(updated);
    notify(res.all_valid ? 'All preserved artifacts verified UNCHANGED (SHA-256 match)' : 'Integrity mismatch detected!', !res.all_valid);
    return res;
  };

  const handleExportAutopsy = async (caseId) => {
    const res = await apiJson(`/api/cases/${encodeURIComponent(caseId)}/autopsy-export`, { method: 'POST' });
    const updated = await apiJson(`/api/cases/${encodeURIComponent(caseId)}`);
    setCaseDetail(updated);
    notify('Autopsy Logical Evidence Bundle & PDF Reports exported!');
    return res;
  };

  const handleValidateAutopsyCsv = async (caseId, fileObj, csvText = null) => {
    if (csvText !== null) {
      return apiJson(`/api/cases/${encodeURIComponent(caseId)}/autopsy-validate-text`, {
        method: 'POST',
        body: JSON.stringify({ csv_text: csvText }),
      });
    }
    const fd = new FormData();
    fd.append('file', fileObj);
    return apiJson(`/api/cases/${encodeURIComponent(caseId)}/autopsy-validate`, {
      method: 'POST',
      body: fd,
    });
  };

  const handleDownloadAlertPdf = async (ev, download = true) => {
    try {
      const cid = navId === 'cases' ? activeCaseId : ev.auto_case_id || null;
      const res = await fetch(`/api/alerts/report.pdf${download ? '?download=1' : ''}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ event: ev, case_id: cid, surrounding_events: baseEvents }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      if (download) {
        const a = document.createElement('a');
        a.href = url;
        a.download = `VeriTrace_Evidence_Report_${ev.action}_seq${ev.seq || 'event'}.pdf`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 10000);
      } else {
        window.open(url, '_blank', 'noopener,noreferrer');
        setTimeout(() => URL.revokeObjectURL(url), 60000);
      }
    } catch (err) {
      notify(err.message || 'Failed to generate Evidence PDF', true);
    }
  };

  const caseEvents = caseDetail?.events || [];
  const caseCategoryCounts = caseEvents.reduce((acc, ev) => {
    const cat = classifyCaseAttackCategory(ev);
    acc[cat] = (acc[cat] || 0) + 1;
    return acc;
  }, {});

  const baseEvents =
    navId === 'home'
      ? liveEvents
      : navId === 'alerts'
      ? (liveEvents.length > 0 ? liveEvents : caseEvents).filter((e) => isAlertEvent(e))
      : navId === 'cases'
      ? caseEvents.filter((e) => caseAttackTab === 'all' || classifyCaseAttackCategory(e) === caseAttackTab)
      : caseEvents.length > 0
      ? caseEvents
      : liveEvents;

  const filteredEvents = baseEvents.filter((e) => {
    const lvl = getEventAlertLevel(e);
    if (verdictFilter === 'alerts' && lvl === 'NONE') return false;
    if (verdictFilter === 'high' && lvl !== 'HIGH') return false;
    if (verdictFilter === 'medium' && lvl !== 'MEDIUM') return false;
    if (verdictFilter === 'low' && lvl !== 'LOW') return false;
    if (verdictFilter === 'normal' && lvl !== 'NONE') return false;
    if (searchFilter.trim()) {
      const q = searchFilter.trim().toLowerCase();
      const hay = `${e.user_email} ${e.ip_address} ${e.action} ${e.file_path} ${(e.reasons || []).join(' ')}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const activeAlerts = liveEvents.filter((e) => isAlertEvent(e));
  const unseenAlertKeysToMark = activeAlerts.filter((ev) => !seenAlertKeys.has(getAlertSeenKey(ev))).map(getAlertSeenKey);
  const unseenRetrievedKeysToMark = retrievedFiles.filter((f) => !seenRetrievedKeys.has(getRetrievedSeenKey(f))).map(getRetrievedSeenKey);
  const unseenAlertCount = seenLoaded ? unseenAlertKeysToMark.length : 0;
  const unseenRetrievedCount = seenLoaded ? unseenRetrievedKeysToMark.length : 0;

  useEffect(() => {
    if (!user || !seenLoaded) return;
    if (navId === 'alerts' && unseenAlertKeysToMark.length > 0) {
      const keys = [...unseenAlertKeysToMark];
      setSeenAlertKeys((prev) => {
        const next = new Set(prev);
        keys.forEach((k) => next.add(k));
        return next;
      });
      apiJson('/api/user/mark-seen', {
        method: 'POST',
        body: JSON.stringify({ section: 'alerts', keys }),
      }).catch(() => {});
    }
    if (navId === 'retrieved' && unseenRetrievedKeysToMark.length > 0) {
      const keys = [...unseenRetrievedKeysToMark];
      setSeenRetrievedKeys((prev) => {
        const next = new Set(prev);
        keys.forEach((k) => next.add(k));
        return next;
      });
      apiJson('/api/user/mark-seen', {
        method: 'POST',
        body: JSON.stringify({ section: 'retrieved', keys }),
      }).catch(() => {});
    }
  }, [user, seenLoaded, navId, unseenAlertKeysToMark.length, unseenRetrievedKeysToMark.length]);

  const pageInfo = PAGE_META[navId] || PAGE_META.home;

  const renderEventsTable = (tableTitle) => (
    <div>
      {!watchConnected && (navId === 'home' || navId === 'alerts') && (
        <div className="card" style={{ borderLeft: '4px solid var(--warn)', background: 'var(--warn-soft)' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
            <div>
              <strong style={{ color: '#92400e' }}>Cloud Monitoring is Currently OFF</strong>
              <div style={{ fontSize: 13, color: '#78350f', marginTop: 2 }}>
                Activity in your CloudTrace account is NOT monitored or recorded. Click &quot;Connect to Cloud&quot; to start watching and recording evidence.
              </div>
            </div>
            <button type="button" className="btn btn-connect-on" onClick={() => handleToggleCloudWatch(true)} disabled={togglingWatch}>
              <Power size={15} />
              <span>{togglingWatch ? 'Connecting...' : 'Connect to Cloud'}</span>
            </button>
          </div>
        </div>
      )}

      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginBottom: 12, flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <h3 style={{ margin: 0, fontSize: 15.5 }}>{tableTitle}</h3>
            <button type="button" className="btn btn-outline" style={{ padding: '5px 9px' }} onClick={refreshAll} title="Refresh">
              <RefreshCw size={14} />
            </button>
          </div>

          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative' }}>
              <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--muted)' }} />
              <input
                type="search"
                className="input"
                style={{ paddingLeft: 30, width: 205 }}
                placeholder="Filter username, IP, file..."
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
              />
            </div>
            <select className="select-light" style={{ width: 195 }} value={verdictFilter} onChange={(e) => setVerdictFilter(e.target.value)}>
              <option value="all">All Events ({filteredEvents.length})</option>
              <option value="alerts">All Alerts (High/Med/Low)</option>
              <option value="high">High Alerts · Attacks Only</option>
              <option value="medium">Medium Alerts Only</option>
              <option value="low">Low Alerts Only</option>
              <option value="normal">Normal Only</option>
            </select>
          </div>
        </div>

        {filteredEvents.length === 0 ? (
          <div style={{ padding: '36px 16px', textAlign: 'center', color: 'var(--muted)' }}>
            {watchConnected
              ? navId === 'alerts'
                ? 'No security alerts triggered by your CloudTrace account yet.'
                : navId === 'cases'
                  ? caseAttackTab === 'all'
                    ? 'No incidents recorded in this case yet.'
                    : `No ${ATTACK_CATEGORY_DEFS.find((d) => d.id === caseAttackTab)?.label || 'attack'} cases detected yet.`
                  : 'Connected to CloudTrace account — perform actions in CloudTrace to see live activity here.'
              : 'Cloud Watch is OFF — turn ON "Connect to Cloud" to monitor your CloudTrace account.'}
          </div>
        ) : (
          <div className="table-wrap" style={{ maxHeight: 580, overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time ({localTzLabel})</th>
                  <th>Username / Actor</th>
                  <th>IP Address</th>
                  <th>Action</th>
                  <th>Target File</th>
                  <th>Alert Level / Verdict</th>
                  <th>Detection Reason</th>
                  <th>Forensic Evidence PDF</th>
                </tr>
              </thead>
              <tbody>
                {filteredEvents.map((ev) => {
                  const meta = getAlertMeta(ev);
                  return (
                    <tr key={`${ev.id}-${ev.seq}`}>
                      <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                        {formatSystemTime(ev.timestamp)}
                      </td>
                      <td style={{ fontWeight: 600 }}>{ev.user_email}</td>
                      <td className="mono" style={{ fontSize: 12 }}>{ev.ip_address}</td>
                      <td><strong>{ev.action}</strong></td>
                      <td className="mono" style={{ fontSize: 12, maxWidth: 190, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }} title={ev.file_path}>
                        {ev.file_path}
                      </td>
                      <td>
                        <span className={`badge ${meta.badgeClass}`}>
                          {meta.shortLabel} · {(ev.risk_score * 100).toFixed(0)}%
                        </span>
                      </td>
                      <td style={{ fontSize: 12, color: 'var(--text-sec)', maxWidth: 230 }}>
                        {ev.reasons?.[0]}
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'nowrap' }}>
                          <button
                            type="button"
                            className={`btn btn-xs ${meta.level !== 'NONE' ? 'btn-primary' : 'btn-outline'}`}
                            onClick={() => setReportTargetEvent(ev)}
                            title="View Court-Disclosure Forensic Examination Report PDF"
                          >
                            <FileText size={12} />
                            <span>View PDF</span>
                          </button>
                          <button
                            type="button"
                            className="btn btn-xs btn-outline"
                            onClick={() => handleDownloadAlertPdf(ev, true)}
                            title="Download Forensic Examination Report PDF"
                          >
                            <Download size={12} />
                            <span>PDF</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );

  if (authChecking) {
    return (
      <div style={{ height: '100vh', display: 'flex', alignItems: 'center', justifyContent: 'center', gap: 12, color: 'var(--muted)' }}>
        <ShieldCheck size={28} color="var(--primary)" />
        <span style={{ fontSize: 16, fontWeight: 500 }}>Verifying VeriTrace session...</span>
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

  return (
    <div className="soc-shell">
      <aside className={`soc-sidebar ${mobileNavOpen ? 'open' : ''}`}>
        <div className="soc-brand">
          <div className="soc-brand-icon">
            <ShieldCheck size={19} />
          </div>
          <div>
            <div className="soc-brand-name">VeriTrace</div>
            <div className="soc-brand-sub">Every Action Leaves Evidence.</div>
          </div>
          <button
            type="button"
            className="btn btn-outline mobile-nav-btn"
            style={{ marginLeft: 'auto', padding: 5 }}
            onClick={() => setMobileNavOpen(false)}
          >
            <X size={16} />
          </button>
        </div>

        <nav aria-label="VeriTrace Sidebar Navigation">
          {NAV_GROUPS.map((grp, gi) => (
            <div key={gi}>
              {grp.section && <div className="nav-section-label">{grp.section}</div>}
              {grp.items.map((item) => {
                const Icon = item.icon;
                const isActive = navId === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    className={`soc-nav-item ${isActive ? 'active' : ''}`}
                    onClick={() => {
                      setNavId(item.id);
                      setMobileNavOpen(false);
                    }}
                  >
                    <Icon size={17} />
                    <span>{item.label}</span>
                    {item.showAlertBadge && unseenAlertCount > 0 && (
                      <span className="soc-nav-badge tabular" title={`${unseenAlertCount} new unread alert(s)`}>
                        {unseenAlertCount}
                      </span>
                    )}
                    {item.showRetrievedBadge && unseenRetrievedCount > 0 && (
                      <span
                        className="soc-nav-badge tabular"
                        style={{ background: 'var(--primary-soft)', color: 'var(--primary)' }}
                        title={`${unseenRetrievedCount} new backed-up deleted file(s)`}
                      >
                        {unseenRetrievedCount}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          ))}
        </nav>

        <div style={{ marginTop: 'auto', paddingTop: 14, borderTop: '1px solid var(--border)', fontSize: 12, color: 'var(--muted)' }}>
          <div style={{ fontWeight: 600, color: 'var(--text-sec)', marginBottom: 4 }}>Cloud Connection</div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontWeight: 600, color: watchConnected ? 'var(--success)' : 'var(--muted)' }}>
            <span
              style={{
                width: 8,
                height: 8,
                borderRadius: '50%',
                background: watchConnected ? 'var(--success)' : 'var(--muted)',
              }}
            />
            <span>{watchConnected ? `Connected: ${user.email}` : 'CloudTrace account disconnected'}</span>
          </div>
        </div>
      </aside>

      <div className="soc-main">
        <header className="soc-topbar">
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <button type="button" className="btn btn-outline mobile-nav-btn" onClick={() => setMobileNavOpen(true)}>
              <Menu size={17} />
            </button>
            <div className="soc-topbar-title">
              <h2>{pageInfo.title}</h2>
              <span>{pageInfo.sub}</span>
            </div>
          </div>

          <div className="soc-topbar-controls">
            <div className={`watch-pill ${watchConnected ? 'on' : 'off'}`}>
              {watchConnected && <span className="pulse-dot" />}
              <span>{watchConnected ? `Connected to CloudTrace (${user.email})` : 'Cloud Watch: OFF'}</span>
            </div>

            <button
              type="button"
              className={`btn ${watchConnected ? 'btn-danger-outline' : 'btn-connect-on'}`}
              onClick={() => handleToggleCloudWatch(!watchConnected)}
              disabled={togglingWatch}
            >
              <Power size={15} />
              <span>
                {togglingWatch
                  ? 'Updating...'
                  : watchConnected
                  ? 'Disconnect Cloud'
                  : 'Connect to Cloud'}
              </span>
            </button>

            <button
              type="button"
              className="avatar-btn"
              style={{ background: user.avatarColor || '#1d4ed8' }}
              onClick={() => setAccountOpen(true)}
              title={`${user.name} (${user.email}) — Account & Delete Account`}
            >
              {(user.name || 'V').charAt(0).toUpperCase()}
            </button>

            <button
              type="button"
              className="btn btn-outline"
              onClick={handleSignOut}
              title="Log out of VeriTrace"
            >
              <LogOut size={15} />
              <span>Log out</span>
            </button>
          </div>
        </header>

        <div className="soc-scroll">
          <div className="kpi-grid">
            <div className="kpi-card">
              <div className="label">CloudTrace Account</div>
              <div className="val" style={{ fontSize: 16, wordBreak: 'break-all', color: watchConnected ? 'var(--success)' : 'var(--muted)' }}>
                {watchConnected ? user.email : 'DISCONNECTED'}
              </div>
              <div className="sub">{watchConnected ? 'Connected to CloudTrace account' : 'Monitoring paused'}</div>
            </div>
            <div className="kpi-card">
              <div className="label">Monitored Events</div>
              <div className="val tabular">{liveMeta.totalEvents}</div>
              <div className="sub">Real CloudTrace activity while ON</div>
            </div>
            <div className="kpi-card">
              <div className="label">Security Alerts</div>
              <div className="val tabular" style={{ color: (liveMeta.attackCount || 0) > 0 ? 'var(--danger)' : liveMeta.suspiciousCount > 0 ? 'var(--warn)' : 'var(--success)' }}>
                {activeAlerts.length}
              </div>
              <div className="sub">
                {unseenAlertCount > 0 ? `${unseenAlertCount} new unread · ` : ''}
                {liveMeta.attackCount || 0} High Attacks · {liveMeta.mediumCount || 0} Medium · {liveMeta.lowCount || 0} Low
              </div>
            </div>
            <div className="kpi-card">
              <div className="label">Model F1 Score</div>
              <div className="val tabular" style={{ color: 'var(--primary)' }}>
                {((health?.baseline_metrics?.f1_score ?? 0) * 100).toFixed(1)}%
              </div>
              <div className="sub">Validated forensic classification score</div>
            </div>
          </div>

          {navId === 'home' && (
            <div>
              <div className="card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 14 }}>
                <div>
                  <h3 style={{ margin: '0 0 4px' }}>CloudTrace Activity Monitor</h3>
                  <p style={{ margin: 0, fontSize: 13, color: 'var(--muted)' }}>
                    {watchConnected
                      ? 'Connected to the CloudTrace account: all user actions in CloudTrace appear here in real time and security events automatically preserve digital evidence.'
                      : 'Monitoring OFF: activity performed inside your CloudTrace account is not monitored or recorded until you click Connect to Cloud.'}
                  </p>
                </div>
                <button
                  type="button"
                  className={`btn ${watchConnected ? 'btn-danger-outline' : 'btn-connect-on'}`}
                  onClick={() => handleToggleCloudWatch(!watchConnected)}
                  disabled={togglingWatch}
                >
                  <Power size={15} />
                  <span>{watchConnected ? 'Disconnect Cloud' : 'Connect to Cloud'}</span>
                </button>
              </div>
              {renderEventsTable('Live Activity Performed in CloudTrace Account')}
            </div>
          )}

          {navId === 'alerts' && renderEventsTable('Flagged Alerts & Attacks from CloudTrace Account')}

          {navId === 'cases' && (
            <div>
              <div className="card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                  <strong>Active Forensic Case:</strong>
                  <select
                    className="select-light"
                    style={{ width: 320 }}
                    value={activeCaseId}
                    onChange={(e) => setActiveCaseId(e.target.value)}
                  >
                    <option value="">{cases.length === 0 ? 'No cases generated yet (waiting for CloudTrace activity)' : 'Select a preserved case...'}</option>
                    {cases.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.id} — {c.suspicious_events}/{c.total_events} flagged
                      </option>
                    ))}
                  </select>
                </div>

                {caseDetail && (
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <a
                      href={`/api/cases/${encodeURIComponent(caseDetail.case.id)}/report.pdf`}
                      target="_blank"
                      rel="noreferrer"
                      className="btn btn-primary"
                      style={{ textDecoration: 'none' }}
                    >
                      <FileText size={15} />
                      <span>Open Forensic Disclosure (PDF)</span>
                    </a>
                    <a
                      href={`/api/cases/${encodeURIComponent(caseDetail.case.id)}/report.pdf?download=1`}
                      className="btn btn-outline"
                      style={{ textDecoration: 'none' }}
                    >
                      <Download size={15} />
                      <span>Download Case PDF</span>
                    </a>
                    <a
                      href={`/api/cases/${encodeURIComponent(caseDetail.case.id)}/report.json`}
                      className="btn btn-outline"
                      style={{ textDecoration: 'none' }}
                    >
                      Download JSON
                    </a>
                  </div>
                )}
              </div>

              {caseDetail && (
                <div className="attack-tabs" role="tablist" aria-label="Attack and Alert Type Tabs">
                  {ATTACK_CATEGORY_DEFS.filter(
                    (def) => def.id === 'all' || (caseCategoryCounts[def.id] || 0) > 0
                  ).map((def) => {
                    const cnt = def.id === 'all' ? caseEvents.length : caseCategoryCounts[def.id] || 0;
                    const active = caseAttackTab === def.id;
                    return (
                      <button
                        key={def.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className={`attack-tab-btn ${active ? 'active' : ''}`}
                        onClick={() => setCaseAttackTab(def.id)}
                      >
                        <span>{def.label}</span>
                        <span className="attack-tab-count tabular">{cnt}</span>
                      </button>
                    );
                  })}
                </div>
              )}

              {renderEventsTable(
                `Case Forensic Timeline (${ATTACK_CATEGORY_DEFS.find((d) => d.id === caseAttackTab)?.label || 'All Incidents'})`
              )}
            </div>
          )}

          {navId === 'overview' && (
            <div>
              <div className="legal-note">
                <strong>Legal Admissibility &amp; Evidence Integrity:</strong> VeriTrace records SHA-256 digests, actor emails,
                IP addresses, timestamps, and chain-of-custody entries designed to <strong>support legal admissibility</strong>.
                Full forensic examination disclosures in PDF format allow investigators to verify and present findings; formal
                admissibility depends on legal rules, proper handling, and judicial review.
              </div>
              <div className="card">
                <h3 style={{ margin: '0 0 12px' }}>CloudTrace File Integrity &amp; Last Modifier</h3>
                {cloudItems.length === 0 ? (
                  <p style={{ color: 'var(--muted)', margin: 0 }}>
                    {watchConnected ? 'No cloud files found in your CloudTrace account.' : 'Connect to Cloud to inspect CloudTrace file hashes and modifiers.'}
                  </p>
                ) : (
                  <div className="table-wrap">
                    <table className="data-table">
                      <thead>
                        <tr>
                          <th>File Path</th>
                          <th>Owner</th>
                          <th>Last Modified By</th>
                          <th>Last Modified IP</th>
                          <th>Modified At ({localTzLabel})</th>
                          <th>SHA-256</th>
                          <th>Disk Integrity</th>
                        </tr>
                      </thead>
                      <tbody>
                        {cloudItems.map((it) => (
                          <tr key={it.id}>
                            <td className="mono">{it.pathString}</td>
                            <td>{it.ownerEmail}</td>
                            <td>{it.lastModifiedByEmail}</td>
                            <td className="mono">{it.lastModifiedIp}</td>
                            <td className="mono" style={{ fontSize: 12 }}>{formatSystemTime(it.modifiedAt)}</td>
                            <td className="mono" style={{ fontSize: 11 }}>{(it.diskSha256 || it.dbSha256 || '—').slice(0, 20)}</td>
                            <td>
                              <span className={`badge ${it.integrityStatus === 'tampered' ? 'badge-suspicious' : it.integrityStatus === 'verified' ? 'badge-normal' : 'badge-info'}`}>
                                {String(it.integrityStatus).toUpperCase()}
                              </span>
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {navId === 'activities' && (
            <VaultPanel caseDetail={caseDetail} onVerifyIntegrity={handleVerifyIntegrity} />
          )}

          {navId === 'retrieved' && (
            <RetrievedFilesPanel
              files={retrievedFiles}
              loading={loadingRetrieved}
              onRefresh={loadRetrievedFiles}
              onRemoveBackup={handleRemoveRetrievedBackup}
            />
          )}

          {navId === 'autopsy' && (
            <AutopsyPanel
              cases={cases}
              activeCaseId={activeCaseId}
              onSelectCase={setActiveCaseId}
              caseDetail={caseDetail}
              autopsyInfo={health?.autopsy}
              onExportAutopsy={handleExportAutopsy}
              onValidateAutopsyCsv={handleValidateAutopsyCsv}
            />
          )}

          {navId === 'dashboards' && (
            <MetricsPanel baselineMetrics={health?.baseline_metrics} />
          )}

          {navId === 'settings' && (
            <div style={{ display: 'grid', gap: 16, maxWidth: 680 }}>
              <div className="card">
                <h3 style={{ margin: '0 0 12px' }}>CloudTrace Account Connection</h3>
                <p style={{ margin: '0 0 16px', fontSize: 13.5, color: 'var(--text-sec)' }}>
                  Status: <strong>{watchConnected ? 'Connected to the CloudTrace account' : 'Disconnected from CloudTrace account'}</strong>.
                  When enabled, every action inside your CloudTrace account is monitored, deleted files are backed up automatically, and SHA-256 chain of custody is recorded.
                </p>
                <button
                  type="button"
                  className={`btn ${watchConnected ? 'btn-danger-outline' : 'btn-connect-on'}`}
                  onClick={() => handleToggleCloudWatch(!watchConnected)}
                  disabled={togglingWatch}
                >
                  <Power size={15} />
                  <span>{watchConnected ? 'Disconnect Cloud (Stop Recording)' : 'Connect to Cloud (Start Monitoring)'}</span>
                </button>
              </div>

              <div className="card">
                <h3 style={{ margin: '0 0 8px' }}>VeriTrace Account</h3>
                <p style={{ margin: '0 0 14px', fontSize: 13.5, color: 'var(--text-sec)' }}>
                  Signed in as <strong>{user.name}</strong> ({user.email}). Manage your profile, log out, or permanently delete your VeriTrace account.
                </p>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                  <button type="button" className="btn btn-outline" onClick={handleSignOut}>
                    <LogOut size={15} />
                    <span>Log Out</span>
                  </button>
                  <button type="button" className="btn btn-danger-outline" onClick={() => setAccountOpen(true)}>
                    <Trash2 size={15} />
                    <span>Manage / Delete Account</span>
                  </button>
                </div>
              </div>
            </div>
          )}

          {navId === 'help' && (
            <div className="card" style={{ lineHeight: 1.65 }}>
              <h3 style={{ marginTop: 0 }}>VeriTrace — Every Action Leaves Evidence.</h3>
              <ol style={{ paddingLeft: 20 }}>
                <li><strong>Connect to CloudTrace Account:</strong> Toggle <em>Connect to Cloud</em> ON to monitor your CloudTrace account. While OFF, cloud activities are not monitored or recorded.</li>
                <li>
                  <strong>3-Level Alert &amp; Attack Classification:</strong>
                  <ul style={{ marginTop: 6, marginBottom: 6 }}>
                    <li><strong style={{ color: 'var(--danger)' }}>HIGH Level (Considered ATTACKS):</strong> Deleting many files (5+ files, folder delete with 5+ files, or Bin empty of 5+ files), modifying file content (<span className="mono">file_edit</span>), downloading many files at once (5+ files / batch ZIP / folder ZIP), or 4+ failed logins in 5 minutes.</li>
                    <li><strong style={{ color: 'var(--warn)' }}>MEDIUM Level Alerts:</strong> Deleting 2–4 files (or permanent delete of &lt;5 files), sharing files (<span className="mono">share_user</span>, public link, public download), copying files (<span className="mono">file_copy</span>), downloading a couple of files (2–4 files), or 2–3 failed logins.</li>
                    <li><strong style={{ color: '#1d4ed8' }}>LOW Level Alerts:</strong> Deleting 1 file to Bin, renaming a file/folder (<span className="mono">file_rename</span>), moving a file/folder (<span className="mono">file_move</span>), downloading 1 file, or 1 failed login attempt.</li>
                  </ul>
                </li>
                <li><strong>PDF Digital Forensic Examination Reports:</strong> Click <em>View PDF</em> or <em>PDF</em> on any incident or attack row—or open a Case disclosure—to inspect full XAI attributions, SHA-256 intake &amp; custody digests, timeline progression, and legal admissibility disclosures inside the PDF report.</li>
                <li><strong>Autopsy / Sleuth Kit Validation:</strong> Export the Logical Evidence Bundle (<span className="mono">sleuthkit_bodyfile.txt</span>, hashsets, preserved files, and PDF disclosures) and cross-validate exported CSVs.</li>
              </ol>
            </div>
          )}
        </div>
      </div>

      {accountOpen && (
        <AccountModal
          user={user}
          onClose={() => setAccountOpen(false)}
          onProfileUpdated={(updated) => {
            setUser(updated);
            notify('Profile updated');
          }}
          onSignOut={handleSignOut}
          onDeleteAccount={handleDeleteAccount}
        />
      )}

      <AlertReportModal
        alertEvent={reportTargetEvent}
        caseId={navId === 'cases' ? activeCaseId : reportTargetEvent?.auto_case_id}
        surroundingEvents={baseEvents}
        onClose={() => setReportTargetEvent(null)}
      />

      {toast && <div className={`toast ${toast.isError ? 'error' : ''}`}>{toast.message}</div>}
    </div>
  );
}
