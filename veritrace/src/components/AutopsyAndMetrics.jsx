import React, { useState } from 'react';
import { HardDriveDownload, CheckCircle2, Upload, BarChart3, FolderOpen } from 'lucide-react';

export function AutopsyPanel({
  cases = [],
  activeCaseId = '',
  onSelectCase,
  caseDetail,
  autopsyInfo,
  onExportAutopsy,
  onValidateAutopsyCsv,
}) {
  const [exportRes, setExportRes] = useState(null);
  const [exporting, setExporting] = useState(false);
  const [validationRes, setValidationRes] = useState(null);
  const [validating, setValidating] = useState(false);

  const caseId = caseDetail?.case?.id || '';

  const handleExport = async () => {
    if (!caseId) return;
    setExporting(true);
    try {
      const res = await onExportAutopsy(caseId);
      setExportRes(res);
    } finally {
      setExporting(false);
    }
  };

  const handleFileUpload = async (e) => {
    const file = e.target.files?.[0];
    if (!file || !caseId) return;
    setValidating(true);
    try {
      const res = await onValidateAutopsyCsv(caseId, file);
      setValidationRes(res);
    } finally {
      setValidating(false);
      e.target.value = '';
    }
  };

  const handleQuickCheck = async () => {
    if (!caseDetail || !caseId) return;
    setValidating(true);
    try {
      const headers = ['File Name', 'SHA256', 'Action', 'Verdict', 'Status'];
      const rows = caseDetail.events.map((ev) => {
        const isHighOrMed = ['high', 'medium', 'suspicious'].includes(String(ev.prediction).toLowerCase());
        return [
          ev.file_path.split('/').pop() || 'none',
          ev.file_sha256 || '',
          ev.action,
          ev.alert_level || ev.prediction,
          isHighOrMed ? 'Suspicious / Flagged' : 'Normal',
        ];
      });
      const csvText = [headers, ...rows]
        .map((r) => r.map((cell) => `"${String(cell).replace(/"/g, '""')}"`).join(','))
        .join('\n');
      const res = await onValidateAutopsyCsv(caseId, null, csvText);
      setValidationRes(res);
    } finally {
      setValidating(false);
    }
  };

  return (
    <div>
      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h3 style={{ margin: '0 0 6px' }}>What is Autopsy &amp; Why We Use It</h3>
            <p style={{ margin: 0, fontSize: 13.5, color: 'var(--text-sec)', lineHeight: 1.55, maxWidth: 820 }}>
              <strong>Autopsy</strong> is a free desktop digital forensics tool used to inspect files and verify evidence on a computer.
              Since desktop forensic software cannot connect directly to live cloud drives, VeriTrace packages your captured CloudTrace logs,
              SHA-256 hashes, and backed-up files into a clean folder and ZIP archive so you can open and double-check everything inside Autopsy.
            </p>
          </div>
          <span className={`badge ${autopsyInfo?.autopsy_installed ? 'badge-normal' : 'badge-warn'}`}>
            {autopsyInfo?.autopsy_installed ? 'Autopsy Desktop Installed' : 'Autopsy Optional on PC'}
          </span>
        </div>
      </div>

      <div className="card" style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          <FolderOpen size={17} color="var(--primary)" />
          <strong>Select Evidence Case:</strong>
          <select
            className="select-light"
            style={{ width: 320 }}
            value={activeCaseId}
            onChange={(e) => {
              setExportRes(null);
              setValidationRes(null);
              onSelectCase?.(e.target.value);
            }}
          >
            <option value="">{cases.length === 0 ? 'No captured cases yet' : 'Select a case...'}</option>
            {cases.map((c) => (
              <option key={c.id} value={c.id}>
                {c.id} — {c.suspicious_events} events
              </option>
            ))}
          </select>
        </div>
      </div>

      {!caseDetail ? (
        <div className="card" style={{ textAlign: 'center', padding: 36, color: 'var(--muted)' }}>
          Once CloudTrace activity is recorded into a case, select it above to prepare an evidence package for Autopsy.
        </div>
      ) : (
        <>
          <div className="card">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12 }}>
              <div>
                <h3 style={{ margin: '0 0 4px' }}>Step 1: Prepare Evidence Package ({caseId})</h3>
                <p style={{ margin: 0, fontSize: 13, color: 'var(--muted)' }}>
                  Creates an organized folder containing activity logs, file SHA-256 hashes, backed-up cloud files, and PDF evidence reports.
                </p>
              </div>

              <div style={{ display: 'flex', gap: 10 }}>
                <button type="button" className="btn btn-primary" onClick={handleExport} disabled={exporting}>
                  <HardDriveDownload size={16} />
                  <span>{exporting ? 'Preparing...' : 'Prepare Autopsy Package'}</span>
                </button>
                <a
                  href={`/api/cases/${encodeURIComponent(caseId)}/autopsy-zip`}
                  className="btn btn-outline"
                  style={{ textDecoration: 'none' }}
                >
                  Download ZIP
                </a>
              </div>
            </div>

            {exportRes && (
              <div style={{ marginTop: 14, padding: 14, borderRadius: 10, background: 'var(--surface-alt)', border: '1px solid var(--border)' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, fontWeight: 700, color: 'var(--success)', marginBottom: 8 }}>
                  <CheckCircle2 size={17} />
                  <span>Package Ready ({exportRes.hashset_count} verified file hashes included)</span>
                </div>
                <div style={{ fontSize: 12.5, lineHeight: 1.7 }}>
                  <div><strong>1. Open Autopsy</strong> and choose <em>Add Data Source -&gt; Logical Files</em>.</div>
                  <div><strong>2. Select Folder:</strong> <code className="mono">{exportRes.bundle_dir}</code></div>
                  <div><strong>ZIP Archive Checksum (SHA-256):</strong> <code className="mono">{exportRes.zip_sha256}</code></div>
                </div>
              </div>
            )}
          </div>

          <div className="card">
            <h3 style={{ margin: '0 0 6px' }}>Step 2: Cross-Check Results</h3>
            <p style={{ margin: '0 0 14px', fontSize: 13, color: 'var(--muted)' }}>
              Upload a CSV table exported from Autopsy (or run a quick check against this case&apos;s timeline) to confirm that every file hash and event matches.
            </p>

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
              <label className="btn btn-primary" style={{ cursor: 'pointer' }}>
                <Upload size={15} />
                <span>{validating ? 'Checking...' : 'Upload Autopsy CSV'}</span>
                <input type="file" accept=".csv" hidden onChange={handleFileUpload} />
              </label>

              <button type="button" className="btn btn-outline" onClick={handleQuickCheck} disabled={validating}>
                Run Quick Integrity Match
              </button>
            </div>

            {validationRes && (
              <div style={{ marginTop: 16 }}>
                <div className="kpi-grid">
                  <div className="kpi-card">
                    <div className="label">Precision</div>
                    <div className="val tabular">{(validationRes.precision * 100).toFixed(1)}%</div>
                  </div>
                  <div className="kpi-card">
                    <div className="label">Recall</div>
                    <div className="val tabular">{(validationRes.recall * 100).toFixed(1)}%</div>
                  </div>
                  <div className="kpi-card">
                    <div className="label">F1 Match Score</div>
                    <div className="val tabular" style={{ color: 'var(--primary)' }}>{(validationRes.f1_score * 100).toFixed(1)}%</div>
                  </div>
                  <div className="kpi-card">
                    <div className="label">Files Matched</div>
                    <div className="val tabular">{validationRes.matched_events_count}</div>
                    <div className="sub">out of {validationRes.autopsy_rows_parsed} rows</div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export function MetricsPanel({ baselineMetrics }) {
  const cm = baselineMetrics?.confusion_matrix || [[0, 0], [0, 0]];

  return (
    <div>
      {baselineMetrics && (
        <div className="card">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12 }}>
            <BarChart3 size={18} color="var(--primary)" />
            <h3 style={{ margin: 0 }}>
              Validation Metrics &amp; Error Rates ({baselineMetrics.test_size} test events / {baselineMetrics.dataset_size} corpus)
            </h3>
          </div>
          <div className="kpi-grid" style={{ marginBottom: 16 }}>
            <div className="kpi-card">
              <div className="label">Precision (PPV)</div>
              <div className="val tabular">{(baselineMetrics.precision * 100).toFixed(2)}%</div>
            </div>
            <div className="kpi-card">
              <div className="label">Recall (Sensitivity)</div>
              <div className="val tabular">{(baselineMetrics.recall * 100).toFixed(2)}%</div>
            </div>
            <div className="kpi-card">
              <div className="label">F1 Score</div>
              <div className="val tabular" style={{ color: 'var(--primary)' }}>{(baselineMetrics.f1_score * 100).toFixed(2)}%</div>
            </div>
            <div className="kpi-card">
              <div className="label">ROC-AUC</div>
              <div className="val tabular">{baselineMetrics.roc_auc.toFixed(4)}</div>
            </div>
          </div>

          <h4 style={{ margin: '8px 0 10px', fontSize: 13.5 }}>Attack Detection Confusion Matrix (Held-Out Validation)</h4>
          <div className="cm-grid">
            <div className="cm-cell">
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>True Negative (Non-Attack)</div>
              <div className="tabular" style={{ fontSize: 22, fontWeight: 700, color: 'var(--success)' }}>{cm[0][0]}</div>
            </div>
            <div className="cm-cell">
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>False Positive</div>
              <div className="tabular" style={{ fontSize: 22, fontWeight: 700, color: 'var(--warn)' }}>{cm[0][1]}</div>
            </div>
            <div className="cm-cell">
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>False Negative</div>
              <div className="tabular" style={{ fontSize: 22, fontWeight: 700, color: 'var(--danger)' }}>{cm[1][0]}</div>
            </div>
            <div className="cm-cell">
              <div style={{ fontSize: 11.5, color: 'var(--muted)' }}>True Positive (Attack Caught)</div>
              <div className="tabular" style={{ fontSize: 22, fontWeight: 700, color: 'var(--primary)' }}>{cm[1][1]}</div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
