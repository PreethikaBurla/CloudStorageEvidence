import React, { useEffect, useState } from 'react';
import {
  X,
  Download,
  ExternalLink,
  ShieldAlert,
  ShieldCheck,
  FileText,
} from 'lucide-react';
import { getAlertMeta } from '../utils/alerts.js';
import { formatSystemTime } from '../utils/formatTime.js';

export function AlertReportModal({ alertEvent, caseId, surroundingEvents, onClose }) {
  const [pdfUrl, setPdfUrl] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (!alertEvent) {
      setPdfUrl(null);
      setError('');
      return;
    }
    let active = true;
    let createdUrl = null;
    setLoading(true);
    setError('');

    fetch('/api/alerts/report.pdf', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: alertEvent,
        case_id: caseId || alertEvent.auto_case_id || null,
        surrounding_events: surroundingEvents || null,
      }),
    })
      .then(async (res) => {
        if (!res.ok) {
          const txt = await res.text();
          throw new Error(txt || `HTTP ${res.status}`);
        }
        return res.blob();
      })
      .then((blob) => {
        createdUrl = URL.createObjectURL(blob);
        if (active) {
          setPdfUrl(createdUrl);
        } else {
          URL.revokeObjectURL(createdUrl);
        }
      })
      .catch((err) => {
        if (active) setError(err.message || 'Failed to generate Forensic Examination Report PDF');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      if (createdUrl) URL.revokeObjectURL(createdUrl);
    };
  }, [alertEvent?.id, alertEvent?.seq, alertEvent?.timestamp, caseId]);

  if (!alertEvent) return null;

  const meta = getAlertMeta(alertEvent);

  const handleDownloadPdf = async () => {
    const res = await fetch('/api/alerts/report.pdf?download=1', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        event: alertEvent,
        case_id: caseId || alertEvent.auto_case_id || null,
        surrounding_events: surroundingEvents || null,
      }),
    });
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `VeriTrace_Forensic_Report_${alertEvent.action}_seq${alertEvent.seq || 'event'}.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  };

  return (
    <div className="report-modal-backdrop" role="dialog" aria-modal="true" aria-label="Digital Forensic Examination Report" onClick={onClose}>
      <div className="report-modal" onClick={(e) => e.stopPropagation()}>
        <div className="report-modal-header">
          <div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              <span className={`badge ${meta.badgeClass}`} style={{ fontSize: 12.5, padding: '4px 12px' }}>
                {meta.isAttack ? <ShieldAlert size={14} /> : <ShieldCheck size={14} />}
                <span>{meta.label} · {((alertEvent.risk_score || 0) * 100).toFixed(1)}%</span>
              </span>
              <h2 style={{ margin: 0, fontSize: 17.5, display: 'flex', alignItems: 'center', gap: 6 }}>
                <FileText size={18} color="var(--primary)" />
                <span>Digital Forensic Examination Report (PDF)</span>
              </h2>
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 4 }}>
              <strong>User:</strong> {alertEvent.user_email} &nbsp;|&nbsp;
              <strong>IP:</strong> <span className="mono">{alertEvent.ip_address}</span> &nbsp;|&nbsp;
              <strong>Action:</strong> <strong>{alertEvent.action}</strong> &nbsp;|&nbsp;
              <strong>Time (System):</strong> <span className="mono">{formatSystemTime(alertEvent.timestamp)}</span>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <button
              type="button"
              className="btn btn-primary"
              onClick={() => pdfUrl && window.open(pdfUrl, '_blank', 'noopener,noreferrer')}
              disabled={loading || !pdfUrl}
            >
              <ExternalLink size={14} />
              <span>Open PDF in New Tab</span>
            </button>
            <button type="button" className="btn btn-accent" onClick={handleDownloadPdf} disabled={loading}>
              <Download size={14} />
              <span>Download Evidence PDF</span>
            </button>
            <button type="button" className="btn btn-outline" onClick={onClose} title="Close PDF Report" aria-label="Close">
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="report-modal-body" style={{ padding: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
          {loading && (
            <div style={{ padding: 48, textAlign: 'center', color: 'var(--muted)' }}>
              Generating formal Digital Forensic Examination Report PDF...
            </div>
          )}

          {error && (
            <div className="legal-note" style={{ borderLeftColor: 'var(--danger)', background: 'var(--danger-soft)', color: 'var(--danger)' }}>
              {error}
            </div>
          )}

          {pdfUrl && !loading && (
            <iframe
              src={pdfUrl}
              title="Digital Forensic Examination Report PDF"
              style={{
                width: '100%',
                height: '74vh',
                border: '1px solid var(--border)',
                borderRadius: 10,
                background: '#ffffff',
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
}
