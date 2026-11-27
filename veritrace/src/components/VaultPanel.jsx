import React, { useState } from 'react';
import { ShieldCheck, CheckCircle2, AlertTriangle, Lock, FileText } from 'lucide-react';
import { getAlertMeta } from '../utils/alerts.js';
import { formatSystemTime } from '../utils/formatTime.js';

export function VaultPanel({ caseDetail, onVerifyIntegrity }) {
  const [verifying, setVerifying] = useState(false);
  const [verifyRes, setVerifyRes] = useState(null);

  if (!caseDetail) {
    return (
      <div className="card" style={{ textAlign: 'center', padding: 40, color: 'var(--muted)' }}>
        Collect evidence from your CloudTrace account to inspect the preserved Evidence Vault and Chain of Custody.
      </div>
    );
  }

  const { case: c, artifacts, custody, events } = caseDetail;
  const modificationEvents = events.filter((e) =>
    [
      'file_upload',
      'folder_upload',
      'file_create',
      'file_modify_content',
      'file_modify',
      'file_rename',
      'file_move',
      'file_rename_move',
      'file_copy',
      'file_delete',
      'file_delete_permanent',
      'bin_empty',
      'file_download',
      'batch_download',
      'folder_zip_download',
      'share_public',
      'file_share',
    ].includes(e.action)
  );

  const handleVerify = async () => {
    setVerifying(true);
    try {
      const res = await onVerifyIntegrity(c.id);
      setVerifyRes(res);
    } finally {
      setVerifying(false);
    }
  };

  const displayArtifacts = verifyRes?.artifacts || artifacts;

  return (
    <div>
      <div className="legal-note">
        <strong>Admissibility &amp; Chain-of-Custody Notice:</strong> Evidence preservation, SHA-256 cryptographic hashing,
        immutable custody logs, and formal PDF Forensic Examination Reports are designed to <strong>support legal admissibility</strong>.
        Formal admissibility in legal proceedings depends on applicable rules of evidence, proper handling, authenticated chain of custody, and judicial review.
      </div>

      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, marginBottom: 14 }}>
          <div>
            <h3 style={{ margin: 0, display: 'flex', alignItems: 'center', gap: 8 }}>
              <Lock size={18} color="var(--primary)" />
              <span>Evidence Vault &amp; SHA-256 Integrity ({c.id})</span>
            </h3>
            <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 4 }}>
              Bundle Manifest SHA-256: <code className="mono">{c.bundle_sha256}</code>
            </div>
          </div>

          <button type="button" className="btn btn-primary" onClick={handleVerify} disabled={verifying}>
            <ShieldCheck size={16} />
            <span>{verifying ? 'Re-hashing Artifacts...' : 'Verify SHA-256 Integrity'}</span>
          </button>
        </div>

        {verifyRes && (
          <div
            style={{
              padding: '10px 14px',
              borderRadius: 8,
              marginBottom: 14,
              background: verifyRes.all_valid ? 'var(--success-soft)' : 'var(--danger-soft)',
              color: verifyRes.all_valid ? 'var(--success)' : 'var(--danger)',
              fontWeight: 600,
              fontSize: 13.5,
              display: 'flex',
              alignItems: 'center',
              gap: 8,
            }}
          >
            {verifyRes.all_valid ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}
            <span>
              {verifyRes.all_valid
                ? `All ${verifyRes.artifacts.length} preserved artifacts verified UNCHANGED at ${verifyRes.verified_at}`
                : 'Integrity mismatch detected on one or more preserved artifacts!'}
            </span>
          </div>
        )}

        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Artifact</th>
                <th>Type</th>
                <th>Size (Bytes)</th>
                <th>Recorded SHA-256</th>
                <th>Verification Status</th>
              </tr>
            </thead>
            <tbody>
              {displayArtifacts.map((a) => (
                <tr key={a.id}>
                  <td className="mono" style={{ fontWeight: 600, maxWidth: 220, wordBreak: 'break-word' }}>{a.artifact_name}</td>
                  <td><span className="badge badge-info">{a.artifact_type}</span></td>
                  <td className="tabular">{a.size_bytes.toLocaleString()}</td>
                  <td className="mono" style={{ fontSize: 11, maxWidth: 250, wordBreak: 'break-all' }}>{a.sha256}</td>
                  <td>
                    <span className={`badge ${a.status === 'TAMPERED' || a.status === 'MISSING' ? 'badge-suspicious' : 'badge-normal'}`}>
                      {a.status || (c.chain_valid ? 'PRESERVED' : 'CHECK')}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* File Entry & Modification Evidence Table (Who entered & modified with IP & Timestamps) */}
      <div className="card">
        <h3 style={{ margin: '0 0 12px', display: 'flex', alignItems: 'center', gap: 8 }}>
          <FileText size={18} color="#0f766e" />
          <span>File Access, Entry &amp; Modification Evidence (Who, IP, Timestamp, Hash)</span>
        </h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Timestamp ({formatSystemTime ? 'System' : 'UTC'})</th>
                <th>Who Entered / Modified</th>
                <th>IP Address</th>
                <th>Action</th>
                <th>File</th>
                <th>File SHA-256</th>
                <th>Verdict</th>
              </tr>
            </thead>
            <tbody>
              {modificationEvents.map((e) => {
                const meta = getAlertMeta(e);
                return (
                  <tr key={e.id}>
                    <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>{formatSystemTime(e.timestamp)}</td>
                    <td style={{ fontWeight: 600 }}>{e.user_email}</td>
                    <td className="mono">{e.ip_address}</td>
                    <td><strong>{e.action}</strong></td>
                    <td className="mono" style={{ fontSize: 12 }}>{e.file_path}</td>
                    <td className="mono" style={{ fontSize: 11 }}>{(e.file_sha256 || '—').slice(0, 20)}{e.file_sha256 ? '…' : ''}</td>
                    <td>
                      <span className={`badge ${meta.badgeClass}`}>
                        {meta.label}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Chain of Custody */}
      <div className="card">
        <h3 style={{ margin: '0 0 12px' }}>Chain of Custody Log</h3>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>System Time</th>
                <th>Custodian</th>
                <th>Custody Action</th>
                <th>Details</th>
                <th>Artifact SHA-256</th>
              </tr>
            </thead>
            <tbody>
              {custody.map((cu) => (
                <tr key={cu.id}>
                  <td className="mono" style={{ fontSize: 12 }}>{formatSystemTime(cu.timestamp)}</td>
                  <td>{cu.custodian}</td>
                  <td><span className="badge badge-info">{cu.action}</span></td>
                  <td>{cu.details}</td>
                  <td className="mono" style={{ fontSize: 11 }}>{(cu.artifact_sha256 || '').slice(0, 24)}…</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
