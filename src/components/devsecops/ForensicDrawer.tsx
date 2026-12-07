import React, { useEffect, useState } from 'react';
import { X } from 'lucide-react';
import { CodeProofBlock, StatusBadge } from '@c2pig/lab-shell';
import { API_PREFIX, type PrAdmissionRecord, type ScannerReports } from '../../contracts/devsecopsContract.ts';

export const ForensicDrawer: React.FC<{ record: PrAdmissionRecord | null; sessionId: string; onClose: () => void }> = ({ record, sessionId, onClose }) => {
  const [reports, setReports] = useState<ScannerReports | null>(null);
  useEffect(() => {
    setReports(null);
    if (!record) return;
    void fetch(`${API_PREFIX}/reports?pr=${record.prId}`, { headers: { 'X-Session-Id': sessionId }, cache: 'no-store' })
      .then((r) => (r.ok ? (r.json() as Promise<ScannerReports>) : null))
      .then(setReports)
      .catch(() => setReports(null));
  }, [record, sessionId]);
  if (!record) return null;
  const json = (v: unknown) => JSON.stringify(v, null, 2);
  return (
    <>
      <div className="devsec-drawer-backdrop" onClick={onClose} />
      <aside className="devsec-drawer" aria-label="Forensic drawer">
        <header className="devsec-pane-header is-sec-header">
          <span className="devsec-title">PR #{record.prNumber} forensics</span>
          <button type="button" className="btn btn-secondary" onClick={onClose} aria-label="Close"><X size={14} /></button>
        </header>
        <div className="devsec-drawer-body">
          <div className="devsec-row">
            <StatusBadge tone={record.httpStatus === 200 ? 'allowed' : 'blocked'} mono>{record.httpStatus} {record.outcomeCode}</StatusBadge>
            <span className="devsec-muted">{record.decision.engine} · {record.decision.evaluation_ms} ms</span>
          </div>
          <div className="devsec-field"><span>Violations</span><span className="devsec-mono">{record.violations.join(', ') || 'none'}</span></div>
          <div className="devsec-field"><span>Policy digest</span><span className="devsec-mono">{record.decision.policy_sha256.slice(0, 24)}…</span></div>
          <div className="devsec-field"><span>Record hash</span><span className="devsec-mono">{record.recordHash.slice(0, 24)}…</span></div>
          {reports ? (
            <>
              <CodeProofBlock title="Gitleaks (emulated · deterministic fixture)" code={json(reports.gitleaks)} />
              <CodeProofBlock title="Checkov (emulated · deterministic fixture)" code={json(reports.checkov)} />
              <CodeProofBlock title="CycloneDX AI-BOM 1.6" code={json(reports.aibom)} />
              <CodeProofBlock title="CycloneDX SBOM 1.5" code={json(reports.sbom)} />
            </>
          ) : (
            <div className="devsec-muted">Loading scanner output…</div>
          )}
        </div>
      </aside>
    </>
  );
};
