import React from 'react';
import { Anchor, FileCheck2, Shield } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import {
  CONTROLS,
  POLICY_CLAUSES,
  type AdmissionPolicies,
  type ControlId,
  type DevsecopsSessionState,
  type PrAdmissionRecord,
  type SignoffResponse
} from '../../contracts/devsecopsContract.ts';

export type ControlPlaneTab = 'admission' | 'grc' | 'activity';

export interface ControlPlaneProps {
  state: DevsecopsSessionState;
  secName: string;
  tab: ControlPlaneTab;
  onTab: (t: ControlPlaneTab) => void;
  busy: boolean;
  onTogglePolicy: (key: keyof AdmissionPolicies, value: boolean) => void;
  onSignoff: (controlId: ControlId, digest: string) => void;
  onAnchor: (attestationId: string) => void;
  onInspect: (record: PrAdmissionRecord) => void;
  lastSignoff: SignoffResponse | null;
}

const short = (d: string) => `${d.slice(0, 14)}…${d.slice(-6)}`;

/**
 * RIGHT PANE (Security Control Plane): Aikido AppSec + OPA Admission + Vanta/Drata Continuous GRC clone.
 * STRICT ROLE SEPARATION: no "evaluate gate" / "inject drift" buttons and no auto-tours. PRs are evaluated on arrival;
 * this pane only configures policy, records auditor sign-offs and optionally anchors attestations.
 */
export const ControlPlane: React.FC<ControlPlaneProps> = ({ state, secName, tab, onTab, busy, onTogglePolicy, onSignoff, onAnchor, onInspect, lastSignoff }) => (
  <section className="devsec-pane" aria-label="Security Control Plane">
    <header className="devsec-pane-header is-sec-header">
      <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Shield size={18} style={{ color: 'var(--surface-header-sec-accent, #059669)' }} />
        <div>
          <div className="devsec-title">{secName} · AppSec &amp; GRC Engineer (You)</div>
          <div className="devsec-muted">Aikido AppSec · OPA Admission Gate · Vanta/Drata Continuous GRC</div>
        </div>
      </div>
      <div className="devsec-tabs" role="tablist">
        {([['admission', 'Admission Gate'], ['grc', 'Continuous GRC'], ['activity', 'Activity']] as const).map(([id, label]) => (
          <button key={id} type="button" role="tab" aria-selected={tab === id} className={`devsec-tab ${tab === id ? 'is-active' : ''}`} onClick={() => onTab(id)}>{label}</button>
        ))}
      </div>
    </header>
    <div className="devsec-pane-body">
      {tab === 'admission' && (
        <div className="devsec-list">
          <div className="devsec-card">
            <div className="devsec-title">Rego clauses · policies/admission.rego (OPA WASM)</div>
            {POLICY_CLAUSES.map((c) => (
              <label key={c.key} className="devsec-policy-row" data-focus={`policy:${c.key}`}>
                <input type="checkbox" checked={state.policies[c.key]} disabled={busy} onChange={(e) => onTogglePolicy(c.key, e.target.checked)} />
                <span>
                  <span className="devsec-title">{c.title}</span> <span className="devsec-mono">{c.rego}</span>
                  <div className="devsec-muted">{c.detail}</div>
                </span>
              </label>
            ))}
          </div>
          <div className="devsec-card">
            <div className="devsec-title">Immutable PR admission log</div>
            {state.prLog.length === 0 && <div className="devsec-muted">No pull requests have reached the gate yet.</div>}
            {state.prLog.map((r) => {
              const att = state.attestations.find((a) => a.id === r.attestationId);
              return (
                <div key={r.id} className={`devsec-card ${r.httpStatus === 200 ? 'is-good' : 'is-bad'}`}>
                  <div className="devsec-row">
                    <button type="button" className="devsec-chip-btn" onClick={() => onInspect(r)}>#{r.prNumber} · {r.title}</button>
                    <StatusBadge tone={r.httpStatus === 200 ? 'allowed' : 'blocked'} size="sm" mono>{r.httpStatus} {r.outcomeCode}</StatusBadge>
                  </div>
                  <div className="devsec-muted devsec-mono">{short(r.recordHash)} · {r.decision.engine}</div>
                  {att && (
                    <div className="devsec-row">
                      <span className="devsec-muted">KMS attestation · {att.signer} · {att.kid}</span>
                      {att.rekor?.anchored ? (
                        <a href={att.rekor.proofUrl} target="_blank" rel="noreferrer" className="devsec-muted">Rekor #{att.rekor.logIndex} ({att.rekor.mode})</a>
                      ) : (
                        <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => onAnchor(att.id)}>
                          <Anchor size={12} /> Anchor to Public Rekor
                        </button>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
            <div className="devsec-muted">Optional and non-blocking. Rekor entries use the synthetic identity jordan.lee@fincore.example only.</div>
          </div>
        </div>
      )}

      {tab === 'grc' && (
        <div className="devsec-list">
          <div className="devsec-card">
            <div className="devsec-row">
              <span className="devsec-title"><FileCheck2 size={14} /> Signed audit readiness</span>
              <StatusBadge tone={state.readinessPct === 100 ? 'allowed' : 'neutral'} mono>{state.readinessPct}%</StatusBadge>
            </div>
            <div className="devsec-meter"><div style={{ width: `${state.readinessPct}%` }} /></div>
          </div>
          {lastSignoff && (
            <div className={`devsec-card ${lastSignoff.httpStatus === 200 ? 'is-good' : 'is-bad'}`} role="status">
              <div className="devsec-row">
                <StatusBadge tone={lastSignoff.httpStatus === 200 ? 'allowed' : 'blocked'} mono>HTTP {lastSignoff.httpStatus} · {lastSignoff.outcomeCode}</StatusBadge>
                <span className="devsec-mono">{lastSignoff.controlId}</span>
              </div>
              <div className="devsec-muted">{lastSignoff.message}</div>
              {lastSignoff.httpStatus === 409 && (
                <div className="devsec-muted devsec-mono">submitted {short(lastSignoff.submittedDigest)} ≠ live {short(lastSignoff.liveDigest)}</div>
              )}
            </div>
          )}
          {CONTROLS.map((c) => {
            const ev = state.evidence[c.id];
            const current = state.signoffCurrent[c.id];
            return (
              <div key={c.id} className="devsec-card" data-focus={`control:${c.id}`}>
                <div className="devsec-row">
                  <span className="devsec-title">{c.title}</span>
                  <StatusBadge tone={state.posture[c.field] ? 'blocked' : 'neutral'} size="sm" mono>{state.posture[c.field] ? `Drifted: ${c.driftLabel}` : 'At baseline'}</StatusBadge>
                  <StatusBadge tone={current ? 'allowed' : 'neutral'} size="sm">{current ? 'Signed off' : 'Awaiting sign-off'}</StatusBadge>
                </div>
                <div className="devsec-muted">{c.clauses.rmit} · {c.clauses.iso27001} · {c.clauses.nistCsf}</div>
                <div className="devsec-muted devsec-mono">Evidence packet gen {ev.generation} · {short(ev.digest)} · collected {new Date(ev.collectedAt).toLocaleTimeString()}</div>
                <div className="devsec-row">
                  <span className="devsec-mono">{c.id}</span>
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onSignoff(c.id, ev.digest)}>{state.posture[c.field] ? 'Sign off anyway' : 'Sign off control'}</button>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {tab === 'activity' && (
        <div className="devsec-list">
          {state.events.length === 0 && <div className="devsec-muted">No activity yet.</div>}
          {state.events.map((e) => (
            <div key={e.id} className="devsec-telemetry-row" style={{ cursor: 'default' }}>
              <StatusBadge tone={e.httpStatus >= 400 ? 'blocked' : e.category === 'bad' ? 'warn' : 'allowed'} size="sm" mono>{e.httpStatus}</StatusBadge>
              <span style={{ flex: 1 }}>
                <span className="devsec-title">{e.title}</span>
                <div className="devsec-muted devsec-mono">{e.source} · {e.outcomeCode} · {e.traceparent.slice(3, 15)}</div>
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  </section>
);
