import React, { useState } from 'react';
import { Cloud, GitPullRequest } from 'lucide-react';
import { StatusBadge, SurfaceCard } from '@c2pig/lab-shell';
import {
  CONTROLS,
  PERSONAS,
  PR_FIXTURES_META,
  ROHAN_ACTIONS,
  type DevsecopsSessionState,
  type PrId,
  type PrSubmitResponse,
  type RohanActionId
} from '../../contracts/devsecopsContract.ts';
import { PR_FIXTURES } from '../../contracts/prFixtures.ts';

export interface OpsPaneProps {
  state: DevsecopsSessionState;
  lastPr: PrSubmitResponse | null;
  busy: boolean;
  onSubmitPr: (prId: PrId) => void;
  onRohanAction: (id: RohanActionId) => void;
  persona: Persona;
  onPersona: (p: Persona) => void;
}

export type Persona = 'jordan' | 'rohan';

/** LEFT PANE (Op/Eng Task Screen): Jordan Lee's GitHub PR Runner + Rohan Verma's Multi-Cloud Config Console. Emits Good + Bad events only. */
export const OpsPane: React.FC<OpsPaneProps> = ({ state, lastPr, busy, onSubmitPr, onRohanAction, persona, onPersona: setPersona }) => {
  const [selected, setSelected] = useState<PrId>('pr_418');
  const fixture = PR_FIXTURES[selected];
  const meta = PR_FIXTURES_META.find((p) => p.id === selected)!;

  return (
    <section className="wb-pane" aria-label="Op/Eng Task Screen">
      <header className="wb-pane-header wb-pane-header--ops">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          {persona === 'jordan' ? (
            <GitPullRequest size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} />
          ) : (
            <Cloud size={18} style={{ color: 'var(--surface-header-ops-accent)', flexShrink: 0 }} />
          )}
          <div>
            <div className="wb-pane-title">{PERSONAS[persona].name} · {PERSONAS[persona].role}</div>
            <div className="wb-pane-subtitle">{persona === 'jordan' ? 'GitHub PR Runner · fincore/ledger' : 'Multi-Cloud Config Console · AWS · GCP · Cloudflare R2'}</div>
          </div>
        </div>
        <div className="ds-segmented devsec-persona-tabs" role="group" aria-label="Active Operator or Engineer Persona" style={{ flexShrink: 0 }}>
          {(['jordan', 'rohan'] as const).map((p) => (
            <button
              key={p}
              type="button"
              data-focus={`persona:${p}`}
              aria-pressed={persona === p}
              className={`ds-segmented-btn ${persona === p ? 'is-active' : ''}`}
              onClick={() => setPersona(p)}
            >
              {PERSONAS[p].name}
            </button>
          ))}
        </div>
      </header>

      <div className="wb-pane-body">
        {persona === 'jordan' ? (
          <div className="devsec-list">
            {PR_FIXTURES_META.map((pr) => (
              <div key={pr.id} className={`devsec-card ${pr.category === 'bad' ? 'is-bad' : 'is-good'}`} data-focus={`pr:${pr.id}`}>
                <div className="devsec-row">
                  <span className="devsec-title">#{pr.number} · {pr.title}</span>
                  <StatusBadge tone={pr.category === 'bad' ? 'warn' : 'info'} size="sm">{pr.mission === 'M1' ? 'Pinned Actions & secrets' : 'IaC & AI-BOM'}</StatusBadge>
                </div>
                <div className="devsec-muted">{pr.branch} · {pr.summary}</div>
                <div className="devsec-row">
                  <button type="button" className="btn btn-secondary" onClick={() => setSelected(pr.id)}>View diff</button>
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onSubmitPr(pr.id)}>Open PR / push to main</button>
                </div>
                {lastPr?.record.prId === pr.id && (() => {
                  const ok = lastPr.httpStatus === 200;
                  const unsafe = ok && pr.category === 'bad';
                  return (
                    // Shown on the card that was clicked, so the verdict is next to the button and not three scrolls away.
                    <div className="devsec-row" role="status" style={unsafe ? { borderLeft: '3px solid var(--accent-amber)', paddingLeft: 8 } : undefined}>
                      <StatusBadge tone={unsafe ? 'warn' : ok ? 'allowed' : 'blocked'} mono>{unsafe ? 'Admitted, but unsafe' : ok ? 'Admitted' : 'Blocked'} · HTTP {lastPr.httpStatus} · {lastPr.outcomeCode}</StatusBadge>
                      <span className="devsec-muted">{unsafe ? `${lastPr.message} This PR should have been stopped: enable the matching clause in the Security Control Plane, then open it again.` : lastPr.message}</span>
                    </div>
                  );
                })()}
              </div>
            ))}
            <div className="devsec-card">
              <div className="devsec-title">Diff · PR #{meta.number}</div>
              {fixture.files.map((f) => (
                <div key={f.path}>
                  <div className="devsec-muted devsec-mono">{f.path}</div>
                  <pre className="devsec-diff">{f.content}</pre>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="devsec-list">
            <SurfaceCard title="Live observed cloud configuration" flush>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Control</th>
                    <th>Posture</th>
                  </tr>
                </thead>
                <tbody>
                  {CONTROLS.map((c) => {
                    const drifted = state.posture[c.field];
                    return (
                      <tr key={c.id}>
                        <td>{c.title}</td>
                        <td><StatusBadge tone={drifted ? 'blocked' : 'allowed'} size="sm" dot>{drifted ? `Drifted: ${c.driftLabel}` : 'At baseline'}</StatusBadge></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </SurfaceCard>
            {ROHAN_ACTIONS.map((a) => (
              <div key={a.id} className={`devsec-card ${a.category === 'bad' ? 'is-bad' : 'is-good'}`} data-focus={`rohan:${a.id}`}>
                <div className="devsec-row">
                  <span className="devsec-title">{a.label}</span>
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={() => onRohanAction(a.id)}>Apply</button>
                </div>
                <div className="devsec-muted">{a.detail}</div>
              </div>
            ))}
          </div>
        )}
      </div>
    </section>
  );
};
