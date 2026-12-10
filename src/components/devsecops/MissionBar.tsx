import React from 'react';
import { CheckCircle2, Circle } from 'lucide-react';
import { StatusBadge } from '@c2pig/lab-shell';
import type { MissionAudit } from '../../contracts/devsecopsContract.ts';

export const MissionBar: React.FC<{ audit: MissionAudit }> = ({ audit }) => {
  const { m1, m2, m3, m4 } = audit;
  const cards = [
    { id: 'M1', title: 'Pinned Actions & Secrets', passed: m1.passed, rows: [
      { where: 'Jordan, PR Runner: open PR #418 and #419 (turn the clauses on first)', label: '@v2 Action + Gitleaks key blocked (403)', ok: m1.unpinnedActionBlocked403 && m1.secretBlocked403 },
      { where: 'Jordan, PR Runner: open PR #422', label: 'PR #422 allowed (200) + KMS attestation', ok: m1.cleanPr422Allowed200 && m1.attested }
    ] },
    { id: 'M2', title: 'IaC & AI-BOM', passed: m2.passed, rows: [
      { where: 'Jordan, PR Runner: open PR #431 and #432', label: 'Public S3 + unpinned AI-BOM blocked (403)', ok: m2.publicS3Blocked403 && m2.unpinnedAibomBlocked403 },
      { where: 'Jordan, PR Runner: open PR #440', label: 'Compliant build allowed (200)', ok: m2.compliantBuildAllowed200 }
    ] },
    { id: 'M3', title: 'Drift → Fail-Closed 409', passed: m3.passed, rows: [
      { where: 'Rohan, Config Console: Disable R2 Object Lock; then Control Plane, Continuous GRC tab: Sign off', label: 'WORM drift sign-off blocked (409)', ok: m3.wormDriftBlocked409 },
      { where: 'Rohan, Config Console: Grant MFA bypass; then Control Plane, Continuous GRC tab: Sign off', label: 'IAM_MFA_BYPASS signed off (200)', ok: m3.iamMfaSignedOff200 }
    ] },
    { id: 'M4', title: 'Remediate & Attest', passed: m4.passed, rows: [
      { where: 'Rohan, Config Console: Restore approved baseline', label: 'Baseline restored, evidence re-collected', ok: m4.baselineRestored },
      { where: 'Control Plane, Continuous GRC tab: sign off every control', label: `Signed readiness ${m4.readinessPct}% / 100%`, ok: m4.readinessPct === 100 }
    ] }
  ];
  return (
    <section className="devsec-mission-bar" aria-label="Security Missions">
      {cards.map((c) => (
        <div key={c.id} className={`devsec-mission-card ${c.passed ? 'is-passed' : ''}`}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
            <span style={{ fontSize: 'var(--text-xs)', fontWeight: 'var(--weight-bold)' }}>{c.id} · {c.title}</span>
            <StatusBadge tone={c.passed ? 'allowed' : 'neutral'} size="sm">{c.passed ? 'Verified' : 'Unverified'}</StatusBadge>
          </div>
          <div className="devsec-mission-assertions">
            {c.rows.map((r) => (
              <div key={r.label} className="devsec-assertion-row">
                {r.ok ? <CheckCircle2 size={13} style={{ color: 'var(--accent-emerald)', flexShrink: 0 }} /> : <Circle size={13} style={{ color: 'var(--text-muted)', flexShrink: 0 }} />}
                <span>{r.label}<span className="devsec-muted" style={{ display: 'block', fontSize: '0.85em' }}>{r.where}</span></span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </section>
  );
};
