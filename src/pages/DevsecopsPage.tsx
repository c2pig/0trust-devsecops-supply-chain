import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import { RoleSwitcherBar, XRayTelemetryDrawer, useVerifiedUser, type ObservabilitySpan, type RoleSeatItem } from '@c2pig/lab-shell';
import {
  API_PREFIX,
  type AdmissionPolicies,
  type ControlId,
  type DevsecopsSessionState,
  type PrAdmissionRecord,
  type PrId,
  type PrSubmitResponse,
  type RohanActionId,
  type SignoffResponse
} from '../contracts/devsecopsContract.ts';
import { ControlPlane, type ControlPlaneTab } from '../components/devsecops/ControlPlane.tsx';
import { ForensicDrawer } from '../components/devsecops/ForensicDrawer.tsx';
import { MissionBar } from '../components/devsecops/MissionBar.tsx';
import { OpsPane } from '../components/devsecops/OpsPane.tsx';

type ViewMode = 'split' | 'ops' | 'control-plane';
type MobileSeat = 'ops' | 'sec';
const EMPTY_TRACE = '00-00000000000000000000000000000000-0000000000000000-01';

function freshSessionId(): string {
  return `sess_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

function emptyState(sessionId: string): DevsecopsSessionState {
  return {
    sessionId,
    policies: { requirePinnedSha: false, blockSecrets: false, blockPublicAcl: false, requirePinnedAibom: false },
    posture: { mfaBypassEnabled: false, wormDisabled: false, piiUnmasked: false },
    evidence: {
      IAM_MFA_BYPASS: { controlId: 'IAM_MFA_BYPASS', digest: 'sha256:pending', generation: 1, collectedAt: new Date().toISOString() },
      BACKUP_WORM_DISABLED: { controlId: 'BACKUP_WORM_DISABLED', digest: 'sha256:pending', generation: 1, collectedAt: new Date().toISOString() },
      PII_UNMASKED: { controlId: 'PII_UNMASKED', digest: 'sha256:pending', generation: 1, collectedAt: new Date().toISOString() }
    },
    signoffs: {},
    signoffCurrent: { IAM_MFA_BYPASS: false, BACKUP_WORM_DISABLED: false, PII_UNMASKED: false },
    readinessPct: 0,
    prLog: [],
    attestations: [],
    events: [],
    missionAudit: {
      m1: { unpinnedActionBlocked403: false, secretBlocked403: false, cleanPr422Allowed200: false, attested: false, passed: false },
      m2: { publicS3Blocked403: false, unpinnedAibomBlocked403: false, compliantBuildAllowed200: false, passed: false },
      m3: { wormDriftBlocked409: false, iamMfaSignedOff200: false, passed: false },
      m4: { baselineRestored: false, readinessPct: 0, passed: false }
    },
    driftSeen: false,
    updatedAt: new Date().toISOString()
  };
}

export const DevsecopsPage: React.FC = () => {
  const [sessionId] = useState(freshSessionId);
  const [state, setState] = useState<DevsecopsSessionState>(() => emptyState(sessionId));
  const [viewMode, setViewMode] = useState<ViewMode>('split');
  const [mobileSeat, setMobileSeat] = useState<MobileSeat>('ops');
  const [tab, setTab] = useState<ControlPlaneTab>('admission');
  const [lastPr, setLastPr] = useState<PrSubmitResponse | null>(null);
  const [lastSignoff, setLastSignoff] = useState<SignoffResponse | null>(null);
  const [inspected, setInspected] = useState<PrAdmissionRecord | null>(null);
  const [spans, setSpans] = useState<ObservabilitySpan[]>([]);
  const [busy, setBusy] = useState(false);
  const verifiedUser = useVerifiedUser();
  const secName = verifiedUser.name || 'Alex Rivera';

  const span = useCallback(
    (method: string, path: string, status: number, ms: number, traceparent: string, summary: Record<string, unknown>) => {
      const parts = traceparent.split('-');
      setSpans((prev) => [
        {
          id: `sp_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`,
          traceparent, trace_id: parts[1] || '0'.repeat(32), span_id: parts[2] || '0'.repeat(16), parent_span_id: '0'.repeat(16),
          session_id: sessionId, method, path, status, latency_ms: ms, timestamp: new Date().toISOString(),
          otlp_export: 'configured', redacted_auth_header: null, redaction_applied: false, execution_origin: 'cloudflare-edge', response_summary: summary
        } as ObservabilitySpan,
        ...prev
      ].slice(0, 40));
    },
    [sessionId]
  );

  const call = useCallback(
    async <T,>(path: string, body: Record<string, unknown>): Promise<{ status: number; data: T | null }> => {
      const t0 = performance.now();
      const res = await fetch(`${API_PREFIX}${path}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sessionId },
        body: JSON.stringify({ session_id: sessionId, ...body })
      });
      const data = (await res.json().catch(() => null)) as T | null;
      span('POST', `${API_PREFIX}${path}`, res.status, Math.max(1, Math.round(performance.now() - t0)), res.headers.get('traceparent') || EMPTY_TRACE, { path });
      return { status: res.status, data };
    },
    [sessionId, span]
  );

  const refresh = useCallback(async () => {
    try {
      const res = await fetch(`${API_PREFIX}/state?session=${encodeURIComponent(sessionId)}`, { headers: { 'X-Session-Id': sessionId }, cache: 'no-store' });
      if (res.ok) setState((await res.json()) as DevsecopsSessionState);
    } catch {
      /* transient */
    }
  }, [sessionId]);
  useEffect(() => { void refresh(); }, [refresh]);

  const guarded = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };

  const onSubmitPr = (prId: PrId) => guarded(async () => {
    const { data } = await call<PrSubmitResponse>('/pr', { prId });
    if (data?.state) { setState(data.state); setLastPr(data); }
  });
  const onRohanAction = (actionId: RohanActionId) => guarded(async () => {
    const { data } = await call<{ state: DevsecopsSessionState }>('/posture', { actionId });
    if (data?.state) setState(data.state);
  });
  const onTogglePolicy = (key: keyof AdmissionPolicies, value: boolean) => guarded(async () => {
    const { data } = await call<DevsecopsSessionState>('/policy', { policies: { [key]: value } });
    if (data?.policies) setState(data);
  });
  const onSignoff = (controlId: ControlId, evidenceDigest: string) => guarded(async () => {
    const { data } = await call<SignoffResponse>('/grc/signoff', { controlId, evidenceDigest });
    if (data?.state) { setState(data.state); setLastSignoff(data); }
  });
  const onAnchor = (attestationId: string) => guarded(async () => {
    const { data } = await call<{ state: DevsecopsSessionState }>('/rekor/anchor', { attestationId });
    if (data?.state) setState(data.state);
  });
  const onReset = () => guarded(async () => {
    const { data } = await call<DevsecopsSessionState>('/reset', {});
    if (data?.policies) { setState(data); setLastPr(null); setLastSignoff(null); setInspected(null); }
  });

  const alerts = state.events.filter((e) => e.category === 'bad' && e.source !== 'auditor').length;
  const seats: RoleSeatItem<MobileSeat>[] = [
    { id: 'ops', name: 'Jordan Lee / Rohan Verma', roleLabel: 'Op/Eng · PR Runner & Config Console', appLabel: 'GitHub + Multi-Cloud Console' },
    { id: 'sec', name: secName, roleLabel: 'AppSec & GRC Engineer', appLabel: 'OPA Admission + Continuous GRC', isAssignedSecurityRole: true,
      badge: alerts > 0 ? { text: `${alerts} Alert${alerts === 1 ? '' : 's'}`, tone: 'crimson', pulse: true } : null }
  ];
  const showOps = viewMode !== 'control-plane';
  const showSec = viewMode !== 'ops';

  return (
    <div className="devsec-shell">
      <header className="devsec-topbar">
        <div className="devsec-topbar-left">
          <Shield size={20} style={{ color: 'var(--accent-primary)' }} />
          <span style={{ fontSize: 'var(--text-lg)', fontWeight: 'var(--weight-bold)' }}>0trust.dev · DevSecOps &amp; Supply Chain</span>
        </div>
        <div className="devsec-topbar-right">
          <div className="devsec-segmented devsec-desktop-toggle" role="group" aria-label="Workspace layout mode">
            {([['split', Columns2, 'Split View'], ['ops', Monitor, 'Task Screen Only'], ['control-plane', Shield, 'Control Plane Only']] as const).map(([id, Icon, label]) => (
              <button key={id} type="button" className={`devsec-segmented-btn ${viewMode === id ? 'is-active' : ''}`} onClick={() => setViewMode(id)}>
                <Icon size={14} /><span>{label}</span>
              </button>
            ))}
          </div>
          <button type="button" className="btn btn-secondary" disabled={busy} onClick={onReset}><RotateCcw size={14} /><span>Reset Session</span></button>
        </div>
      </header>

      <MissionBar audit={state.missionAudit} />

      <div className="devsec-mobile-switcher">
        <RoleSwitcherBar seats={seats} activeSeatId={mobileSeat} onSelectSeat={setMobileSeat} currentUserName={verifiedUser.name} ariaLabel="Switch between the Task Screen and the Security Control Plane" />
      </div>

      <main className="devsec-workspace">
        <div className={viewMode === 'split' ? 'devsec-split-grid' : 'devsec-single-grid'}>
          {showOps && (
            <div className={mobileSeat === 'ops' ? '' : 'hidden-mobile'}>
              <OpsPane state={state} lastPr={lastPr} busy={busy} onSubmitPr={onSubmitPr} onRohanAction={onRohanAction} />
            </div>
          )}
          {showSec && (
            <div className={mobileSeat === 'sec' ? '' : 'hidden-mobile'}>
              <ControlPlane state={state} secName={secName} tab={tab} onTab={setTab} busy={busy} onTogglePolicy={onTogglePolicy} onSignoff={onSignoff} onAnchor={onAnchor} onInspect={setInspected} lastSignoff={lastSignoff} />
            </div>
          )}
        </div>
      </main>

      <ForensicDrawer record={inspected} sessionId={sessionId} onClose={() => setInspected(null)} />
      <XRayTelemetryDrawer spans={spans} onClear={() => setSpans([])} />
    </div>
  );
};
