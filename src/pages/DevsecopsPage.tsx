import React, { useCallback, useEffect, useState } from 'react';
import { Columns2, Monitor, RotateCcw, Shield } from 'lucide-react';
import {
  RoleSwitcherBar,
  SegmentedControl,
  WorkbenchHeader,
  XRayTelemetryDrawer,
  useVerifiedUser,
  type ObservabilitySpan,
  type RoleSeatItem
} from '@c2pig/lab-shell';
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
import { OpsPane, type Persona } from '../components/devsecops/OpsPane.tsx';
import { GuidedMode } from '../guided/shell/GuidedMode.tsx';
import { GuidedLocatedBanner, GuidedMissionCards, GuidedModeSwitch } from '../guided/shell/GuidedChrome.tsx';
import { useGuidedFlow } from '../guided/shell/useGuidedFlow.ts';
import { requestFailedResult } from '../guided/shell/guidedTypes.ts';
import { startDevsecopsTour } from '../guided/devsecopsTour.ts';
import { DEVSECOPS_MISSIONS, type DevsecopsStep } from '../guided/devsecopsMissions.ts';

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
  const [persona, setPersona] = useState<Persona>('jordan');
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
  const guardedValue = async <T,>(fn: () => Promise<T>): Promise<T> => {
    setBusy(true);
    try { return await fn(); } finally { setBusy(false); }
  };

  const onSubmitPr = (prId: PrId): Promise<PrSubmitResponse | null> => guardedValue(async () => {
    const { data } = await call<PrSubmitResponse>('/pr', { prId });
    if (data?.state) { setState(data.state); setLastPr(data); }
    return data;
  });
  const onRohanAction = (actionId: RohanActionId) => guarded(async () => {
    const { data } = await call<{ state: DevsecopsSessionState }>('/posture', { actionId });
    if (data?.state) { setState(data.state); setLastSignoff(null); }
  });
  const onTogglePolicy = (key: keyof AdmissionPolicies, value: boolean) => guarded(async () => {
    const { data } = await call<DevsecopsSessionState>('/policy', { policies: { [key]: value } });
    if (data?.policies) setState(data);
  });
  const patchPolicies = async (patch: Partial<AdmissionPolicies>) => {
    setBusy(true);
    try {
      const { data } = await call<DevsecopsSessionState>('/policy', { policies: patch });
      if (data?.policies) setState(data);
    } finally {
      setBusy(false);
    }
  };
  const onSignoff = (controlId: ControlId, evidenceDigest: string): Promise<SignoffResponse | null> => guardedValue(async () => {
    const { data } = await call<SignoffResponse>('/grc/signoff', { controlId, evidenceDigest });
    if (data?.state) { setState(data.state); setLastSignoff(data); }
    return data;
  });
  const onAnchor = (attestationId: string) => guarded(async () => {
    const { data } = await call<{ state: DevsecopsSessionState }>('/rekor/anchor', { attestationId });
    if (data?.state) setState(data.state);
  });
  const onReset = async (): Promise<boolean> => {
    setBusy(true);
    try {
      const { status, data } = await call<DevsecopsSessionState>('/reset', {});
      if (data?.policies) { setState(data); setLastPr(null); setLastSignoff(null); setInspected(null); }
      return status < 400;
    } finally {
      setBusy(false);
    }
  };

  const guided = useGuidedFlow<DevsecopsStep>({
    storagePrefix: 'devsecops-supply-chain',
    missions: DEVSECOPS_MISSIONS,
    state,
    reset: onReset,
    navigate: (step) => {
      setViewMode('split');
      if (step.locate.pane === 'ops') {
        setPersona(step.locate.persona);
        setMobileSeat('ops');
      } else {
        setTab(step.locate.tab);
        setMobileSeat('sec');
      }
    },
    openTour: startDevsecopsTour
  });

  const runGuidedStep = (step: DevsecopsStep) => guided.guard(step, () => runGuidedStepRaw(step));

  const runGuidedStepRaw = async (step: DevsecopsStep) => {
    const run = step.run;
    if (run.type === 'pr') {
      setPersona('jordan');
      const data = await onSubmitPr(run.prId);
      if (data) guided.record(step, { code: `${data.httpStatus} ${data.outcomeCode}`, tone: data.httpStatus >= 400 ? 'block' : 'ok', text: data.message });
      else guided.record(step, requestFailedResult());
      return;
    }
    if (run.type === 'signoff') {
      // Sign off against the evidence packet the auditor holds, exactly as the Continuous GRC tab does.
      let latest = state;
      let last: SignoffResponse | null = null;
      for (const id of run.controlIds) {
        last = await onSignoff(id, latest.evidence[id].digest);
        if (last?.state) latest = last.state;
      }
      if (last) {
        const all = run.controlIds.length > 1;
        guided.record(step, {
          code: all ? `Readiness ${last.state.readinessPct}%` : `${last.httpStatus} ${last.outcomeCode}`,
          tone: all ? 'ok' : last.httpStatus >= 400 ? 'block' : 'ok',
          text: all ? 'All three controls are signed against current evidence.' : last.message
        });
      } else {
        guided.record(step, requestFailedResult());
      }
      return;
    }
    if (run.type === 'rohan') {
      setPersona('rohan');
      await onRohanAction(run.actionId);
    } else {
      await patchPolicies(run.patch);
    }
    guided.record(step, { code: step.resultCode || 'APPLIED', tone: 'ok', text: step.resultNote || '' });
  };

  const alerts = state.events.filter((e) => e.category === 'bad' && e.source !== 'auditor').length;
  const seats: RoleSeatItem<MobileSeat>[] = [
    { id: 'ops', name: 'Jordan Lee / Rohan Verma', roleLabel: 'Op/Eng · PR Runner & Config Console', appLabel: 'GitHub + Multi-Cloud Console' },
    { id: 'sec', name: secName, roleLabel: 'AppSec & GRC Engineer', appLabel: 'OPA Admission + Continuous GRC', isAssignedSecurityRole: true,
      badge: alerts > 0 ? { text: `${alerts} Alert${alerts === 1 ? '' : 's'}`, tone: 'crimson', pulse: true } : null }
  ];
  const showOps = viewMode !== 'control-plane';
  const showSec = viewMode !== 'ops';

  return (
    <div className="wb-shell">
      <WorkbenchHeader
        title="Engineering · Secure releases"
        icon={<Shield size={18} style={{ color: 'var(--accent-primary)', flexShrink: 0 }} />}
        backHref="/"
        backLabel="All Labs"
        actions={
          <>
            <GuidedModeSwitch
              mode={guided.mode}
              onChange={guided.setMode}
              onTour={() => startDevsecopsTour(guided.mode)}
            />
            {guided.mode === 'self-drive' && (
              <>
                <SegmentedControl<ViewMode>
                  className="wb-desktop-only"
                  ariaLabel="Workspace layout mode"
                  value={viewMode}
                  onChange={setViewMode}
                  options={[
                    { id: 'split', label: 'Split View', icon: <Columns2 size={14} /> },
                    { id: 'ops', label: 'Task Screen', icon: <Monitor size={14} /> },
                    { id: 'control-plane', label: 'Control Plane', icon: <Shield size={14} /> }
                  ]}
                />
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={onReset}
                >
                  <RotateCcw size={13} />
                  <span>Reset Session</span>
                </button>
              </>
            )}
          </>
        }
      />

      {guided.mode === 'guided' ? (
        <GuidedMode
          finish={{
            title: 'You secured the release pipeline and kept the evidence honest',
            text: 'You stopped risky pull requests at the gate, refused to sign a drifted control and reached 100% signed readiness after remediation.'
          }}
          missions={DEVSECOPS_MISSIONS}
          missionIndex={guided.missionIndex}
          completed={guided.completed}
          busy={busy}
          lastResult={guided.lastResult}
          stepResults={guided.stepResults}
          onRunStep={runGuidedStep}
          onLocate={guided.locate}
          onNextMission={guided.nextMission}
          onRestartMission={guided.restartMission}
          onOpenSelfDrive={() => guided.setMode('self-drive')}
          onReplay={guided.replay}
        />
      ) : (
        <>
          <GuidedMissionCards missions={DEVSECOPS_MISSIONS} earned={guided.earned} onLocateStep={guided.locate} />
          {guided.located && <GuidedLocatedBanner from={guided.located.from} onBack={() => guided.setMode('guided')} />}

          <div className="wb-container wb-mobile-switcher">
            <RoleSwitcherBar
              seats={seats}
              activeSeatId={mobileSeat}
              onSelectSeat={setMobileSeat}
              currentUserName={verifiedUser.name}
              ariaLabel="Switch between the Task Screen and the Security Control Plane"
            />
          </div>

          <main className="wb-container wb-workspace">
            <div className={viewMode === 'split' ? 'wb-split-grid' : 'wb-single-grid'}>
              {showOps && (
                <div className={mobileSeat === 'ops' ? '' : 'wb-hidden-mobile'}>
                  <OpsPane state={state} lastPr={lastPr} busy={busy} onSubmitPr={(id) => void onSubmitPr(id)} onRohanAction={onRohanAction} persona={persona} onPersona={setPersona} />
                </div>
              )}
              {showSec && (
                <div className={mobileSeat === 'sec' ? '' : 'wb-hidden-mobile'}>
                  <ControlPlane state={state} secName={secName} tab={tab} onTab={setTab} busy={busy} onTogglePolicy={onTogglePolicy} onSignoff={(id, d) => void onSignoff(id, d)} onAnchor={onAnchor} onInspect={setInspected} lastSignoff={lastSignoff} />
                </div>
              )}
            </div>
          </main>
        </>
      )}

      <ForensicDrawer record={inspected} sessionId={sessionId} onClose={() => setInspected(null)} />
      <XRayTelemetryDrawer spans={spans} onClear={() => setSpans([])} />
    </div>
  );
};
