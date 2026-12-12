import { withModule, type StateStore } from '@c2pig/lab-runtime';
import {
  BASELINE_POSTURE,
  CONTROLS,
  KV_KEY_PREFIX,
  PR_FIXTURES_META,
  SESSION_TTL_SECONDS,
  SYNTHETIC_IDENTITY,
  type AdmissionPolicies,
  type AttestationRecord,
  type ControlId,
  type DevsecopsSessionState,
  type DriftDetail,
  type EvidencePacket,
  type LivePosture,
  type OpaDecision,
  type PrAdmissionRecord,
  type PrId,
  type PrSubmitResponse,
  type RohanActionId,
  type ScannerReports,
  type SignoffResponse,
  type TelemetryEvent
} from '../../src/contracts/devsecopsContract.ts';
import { buildOpaInput, runAllScanners, summarizeScanners } from '../../services/scanners/emulated.ts';
import { anchorToRekor, computeCanonicalSha256, type AttestationEnv, type AttestationSigner } from '../../services/shared/attestation.ts';

export { KV_KEY_PREFIX, SESSION_TTL_SECONDS };
const MAX_EVENTS = 60;
const MAX_LOG = 40;

export interface EngineDeps {
  evaluate: (input: unknown) => Promise<OpaDecision>;
  signer: AttestationSigner;
  env: AttestationEnv;
}

export function buildKvKey(sessionId: string): string {
  return `${KV_KEY_PREFIX}${sessionId.replace(/[^a-zA-Z0-9._:-]/g, '_').slice(0, 128) || 'default'}`;
}

const rid = (p: string) => `${p}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;

// ───────────────────────── GRC evidence ─────────────────────────
export async function controlDigest(controlId: ControlId, posture: LivePosture): Promise<string> {
  const c = CONTROLS.find((x) => x.id === controlId)!;
  return computeCanonicalSha256({ controlId, expect: c.expect, field: c.field, observed: posture[c.field], clauses: c.clauses });
}

async function collectEvidence(posture: LivePosture, generation: number): Promise<Record<ControlId, EvidencePacket>> {
  const collectedAt = new Date().toISOString();
  const out = {} as Record<ControlId, EvidencePacket>;
  for (const c of CONTROLS) out[c.id] = { controlId: c.id, digest: await controlDigest(c.id, posture), generation, collectedAt };
  return out;
}

export async function createDefaultSessionState(sessionId: string): Promise<DevsecopsSessionState> {
  const state: DevsecopsSessionState = {
    sessionId,
    policies: { requirePinnedSha: false, blockSecrets: false, blockPublicAcl: false, requirePinnedAibom: false },
    posture: { ...BASELINE_POSTURE },
    evidence: await collectEvidence(BASELINE_POSTURE, 1),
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
  return state;
}

export async function loadSessionState(kv: StateStore | undefined, sessionId: string): Promise<DevsecopsSessionState> {
  if (!kv) return createDefaultSessionState(sessionId);
  const raw = await kv.get(buildKvKey(sessionId));
  if (!raw) return createDefaultSessionState(sessionId);
  try {
    const parsed = JSON.parse(raw) as DevsecopsSessionState;
    if (!parsed?.policies || !parsed.posture || !parsed.evidence || !parsed.signoffCurrent) return createDefaultSessionState(sessionId);
    return parsed;
  } catch {
    return createDefaultSessionState(sessionId);
  }
}

export async function saveSessionState(kv: StateStore | undefined, state: DevsecopsSessionState): Promise<void> {
  if (!kv) return;
  state.updatedAt = new Date().toISOString();
  await kv.put(buildKvKey(state.sessionId), JSON.stringify(state), { expirationTtl: SESSION_TTL_SECONDS });
}

async function recompute(state: DevsecopsSessionState): Promise<void> {
  let ok = 0;
  for (const c of CONTROLS) {
    const s = state.signoffs[c.id];
    const current = Boolean(s && s.digest === (await controlDigest(c.id, state.posture)));
    state.signoffCurrent[c.id] = current;
    if (current) ok++;
  }
  state.readinessPct = Math.round((ok / CONTROLS.length) * 100);
  const { m1, m2, m3, m4 } = state.missionAudit;
  m1.passed = m1.unpinnedActionBlocked403 && m1.secretBlocked403 && m1.cleanPr422Allowed200 && m1.attested && state.policies.requirePinnedSha && state.policies.blockSecrets;
  m2.passed = m2.publicS3Blocked403 && m2.unpinnedAibomBlocked403 && m2.compliantBuildAllowed200 && state.policies.blockPublicAcl && state.policies.requirePinnedAibom;
  m3.passed = m3.wormDriftBlocked409 && m3.iamMfaSignedOff200;
  m4.readinessPct = state.readinessPct;
  m4.passed = m4.baselineRestored && state.readinessPct === 100;
}

function pushEvent(state: DevsecopsSessionState, e: Omit<TelemetryEvent, 'id' | 'at'>): TelemetryEvent {
  const event: TelemetryEvent = { id: rid('evt'), at: new Date().toISOString(), ...e };
  state.events = [event, ...state.events].slice(0, MAX_EVENTS);
  return event;
}

// ───────────────────────── Security role: Rego clause toggles ─────────────────────────
export async function updatePolicies(state: DevsecopsSessionState, patch: Partial<AdmissionPolicies>, traceparent: string): Promise<DevsecopsSessionState> {
  const keys: Array<keyof AdmissionPolicies> = ['requirePinnedSha', 'blockSecrets', 'blockPublicAcl', 'requirePinnedAibom'];
  for (const k of keys) {
    if (typeof patch[k] === 'boolean' && patch[k] !== state.policies[k]) {
      state.policies[k] = patch[k] as boolean;
      pushEvent(state, { source: 'security', category: 'info', kind: 'POLICY_CHANGE', title: `Rego clause ${k} ${patch[k] ? 'enabled' : 'disabled'}`, httpStatus: 200, outcomeCode: 'POLICY_UPDATED', traceparent, detail: { clause: k, enabled: patch[k] } });
    }
  }
  await recompute(state);
  return state;
}

// ───────────────────────── Left pane: Jordan Lee PR Runner ─────────────────────────
export async function submitPr(state: DevsecopsSessionState, prId: PrId, traceparent: string, deps: EngineDeps): Promise<PrSubmitResponse> {
  const meta = PR_FIXTURES_META.find((p) => p.id === prId)!;
  const { reports, scanners } = await withModule('scanners', async () => {
    const r: ScannerReports = runAllScanners(prId);
    return { reports: r, scanners: await summarizeScanners(r) };
  });
  const decision = await deps.evaluate(buildOpaInput(prId, reports, { ...state.policies }));
  const at = new Date().toISOString();

  let attestation: AttestationRecord | null = null;
  const attestationId = decision.allow ? rid('att') : null;
  if (decision.allow && attestationId) {
    const predicate = {
      predicateType: 'https://0trust.dev/attestation/pr-admission/v1',
      subject: `fincore/ledger#PR-${meta.number}`,
      identity: SYNTHETIC_IDENTITY,
      policySha256: decision.policy_sha256,
      scanners
    };
    const signed = await withModule('attestation', () => deps.signer.sign('pr-admission+jwt', { sub: SYNTHETIC_IDENTITY, ...predicate }));
    attestation = {
      id: attestationId, kind: 'pr-admission', subject: predicate.subject, at, jws: signed.jws, kid: signed.kid, signer: signed.signer,
      signingInputSha256: signed.signingInputSha256, predicate, rekorMaterial: { derSignatureB64: signed.derSignatureB64, publicKeyPem: signed.publicKeyPem }, rekor: null
    };
    state.attestations = [attestation, ...state.attestations].slice(0, MAX_LOG);
  }

  const prev = state.prLog[0]?.recordHash ?? 'genesis';
  const base = { id: rid('adm'), prId, prNumber: meta.number, title: meta.title, at, httpStatus: decision.http_status, outcomeCode: decision.outcome_code, violations: decision.violations, decision, scanners, attestationId };
  const record: PrAdmissionRecord = { ...base, recordHash: await computeCanonicalSha256({ prev, ...base }) };
  state.prLog = [record, ...state.prLog].slice(0, MAX_LOG);

  const m = state.missionAudit;
  if (decision.http_status === 403) {
    if (prId === 'pr_418' && decision.violations.includes('UNPINNED_ACTION_MUTABLE_TAG')) m.m1.unpinnedActionBlocked403 = true;
    if (prId === 'pr_419' && decision.violations.includes('HARDCODED_SECRET_DETECTED')) m.m1.secretBlocked403 = true;
    if (prId === 'pr_431' && decision.violations.includes('PUBLIC_S3_ACL_CKV_AWS_20')) m.m2.publicS3Blocked403 = true;
    if (prId === 'pr_432' && decision.violations.includes('UNPINNED_AIBOM_DIGEST')) m.m2.unpinnedAibomBlocked403 = true;
  } else {
    if (prId === 'pr_422') {
      m.m1.cleanPr422Allowed200 = true;
      m.m1.attested = Boolean(attestation);
    }
    if (prId === 'pr_440') m.m2.compliantBuildAllowed200 = true;
  }

  const bad = meta.category === 'bad';
  pushEvent(state, {
    source: 'jordan',
    category: bad ? 'bad' : 'good',
    kind: 'PR_ADMISSION',
    title: `PR #${meta.number} · ${meta.title}`,
    httpStatus: decision.http_status,
    outcomeCode: decision.outcome_code,
    traceparent,
    detail: { prId, violations: decision.violations, attestationId, admittedWithFindings: bad && decision.allow }
  });
  await recompute(state);

  const message = decision.allow
    ? bad
      ? `PR #${meta.number} ADMITTED — the gate is not enforcing the relevant Rego clause yet.`
      : `PR #${meta.number} admitted and signed (${attestation?.signer}).`
    : `PR #${meta.number} denied: ${decision.violations.join(', ')}.`;
  return { httpStatus: decision.http_status, outcomeCode: decision.outcome_code, message, record, reports, attestation, state };
}

// ───────────────────────── Left pane: Rohan Verma Cloud Config Console ─────────────────────────
export async function applyRohanAction(state: DevsecopsSessionState, actionId: RohanActionId, traceparent: string): Promise<{ state: DevsecopsSessionState; event: TelemetryEvent }> {
  let title = '';
  let category: 'good' | 'bad' = 'bad';
  let code = 'POSTURE_DRIFT_APPLIED';
  switch (actionId) {
    case 'disable_r2_worm':
      state.posture.wormDisabled = true; state.driftSeen = true;
      title = 'R2 Object Lock (WORM) disabled on backup bucket'; code = 'BACKUP_WORM_DISABLED';
      break;
    case 'enable_mfa_bypass':
      state.posture.mfaBypassEnabled = true; state.driftSeen = true;
      title = 'MFA bypass granted to privileged contractor role'; code = 'IAM_MFA_BYPASS';
      break;
    case 'unmask_pii_export':
      state.posture.piiUnmasked = true; state.driftSeen = true;
      title = 'Unmasked PII exported to analytics'; code = 'PII_UNMASKED';
      break;
    case 'rotate_log_sink_key':
      category = 'good'; title = 'Log-sink KMS key rotated (no posture change)'; code = 'ROUTINE_CHANGE_OK';
      break;
    case 'restore_baseline': {
      const hadDrift = Object.values(state.posture).some(Boolean);
      state.posture = { ...BASELINE_POSTURE };
      state.evidence = await collectEvidence(state.posture, state.evidence.BACKUP_WORM_DISABLED.generation + 1);
      if (state.driftSeen && hadDrift) state.missionAudit.m4.baselineRestored = true;
      category = 'good'; title = 'Approved baseline restored · evidence re-collected'; code = 'BASELINE_RESTORED';
      break;
    }
  }
  // NB: drift actions deliberately do NOT refresh collected evidence — the GRC collector only re-runs on schedule/remediation.
  const event = pushEvent(state, { source: 'rohan', category, kind: 'POSTURE_CHANGE', title, httpStatus: 200, outcomeCode: code, traceparent, detail: { actionId, posture: { ...state.posture } } });
  await recompute(state);
  return { state, event };
}

// ───────────────────────── Right pane: Auditor sign-off (fail-closed 409) ─────────────────────────
export async function signOffControl(state: DevsecopsSessionState, controlId: ControlId, submittedDigest: string, traceparent: string, deps: EngineDeps): Promise<SignoffResponse> {
  const control = CONTROLS.find((c) => c.id === controlId);
  const liveDigest = control ? await controlDigest(controlId, state.posture) : '';
  if (!control) {
    return { httpStatus: 400, outcomeCode: 'UNKNOWN_CONTROL', message: 'Unknown control.', controlId, submittedDigest, liveDigest, drift: [], attestation: null, state };
  }
  const drift: DriftDetail[] = [];
  if (submittedDigest !== liveDigest) {
    const baseline = BASELINE_POSTURE[control.field];
    if (state.posture[control.field] !== baseline) drift.push({ field: control.field, expected: baseline, observed: state.posture[control.field] });
    if (controlId === 'BACKUP_WORM_DISABLED') state.missionAudit.m3.wormDriftBlocked409 = true;
    pushEvent(state, { source: 'auditor', category: 'bad', kind: 'GRC_SIGNOFF', title: `Sign-off blocked · ${controlId}`, httpStatus: 409, outcomeCode: 'EVIDENCE_DRIFT_MISMATCH', traceparent, detail: { controlId, submittedDigest, liveDigest, drift } });
    await recompute(state);
    return { httpStatus: 409, outcomeCode: 'EVIDENCE_DRIFT_MISMATCH', error: 'EVIDENCE_DRIFT_MISMATCH', message: `Fail-closed: evidence digest for ${controlId} no longer matches live cloud posture.`, controlId, submittedDigest, liveDigest, drift, attestation: null, state };
  }
  const at = new Date().toISOString();
  const predicate = { predicateType: 'https://0trust.dev/attestation/grc-signoff/v1', subject: `control/${controlId}`, evidenceDigest: liveDigest, clauses: control.clauses, identity: SYNTHETIC_IDENTITY };
  const signed = await withModule('attestation', () => deps.signer.sign('grc-signoff+jwt', { sub: SYNTHETIC_IDENTITY, ...predicate }));
  const attestation: AttestationRecord = {
    id: rid('att'), kind: 'grc-signoff', subject: predicate.subject, at, jws: signed.jws, kid: signed.kid, signer: signed.signer,
    signingInputSha256: signed.signingInputSha256, predicate, rekorMaterial: { derSignatureB64: signed.derSignatureB64, publicKeyPem: signed.publicKeyPem }, rekor: null
  };
  state.attestations = [attestation, ...state.attestations].slice(0, MAX_LOG);
  state.signoffs[controlId] = { controlId, digest: liveDigest, at, attestationId: attestation.id };
  if (controlId === 'IAM_MFA_BYPASS') state.missionAudit.m3.iamMfaSignedOff200 = true;
  pushEvent(state, { source: 'auditor', category: 'good', kind: 'GRC_SIGNOFF', title: `Control signed off · ${controlId}`, httpStatus: 200, outcomeCode: 'SIGNED_OFF', traceparent, detail: { controlId, digest: liveDigest, attestationId: attestation.id } });
  await recompute(state);
  return { httpStatus: 200, outcomeCode: 'SIGNED_OFF', message: `${controlId} signed off with a ${signed.signer} attestation.`, controlId, submittedDigest, liveDigest, drift: [], attestation, state };
}

// ───────────────────────── Optional non-blocking Rekor anchor ─────────────────────────
export async function anchorAttestation(state: DevsecopsSessionState, attestationId: string, traceparent: string, env: AttestationEnv): Promise<{ httpStatus: number; found: boolean; rekor: AttestationRecord['rekor']; state: DevsecopsSessionState }> {
  const att = state.attestations.find((a) => a.id === attestationId);
  if (!att) return { httpStatus: 404, found: false, rekor: null, state };
  const rekor = await anchorToRekor({ jws: att.jws, kid: att.kid, signer: att.signer, signingInputSha256: att.signingInputSha256, derSignatureB64: att.rekorMaterial.derSignatureB64, publicKeyPem: att.rekorMaterial.publicKeyPem }, env);
  att.rekor = rekor;
  pushEvent(state, { source: 'security', category: 'info', kind: 'REKOR_ANCHOR', title: rekor.anchored ? `Anchored to Rekor (${rekor.mode})` : 'Rekor anchor failed (non-blocking)', httpStatus: 200, outcomeCode: rekor.anchored ? 'REKOR_ANCHORED' : 'REKOR_BEST_EFFORT_FAILED', traceparent, detail: { attestationId, ...rekor } });
  return { httpStatus: 200, found: true, rekor, state };
}
