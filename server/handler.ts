import { parseHardenedJsonRequest, parseOrCreateTraceparent, sanitizeSessionId, type BaseCloudRunEnv } from '@c2pig/lab-runtime';
import {
  API_PREFIX,
  CONTROLS,
  PR_FIXTURES_META,
  ROHAN_ACTIONS,
  type AdmissionPolicies,
  type ControlId,
  type PrId,
  type RohanActionId
} from '../src/contracts/devsecopsContract.ts';
import { buildDecisionEvent, emitDecisionEvent } from '../services/telemetry/decisionEvent.ts';
import { runAllScanners } from '../services/scanners/emulated.ts';
import type { AttestationEnv } from '../services/shared/attestation.ts';
import {
  anchorAttestation,
  applyRohanAction,
  createDefaultSessionState,
  loadSessionState,
  saveSessionState,
  signOffControl,
  submitPr,
  updatePolicies,
  type EngineDeps
} from './engine/devsecopsEngine.ts';

export type DevsecopsEnv = BaseCloudRunEnv & AttestationEnv & { K_SERVICE?: string; OTLP_ENDPOINT?: string; OTLP_AUTH_HEADER?: string; OTLP_FLUSH_TIMEOUT_MS?: string; OTEL_SERVICE_NAME?: string };
export type DepsFactory = (env: DevsecopsEnv) => EngineDeps;

const NO_STORE = { 'Cache-Control': 'no-store' };

/**
 * Single request handler shared by the Cloud Run (Hono) origin and the Cloudflare Pages Functions fallback.
 * Only the admission evaluator differs (OPA WASM on Cloud Run, TS mirror on Pages), via `makeDeps`.
 */
export async function handleDevsecopsRequest(request: Request, env: DevsecopsEnv, makeDeps: DepsFactory): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, '').replace(API_PREFIX, '') || '/';
  const method = request.method;

  if (path === '/state' && method === 'GET') {
    const sid = sanitizeSessionId(request.headers.get('x-session-id') || url.searchParams.get('session'));
    const state = await loadSessionState(env.STATE_KV, sid);
    return Response.json(state, { headers: NO_STORE });
  }

  // Operator view: which parts run for real and which run on doubles. Modes only, never key material or credentials.
  if (path === '/status' && method === 'GET') {
    const deps = makeDeps(env);
    const signer = await deps.signer.getMode();
    const rekor = env.REKOR_LIVE === 'true' ? 'live' : 'offline-double';
    const revision = (globalThis as { process?: { env?: Record<string, string | undefined> } }).process?.env?.K_REVISION ?? 'local';
    return Response.json({ lab: 'devsecops-supply-chain', revision, signer, rekor, allReal: signer === 'gcp-cloud-kms' && rekor === 'live' }, { headers: NO_STORE });
  }

  // Deterministic scanner output for a PR fixture (stateless; used by the forensic drawer).
  if (path === '/reports' && method === 'GET') {
    const prId = url.searchParams.get('pr') as PrId;
    if (!PR_FIXTURES_META.some((p) => p.id === prId)) return Response.json({ error: 'INVALID_PR_ID' }, { status: 400 });
    return Response.json(runAllScanners(prId), { headers: NO_STORE });
  }

  if (method !== 'POST') return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });

  const parsed = await parseHardenedJsonRequest(request, { requireSessionId: true });
  if (!parsed.ok) return parsed.response;
  const trace = parseOrCreateTraceparent(request.headers.get('traceparent'));
  const headers = { ...NO_STORE, traceparent: trace.traceparent };
  const state = await loadSessionState(env.STATE_KV, parsed.sessionId);
  const deps = makeDeps(env);
  const decide = (type: string, system: string, action: string, httpStatus: number, outcomeCode: string) =>
    emitDecisionEvent(buildDecisionEvent({ type, system, action, sessionId: parsed.sessionId, traceparent: trace.traceparent, httpStatus, outcomeCode }), env);

  switch (path) {
    case '/reset': {
      const fresh = await createDefaultSessionState(parsed.sessionId);
      await saveSessionState(env.STATE_KV, fresh);
      return Response.json(fresh, { headers });
    }
    case '/policy': {
      const patch = (parsed.body.policies ?? parsed.body) as Partial<AdmissionPolicies>;
      const next = await updatePolicies(state, patch, trace.traceparent);
      await saveSessionState(env.STATE_KV, next);
      return Response.json(next, { headers });
    }
    case '/pr': {
      const prId = String(parsed.body.prId || '') as PrId;
      if (!PR_FIXTURES_META.some((p) => p.id === prId)) return Response.json({ error: 'INVALID_PR_ID', prId }, { status: 400 });
      const result = await submitPr(state, prId, trace.traceparent, deps);
      await saveSessionState(env.STATE_KV, result.state);
      await decide('admission.decided', 'opa-admission', 'pr.submit', result.httpStatus, result.outcomeCode);
      return Response.json(result, { status: result.httpStatus, headers });
    }
    case '/posture': {
      const actionId = String(parsed.body.actionId || '') as RohanActionId;
      if (!ROHAN_ACTIONS.some((a) => a.id === actionId)) return Response.json({ error: 'INVALID_ACTION_ID', actionId }, { status: 400 });
      const { state: next, event } = await applyRohanAction(state, actionId, trace.traceparent);
      await saveSessionState(env.STATE_KV, next);
      await decide('posture.changed', 'cloud-posture', 'posture.change', 200, event.outcomeCode);
      return Response.json({ httpStatus: 200, outcomeCode: event.outcomeCode, event, state: next }, { headers });
    }
    case '/grc/signoff': {
      const controlId = String(parsed.body.controlId || '') as ControlId;
      const digest = String(parsed.body.evidenceDigest || '');
      if (!CONTROLS.some((c) => c.id === controlId)) return Response.json({ error: 'INVALID_CONTROL_ID', controlId }, { status: 400 });
      const result = await signOffControl(state, controlId, digest, trace.traceparent, deps);
      await saveSessionState(env.STATE_KV, result.state);
      await decide('grc.signoff', 'grc-gate', 'control.signoff', result.httpStatus, result.outcomeCode);
      return Response.json(result, { status: result.httpStatus, headers });
    }
    case '/rekor/anchor': {
      const attestationId = String(parsed.body.attestationId || '');
      const result = await anchorAttestation(state, attestationId, trace.traceparent, env);
      await saveSessionState(env.STATE_KV, result.state);
      return Response.json(result, { status: result.httpStatus, headers });
    }
    default:
      return Response.json({ error: 'NOT_FOUND', path }, { status: 404 });
  }
}
