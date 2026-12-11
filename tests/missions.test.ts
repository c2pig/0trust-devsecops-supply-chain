import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { onRequest as pagesOnRequest } from '../functions/api/devsecops-supply-chain/[[route]].ts';
import { createCloudRunApp } from '../server/app.ts';
import { buildKvKey, SESSION_TTL_SECONDS } from '../server/engine/devsecopsEngine.ts';
import type { DevsecopsSessionState, PrSubmitResponse, SignoffResponse } from '../src/contracts/devsecopsContract.ts';

const ROUTER_SECRET = 'devsecops-test-router-secret-0123456789';
const P = '/api/devsecops-supply-chain';

type Caller = (method: 'GET' | 'POST', path: string, body?: Record<string, unknown>) => Promise<Response>;

function cloudRunCaller(sid: string): Caller {
  const app = createCloudRunApp({
    env: { ENVIRONMENT: 'development', LAB_SLUG: 'devsecops', KMS_SANDBOX_FALLBACK: 'true' },
    kv: new MemoryKvAdapter({ labSlug: 'devsecops' })
  });
  return (method, path, body) =>
    Promise.resolve(
      app.request(`http://localhost:6186${P}${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid },
        body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined
      })
    );
}

function pagesCaller(sid: string): Caller {
  const kv = new MemoryKvAdapter({ labSlug: 'devsecops' });
  return (method, path, body) =>
    pagesOnRequest({
      request: new Request(`https://lab.0trust.dev${P}${path}`, {
        method,
        headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid },
        body: body ? JSON.stringify({ session_id: sid, ...body }) : undefined
      }),
      env: { ENVIRONMENT: 'development', LAB_SLUG: 'devsecops', STATE_KV: kv }
    });
}

async function runAllMissions(call: Caller, expectedEngine: string) {
  const pr = async (prId: string, status: number) => {
    const res = await call('POST', '/pr', { prId });
    assert.equal(res.status, status, `${prId} should be ${status}`);
    return (await res.json()) as PrSubmitResponse;
  };
  const policy = (policies: Record<string, boolean>) => call('POST', '/policy', { policies });
  const posture = (actionId: string) => call('POST', '/posture', { actionId });
  const signoff = async (controlId: string, digest: string, status: number) => {
    const res = await call('POST', '/grc/signoff', { controlId, evidenceDigest: digest });
    assert.equal(res.status, status, `${controlId} signoff should be ${status}`);
    return (await res.json()) as SignoffResponse;
  };

  // ── Broken-by-Default: nothing is enforced, so poisoned PRs are ADMITTED (200)
  const init = (await (await call('GET', '/state?session=e2e')).json()) as DevsecopsSessionState;
  assert.deepEqual(init.policies, { requirePinnedSha: false, blockSecrets: false, blockPublicAcl: false, requirePinnedAibom: false });
  const open418 = await pr('pr_418', 200);
  assert.equal(open418.record.decision.engine, expectedEngine);
  assert.ok(open418.attestation, 'broken gate even signs a poisoned PR');
  assert.equal((await pr('pr_419', 200)).state.missionAudit.m1.secretBlocked403, false);
  await pr('pr_431', 200);
  await pr('pr_432', 200);

  // ── M1: harden Rego -> @v2 + Gitleaks 403 AND clean PR #422 200 + KMS attestation
  await policy({ requirePinnedSha: true, blockSecrets: true });
  const b418 = await pr('pr_418', 403);
  assert.equal(b418.outcomeCode, 'UNPINNED_ACTION_MUTABLE_TAG');
  const b419 = await pr('pr_419', 403);
  assert.equal(b419.outcomeCode, 'HARDCODED_SECRET_DETECTED');
  assert.equal(b419.attestation, null);
  const ok422 = await pr('pr_422', 200);
  assert.ok(ok422.attestation?.jws.split('.').length === 3);
  assert.equal(ok422.attestation?.predicate.identity, 'jordan.lee@fincore.example');
  assert.equal(ok422.state.missionAudit.m1.passed, true);
  assert.equal(ok422.state.missionAudit.m2.passed, false);

  // optional, non-blocking Rekor anchor (offline double)
  const anchor = (await (await call('POST', '/rekor/anchor', { attestationId: ok422.attestation!.id })).json()) as { rekor: { anchored: boolean; mode: string } };
  assert.deepEqual({ a: anchor.rekor.anchored, m: anchor.rekor.mode }, { a: true, m: 'offline-double' });

  // ── M2: Checkov public S3 + unpinned AI-BOM 403 AND compliant build 200
  await policy({ blockPublicAcl: true, requirePinnedAibom: true });
  assert.equal((await pr('pr_431', 403)).outcomeCode, 'PUBLIC_S3_ACL_CKV_AWS_20');
  assert.equal((await pr('pr_432', 403)).outcomeCode, 'UNPINNED_AIBOM_DIGEST');
  const m2 = await pr('pr_440', 200);
  assert.equal(m2.state.missionAudit.m2.passed, true);

  // ── M3: R2 WORM drift -> 409 EVIDENCE_DRIFT_MISMATCH AND compliant IAM_MFA_BYPASS signs off 200
  const s0 = (await (await call('GET', '/state?session=e2e')).json()) as DevsecopsSessionState;
  const iamDigest = s0.evidence.IAM_MFA_BYPASS.digest;
  const wormDigest = s0.evidence.BACKUP_WORM_DISABLED.digest;
  const piiDigest = s0.evidence.PII_UNMASKED.digest;
  assert.equal(s0.readinessPct, 0);
  await posture('disable_r2_worm');
  const blocked = await signoff('BACKUP_WORM_DISABLED', wormDigest, 409);
  assert.equal(blocked.error, 'EVIDENCE_DRIFT_MISMATCH');
  assert.notEqual(blocked.liveDigest, wormDigest);
  assert.deepEqual(blocked.drift, [{ field: 'wormDisabled', expected: false, observed: true }]);
  const iam = await signoff('IAM_MFA_BYPASS', iamDigest, 200);
  assert.ok(iam.attestation);
  assert.equal(iam.state.missionAudit.m3.passed, true);
  assert.equal(iam.state.readinessPct, 33);

  // ── M4: remediate drift -> fresh digest clears all controls for 100% signed readiness
  await posture('rotate_log_sink_key');
  const restored = (await (await posture('restore_baseline')).json()) as { state: DevsecopsSessionState };
  assert.equal(restored.state.evidence.BACKUP_WORM_DISABLED.generation, 2);
  assert.equal(restored.state.missionAudit.m4.baselineRestored, true);
  await signoff('BACKUP_WORM_DISABLED', restored.state.evidence.BACKUP_WORM_DISABLED.digest, 200);
  const last = await signoff('PII_UNMASKED', piiDigest, 200);
  assert.equal(last.state.readinessPct, 100);
  assert.equal(last.state.missionAudit.m4.passed, true);
  assert.ok([1, 2, 3, 4].every((n) => (last.state.missionAudit as unknown as Record<string, { passed: boolean }>)[`m${n}`].passed));
  return last.state;
}

describe('Workbench 3 · DevSecOps & Continuous GRC', () => {
  it('Cloud Run origin: M1–M4 Dual-Assertion E2E with real OPA WASM + offline KMS/Rekor doubles', async () => {
    const state = await runAllMissions(cloudRunCaller('e2e'), 'opa-wasm');
    assert.equal(state.attestations.every((a) => a.signer === 'ephemeral-p256-sandbox'), true);
    // immutable admission log is hash-chained
    assert.ok(state.prLog.every((r) => /^sha256:[0-9a-f]{64}$/.test(r.recordHash)));
  });

  it('Pages Functions fallback: same M1–M4 contract via the parity-tested TS mirror', async () => {
    await runAllMissions(pagesCaller('e2e'), 'ts-mirror');
  });

  it('fails closed (403 FORBIDDEN_DIRECT_ORIGIN) without X-Lab-Router-Secret and uses lab:devsecops: keys with 1h TTL', async () => {
    const app = createCloudRunApp({
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'devsecops', LAB_ROUTER_SECRET: ROUTER_SECRET, KMS_SANDBOX_FALLBACK: 'true' },
      kv: new MemoryKvAdapter({ labSlug: 'devsecops' })
    });
    const missing = await app.request(`https://x.run.app${P}/state`);
    assert.equal(missing.status, 403);
    assert.deepEqual(await missing.json(), { error: 'FORBIDDEN_DIRECT_ORIGIN' });
    const ok = await app.request(`https://x.run.app${P}/state?session=s1`, { headers: { 'x-lab-router-secret': ROUTER_SECRET } });
    assert.equal(ok.status, 200);
    assert.equal(buildKvKey('s1'), 'lab:devsecops:s1');
    assert.equal(SESSION_TTL_SECONDS, 3600);
  });

  it('GET /status reports the signer and Rekor modes, never key material', async () => {
    const res = await cloudRunCaller('sess_status')('GET', '/status');
    assert.equal(res.status, 200);
    const body = (await res.json()) as Record<string, unknown>;
    assert.equal(body.lab, 'devsecops-supply-chain');
    assert.equal(body.signer, 'ephemeral-p256-sandbox', 'tests run on the sandbox signer');
    assert.equal(body.rekor, 'offline-double');
    assert.equal(body.allReal, false);
    assert.doesNotMatch(JSON.stringify(body), /BEGIN|private|secret/i);
  });
  it('isolates concurrent sessions (no cross-visitor policy or posture bleed)', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'devsecops' });
    const app = createCloudRunApp({ env: { ENVIRONMENT: 'development', LAB_SLUG: 'devsecops', KMS_SANDBOX_FALLBACK: 'true' }, kv });
    const post = (sid: string, path: string, body: Record<string, unknown>) =>
      app.request(`http://localhost${P}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Session-Id': sid }, body: JSON.stringify({ session_id: sid, ...body }) });
    await post('A', '/policy', { policies: { blockSecrets: true } });
    await post('A', '/posture', { actionId: 'disable_r2_worm' });
    const b = (await (await app.request(`http://localhost${P}/state?session=B`)).json()) as DevsecopsSessionState;
    assert.equal(b.policies.blockSecrets, false);
    assert.equal(b.posture.wormDisabled, false);
  });

  it('rejects invalid ids and tampered evidence digests', async () => {
    const call = cloudRunCaller('v1');
    assert.equal((await call('POST', '/pr', { prId: 'pr_999' })).status, 400);
    assert.equal((await call('POST', '/posture', { actionId: 'nope' })).status, 400);
    assert.equal((await call('POST', '/grc/signoff', { controlId: 'NOPE', evidenceDigest: 'x' })).status, 400);
    const forged = await call('POST', '/grc/signoff', { controlId: 'IAM_MFA_BYPASS', evidenceDigest: 'sha256:' + '0'.repeat(64) });
    assert.equal(forged.status, 409);
  });

  it('GET /state does not persist uninitialized sessions and Pages fallback fails closed in production without router secret', async () => {
    const kv = new MemoryKvAdapter({ labSlug: 'devsecops' });
    const app = createCloudRunApp({ env: { ENVIRONMENT: 'development', LAB_SLUG: 'devsecops', KMS_SANDBOX_FALLBACK: 'true' }, kv });
    const getRes = await app.request(`http://localhost:6186${P}/state?session=fresh_ro`);
    assert.equal(getRes.status, 200);
    assert.equal(await kv.get('lab:devsecops:fresh_ro'), null);

    const denied = await pagesOnRequest({
      request: new Request(`https://0trust-devsecops-supply-chain.pages.dev${P}/state?session=x`),
      env: { ENVIRONMENT: 'production', LAB_SLUG: 'devsecops', STATE_KV: kv }
    });
    assert.equal(denied.status, 403);
  });
});
