import { expect, test, type APIRequestContext } from '@playwright/test';

// Full mission journey over the API, through Cloudflare Access and the router, with the same E2E service token as journey.spec.ts.
// Against the live lab it also fails if Cloud KMS signing quietly fell back to a double.
//   E2E_BASE_URL=http://localhost:<port> npx playwright test missions   # local API, doubles allowed
const API = '/api/devsecops-supply-chain';
const live = !/localhost|127\.0\.0\.1/.test(process.env.E2E_BASE_URL ?? 'https://lab.0trust.dev');

function lab(request: APIRequestContext) {
  const sid = `e2e_${Date.now().toString(36)}`;
  const headers = { 'X-Session-Id': sid };
  const state = async () => (await request.get(`${API}/state?session=${sid}`, { headers })).json();
  const post = async (path: string, body: Record<string, unknown>, status: number) => {
    const res = await request.post(`${API}${path}`, { headers, data: { session_id: sid, ...body }, timeout: 30_000 });
    expect(res.status(), `POST ${path} ${JSON.stringify(body)}`).toBe(status);
    return res.json();
  };
  return { post, state };
}

test('missions M1-M4 pass and attestations are signed by Cloud KMS', async ({ request }) => {
  test.setTimeout(240_000);
  // A cold Cloud Run instance can exceed the router's limit on the first call, so wait until it is warm.
  await expect
    .poll(async () => (await request.get(`${API}/state?session=warmup`)).headers()['content-type'] ?? '', { timeout: 90_000, intervals: [1_000, 5_000, 10_000] })
    .toContain('json');
  const { post, state } = lab(request);

  const pr = (prId: string, status: number) => post('/pr', { prId }, status);

  // Broken by default: poisoned pull requests are admitted
  for (const id of ['pr_418', 'pr_419', 'pr_431', 'pr_432']) await pr(id, 200);

  // M1 and M2 · the policy gate
  await post('/policy', { policies: { requirePinnedSha: true, blockSecrets: true } }, 200);
  expect((await pr('pr_418', 403)).outcomeCode).toBe('UNPINNED_ACTION_MUTABLE_TAG');
  expect((await pr('pr_419', 403)).outcomeCode).toBe('HARDCODED_SECRET_DETECTED');
  const admitted = await pr('pr_422', 200);
  await post('/policy', { policies: { blockPublicAcl: true, requirePinnedAibom: true } }, 200);
  expect((await pr('pr_431', 403)).outcomeCode).toBe('PUBLIC_S3_ACL_CKV_AWS_20');
  expect((await pr('pr_432', 403)).outcomeCode).toBe('UNPINNED_AIBOM_DIGEST');
  await pr('pr_440', 200);

  // M3 · sign-off is refused on drifted evidence
  const before = await state();
  await post('/posture', { actionId: 'disable_r2_worm' }, 200);
  expect((await post('/grc/signoff', { controlId: 'BACKUP_WORM_DISABLED', evidenceDigest: before.evidence.BACKUP_WORM_DISABLED.digest }, 409)).error).toBe('EVIDENCE_DRIFT_MISMATCH');
  await post('/grc/signoff', { controlId: 'IAM_MFA_BYPASS', evidenceDigest: before.evidence.IAM_MFA_BYPASS.digest }, 200);

  // M4 · fix the drift and sign everything off
  await post('/posture', { actionId: 'rotate_log_sink_key' }, 200);
  const restored = await post('/posture', { actionId: 'restore_baseline' }, 200);
  await post('/grc/signoff', { controlId: 'BACKUP_WORM_DISABLED', evidenceDigest: restored.state.evidence.BACKUP_WORM_DISABLED.digest }, 200);
  await post('/grc/signoff', { controlId: 'PII_UNMASKED', evidenceDigest: before.evidence.PII_UNMASKED.digest }, 200);

  const end = await state();
  expect(end.readinessPct).toBe(100);
  for (const m of ['m1', 'm2', 'm3', 'm4']) expect(end.missionAudit[m].passed, `mission ${m}`).toBe(true);
  // The Rekor anchor is left out on purpose: each one writes a permanent entry to the public log.
  if (live) expect(admitted.attestation.signer, 'attestation signer').toBe('gcp-cloud-kms');
});
