import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { MemoryKvAdapter } from '@c2pig/lab-runtime';
import { createCloudRunApp } from '../server/app.ts';
import type { DevsecopsSessionState } from '../src/contracts/devsecopsContract.ts';
import { DEVSECOPS_MISSIONS } from '../src/guided/devsecopsMissions.ts';
import { currentStep, missionVerified, newlyDone } from '../src/guided/shell/guidedTypes.ts';

describe('guided missions', () => {
  it('has four missions, unique step ids and no short M-numbers in visitor copy', () => {
    assert.equal(DEVSECOPS_MISSIONS.length, 4);
    const ids = DEVSECOPS_MISSIONS.flatMap((m) => m.steps.map((s) => s.id));
    assert.equal(new Set(ids).size, ids.length);
    const copy = DEVSECOPS_MISSIONS.flatMap((m) => [m.name, m.title, m.goal, m.lesson, ...m.steps.flatMap((s) => [s.label, s.where, s.actionLabel])]);
    for (const text of copy) assert.doesNotMatch(text, /\bM[1-4]\b/);
  });

  it('every step names who, role, where and a control to highlight', () => {
    for (const s of DEVSECOPS_MISSIONS.flatMap((m) => m.steps)) assert.ok(s.who && s.role && s.where && s.focusIds.length > 0, s.id);
  });

  it('running every step against the real API completes each mission in order, with the status the text promises', async () => {
    const app = createCloudRunApp({
      env: { ENVIRONMENT: 'development', LAB_SLUG: 'devsecops', KMS_SANDBOX_FALLBACK: 'true' },
      kv: new MemoryKvAdapter({ labSlug: 'devsecops' })
    });
    const sid = 'sess_guided_walk';
    const P = '/api/devsecops-supply-chain';
    const headers = { 'Content-Type': 'application/json', 'X-Session-Id': sid };
    const post = async (path: string, body: object) => {
      const res = await app.request(`http://localhost:6186${P}${path}`, { method: 'POST', headers, body: JSON.stringify({ session_id: sid, ...body }) });
      return { status: res.status, json: (await res.json()) as any };
    };
    const get = async () => (await (await app.request(`http://localhost:6186${P}/state?session=${sid}`, { headers })).json()) as DevsecopsSessionState;

    const expectedStatus: Record<string, number> = {
      'gate-1-tag': 403, 'gate-1-key': 403, 'gate-1-clean': 200,
      'iac-s3': 403, 'iac-aibom': 403, 'iac-clean': 200,
      'drift-signoff-worm': 409, 'drift-signoff-iam': 200
    };

    for (const mission of DEVSECOPS_MISSIONS) {
      await post('/reset', {});
      const completed = new Set<string>();
      for (const step of mission.steps) {
        assert.equal(currentStep(mission, completed)?.id, step.id);
        assert.equal(step.isDone(await get()), false, `${step.id} must not be done before it runs`);
        const run = step.run;
        let status = 200;
        if (run.type === 'policy') await post('/policy', { policies: run.patch });
        else if (run.type === 'pr') status = (await post('/pr', { prId: run.prId })).status;
        else if (run.type === 'rohan') await post('/posture', { actionId: run.actionId });
        else {
          for (const id of run.controlIds) {
            const live = await get();
            status = (await post('/grc/signoff', { controlId: id, evidenceDigest: live.evidence[id].digest })).status;
            if (run.controlIds.length > 1) assert.equal(status, 200, `${id} signs after the baseline is restored`);
          }
        }
        if (expectedStatus[step.id]) assert.equal(status, expectedStatus[step.id], `${step.id} status matches the mission text`);
        const add = newlyDone(mission, await get(), completed);
        assert.deepEqual(add, [step.id], `${step.id} is done right after it runs`);
        add.forEach((id) => completed.add(id));
      }
      assert.ok(missionVerified(mission, completed), `${mission.id} verified`);
      const final = await get();
      if (mission.id === 'pinned-and-secrets') assert.ok(final.missionAudit.m1.passed);
      if (mission.id === 'iac-and-aibom') assert.ok(final.missionAudit.m2.passed);
      if (mission.id === 'drift-blocks-signoff') assert.ok(final.missionAudit.m3.passed);
      if (mission.id === 'remediate-attest') assert.ok(final.missionAudit.m4.passed);
    }
  });
});
