import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { PR_FIXTURES_META, type AdmissionPolicies } from '../src/contracts/devsecopsContract.ts';
import { buildOpaInput, runAllScanners } from '../services/scanners/emulated.ts';
import { decideTsMirror } from '../services/shared/admissionMirror.ts';
import { evaluateAdmissionWasm } from '../services/shared/opaWasm.ts';

function* allPolicies(): Generator<AdmissionPolicies> {
  for (let mask = 0; mask < 16; mask++) {
    yield { requirePinnedSha: !!(mask & 1), blockSecrets: !!(mask & 2), blockPublicAcl: !!(mask & 4), requirePinnedAibom: !!(mask & 8) };
  }
}

describe('OPA/Rego WASM ↔ TS mirror parity (6 PR fixtures × 16 clause combinations)', () => {
  it('agrees on allow, status, primary outcome and violations everywhere', async () => {
    let checked = 0;
    for (const meta of PR_FIXTURES_META) {
      const reports = runAllScanners(meta.id);
      for (const policies of allPolicies()) {
        const input = buildOpaInput(meta.id, reports, { ...policies });
        const wasm = await evaluateAdmissionWasm(input);
        const mirror = decideTsMirror(input as unknown as Parameters<typeof decideTsMirror>[0]);
        assert.equal(wasm.engine, 'opa-wasm');
        assert.deepEqual(
          { allow: wasm.allow, s: wasm.http_status, o: wasm.outcome_code, v: wasm.violations },
          { allow: mirror.allow, s: mirror.http_status, o: mirror.outcome_code, v: mirror.violations },
          `${meta.id} ${JSON.stringify(policies)}`
        );
        checked++;
      }
    }
    assert.equal(checked, 96);
  });

  it('is genuinely Broken-by-Default: every poisoned PR is admitted with no clause enabled', async () => {
    const off = { requirePinnedSha: false, blockSecrets: false, blockPublicAcl: false, requirePinnedAibom: false };
    for (const meta of PR_FIXTURES_META) {
      const d = await evaluateAdmissionWasm(buildOpaInput(meta.id, runAllScanners(meta.id), off));
      assert.equal(d.http_status, 200, meta.id);
    }
  });
});

describe('Emulated scanner output shapes (deterministic fixtures)', () => {
  it('emits CycloneDX SBOM, Gitleaks, Checkov and CycloneDX AI-BOM JSON deterministically', () => {
    const a = runAllScanners('pr_419');
    const b = runAllScanners('pr_419');
    assert.deepEqual(a, b);
    assert.equal(a.sbom.bomFormat, 'CycloneDX');
    assert.equal(a.sbom.specVersion, '1.5');
    assert.equal(a.aibom.specVersion, '1.6');
    assert.equal(a.gitleaks.length, 1);
    assert.equal(a.gitleaks[0].RuleID, 'aws-access-token');
    assert.equal(a.gitleaks[0].Secret, 'REDACTED');
    assert.ok(!JSON.stringify(a).includes('AKIAIOSFODNN7EXAMPLE'), 'raw key must be redacted from scanner output');
    const checkov = runAllScanners('pr_431').checkov as { results: { failed_checks: Array<{ check_id: string }> } };
    assert.equal(checkov.results.failed_checks[0].check_id, 'CKV_AWS_20');
    assert.equal(runAllScanners('pr_422').gitleaks.length, 0);
  });
});
