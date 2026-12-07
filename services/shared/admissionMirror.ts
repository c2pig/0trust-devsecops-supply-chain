import { GITHUB_OIDC_ISSUER, type OpaDecision, type OpaViolation } from '../../src/contracts/devsecopsContract.ts';

/**
 * Deterministic TypeScript mirror of policies/admission.rego. Used ONLY by the Cloudflare Pages Functions
 * fallback (Workers cannot read the .wasm from disk). tests/parity.test.ts asserts the mirror and the
 * compiled OPA WASM agree on every fixture × policy combination, so the two cannot silently drift.
 */
interface MirrorInput {
  policies: { requirePinnedSha: boolean; blockSecrets: boolean; blockPublicAcl: boolean; requirePinnedAibom: boolean };
  workflow: { actions: Array<{ uses: string; ref: string }> };
  secrets: unknown[];
  iac: Array<{ check_id: string; result: string }>;
  aibom: { components: Array<{ type: string; hashes: Array<{ alg: string; content: string }> }> };
  provenance: { oidc_issuer: string };
}

const PRIORITY: OpaViolation[] = [
  'HARDCODED_SECRET_DETECTED',
  'UNPINNED_ACTION_MUTABLE_TAG',
  'PUBLIC_S3_ACL_CKV_AWS_20',
  'UNPINNED_AIBOM_DIGEST',
  'MISSING_OIDC_PROVENANCE'
];

export function decideTsMirror(input: MirrorInput): OpaDecision {
  const v = new Set<OpaViolation>();
  const p = input.policies;
  if (p.blockSecrets && input.secrets.length > 0) v.add('HARDCODED_SECRET_DETECTED');
  if (
    p.requirePinnedSha &&
    input.workflow.actions.some(
      (a) => !(a.uses.startsWith('./') || /^[0-9a-f]{40}$/.test(a.ref) || (a.uses.startsWith('docker://') && a.uses.includes('@sha256:')))
    )
  ) {
    v.add('UNPINNED_ACTION_MUTABLE_TAG');
  }
  if (p.blockPublicAcl && input.iac.some((f) => f.check_id === 'CKV_AWS_20' && f.result === 'FAILED')) v.add('PUBLIC_S3_ACL_CKV_AWS_20');
  if (
    p.requirePinnedAibom &&
    input.aibom.components.some(
      (c) => (c.type === 'machine-learning-model' || c.type === 'data') && !c.hashes.some((h) => h.alg === 'SHA-256' && /^[0-9a-f]{64}$/.test(h.content))
    )
  ) {
    v.add('UNPINNED_AIBOM_DIGEST');
  }
  if (input.provenance.oidc_issuer !== GITHUB_OIDC_ISSUER) v.add('MISSING_OIDC_PROVENANCE');
  const violations = [...v].sort();
  const top = PRIORITY.find((c) => v.has(c));
  return {
    allow: violations.length === 0,
    http_status: violations.length === 0 ? 200 : 403,
    outcome_code: top ?? 'ADMITTED',
    violations,
    engine: 'ts-mirror',
    policy_sha256: 'sha256:ts-mirror-of-admission.rego',
    evaluation_ms: 0.01
  };
}
