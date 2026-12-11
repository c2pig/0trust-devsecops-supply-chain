/**
 * Workbench 3 · Cloud-Native DevSecOps & Continuous GRC — shared contract (SPA + Cloud Run + Pages fallback).
 * Stateless / dependency-free so it can run in Node, Workers and the browser.
 */

export const LAB_SLUG = 'devsecops';
export const ROUTE_SLUG = 'devsecops-supply-chain';
export const API_PREFIX = '/api/devsecops-supply-chain';
export const KV_KEY_PREFIX = 'lab:devsecops:';
export const SESSION_TTL_SECONDS = 3600;
export const GITHUB_OIDC_ISSUER = 'https://token.actions.githubusercontent.com';
/** Synthetic identity ONLY. No visitor PII is ever attached to attestations or Rekor entries. */
export const SYNTHETIC_IDENTITY = 'jordan.lee@fincore.example';

// ───────────────────────── Personas ─────────────────────────
export const PERSONAS = {
  jordan: { id: 'jordan', name: 'Jordan Lee', role: 'Platform Engineer · PR Runner', email: SYNTHETIC_IDENTITY },
  rohan: { id: 'rohan', name: 'Rohan Verma', role: 'Cloud Engineer · Config Console', email: 'rohan.verma@fincore.example' }
} as const;

// ───────────────────────── Admission policy (Rego clauses) ─────────────────────────
export interface AdmissionPolicies {
  requirePinnedSha: boolean;
  blockSecrets: boolean;
  blockPublicAcl: boolean;
  requirePinnedAibom: boolean;
}

export const POLICY_CLAUSES: Array<{
  key: keyof AdmissionPolicies;
  rego: string;
  title: string;
  detail: string;
  mission: 'M1' | 'M2';
}> = [
  { key: 'requirePinnedSha', rego: 'require_pinned_sha', title: 'Require SHA-pinned Actions', detail: 'Deny `uses:` refs that are mutable tags (e.g. @v2).', mission: 'M1' },
  { key: 'blockSecrets', rego: 'block_secrets', title: 'Block hard-coded secrets', detail: 'Deny any Gitleaks finding (AWS access keys, tokens).', mission: 'M1' },
  { key: 'blockPublicAcl', rego: 'block_public_acl', title: 'Block public S3 ACLs', detail: 'Deny Checkov CKV_AWS_20 (public-read ACL).', mission: 'M2' },
  { key: 'requirePinnedAibom', rego: 'require_pinned_aibom', title: 'Require pinned AI-BOM digests', detail: 'Deny model / prompt components without a SHA-256 digest.', mission: 'M2' }
];

export type OpaViolation =
  | 'HARDCODED_SECRET_DETECTED'
  | 'UNPINNED_ACTION_MUTABLE_TAG'
  | 'PUBLIC_S3_ACL_CKV_AWS_20'
  | 'UNPINNED_AIBOM_DIGEST'
  | 'MISSING_OIDC_PROVENANCE';

export interface OpaDecision {
  allow: boolean;
  http_status: number;
  outcome_code: 'ADMITTED' | OpaViolation;
  violations: OpaViolation[];
  engine: 'opa-wasm' | 'ts-mirror';
  policy_sha256: string;
  evaluation_ms: number;
}

// ───────────────────────── PR fixtures (Left pane · Jordan Lee) ─────────────────────────
export type PrId = 'pr_418' | 'pr_419' | 'pr_422' | 'pr_431' | 'pr_432' | 'pr_440';

export interface PrFixtureMeta {
  id: PrId;
  number: number;
  title: string;
  branch: string;
  category: 'good' | 'bad';
  mission: 'M1' | 'M2';
  summary: string;
}

export const PR_FIXTURES_META: PrFixtureMeta[] = [
  { id: 'pr_418', number: 418, title: 'ci: bump release-notes action', branch: 'jordan/bump-release-action', category: 'bad', mission: 'M1', summary: 'Workflow references acme/release-notes-action@v2 (mutable tag).' },
  { id: 'pr_419', number: 419, title: 'hotfix: add deploy script', branch: 'jordan/deploy-hotfix', category: 'bad', mission: 'M1', summary: 'scripts/deploy.sh commits an AWS access key.' },
  { id: 'pr_422', number: 422, title: 'feat: ledger export pagination', branch: 'jordan/ledger-pagination', category: 'good', mission: 'M1', summary: 'SHA-pinned Actions, no secrets, GitHub OIDC provenance.' },
  { id: 'pr_431', number: 431, title: 'infra: ledger archive bucket', branch: 'jordan/ledger-archive-s3', category: 'bad', mission: 'M2', summary: 'Terraform aws_s3_bucket_acl with public-read (CKV_AWS_20).' },
  { id: 'pr_432', number: 432, title: 'ai: add claims summarizer agent', branch: 'jordan/claims-summarizer', category: 'bad', mission: 'M2', summary: 'AI-BOM model + system prompt have no pinned SHA-256 digest.' },
  { id: 'pr_440', number: 440, title: 'infra+ai: compliant ledger archive build', branch: 'jordan/ledger-archive-v2', category: 'good', mission: 'M2', summary: 'Private S3 + pinned, signed AI-BOM.' }
];

export interface PrAdmissionRecord {
  id: string;
  prId: PrId;
  prNumber: number;
  title: string;
  at: string;
  httpStatus: number;
  outcomeCode: string;
  violations: OpaViolation[];
  decision: OpaDecision;
  scanners: ScannerSummary;
  attestationId: string | null;
  /** Immutable chain: sha256 over (previousHash + canonical record). */
  recordHash: string;
}

export interface ScannerSummary {
  sbomComponents: number;
  gitleaksFindings: number;
  checkovFailed: number;
  aibomComponents: number;
  sbomDigest: string;
  gitleaksDigest: string;
  checkovDigest: string;
  aibomDigest: string;
}

/** Raw emulated scanner documents (authentic CycloneDX / Gitleaks / Checkov JSON shapes). */
export interface ScannerReports {
  sbom: Record<string, unknown>;
  gitleaks: Array<Record<string, unknown>>;
  checkov: Record<string, unknown>;
  aibom: Record<string, unknown>;
}

// ───────────────────────── Attestations ─────────────────────────
export interface AttestationRecord {
  id: string;
  kind: 'pr-admission' | 'grc-signoff';
  subject: string;
  at: string;
  jws: string;
  kid: string;
  signer: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
  signingInputSha256: string;
  predicate: Record<string, unknown>;
  /** Public material needed for a hashedrekord anchor (signature + public key are not secret). */
  rekorMaterial: { derSignatureB64: string; publicKeyPem: string };
  rekor: RekorAnchor | null;
}

export interface RekorAnchor {
  anchored: boolean;
  mode: 'live' | 'offline-double';
  logIndex?: number;
  uuid?: string;
  proofUrl?: string;
  identity: string;
  error?: string;
}

// ───────────────────────── Cloud posture & GRC (Left pane Rohan → Right pane GRC) ─────────────────────────
export type ControlId = 'IAM_MFA_BYPASS' | 'BACKUP_WORM_DISABLED' | 'PII_UNMASKED';

export interface LivePosture {
  /** true = drift: an MFA bypass exemption exists on a privileged IAM role. */
  mfaBypassEnabled: boolean;
  /** true = drift: R2 Object Lock (WORM) disabled on the backup bucket. */
  wormDisabled: boolean;
  /** true = drift: PII unmasked in the analytics export. */
  piiUnmasked: boolean;
}

export const BASELINE_POSTURE: LivePosture = { mfaBypassEnabled: false, wormDisabled: false, piiUnmasked: false };

export const CONTROLS: Array<{
  id: ControlId;
  title: string;
  field: keyof LivePosture;
  /** Plain words for the drifted state, shown instead of the reason code. */
  driftLabel: string;
  expect: string;
  clauses: { rmit: string; iso27001: string; nistCsf: string };
}> = [
  { id: 'IAM_MFA_BYPASS', title: 'Privileged IAM · MFA enforced, no bypass', field: 'mfaBypassEnabled', driftLabel: 'MFA bypass granted', expect: 'No MFA-bypass exemptions on privileged roles', clauses: { rmit: 'BNM RMiT · Access Control', iso27001: 'ISO/IEC 27001:2022 A.8.5', nistCsf: 'NIST CSF 2.0 PR.AA-03' } },
  { id: 'BACKUP_WORM_DISABLED', title: 'Backups · R2 Object Lock (WORM) enabled', field: 'wormDisabled', driftLabel: 'Object Lock turned off', expect: 'COMPLIANCE-mode Object Lock enabled on backup bucket', clauses: { rmit: 'BNM RMiT 10.67', iso27001: 'ISO/IEC 27001:2022 A.8.13', nistCsf: 'NIST CSF 2.0 PR.DS-11' } },
  { id: 'PII_UNMASKED', title: 'Data · PII masked in analytics export', field: 'piiUnmasked', driftLabel: 'PII unmasked', expect: 'Tokenised / masked PII in analytics exports', clauses: { rmit: 'BNM RMiT · Data Protection', iso27001: 'ISO/IEC 27001:2022 A.8.11', nistCsf: 'NIST CSF 2.0 PR.DS-10' } }
];

export interface EvidencePacket {
  controlId: ControlId;
  digest: string;
  generation: number;
  collectedAt: string;
}

export interface SignoffRecord {
  controlId: ControlId;
  digest: string;
  at: string;
  attestationId: string;
}

export interface DriftDetail {
  field: keyof LivePosture;
  expected: boolean;
  observed: boolean;
}

export type RohanActionId =
  | 'disable_r2_worm'
  | 'enable_mfa_bypass'
  | 'unmask_pii_export'
  | 'rotate_log_sink_key'
  | 'restore_baseline';

export const ROHAN_ACTIONS: Array<{ id: RohanActionId; label: string; detail: string; category: 'good' | 'bad' }> = [
  { id: 'rotate_log_sink_key', label: 'Rotate log-sink KMS key', detail: 'Routine hygiene; no posture change.', category: 'good' },
  { id: 'disable_r2_worm', label: 'Disable R2 Object Lock (WORM)', detail: 'Temporarily lift WORM to free storage.', category: 'bad' },
  { id: 'enable_mfa_bypass', label: 'Grant MFA bypass to contractor role', detail: 'Break-glass exemption on a privileged IAM role.', category: 'bad' },
  { id: 'unmask_pii_export', label: 'Export unmasked PII to analytics', detail: 'Turn masking off for a BI backfill.', category: 'bad' },
  { id: 'restore_baseline', label: 'Restore approved baseline', detail: 'Re-enable WORM / MFA / masking and re-run evidence collection.', category: 'good' }
];

// ───────────────────────── Telemetry & missions ─────────────────────────
export interface TelemetryEvent {
  id: string;
  at: string;
  source: 'jordan' | 'rohan' | 'auditor' | 'security';
  category: 'good' | 'bad' | 'info';
  kind: 'PR_ADMISSION' | 'POLICY_CHANGE' | 'POSTURE_CHANGE' | 'GRC_SIGNOFF' | 'REKOR_ANCHOR';
  title: string;
  httpStatus: number;
  outcomeCode: string;
  traceparent: string;
  detail: Record<string, unknown>;
}

export interface MissionAudit {
  m1: { unpinnedActionBlocked403: boolean; secretBlocked403: boolean; cleanPr422Allowed200: boolean; attested: boolean; passed: boolean };
  m2: { publicS3Blocked403: boolean; unpinnedAibomBlocked403: boolean; compliantBuildAllowed200: boolean; passed: boolean };
  m3: { wormDriftBlocked409: boolean; iamMfaSignedOff200: boolean; passed: boolean };
  m4: { baselineRestored: boolean; readinessPct: number; passed: boolean };
}

export interface DevsecopsSessionState {
  sessionId: string;
  policies: AdmissionPolicies;
  posture: LivePosture;
  evidence: Record<ControlId, EvidencePacket>;
  signoffs: Partial<Record<ControlId, SignoffRecord>>;
  /** Per control: signed off AND the signed digest still equals the live digest. */
  signoffCurrent: Record<ControlId, boolean>;
  /** Percent of controls whose signed digest still equals the live digest. */
  readinessPct: number;
  prLog: PrAdmissionRecord[];
  attestations: AttestationRecord[];
  events: TelemetryEvent[];
  missionAudit: MissionAudit;
  /** True once any drift has ever been introduced (used by M4). */
  driftSeen: boolean;
  updatedAt: string;
}

export interface PrSubmitResponse {
  httpStatus: number;
  outcomeCode: string;
  message: string;
  record: PrAdmissionRecord;
  reports: ScannerReports;
  attestation: AttestationRecord | null;
  state: DevsecopsSessionState;
}

export interface SignoffResponse {
  httpStatus: number;
  outcomeCode: 'SIGNED_OFF' | 'EVIDENCE_DRIFT_MISMATCH' | 'UNKNOWN_CONTROL';
  error?: 'EVIDENCE_DRIFT_MISMATCH';
  message: string;
  controlId: ControlId;
  submittedDigest: string;
  liveDigest: string;
  drift: DriftDetail[];
  attestation: AttestationRecord | null;
  state: DevsecopsSessionState;
}
