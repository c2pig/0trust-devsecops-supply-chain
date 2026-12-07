import type { OpaDecision, PrId, ScannerReports, ScannerSummary } from '../../src/contracts/devsecopsContract.ts';
import { PR_FIXTURES, type PrFixture } from '../../src/contracts/prFixtures.ts';
import { computeCanonicalSha256 } from '../shared/attestation.ts';

/**
 * EMULATED scanners. They parse the deterministic PR fixture files and emit authentic output shapes:
 *   • Syft-style CycloneDX 1.5 SBOM
 *   • Gitleaks JSON findings
 *   • Checkov JSON (terraform)
 *   • CycloneDX 1.6 ML-BOM (AI-BOM)
 * No syft / gitleaks / checkov binaries are bundled into Cloud Run.
 */

const FIXED_TIMESTAMP = '2026-01-15T09:00:00Z';

function uuidFrom(seed: string): string {
  let h = 0x811c9dc5;
  const hex: string[] = [];
  for (let i = 0; i < 32; i++) {
    for (const ch of `${seed}:${i}`) {
      h ^= ch.charCodeAt(0);
      h = Math.imul(h, 0x01000193) >>> 0;
    }
    hex.push((h & 0xf).toString(16));
  }
  const s = hex.join('');
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-4${s.slice(13, 16)}-8${s.slice(17, 20)}-${s.slice(20, 32)}`;
}

export interface WorkflowAction {
  uses: string;
  ref: string;
}

export function parseWorkflowActions(fixture: PrFixture): WorkflowAction[] {
  const actions: WorkflowAction[] = [];
  for (const file of fixture.files) {
    if (!file.path.startsWith('.github/workflows/')) continue;
    for (const line of file.content.split('\n')) {
      const m = /^\s*-?\s*uses:\s*(\S+)\s*$/.exec(line);
      if (!m) continue;
      const full = m[1];
      const at = full.lastIndexOf('@');
      actions.push(at === -1 ? { uses: full, ref: '' } : { uses: full.slice(0, at), ref: full.slice(at + 1) });
    }
  }
  return actions;
}

export function runSyft(fixture: PrFixture): Record<string, unknown> {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${uuidFrom(`sbom:${fixture.id}`)}`,
    version: 1,
    metadata: { timestamp: FIXED_TIMESTAMP, tools: { components: [{ type: 'application', author: 'anchore', name: 'syft', version: 'emulated-fixture' }] } },
    components: fixture.dependencies.map((d) => ({
      type: 'library',
      name: d.name,
      version: d.version,
      purl: `pkg:npm/${d.name}@${d.version}`,
      'bom-ref': `pkg:npm/${d.name}@${d.version}`
    }))
  };
}

// Real regexes run over the fixture content: detection is genuine, only the engine is emulated.
const GITLEAKS_RULES: Array<{ id: string; description: string; re: RegExp }> = [
  { id: 'aws-access-token', description: 'Identified a pattern that may indicate AWS credentials', re: /\b((?:AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b/ }
];

export function runGitleaks(fixture: PrFixture): Array<Record<string, unknown>> {
  const findings: Array<Record<string, unknown>> = [];
  for (const file of fixture.files) {
    file.content.split('\n').forEach((line, idx) => {
      for (const rule of GITLEAKS_RULES) {
        const m = rule.re.exec(line);
        if (!m) continue;
        findings.push({
          RuleID: rule.id,
          Description: rule.description,
          StartLine: idx + 1,
          EndLine: idx + 1,
          Match: line.replace(m[1], 'REDACTED').trim(),
          Secret: 'REDACTED',
          File: file.path,
          Commit: `${fixture.id}-head`,
          Entropy: 3.68,
          Author: 'jordan.lee',
          Email: 'jordan.lee@fincore.example',
          Fingerprint: `${fixture.id}:${file.path}:${rule.id}:${idx + 1}`
        });
      }
    });
  }
  return findings;
}

export function runCheckov(fixture: PrFixture): Record<string, unknown> {
  const passed: Array<Record<string, unknown>> = [];
  const failed: Array<Record<string, unknown>> = [];
  for (const file of fixture.files) {
    if (!file.path.endsWith('.tf')) continue;
    const m = /resource "aws_s3_bucket_acl" "(\w+)"[\s\S]*?acl\s*=\s*"([\w-]+)"/.exec(file.content);
    if (!m) continue;
    const entry = {
      check_id: 'CKV_AWS_20',
      check_name: 'S3 Bucket has an ACL defined which allows public READ access.',
      resource: `aws_s3_bucket_acl.${m[1]}`,
      file_path: `/${file.path}`,
      file_line_range: [4, 7]
    };
    if (m[2] === 'public-read' || m[2] === 'public-read-write') {
      failed.push({ ...entry, check_result: { result: 'FAILED' } });
    } else {
      passed.push({ ...entry, check_result: { result: 'PASSED' } });
    }
  }
  return {
    check_type: 'terraform',
    results: { passed_checks: passed, failed_checks: failed, skipped_checks: [], parsing_errors: [] },
    summary: { passed: passed.length, failed: failed.length, skipped: 0, parsing_errors: 0, resource_count: passed.length + failed.length, checkov_version: 'emulated-fixture' }
  };
}

interface AibomInputComponent {
  type: string;
  name: string;
  version: string;
  digest: string | null;
}

export function runAibom(fixture: PrFixture): Record<string, unknown> {
  const file = fixture.files.find((f) => f.path === 'ai/aibom.input.json');
  const input = file ? (JSON.parse(file.content) as { components: AibomInputComponent[] }) : { components: [] };
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${uuidFrom(`aibom:${fixture.id}`)}`,
    version: 1,
    metadata: { timestamp: FIXED_TIMESTAMP, component: { type: 'application', name: 'claims-summarizer-agent' } },
    components: input.components.map((c) => ({
      type: c.type,
      name: c.name,
      version: c.version,
      'bom-ref': `${c.type}:${c.name}`,
      hashes: c.digest ? [{ alg: 'SHA-256', content: c.digest }] : []
    }))
  };
}

export function runAllScanners(prId: PrId): ScannerReports {
  const fixture = PR_FIXTURES[prId];
  return { sbom: runSyft(fixture), gitleaks: runGitleaks(fixture), checkov: runCheckov(fixture), aibom: runAibom(fixture) };
}

/** Normalises scanner output into the OPA/Rego input contract (policies/admission.rego). */
export function buildOpaInput(prId: PrId, reports: ScannerReports, policies: Record<string, boolean>) {
  const fixture = PR_FIXTURES[prId];
  const checkovResults = reports.checkov.results as { passed_checks: Array<Record<string, unknown>>; failed_checks: Array<Record<string, unknown>> };
  const iac = [...checkovResults.failed_checks, ...checkovResults.passed_checks].map((c) => ({
    check_id: String(c.check_id),
    result: String((c.check_result as { result: string }).result),
    resource: String(c.resource)
  }));
  return {
    policies,
    workflow: { actions: parseWorkflowActions(fixture) },
    secrets: reports.gitleaks.map((g) => ({ rule_id: String(g.RuleID), file: String(g.File) })),
    iac,
    aibom: { components: (reports.aibom.components as Array<{ type: string; name: string; hashes: unknown[] }>).map((c) => ({ type: c.type, name: c.name, hashes: c.hashes })) },
    provenance: { oidc_issuer: fixture.oidcIssuer }
  };
}

export async function summarizeScanners(reports: ScannerReports): Promise<ScannerSummary> {
  const checkov = reports.checkov.summary as { failed: number };
  return {
    sbomComponents: (reports.sbom.components as unknown[]).length,
    gitleaksFindings: reports.gitleaks.length,
    checkovFailed: checkov.failed,
    aibomComponents: (reports.aibom.components as unknown[]).length,
    sbomDigest: await computeCanonicalSha256(reports.sbom),
    gitleaksDigest: await computeCanonicalSha256(reports.gitleaks),
    checkovDigest: await computeCanonicalSha256(reports.checkov),
    aibomDigest: await computeCanonicalSha256(reports.aibom)
  };
}

export type { OpaDecision };
