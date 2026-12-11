import {
  PERSONAS,
  type AdmissionPolicies,
  type ControlId,
  type DevsecopsSessionState,
  type PrId,
  type RohanActionId
} from '../contracts/devsecopsContract.ts';
import type { GuidedMissionBase, GuidedStepBase } from './shell/guidedTypes.ts';

export type ControlTab = 'admission' | 'grc' | 'activity';
export type OpsPersona = 'jordan' | 'rohan';

export type DevsecopsRun =
  | { type: 'policy'; patch: Partial<AdmissionPolicies> }
  | { type: 'pr'; prId: PrId }
  | { type: 'rohan'; actionId: RohanActionId }
  | { type: 'signoff'; controlIds: ControlId[] };

export type DevsecopsLocate = { pane: 'ops'; persona: OpsPersona } | { pane: 'control-plane'; tab: ControlTab };

export interface DevsecopsStep extends GuidedStepBase {
  locate: DevsecopsLocate;
  run: DevsecopsRun;
  /** Text for steps whose answer is not an API verdict (policy changes and posture actions). */
  resultCode?: string;
  resultNote?: string;
  isDone: (state: DevsecopsSessionState) => boolean;
}

export type DevsecopsMission = GuidedMissionBase<DevsecopsStep>;

const GRC = { who: 'Security control plane', role: 'AppSec & GRC Engineer (you)' } as const;
const JORDAN = { who: PERSONAS.jordan.name, role: PERSONAS.jordan.role } as const;
const ROHAN = { who: PERSONAS.rohan.name, role: PERSONAS.rohan.role } as const;

const pr = (
  id: string,
  prId: PrId,
  number: number,
  label: string,
  actionLabel: string,
  isDone: DevsecopsStep['isDone']
): DevsecopsStep => ({
  id,
  label,
  ...JORDAN,
  where: `PR Runner, Jordan, PR #${number}`,
  focusIds: ['persona:jordan', `pr:${prId}`],
  locate: { pane: 'ops', persona: 'jordan' },
  actionLabel,
  run: { type: 'pr', prId },
  isDone
});

const clauses = (
  id: string,
  label: string,
  patch: Partial<AdmissionPolicies>,
  keys: (keyof AdmissionPolicies)[],
  note: string
): DevsecopsStep => ({
  id,
  label,
  ...GRC,
  where: 'Security Control Plane, Admission Gate tab',
  focusIds: keys.map((k) => `policy:${k}`),
  locate: { pane: 'control-plane', tab: 'admission' },
  actionLabel: 'Enforce these clauses',
  run: { type: 'policy', patch },
  resultCode: 'ENFORCED',
  resultNote: note,
  isDone: (s) => keys.every((k) => s.policies[k])
});

export const DEVSECOPS_MISSIONS: DevsecopsMission[] = [
  {
    id: 'pinned-and-secrets',
    name: 'Pinned Actions and secrets',
    title: 'Stop risky pull requests at the gate',
    goal:
      'Today a pull request that uses a floating Action tag or contains an AWS key is admitted. Turn on the two clauses, show both are refused, then show a clean PR is admitted and signed.',
    terms: [
      { term: 'Pinned Action', meaning: 'a workflow step locked to an exact commit, not a movable tag like @v2' },
      { term: 'Attestation', meaning: 'a signed record that this PR passed the gate' }
    ],
    lesson: 'A floating tag and a leaked key are refused (403). A clean PR is admitted (200) and gets a signed attestation.',
    quiet: 'the IaC clauses, the Config Console and the GRC tab.',
    steps: [
      clauses('gate-1-clauses', 'Turn on "Require SHA-pinned Actions" and "Block hard-coded secrets"', { requirePinnedSha: true, blockSecrets: true }, ['requirePinnedSha', 'blockSecrets'], 'Both clauses are on. The gate will refuse floating tags and hard-coded secrets.'),
      pr('gate-1-tag', 'pr_418', 418, 'Open the PR that uses a floating Action tag', 'Open PR #418', (s) => s.missionAudit.m1.unpinnedActionBlocked403),
      pr('gate-1-key', 'pr_419', 419, 'Open the PR that commits an AWS key', 'Open PR #419', (s) => s.missionAudit.m1.secretBlocked403),
      pr('gate-1-clean', 'pr_422', 422, 'Open the clean PR', 'Open PR #422', (s) => s.missionAudit.m1.cleanPr422Allowed200 && s.missionAudit.m1.attested)
    ]
  },
  {
    id: 'iac-and-aibom',
    name: 'IaC and AI-BOM',
    title: 'Block public storage and unpinned AI components',
    goal:
      'A Terraform change can open a bucket to the public and an AI component can ship without a pinned digest. Turn on both clauses and prove they hold, then admit the compliant build.',
    terms: [
      { term: 'IaC', meaning: 'infrastructure as code, such as Terraform' },
      { term: 'AI-BOM', meaning: 'a parts list for the AI models and prompts in a build' }
    ],
    lesson: 'Public S3 and an unpinned AI component are refused (403). The compliant build is admitted (200).',
    quiet: 'the Action and secret clauses, the Config Console and the GRC tab.',
    steps: [
      clauses('iac-clauses', 'Turn on "Block public S3 ACLs" and "Require pinned AI-BOM digests"', { blockPublicAcl: true, requirePinnedAibom: true }, ['blockPublicAcl', 'requirePinnedAibom'], 'Both clauses are on. The gate will refuse public buckets and unpinned AI components.'),
      pr('iac-s3', 'pr_431', 431, 'Open the PR with a public S3 bucket', 'Open PR #431', (s) => s.missionAudit.m2.publicS3Blocked403),
      pr('iac-aibom', 'pr_432', 432, 'Open the PR with an unpinned AI component', 'Open PR #432', (s) => s.missionAudit.m2.unpinnedAibomBlocked403),
      pr('iac-clean', 'pr_440', 440, 'Open the compliant build', 'Open PR #440', (s) => s.missionAudit.m2.compliantBuildAllowed200)
    ]
  },
  {
    id: 'drift-blocks-signoff',
    name: 'Drift blocks sign-off',
    title: 'Refuse to sign off a control that has drifted',
    goal:
      'Rohan turns off the backup object lock. The auditor’s evidence is now out of date, so signing that control must fail. A control that has not drifted still signs.',
    terms: [
      { term: 'Drift', meaning: 'live cloud settings no longer match the approved baseline' },
      { term: 'Fail-closed', meaning: 'when evidence does not match, the answer is no' }
    ],
    lesson: 'The drifted control is refused with 409. The control that did not drift is signed with 200.',
    quiet: 'the Admission Gate and the pull request runner.',
    steps: [
      {
        id: 'drift-worm',
        label: 'Turn off the backup Object Lock',
        ...ROHAN,
        where: 'Config Console, Rohan, "Disable R2 Object Lock (WORM)"',
        focusIds: ['persona:rohan', 'rohan:disable_r2_worm'],
        locate: { pane: 'ops', persona: 'rohan' },
        actionLabel: 'Disable Object Lock',
        run: { type: 'rohan', actionId: 'disable_r2_worm' },
        resultCode: '200 BACKUP_WORM_DISABLED',
        resultNote: 'The live setting changed. The auditor’s evidence for backups is now out of date.',
        isDone: (s) => s.posture.wormDisabled
      },
      {
        id: 'drift-signoff-worm',
        label: 'Try to sign off the backups control',
        ...GRC,
        where: 'Security Control Plane, Continuous GRC tab, "Backups" row',
        focusIds: ['control:BACKUP_WORM_DISABLED'],
        locate: { pane: 'control-plane', tab: 'grc' },
        actionLabel: 'Sign off backups',
        run: { type: 'signoff', controlIds: ['BACKUP_WORM_DISABLED'] },
        isDone: (s) => s.missionAudit.m3.wormDriftBlocked409
      },
      {
        id: 'drift-signoff-iam',
        label: 'Sign off the MFA control, which did not drift',
        ...GRC,
        where: 'Security Control Plane, Continuous GRC tab, "Privileged IAM" row',
        focusIds: ['control:IAM_MFA_BYPASS'],
        locate: { pane: 'control-plane', tab: 'grc' },
        actionLabel: 'Sign off MFA control',
        run: { type: 'signoff', controlIds: ['IAM_MFA_BYPASS'] },
        isDone: (s) => s.missionAudit.m3.iamMfaSignedOff200
      }
    ]
  },
  {
    id: 'remediate-attest',
    name: 'Remediate and attest',
    title: 'Fix the drift and reach 100% signed readiness',
    goal:
      'Rohan’s drift is reverted, evidence is re-collected, and every control is signed against fresh evidence.',
    terms: [
      { term: 'Baseline', meaning: 'the approved configuration' },
      { term: 'Readiness', meaning: 'share of controls signed against current evidence' }
    ],
    lesson: 'Restoring the baseline re-collects evidence, and all three controls sign cleanly: readiness is 100%.',
    quiet: 'the Admission Gate and the pull request runner.',
    steps: [
      {
        id: 'fix-drift',
        label: 'Turn off the backup Object Lock again',
        ...ROHAN,
        where: 'Config Console, Rohan, "Disable R2 Object Lock (WORM)"',
        focusIds: ['persona:rohan', 'rohan:disable_r2_worm'],
        locate: { pane: 'ops', persona: 'rohan' },
        actionLabel: 'Introduce the drift',
        run: { type: 'rohan', actionId: 'disable_r2_worm' },
        resultCode: '200 BACKUP_WORM_DISABLED',
        resultNote: 'This mission starts clean, so the drift is introduced again before it is fixed.',
        isDone: (s) => s.driftSeen
      },
      {
        id: 'fix-restore',
        label: 'Restore the approved baseline',
        ...ROHAN,
        where: 'Config Console, Rohan, "Restore approved baseline"',
        focusIds: ['persona:rohan', 'rohan:restore_baseline'],
        locate: { pane: 'ops', persona: 'rohan' },
        actionLabel: 'Restore baseline',
        run: { type: 'rohan', actionId: 'restore_baseline' },
        resultCode: '200 BASELINE_RESTORED',
        resultNote: 'Object Lock is back on and fresh evidence was collected for all three controls.',
        isDone: (s) => s.missionAudit.m4.baselineRestored
      },
      {
        id: 'fix-signoff',
        label: 'Sign off all three controls',
        ...GRC,
        where: 'Security Control Plane, Continuous GRC tab',
        focusIds: ['control:IAM_MFA_BYPASS', 'control:BACKUP_WORM_DISABLED', 'control:PII_UNMASKED'],
        locate: { pane: 'control-plane', tab: 'grc' },
        actionLabel: 'Sign off all three',
        run: { type: 'signoff', controlIds: ['IAM_MFA_BYPASS', 'BACKUP_WORM_DISABLED', 'PII_UNMASKED'] },
        isDone: (s) => s.missionAudit.m4.baselineRestored && s.readinessPct === 100
      }
    ]
  }
];
