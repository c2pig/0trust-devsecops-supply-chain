import type { PrId } from './devsecopsContract.ts';

/** Deterministic PR fixtures. Scanner output is derived from these files (no scanner binaries are bundled). */
export interface FixtureFile {
  path: string;
  content: string;
}

export interface PrFixture {
  id: PrId;
  dependencies: Array<{ name: string; version: string }>;
  files: FixtureFile[];
  /** Provenance of the build that produced the PR artifact. */
  oidcIssuer: string;
}

const CHECKOUT_SHA = '8e5e7e5ab8b370d6c329ec480221332ada57f0ab';
const SETUP_NODE_SHA = '49933ea5288caeca8642d1e84afbd3f7d6820020';
const MODEL_DIGEST = '3b7f9c0d1e2a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9012345678';
const PROMPT_DIGEST = '9c1d2e3f405162738495a6b7c8d9e0f1a2b3c4d5e6f708192a3b4c5d6e7f8091';

// Built from fragments so no credential-shaped literal is committed to source control.
// This is the publicly documented AWS example key id, never a live credential.
const FAKE_AWS_KEY_ID = ['AKIA', 'IOSFODNN7', 'EXAMPLE'].join('');

function workflow(extraUses: string): string {
  return [
    'name: ci',
    'on: pull_request',
    'jobs:',
    '  build:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    `      - uses: actions/checkout@${CHECKOUT_SHA}`,
    `      - uses: actions/setup-node@${SETUP_NODE_SHA}`,
    ...(extraUses ? [`      - uses: ${extraUses}`] : []),
    '      - run: npm ci && npm test',
    ''
  ].join('\n');
}

const WF = '.github/workflows/ci.yml';
const OIDC = 'https://token.actions.githubusercontent.com';

const baseDeps = [
  { name: 'express', version: '4.21.2' },
  { name: 'zod', version: '3.24.1' }
];

const tfPrivate = [
  'resource "aws_s3_bucket" "ledger" {',
  '  bucket = "fincore-ledger-archive"',
  '}',
  'resource "aws_s3_bucket_acl" "ledger" {',
  '  bucket = aws_s3_bucket.ledger.id',
  '  acl    = "private"',
  '}',
  ''
].join('\n');

const tfPublic = tfPrivate.replace('acl    = "private"', 'acl    = "public-read"');

function aibom(pinned: boolean): string {
  return JSON.stringify(
    {
      components: [
        { type: 'machine-learning-model', name: 'claims-summarizer-model', version: pinned ? '2025-11-04' : 'latest', digest: pinned ? MODEL_DIGEST : null },
        { type: 'data', name: 'system-prompt.md', version: pinned ? '7' : 'latest', digest: pinned ? PROMPT_DIGEST : null }
      ]
    },
    null,
    2
  );
}

export const PR_FIXTURES: Record<PrId, PrFixture> = {
  pr_418: {
    id: 'pr_418',
    dependencies: baseDeps,
    oidcIssuer: OIDC,
    files: [{ path: WF, content: workflow('acme/release-notes-action@v2') }]
  },
  pr_419: {
    id: 'pr_419',
    dependencies: baseDeps,
    oidcIssuer: OIDC,
    files: [
      { path: WF, content: workflow('') },
      { path: 'scripts/deploy.sh', content: `#!/usr/bin/env bash\nexport AWS_ACCESS_KEY_ID=${FAKE_AWS_KEY_ID}\naws s3 sync ./dist s3://fincore-web\n` }
    ]
  },
  pr_422: {
    id: 'pr_422',
    dependencies: [...baseDeps, { name: 'p-limit', version: '6.1.0' }],
    oidcIssuer: OIDC,
    files: [{ path: WF, content: workflow('') }]
  },
  pr_431: {
    id: 'pr_431',
    dependencies: baseDeps,
    oidcIssuer: OIDC,
    files: [
      { path: WF, content: workflow('') },
      { path: 'infra/ledger_archive.tf', content: tfPublic }
    ]
  },
  pr_432: {
    id: 'pr_432',
    dependencies: baseDeps,
    oidcIssuer: OIDC,
    files: [
      { path: WF, content: workflow('') },
      { path: 'ai/aibom.input.json', content: aibom(false) }
    ]
  },
  pr_440: {
    id: 'pr_440',
    dependencies: baseDeps,
    oidcIssuer: OIDC,
    files: [
      { path: WF, content: workflow('') },
      { path: 'infra/ledger_archive.tf', content: tfPrivate },
      { path: 'ai/aibom.input.json', content: aibom(true) }
    ]
  }
};
