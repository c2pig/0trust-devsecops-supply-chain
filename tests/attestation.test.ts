import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { SYNTHETIC_IDENTITY } from '../src/contracts/devsecopsContract.ts';
import { AttestationSigner, anchorToRekor, derToP1363, p1363ToDer } from '../services/shared/attestation.ts';

describe('KMS attestation signer (offline ECDSA P-256 double)', () => {
  it('signs ES256 JWS that verifies, and rejects tampering', async () => {
    const signer = new AttestationSigner({ KMS_SANDBOX_FALLBACK: 'true' });
    const signed = await signer.sign('pr-admission+jwt', { sub: SYNTHETIC_IDENTITY, subject: 'fincore/ledger#PR-422' });
    assert.equal(signed.signer, 'ephemeral-p256-sandbox');
    const ok = await signer.verify(signed.jws);
    assert.equal(ok.valid, true);
    assert.equal(ok.claims?.sub, SYNTHETIC_IDENTITY);
    const [h, p, s] = signed.jws.split('.');
    const forged = `${h}.${Buffer.from(JSON.stringify({ ...ok.claims, subject: 'evil' })).toString('base64url')}.${s}`;
    assert.equal((await signer.verify(forged)).valid, false);
    assert.equal(p.length > 0, true);
  });

  it('round-trips P1363 <-> DER signatures (needed for Rekor hashedrekord)', () => {
    const raw = new Uint8Array(64).map((_, i) => (i === 0 || i === 32 ? 0x81 : i + 1));
    assert.deepEqual(derToP1363(p1363ToDer(raw)), raw);
  });

  it('throws on KMS failure when KMS_FAIL_CLOSED=true and retries on next call', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const { publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const realFetch = globalThis.fetch;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls += 1;
      if (calls === 1) return new Response('kms error', { status: 503 });
      return Response.json({ pem: publicKey.export({ type: 'spki', format: 'pem' }) });
    }) as typeof fetch;
    try {
      const signer = new AttestationSigner({
        GCP_ACCESS_TOKEN: 'tok',
        GCP_KMS_KEY_VERSION: 'projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1',
        KMS_SANDBOX_FALLBACK: 'false',
        KMS_FAIL_CLOSED: 'true'
      });
      await assert.rejects(() => signer.getMode(), /KMS_INIT_FAILED:attestation:GCP_KMS_HTTP_503/);
      assert.equal(await signer.getMode(), 'gcp-cloud-kms');
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});

describe('Optional non-blocking Rekor anchor', () => {
  it('uses the offline double by default and only the synthetic identity', async () => {
    const signer = new AttestationSigner({ KMS_SANDBOX_FALLBACK: 'true' });
    const signed = await signer.sign('pr-admission+jwt', { sub: SYNTHETIC_IDENTITY });
    const anchor = await anchorToRekor(signed, {});
    assert.equal(anchor.anchored, true);
    assert.equal(anchor.mode, 'offline-double');
    assert.equal(anchor.identity, 'jordan.lee@fincore.example');
    assert.match(anchor.proofUrl ?? '', /^https:\/\/search\.sigstore\.dev\/\?logIndex=\d+$/);
  });

  it('never throws when live Rekor is unreachable (non-blocking)', async () => {
    const signer = new AttestationSigner({ KMS_SANDBOX_FALLBACK: 'true' });
    const signed = await signer.sign('pr-admission+jwt', { sub: SYNTHETIC_IDENTITY });
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async () => {
      throw new Error('network down');
    }) as typeof fetch;
    try {
      const anchor = await anchorToRekor(signed, { REKOR_LIVE: 'true' });
      assert.equal(anchor.anchored, false);
      assert.equal(anchor.mode, 'live');
      assert.equal(anchor.identity, SYNTHETIC_IDENTITY);
    } finally {
      globalThis.fetch = realFetch;
    }
  });

  it('sends no visitor PII to Rekor (payload carries only hash, signature, public key)', async () => {
    const signer = new AttestationSigner({ KMS_SANDBOX_FALLBACK: 'true' });
    const signed = await signer.sign('pr-admission+jwt', { sub: SYNTHETIC_IDENTITY });
    let captured = '';
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (_u: unknown, init?: RequestInit) => {
      captured = String(init?.body);
      return new Response(JSON.stringify({ 'uuid-1': { logIndex: 42 } }), { status: 201 });
    }) as typeof fetch;
    try {
      const anchor = await anchorToRekor(signed, { REKOR_LIVE: 'true' });
      assert.equal(anchor.logIndex, 42);
      const body = JSON.parse(captured) as { kind: string; spec: { data: { hash: { algorithm: string } } } };
      assert.equal(body.kind, 'hashedrekord');
      assert.equal(body.spec.data.hash.algorithm, 'sha256');
      assert.ok(!/@|visitor|x-verified-user/i.test(captured), 'no email / identity headers in Rekor payload');
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
