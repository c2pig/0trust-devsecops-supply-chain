import { getGcpAccessToken, tracedFetch, type GcpAuthEnv } from '@c2pig/lab-runtime';
import { SYNTHETIC_IDENTITY, type RekorAnchor } from '../../src/contracts/devsecopsContract.ts';

export interface AttestationEnv extends GcpAuthEnv {
  GCP_KMS_KEY_VERSION?: string;
  /** "true" forces the deterministic local ECDSA P-256 test double (offline / CI). */
  KMS_SANDBOX_FALLBACK?: string;
  /** "true" fails closed instead of falling back to an ephemeral sandbox key when Cloud KMS init fails. */
  KMS_FAIL_CLOSED?: string;
  /** "true" enables the real, non-blocking rekor.sigstore.dev anchor. Anything else = offline double. */
  REKOR_LIVE?: string;
}

const ISSUER = 'https://kms.devsecops.0trust.dev';

function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function copyBytes(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const c = new Uint8Array(bytes.byteLength);
  c.set(bytes);
  return c;
}

export function canonicalJsonStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJsonStringify(v)).join(',')}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJsonStringify(v)}`).join(',')}}`;
}

export async function sha256Hex(data: Uint8Array | string): Promise<string> {
  const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : copyBytes(data);
  const d = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(d), (b) => b.toString(16).padStart(2, '0')).join('');
}

/** Real SHA-256 over canonical JSON (WebCrypto). */
export async function computeCanonicalSha256(value: unknown): Promise<string> {
  return `sha256:${await sha256Hex(canonicalJsonStringify(value))}`;
}

/** ASN.1 DER ECDSA signature (Cloud KMS) -> IEEE P1363 r||s (JWS ES256). */
export function derToP1363(der: Uint8Array): Uint8Array {
  if (der.length < 8 || der[0] !== 0x30) throw new Error('INVALID_DER_SIGNATURE');
  let off = 2;
  if (der[1] & 0x80) off = 2 + (der[1] & 0x7f);
  if (der[off] !== 0x02) throw new Error('INVALID_DER_R_TAG');
  const rLen = der[off + 1];
  const r = der.slice(off + 2, off + 2 + rLen);
  off = off + 2 + rLen;
  if (der[off] !== 0x02) throw new Error('INVALID_DER_S_TAG');
  const s = der.slice(off + 2, off + 2 + der[off + 1]);
  const out = new Uint8Array(64);
  const rt = r.length > 32 ? r.slice(r.length - 32) : r;
  const st = s.length > 32 ? s.slice(s.length - 32) : s;
  out.set(rt, 32 - rt.length);
  out.set(st, 64 - st.length);
  return out;
}

/** IEEE P1363 r||s -> ASN.1 DER (required by Sigstore Rekor hashedrekord for ECDSA). */
export function p1363ToDer(sig: Uint8Array): Uint8Array {
  const enc = (n: Uint8Array): Uint8Array => {
    let i = 0;
    while (i < n.length - 1 && n[i] === 0) i++;
    let v = n.slice(i);
    if (v[0] & 0x80) v = Uint8Array.from([0, ...v]);
    return Uint8Array.from([0x02, v.length, ...v]);
  };
  const r = enc(sig.slice(0, 32));
  const s = enc(sig.slice(32, 64));
  return Uint8Array.from([0x30, r.length + s.length, ...r, ...s]);
}

function spkiToPem(spki: Uint8Array): string {
  const body = Buffer.from(spki).toString('base64').match(/.{1,64}/g)?.join('\n') ?? '';
  return `-----BEGIN PUBLIC KEY-----\n${body}\n-----END PUBLIC KEY-----\n`;
}

function pemToSpki(pem: string): Uint8Array<ArrayBuffer> {
  const body = pem.replace(/-----(BEGIN|END) PUBLIC KEY-----/g, '').replace(/\s+/g, '');
  return copyBytes(new Uint8Array(Buffer.from(body, 'base64')));
}

export interface SignedAttestation {
  jws: string;
  kid: string;
  signer: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox';
  signingInputSha256: string;
  /** DER signature + PEM public key kept for the optional Rekor hashedrekord anchor. */
  derSignatureB64: string;
  publicKeyPem: string;
}

/**
 * ECDSA P-256 attestation signer. Uses GCP Cloud KMS asymmetricSign when GCP_KMS_KEY_VERSION is set and
 * KMS_SANDBOX_FALLBACK != "true"; otherwise a deterministic-interface local P-256 keypair (offline / CI double).
 */
export class AttestationSigner {
  private mode: 'gcp-cloud-kms' | 'ephemeral-p256-sandbox' = 'ephemeral-p256-sandbox';
  private kid = 'kms-p256-sandbox';
  private verifyKey: CryptoKey | null = null;
  private privateKey: CryptoKey | null = null;
  private spki: Uint8Array<ArrayBuffer> | null = null;
  private init: Promise<void> | null = null;
  private readonly env: AttestationEnv;

  constructor(env: AttestationEnv = {}) {
    this.env = env;
  }

  private ensure(): Promise<void> {
    if (!this.init) {
      this.init = this.initialize().catch((err) => {
        this.init = null;
        throw err;
      });
    }
    return this.init;
  }

  private async initialize(): Promise<void> {
    const keyVersion = this.env.GCP_KMS_KEY_VERSION?.trim();
    if (keyVersion && this.env.KMS_SANDBOX_FALLBACK !== 'true') {
      let kmsError: string | undefined;
      try {
        const token = await getGcpAccessToken(this.env);
        if (!token) {
          kmsError = 'GCP_KMS_NO_TOKEN';
        } else {
          const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${keyVersion}/publicKey`, {
            headers: { Authorization: `Bearer ${token}` },
            signal: AbortSignal.timeout(4000)
          });
          if (!res.ok) {
            kmsError = `GCP_KMS_HTTP_${res.status}`;
          } else {
            const body = (await res.json()) as { pem?: string };
            if (body.pem) {
              this.spki = pemToSpki(body.pem);
              this.verifyKey = await crypto.subtle.importKey('spki', this.spki, { name: 'ECDSA', namedCurve: 'P-256' }, true, ['verify']);
              this.mode = 'gcp-cloud-kms';
              this.kid = keyVersion.split('/').slice(-4).join(':');
              return;
            }
            kmsError = 'GCP_KMS_EMPTY_PUBLIC_KEY';
          }
        }
      } catch (err) {
        kmsError = err instanceof Error ? err.message : 'unknown';
        console.warn('[attestation] Cloud KMS init failed, using offline double:', kmsError);
      }
      if (this.env.KMS_FAIL_CLOSED === 'true') {
        throw new Error(`KMS_INIT_FAILED:attestation:${kmsError ?? 'unknown'}`);
      }
      if (this.mode !== 'gcp-cloud-kms') {
        console.warn('[attestation] GCP_KMS_KEY_VERSION is set but signer fell back to ephemeral-p256-sandbox');
      }
    }
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    this.privateKey = pair.privateKey;
    this.verifyKey = pair.publicKey;
    this.spki = copyBytes(new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey)));
    this.kid = `kms-p256-${(await sha256Hex(this.spki)).slice(0, 12)}`;
  }

  async getMode(): Promise<'gcp-cloud-kms' | 'ephemeral-p256-sandbox'> {
    await this.ensure();
    return this.mode;
  }

  private async signRaw(input: Uint8Array): Promise<Uint8Array> {
    if (this.mode === 'gcp-cloud-kms') {
      const token = await getGcpAccessToken(this.env);
      if (!token) throw new Error('GCP_KMS_NO_TOKEN');
      const digest = await crypto.subtle.digest('SHA-256', copyBytes(input));
      const res = await tracedFetch('kms', `https://cloudkms.googleapis.com/v1/${this.env.GCP_KMS_KEY_VERSION}:asymmetricSign`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ digest: { sha256: Buffer.from(digest).toString('base64') } }),
        signal: AbortSignal.timeout(4000)
      });
      const data = (await res.json()) as { signature?: string };
      if (!res.ok || !data.signature) throw new Error('GCP_KMS_ASYMMETRIC_SIGN_FAILED');
      return derToP1363(new Uint8Array(Buffer.from(data.signature, 'base64')));
    }
    return new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.privateKey!, copyBytes(input)));
  }

  async sign(typ: string, claims: Record<string, unknown>): Promise<SignedAttestation> {
    await this.ensure();
    const header = { alg: 'ES256', typ, kid: this.kid };
    const enc = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
    const signingInput = `${enc(header)}.${enc({ iss: ISSUER, iat: Math.floor(Date.now() / 1000), ...claims })}`;
    const inputBytes = new TextEncoder().encode(signingInput);
    const sig = await this.signRaw(inputBytes);
    return {
      jws: `${signingInput}.${b64url(sig)}`,
      kid: this.kid,
      signer: this.mode,
      signingInputSha256: `sha256:${await sha256Hex(inputBytes)}`,
      derSignatureB64: Buffer.from(p1363ToDer(sig)).toString('base64'),
      publicKeyPem: spkiToPem(this.spki!)
    };
  }

  /** Verifies a JWS issued by THIS signer (used by tests and the SPA "verify" affordance). */
  async verify(jws: string): Promise<{ valid: boolean; claims?: Record<string, unknown> }> {
    await this.ensure();
    const parts = jws.split('.');
    if (parts.length !== 3) return { valid: false };
    try {
      const sig = new Uint8Array(Buffer.from(parts[2].replace(/-/g, '+').replace(/_/g, '/'), 'base64'));
      const ok = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, this.verifyKey!, copyBytes(sig), new TextEncoder().encode(`${parts[0]}.${parts[1]}`));
      if (!ok) return { valid: false };
      return { valid: true, claims: JSON.parse(Buffer.from(parts[1].replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8')) };
    } catch {
      return { valid: false };
    }
  }
}

let shared: AttestationSigner | null = null;
export function getSharedSigner(env: AttestationEnv = {}): AttestationSigner {
  if (!shared) shared = new AttestationSigner(env);
  return shared;
}
export function resetSharedSignerForTests(): void {
  shared = null;
}

/**
 * Optional, NON-BLOCKING anchor to the public Sigstore Rekor transparency log.
 * Uses ONLY the synthetic identity (jordan.lee@fincore.example): zero visitor PII leaves the platform.
 * Never throws; failures are reported in the result and never affect the attestation itself.
 */
export async function anchorToRekor(att: SignedAttestation, env: AttestationEnv = {}): Promise<RekorAnchor> {
  if (env.REKOR_LIVE !== 'true') {
    const idx = parseInt((await sha256Hex(att.signingInputSha256)).slice(0, 7), 16);
    return {
      anchored: true,
      mode: 'offline-double',
      logIndex: idx,
      uuid: (await sha256Hex(`rekor:${att.signingInputSha256}`)).slice(0, 64),
      proofUrl: `https://search.sigstore.dev/?logIndex=${idx}`,
      identity: SYNTHETIC_IDENTITY
    };
  }
  try {
    const hash = att.signingInputSha256.replace('sha256:', '');
    const res = await fetch('https://rekor.sigstore.dev/api/v1/log/entries', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
      body: JSON.stringify({
        apiVersion: '0.0.1',
        kind: 'hashedrekord',
        spec: {
          data: { hash: { algorithm: 'sha256', value: hash } },
          signature: { content: att.derSignatureB64, publicKey: { content: Buffer.from(att.publicKeyPem).toString('base64') } }
        }
      }),
      signal: AbortSignal.timeout(4000)
    });
    const body = (await res.json()) as Record<string, { logIndex?: number }>;
    if (!res.ok) return { anchored: false, mode: 'live', identity: SYNTHETIC_IDENTITY, error: `REKOR_HTTP_${res.status}` };
    const [uuid, entry] = Object.entries(body)[0] ?? [];
    return {
      anchored: true,
      mode: 'live',
      uuid,
      logIndex: entry?.logIndex,
      proofUrl: entry?.logIndex !== undefined ? `https://search.sigstore.dev/?logIndex=${entry.logIndex}` : undefined,
      identity: SYNTHETIC_IDENTITY
    };
  } catch (err) {
    return { anchored: false, mode: 'live', identity: SYNTHETIC_IDENTITY, error: err instanceof Error ? err.message : 'REKOR_UNREACHABLE' };
  }
}
