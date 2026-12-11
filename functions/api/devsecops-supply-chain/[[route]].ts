import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { AttestationSigner } from '../../../services/shared/attestation.ts';
import { decideTsMirror } from '../../../services/shared/admissionMirror.ts';
import { handleDevsecopsRequest, type DevsecopsEnv } from '../../../server/handler.ts';

/**
 * Cloudflare Pages Functions deterministic fallback adapter (used ONLY while
 * CLOUD_RUN_ORIGIN_DEVSECOPS_SUPPLY_CHAIN is unset in 0trust-lab-router). Workers cannot read policies/admission.wasm
 * from disk, so this path evaluates the TS mirror of admission.rego (parity-tested against the compiled WASM).
 * Signing uses the offline P-256 double (KMS_SANDBOX_FALLBACK) — Cloud KMS is exclusive to the Cloud Run origin.
 */
let signer: AttestationSigner | null = null;

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  if (!a || !b) return false;
  const enc = new TextEncoder();
  const [ad, bd] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(a)),
    crypto.subtle.digest('SHA-256', enc.encode(b))
  ]);
  const ab = new Uint8Array(ad);
  const bb = new Uint8Array(bd);
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  const rawEnv = context.env as BaseCloudRunEnv & { ENVIRONMENT?: string; LAB_ROUTER_SECRET?: string };
  if (rawEnv.ENVIRONMENT === 'production' || rawEnv.LAB_ROUTER_SECRET) {
    const provided = context.request.headers.get('x-lab-router-secret') || '';
    if (!rawEnv.LAB_ROUTER_SECRET || !(await constantTimeEqual(provided, rawEnv.LAB_ROUTER_SECRET))) {
      return Response.json({ error: 'FORBIDDEN_DIRECT_ORIGIN' }, { status: 403 });
    }
  }
  const env = { ...context.env, KMS_SANDBOX_FALLBACK: 'true', REKOR_LIVE: 'false' } as DevsecopsEnv;
  signer ??= new AttestationSigner(env);
  return handleDevsecopsRequest(context.request, env, (e) => ({
    evaluate: async (input) => decideTsMirror(input as Parameters<typeof decideTsMirror>[0]),
    signer: signer!,
    env: e
  }));
}
