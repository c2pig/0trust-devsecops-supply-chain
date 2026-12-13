import type { BaseCloudRunEnv } from '@c2pig/lab-runtime';
import { verifyRouterAuth } from '@c2pig/lab-runtime/routerToken';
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

export async function onRequest(context: { request: Request; env: BaseCloudRunEnv }): Promise<Response> {
  const rawEnv = context.env as BaseCloudRunEnv;
  if (rawEnv.ENVIRONMENT === 'production' || Boolean(rawEnv.LAB_ROUTER_SECRET) || Boolean(rawEnv.ROUTER_JWKS_URL)) {
    const auth = await verifyRouterAuth({
      headers: context.request.headers,
      labSlug: 'devsecops-supply-chain',
      expectedSecret: rawEnv.LAB_ROUTER_SECRET,
      jwksUrl: rawEnv.ROUTER_JWKS_URL,
      expectedIssuer: rawEnv.ROUTER_TOKEN_ISSUER
    });
    if (!auth.ok) {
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
