import { createBaseLabApp, verifyRouterSecret, type StateStore } from '@c2pig/lab-runtime';
import { API_PREFIX } from '../src/contracts/devsecopsContract.ts';
import { AttestationSigner } from '../services/shared/attestation.ts';
import { evaluateAdmissionWasm } from '../services/shared/opaWasm.ts';
import { handleDevsecopsRequest, type DevsecopsEnv } from './handler.ts';

export { verifyRouterSecret };
export type CloudRunEnv = DevsecopsEnv;

export function createCloudRunApp(options?: { env?: CloudRunEnv; kv?: StateStore }) {
  // One signer per app instance (Cloud KMS key or the offline P-256 double).
  const envForSigner = options?.env ?? {
    GCP_KMS_KEY_VERSION: process.env.GCP_KMS_KEY_VERSION,
    KMS_SANDBOX_FALLBACK: process.env.KMS_SANDBOX_FALLBACK,
    KMS_FAIL_CLOSED: process.env.KMS_FAIL_CLOSED,
    REKOR_LIVE: process.env.REKOR_LIVE
  };
  const signer = new AttestationSigner(envForSigner as CloudRunEnv);

  return createBaseLabApp<CloudRunEnv>({
    labSlug: 'devsecops',
    env: options?.env,
    kv: options?.kv,
    extraEnv: {
      GCP_KMS_KEY_VERSION: process.env.GCP_KMS_KEY_VERSION,
      KMS_SANDBOX_FALLBACK: process.env.KMS_SANDBOX_FALLBACK,
      KMS_FAIL_CLOSED: process.env.KMS_FAIL_CLOSED,
      REKOR_LIVE: process.env.REKOR_LIVE,
      // Decision events (services/telemetry/decisionEvent.ts) are dropped unless K_SERVICE is set, and need the OTLP settings to reach Grafana.
      K_SERVICE: process.env.K_SERVICE,
      OTLP_ENDPOINT: process.env.OTLP_ENDPOINT,
      OTLP_AUTH_HEADER: process.env.OTLP_AUTH_HEADER,
      OTLP_FLUSH_TIMEOUT_MS: process.env.OTLP_FLUSH_TIMEOUT_MS,
      OTEL_SERVICE_NAME: process.env.OTEL_SERVICE_NAME
    },
    registerRoutes(app, wrap) {
      const handler = wrap(({ request, env }) =>
        handleDevsecopsRequest(request, env, (e) => ({ evaluate: evaluateAdmissionWasm, signer, env: e }))
      );
      app.all(`${API_PREFIX}/*`, handler);
    }
  });
}
