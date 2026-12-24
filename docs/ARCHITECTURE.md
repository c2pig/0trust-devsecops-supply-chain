# Workbench 3 · Cloud-Native DevSecOps & Continuous GRC — Architecture

- **Repo:** `c2pig/0trust-devsecops-supply-chain` · **Route:** `https://lab.0trust.dev/devsecops-supply-chain` · **API:** `/api/devsecops-supply-chain/*`
- **Consolidates:** Legacy Lab 4 (`devsecops-gatekeeper`) + Legacy Lab 8 (`grc-compliance`). Legacy repos and `lab.0trust.dev/*` routes are untouched.
- **Diagram:** [`diagrams/devsecops_supply_chain_architecture.svg`](diagrams/devsecops_supply_chain_architecture.svg) · Global spec: `0trust.dev/docs/WORKBENCHES_2_3_4_ARCHITECTURE.md` §2.

```text
 Cloudflare Access ─▶ 0trust-lab-router ─▶ Pages SPA (Split View)
                         │ /api/devsecops-supply-chain/*
                         ▼
   Cloud Run zerotrust-lab-devsecops (min=0)
   ┌ PR path:  fixtures ─▶ emulated scanners ─▶ OPA/Rego WASM ─▶ KMS attestation ─▶ (opt) Rekor
   └ GRC path: live posture ─▶ SHA-256 evidence digest ─▶ 409 EVIDENCE_DRIFT_MISMATCH | 200 + KMS sign-off
                         │
                         ▼  Firestore lab:devsecops:<sid> (1h TTL)  ·  Grafana OTLP
```

## Real vs. emulated boundary

| Real | Emulated (deterministic) |
| :-- | :-- |
| OPA/Rego compiled to WASM (`policies/admission.rego` → `admission.wasm`), evaluated live per request | `syft` SBOM, `gitleaks`, `checkov`, AI-BOM scanner **runs**: output is generated from PR fixtures in authentic CycloneDX 1.5 / Gitleaks / Checkov / CycloneDX 1.6 shapes (detection regexes are real; no binaries are bundled) |
| GCP Cloud KMS ECDSA P-256 `asymmetricSign` (ES256 JWS) | Offline P-256 test double when `KMS_SANDBOX_FALLBACK=true` or no key (sandbox/CI) |
| SHA-256 evidence digests (WebCrypto, canonical JSON) and the fail-closed 409 gate | Cloud posture is **per-session state** (Rohan's console mutates the session, never a real tenant resource) |
| Optional Sigstore Rekor `hashedrekord` (`REKOR_LIVE=true`, 4 s timeout, never blocks) | Offline Rekor double when `REKOR_LIVE` is not `true` |

Rekor entries and attestations only ever carry the synthetic identity `jordan.lee@fincore.example`; no visitor identity (`X-Verified-User-*`) is read or forwarded.

## API contract

| Method · Path | Role | Result |
| :-- | :-- | :-- |
| `GET /state` | any | Session state (policies, posture, evidence, sign-offs, logs, missions) |
| `GET /reports?pr=` | any | Deterministic scanner JSON for a PR fixture |
| `POST /pr {prId}` | Left · Jordan | `200` admitted + KMS attestation, or `403` with Rego violations |
| `POST /posture {actionId}` | Left · Rohan | Applies a config change (drift or remediation) |
| `POST /policy {policies}` | Right · Security | Toggles Rego clauses (Broken-by-Default: all off) |
| `POST /grc/signoff {controlId, evidenceDigest}` | Right · Auditor | `200` signed, or `409 EVIDENCE_DRIFT_MISMATCH` |
| `POST /rekor/anchor {attestationId}` | Right · Security | Optional non-blocking transparency-log anchor |
| `POST /reset` | any | Fresh Broken-by-Default session |

Rego decision precedence: `HARDCODED_SECRET_DETECTED` > `UNPINNED_ACTION_MUTABLE_TAG` > `PUBLIC_S3_ACL_CKV_AWS_20` > `UNPINNED_AIBOM_DIGEST` > `MISSING_OIDC_PROVENANCE` (always on).

## Missions (Dual Assertions, Broken-by-Default)

1. **M1** `@v2` Action + Gitleaks key → `403` **and** PR #422 → `200` + KMS attestation.
2. **M2** Checkov `CKV_AWS_20` + unpinned AI-BOM → `403` **and** compliant build #440 → `200`.
3. **M3** R2 WORM drift → sign-off `409 EVIDENCE_DRIFT_MISMATCH` **and** `IAM_MFA_BYPASS` → `200`.
4. **M4** Restore baseline → evidence re-collected → `100%` signed readiness.

The GRC collector re-collects evidence only on remediation (as a scheduled collector would), so drift introduced between runs is invisible in the audit packet until the sign-off gate compares it with live posture.

## Clause mapping

| Control | BNM RMiT | ISO/IEC 27001:2022 | NIST CSF 2.0 |
| :-- | :-- | :-- | :-- |
| `BACKUP_WORM_DISABLED` | 10.67 | A.8.13 | PR.DS-11 |
| `IAM_MFA_BYPASS` | Access Control (section-level) | A.8.5 | PR.AA-03 |
| `PII_UNMASKED` | Data Protection (section-level) | A.8.11 | PR.DS-10 |

Mappings are illustrative for the lab; confirm RMiT paragraph numbers with the compliance owner before reuse.

## Infrastructure (`infra/terraform`)

State `gs://0trust-dev-tfstate` prefix `labs/devsecops-supply-chain`. Pages project `0trust-devsecops-supply-chain`; Cloud Run `zerotrust-lab-devsecops` (`lab_slug = "devsecops"`, `min_instance_count = 0`); KMS ring `kr-devsecops` / key `key-attestation-es256` with `roles/cloudkms.signerVerifier` for `sa-lab-devsecops` only. Deployer identity: `sa-deploy-devsecops-sc` (WIF OIDC; defined in `managed-infrastructure`). `terraform apply` and deploys run only in GitHub Actions.

## Decision events (telemetry)

On Cloud Run the handler writes one `afi.event/v1` JSON line to stdout per decision (`admission.decided`, `posture.changed`, `grc.signoff`) with ids, reason code, decision and HTTP status only (`services/telemetry/decisionEvent.ts`). The platform log sink routes these to the BigQuery `telemetry` dataset and Grafana reads the same body. It is operational telemetry, not audit evidence: attestations stay in the signed path. The emitter only runs when `K_SERVICE` is present on the env object the handler receives, so `server/app.ts` passes `K_SERVICE`, `OTLP_ENDPOINT`, `OTLP_AUTH_HEADER`, `OTLP_FLUSH_TIMEOUT_MS` and `OTEL_SERVICE_NAME` from the process environment through `extraEnv`. Without them every event is dropped silently.

## Operator status route

`GET /api/devsecops-supply-chain/status` reports which parts run for real: `signer` (gcp-cloud-kms or the sandbox), `rekor` (live or offline-double), the Cloud Run `revision` and `allReal`. It returns modes only, never key material or secrets, so a silent fallback is visible without a mission run.

## Lab modes (UI only)

The page has a **Guided | Self-drive** switch (remembered in the browser, Guided by default). Guided shows one mission at a time with a "do this next" button that calls the same `/api/devsecops-supply-chain/{policy,pr,posture,grc/signoff}` routes as Self-drive, and resets the session before each mission. Self-drive keeps the split console with compact mission cards whose earned steps stay ticked. A page-level `driver.js` orientation opens once per browser and replays from the Lab Tour button; it has no step inside the Security Control Plane. No API, policy or trust boundary changed.

Service map: module-level spans (`withModule` from lab-runtime) mark the internal modules scanners, attestation and policy, and the KMS signer calls go through `tracedFetch`; each records only module name, status and duration.

Router authentication: Cloud Run and Pages Functions fallback verify signed `X-Lab-Router-Token` JWTs (`ES256`, `https://lab.0trust.dev/.well-known/router-jwks.json`, `exp <= 60s`) via `@c2pig/lab-runtime` (`0.4.4`). The former shared secret is retired and no longer mounted.

Cloud Run holds the first request after idle until `/healthz` passes; the shared Terraform module probes it every second to keep that wait short.
