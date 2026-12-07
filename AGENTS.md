# DevSecOps & Supply Chain (`0trust-devsecops-supply-chain` — `new-lab.0trust.dev/devsecops-supply-chain`)
Local: `docs/ARCHITECTURE.md`, `docs/diagrams/devsecops_supply_chain_architecture.svg` (enforced by `.github/workflows/diagram-check.yml`).
Global sync targets in `c2pig/0trust.dev`: `docs/WORKBENCHES_2_3_4_ARCHITECTURE.md`, `docs/ARCHITECTURE.md`, `docs/diagrams/platform_capability_zoomin.svg` (when `lab.manifest.json`, `/api/devsecops-supply-chain/*` endpoints, `lab:devsecops:` KV prefixes, Rego clauses, or the GRC 409 gate boundary change).
Follow `0trust.dev/AGENTS.md` for scoped diagram sync and PR/merge rules.

## Guardrails
- Strict role separation: the right pane (Security Control Plane) has no "Evaluate Gate" / "Inject Drift" triggers and no `driver.js` tours; PRs are evaluated on arrival from the left pane.
- Scanner output is emulated from deterministic fixtures (never bundle `syft`/`gitleaks`/`checkov`). OPA/Rego is real WASM: after editing `policies/admission.rego` run `opa test policies/` and `npm run build:policy`, and commit `policies/admission.wasm`. `services/shared/admissionMirror.ts` must stay in parity (`tests/parity.test.ts`).
- Only the synthetic identity `jordan.lee@fincore.example` may appear in attestations or Rekor entries. Never forward visitor PII.
- Run `npm test`, `opa test policies/`, `npm run build`, `terraform fmt/validate` locally; leave `terraform apply` and deploys to GitHub Actions.
