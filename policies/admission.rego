package zerotrust.supplychain

import rego.v1

# Primary decision entrypoint compiled to policies/admission.wasm:
#   opa build -t wasm -e zerotrust/supplychain/decision policies/admission.rego
#
# Input contract (normalised scanner output, see services/scanners/emulated.ts):
#   policies : { requirePinnedSha, blockSecrets, blockPublicAcl, requirePinnedAibom }  (Security role toggles)
#   workflow : { actions: [{ uses, ref }] }          (GitHub Actions `uses:` references)
#   secrets  : [ { rule_id, file } ]                 (Gitleaks findings)
#   iac      : [ { check_id, result, resource } ]    (Checkov findings)
#   aibom    : { components: [{ type, name, hashes }] }  (CycloneDX 1.6 ML-BOM)
#   provenance : { oidc_issuer }                     (build provenance)

github_oidc_issuer := "https://token.actions.githubusercontent.com"

decision := {
	"allow": count(violations) == 0,
	"http_status": http_status,
	"outcome_code": outcome_code,
	"violations": sort([v | some v in violations]),
}

violations contains "HARDCODED_SECRET_DETECTED" if {
	input.policies.blockSecrets == true
	count(input.secrets) > 0
}

violations contains "UNPINNED_ACTION_MUTABLE_TAG" if {
	input.policies.requirePinnedSha == true
	some action in input.workflow.actions
	not action_pinned(action)
}

violations contains "PUBLIC_S3_ACL_CKV_AWS_20" if {
	input.policies.blockPublicAcl == true
	some finding in input.iac
	finding.check_id == "CKV_AWS_20"
	finding.result == "FAILED"
}

violations contains "UNPINNED_AIBOM_DIGEST" if {
	input.policies.requirePinnedAibom == true
	some component in input.aibom.components
	component.type in {"machine-learning-model", "data"}
	not digest_pinned(component)
}

# Always-on: build provenance must come from GitHub Actions OIDC (keyless Cosign-style identity).
violations contains "MISSING_OIDC_PROVENANCE" if {
	input.provenance.oidc_issuer != github_oidc_issuer
}

# A `uses:` ref is pinned when it is a local action, a docker digest, or a full 40-hex commit SHA.
action_pinned(action) if startswith(action.uses, "./")

action_pinned(action) if regex.match(`^[0-9a-f]{40}$`, action.ref)

action_pinned(action) if {
	startswith(action.uses, "docker://")
	contains(action.uses, "@sha256:")
}

digest_pinned(component) if {
	some hash in component.hashes
	hash.alg == "SHA-256"
	regex.match(`^[0-9a-f]{64}$`, hash.content)
}

# Primary outcome code is the highest-severity violation (deterministic precedence).
outcome_code := "ADMITTED" if count(violations) == 0

outcome_code := code if {
	count(violations) > 0
	some code in ["HARDCODED_SECRET_DETECTED", "UNPINNED_ACTION_MUTABLE_TAG", "PUBLIC_S3_ACL_CKV_AWS_20", "UNPINNED_AIBOM_DIGEST", "MISSING_OIDC_PROVENANCE"]
	code in violations
	not higher_priority_violation(code)
}

priority := {
	"HARDCODED_SECRET_DETECTED": 1,
	"UNPINNED_ACTION_MUTABLE_TAG": 2,
	"PUBLIC_S3_ACL_CKV_AWS_20": 3,
	"UNPINNED_AIBOM_DIGEST": 4,
	"MISSING_OIDC_PROVENANCE": 5,
}

higher_priority_violation(code) if {
	some other in violations
	priority[other] < priority[code]
}

http_status := 200 if count(violations) == 0

http_status := 403 if count(violations) > 0
