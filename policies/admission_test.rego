package zerotrust.supplychain_test

import data.zerotrust.supplychain
import rego.v1

sha := "8e5e7e5ab8b370d6c329ec480221332ada57f0ab"

digest := "3b7f9c0d1e2a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

hardened := {"requirePinnedSha": true, "blockSecrets": true, "blockPublicAcl": true, "requirePinnedAibom": true}

broken := {"requirePinnedSha": false, "blockSecrets": false, "blockPublicAcl": false, "requirePinnedAibom": false}

clean := {
	"workflow": {"actions": [{"uses": "actions/checkout", "ref": sha}, {"uses": "./.github/actions/local", "ref": ""}]},
	"secrets": [],
	"iac": [{"check_id": "CKV_AWS_20", "result": "PASSED", "resource": "aws_s3_bucket_acl.ledger"}],
	"aibom": {"components": [{"type": "machine-learning-model", "name": "m", "hashes": [{"alg": "SHA-256", "content": digest}]}]},
	"provenance": {"oidc_issuer": "https://token.actions.githubusercontent.com"},
}

with_policies(base, p) := object.union(base, {"policies": p})

test_clean_pr_admitted_when_hardened if {
	d := supplychain.decision with input as with_policies(clean, hardened)
	d.allow
	d.http_status == 200
	d.outcome_code == "ADMITTED"
}

test_mutable_action_blocked_only_when_clause_enabled if {
	bad := object.union(clean, {"workflow": {"actions": [{"uses": "acme/release-action", "ref": "v2"}]}})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.http_status == 403
	d.outcome_code == "UNPINNED_ACTION_MUTABLE_TAG"
	open := supplychain.decision with input as with_policies(bad, broken)
	open.http_status == 200
}

test_short_sha_is_not_pinned if {
	bad := object.union(clean, {"workflow": {"actions": [{"uses": "acme/release-action", "ref": "8e5e7e5"}]}})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.outcome_code == "UNPINNED_ACTION_MUTABLE_TAG"
}

test_secret_blocked_and_takes_precedence if {
	bad := object.union(clean, {"secrets": [{"rule_id": "aws-access-token", "file": "scripts/deploy.sh"}], "workflow": {"actions": [{"uses": "a/b", "ref": "v1"}]}})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.http_status == 403
	d.outcome_code == "HARDCODED_SECRET_DETECTED"
	d.violations == ["HARDCODED_SECRET_DETECTED", "UNPINNED_ACTION_MUTABLE_TAG"]
}

test_public_s3_acl_blocked if {
	bad := object.union(clean, {"iac": [{"check_id": "CKV_AWS_20", "result": "FAILED", "resource": "aws_s3_bucket_acl.ledger"}]})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.outcome_code == "PUBLIC_S3_ACL_CKV_AWS_20"
	open := supplychain.decision with input as with_policies(bad, broken)
	open.allow
}

test_unpinned_aibom_blocked if {
	bad := object.union(clean, {"aibom": {"components": [{"type": "machine-learning-model", "name": "m", "hashes": []}]}})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.outcome_code == "UNPINNED_AIBOM_DIGEST"
}

test_non_hex_digest_is_unpinned if {
	bad := object.union(clean, {"aibom": {"components": [{"type": "data", "name": "prompt", "hashes": [{"alg": "SHA-256", "content": "latest"}]}]}})
	d := supplychain.decision with input as with_policies(bad, hardened)
	d.outcome_code == "UNPINNED_AIBOM_DIGEST"
}

test_missing_oidc_provenance_always_blocks if {
	bad := object.union(clean, {"provenance": {"oidc_issuer": "https://example.invalid"}})
	d := supplychain.decision with input as with_policies(bad, broken)
	d.http_status == 403
	d.outcome_code == "MISSING_OIDC_PROVENANCE"
}
