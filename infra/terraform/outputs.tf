output "pages_project_name" {
  value = module.devsecops_pages.pages_project_name
}

output "cloud_run_service_url" {
  value = module.cloud_run_lab.service_uri
}

output "kms_crypto_key_id" {
  value       = google_kms_crypto_key.attestation_signer.id
  description = "GCP Cloud KMS ECDSA P-256 attestation signing key resource ID."
}
