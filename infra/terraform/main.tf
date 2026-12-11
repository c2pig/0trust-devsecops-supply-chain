provider "cloudflare" {}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
}

locals {
  kms_key_version_id = "${google_kms_crypto_key.attestation_signer.id}/cryptoKeyVersions/1"
}

# ==============================================================================
# Plane 1 · Static SPA Hosting (Cloudflare Pages)
# Edge Access + 0trust-lab-router (lab.0trust.dev/*) remain untouched.
# ==============================================================================
module "devsecops_pages" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloudflare-pages-lab?ref=v1.1.0"

  cloudflare_account_id = var.cloudflare_account_id
  cloudflare_zone_id    = var.cloudflare_zone_id
  state_kv_namespace_id = var.state_kv_namespace_id
  pages_project_name    = "0trust-devsecops-supply-chain"
  enable_custom_domain  = false

  plain_env_vars = {
    ENVIRONMENT = var.environment
  }

  secret_env_vars = {}
}

# ==============================================================================
# Plane 2 · GCP Cloud KMS (ECDSA P-256 · ~$0.06/mo)
# Signs PR-admission and GRC sign-off attestations (Cosign-style, keyless via WIF/SA IAM).
# ==============================================================================
# Only this lab uses Cloud KMS, so the lab stack enables the API. Left enabled on destroy.
resource "google_project_service" "cloudkms" {
  project            = var.gcp_project_id
  service            = "cloudkms.googleapis.com"
  disable_on_destroy = false
}

resource "google_kms_key_ring" "devsecops" {
  project  = var.gcp_project_id
  name     = "kr-devsecops"
  location = var.gcp_region

  depends_on = [google_project_service.cloudkms]
}

resource "google_kms_crypto_key" "attestation_signer" {
  name     = "key-attestation-es256"
  key_ring = google_kms_key_ring.devsecops.id
  purpose  = "ASYMMETRIC_SIGN"

  version_template {
    algorithm        = "EC_SIGN_P256_SHA256"
    protection_level = "SOFTWARE"
  }

  labels = {
    managed-by  = "terraform"
    environment = var.environment
    lab         = "devsecops"
  }
}

# ==============================================================================
# Plane 3 · CI/CD Scanner, OPA Gate & GRC API (zerotrust-lab-devsecops · min=0)
# Entry service called by 0trust-lab-router (CLOUD_RUN_ORIGIN_DEVSECOPS_SUPPLY_CHAIN).
# lab_slug "devsecops" -> service zerotrust-lab-devsecops, SA sa-lab-devsecops, Firestore keys lab:devsecops:<sid>.
# ==============================================================================
module "cloud_run_lab" {
  source = "git::https://github.com/c2pig/managed-infrastructure.git//modules/cloud-run-lab?ref=v1.1.0"

  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  lab_slug                       = "devsecops"
  image                          = var.cloud_run_image
  environment                    = var.environment
  firestore_collection           = var.firestore_collection
  lab_router_secret_id           = var.lab_router_secret_id
  deployer_service_account_email = var.deployer_service_account_email

  plain_env_vars = merge(
    {
      GCP_PROJECT_ID       = var.gcp_project_id
      GCP_REGION           = var.gcp_region
      GCP_KMS_KEY_VERSION  = local.kms_key_version_id
      KMS_SANDBOX_FALLBACK = "false"
      KMS_FAIL_CLOSED      = "true"
      REKOR_LIVE           = var.rekor_live ? "true" : "false"
    },
    var.otlp_endpoint != "" ? { OTLP_ENDPOINT = var.otlp_endpoint } : {}
  )

  secret_env_vars = merge(
    var.otlp_auth_header_secret_id != "" ? {
      OTLP_AUTH_HEADER = var.otlp_auth_header_secret_id
    } : {}
  )
}

# Keyless GCP Cloud KMS signing for attestations (sa-lab-devsecops only).
resource "google_kms_crypto_key_iam_member" "runtime_kms_signer" {
  crypto_key_id = google_kms_crypto_key.attestation_signer.id
  role          = "roles/cloudkms.signerVerifier"
  member        = "serviceAccount:${module.cloud_run_lab.service_account_email}"
}

# ==============================================================================
# Firestore Native TTL: session state under lab:devsecops:<sid> expires after 1h via the shared
# kv_state collection's expireAt TTL policy (managed by the cloud-run-lab module / foundation stack).
# ==============================================================================
