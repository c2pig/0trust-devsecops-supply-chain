variable "cloudflare_account_id" {
  type        = string
  description = "Cloudflare account ID."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone ID for 0trust.dev."
}

variable "state_kv_namespace_id" {
  type        = string
  description = "Shared STATE_KV namespace ID."
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Deployment environment."
}

variable "gcp_project_id" {
  type        = string
  description = "GCP project ID."
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region."
}

variable "cloud_run_image" {
  type        = string
  description = "Container image URI for zerotrust-lab-devsecops."
}

variable "firestore_collection" {
  type        = string
  default     = "kv_state"
  description = "Firestore Native collection for session state storage (keys lab:devsecops:<sid>, 1h TTL)."
}

variable "lab_router_secret_id" {
  type        = string
  description = "Secret Manager secret ID for LAB_ROUTER_SECRET."
}

variable "deployer_service_account_email" {
  type        = string
  description = "Deployer service account email (sa-deploy-devsecops-sc)."
}

variable "otlp_endpoint" {
  type        = string
  default     = ""
  description = "Optional OTLP endpoint (Grafana Cloud)."
}

variable "otlp_auth_header_secret_id" {
  type        = string
  default     = ""
  description = "Optional Secret Manager secret ID for OTLP_AUTH_HEADER."
}

variable "rekor_live" {
  type        = bool
  default     = true
  description = "Enable the optional, non-blocking anchor to rekor.sigstore.dev (synthetic identity only). False = offline double."
}
