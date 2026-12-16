# The upds approval broker on Cloud Run, and the identities around it.
#
# After this, the only standing right to grant in the project belongs to the broker's service
# account, and it is limited to the upds roles. The apply identity holds nothing until a person
# approves a run on their phone. Apply this once by hand, as a project owner; it is the one
# deployment that cannot go through the broker itself.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 6.0" }
  }
}

variable "project" { type = string }
variable "region" {
  type    = string
  default = "europe-north1"
}
variable "image" {
  description = "upds-broker image, built from Dockerfile.broker and pushed to Artifact Registry"
  type        = string
}
variable "github_repository" {
  description = "owner/name of the repository whose pipeline may ask for grants"
  type        = string
}
variable "targets" {
  description = "Target names the broker grants for; each gets a custom role upds_<name>"
  type        = list(string)
  default     = ["prod"]
}

locals {
  roles = [for t in var.targets : "projects/${var.project}/roles/upds_${replace(t, "-", "_")}"]
}

# The broker: the only identity that may grant, and only the upds roles.
resource "google_service_account" "broker" {
  project      = var.project
  account_id   = "upds-broker"
  display_name = "upds approval broker"
}

resource "google_project_iam_custom_role" "granter" {
  project     = var.project
  role_id     = "upds_granter"
  title       = "upds broker: grant the upds roles"
  description = "Edit the upds custom roles and bind them; the binding is limited to those roles by a condition."
  permissions = [
    "iam.roles.get", "iam.roles.create", "iam.roles.update", "iam.roles.undelete",
    "resourcemanager.projects.getIamPolicy", "resourcemanager.projects.setIamPolicy",
  ]
}

resource "google_project_iam_member" "broker_grants" {
  project = var.project
  role    = google_project_iam_custom_role.granter.id
  member  = google_service_account.broker.member
  condition {
    title       = "only the upds roles"
    description = "setIamPolicy may add or remove bindings of the upds roles only"
    expression  = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(${jsonencode(local.roles)})"
  }
}

# State: requests, enrolled passkeys (public keys) and sealed one-time code secrets.
resource "google_storage_bucket" "state" {
  project                     = var.project
  name                        = "${var.project}-upds-broker"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  lifecycle_rule {
    condition {
      age            = 400
      matches_prefix = ["requests/", "sessions/", "runs/", "open/", "enroll-used/"]
    }
    action { type = "Delete" }
  }
}

resource "google_storage_bucket_iam_member" "broker_state" {
  bucket = google_storage_bucket.state.name
  role   = "roles/storage.objectUser"
  member = google_service_account.broker.member
}

# The broker key seals one-time code secrets and signs enrollment links. Add its value by hand:
#   openssl rand -base64 32 | gcloud secrets versions add upds-broker-key --data-file=-
resource "google_secret_manager_secret" "key" {
  project   = var.project
  secret_id = "upds-broker-key"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret" "config" {
  project   = var.project
  secret_id = "upds-broker-config"
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "broker_reads" {
  for_each  = { key = google_secret_manager_secret.key.id, config = google_secret_manager_secret.config.id }
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = google_service_account.broker.member
}

resource "google_cloud_run_v2_service" "broker" {
  project  = var.project
  name     = "upds-broker"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_ALL" # pipelines and approvers' phones reach it; it authenticates both itself
  template {
    service_account = google_service_account.broker.email
    scaling {
      max_instance_count = 3
    }
    containers {
      image = var.image
      env {
        name = "UPDS_BROKER_KEY"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.key.secret_id
            version = "latest"
          }
        }
      }
      volume_mounts {
        name       = "config"
        mount_path = "/etc/upds"
      }
      resources {
        limits = { cpu = "1", memory = "512Mi" }
      }
    }
    volumes {
      name = "config"
      secret {
        secret = google_secret_manager_secret.config.secret_id
        items {
          version = "latest"
          path    = "broker.yaml"
        }
      }
    }
  }
  depends_on = [google_secret_manager_secret_iam_member.broker_reads]
}

# Anyone can reach the broker; it accepts only pipelines with a valid OIDC token whose claims
# match a target, and approvals signed by an enrolled passkey or a one-time code.
resource "google_cloud_run_v2_service_iam_member" "public" {
  project  = var.project
  location = var.region
  name     = google_cloud_run_v2_service.broker.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

# The apply identity: no roles at all. The broker binds upds_<target> to it per approved run.
resource "google_service_account" "apply" {
  project      = var.project
  account_id   = "terraform-apply"
  display_name = "Terraform apply (no standing permissions)"
}

# GitHub Actions may become the apply identity, from this repository only.
resource "google_iam_workload_identity_pool" "ci" {
  project                   = var.project
  workload_identity_pool_id = "upds-ci"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  project                            = var.project
  workload_identity_pool_id          = google_iam_workload_identity_pool.ci.workload_identity_pool_id
  workload_identity_pool_provider_id = "github"
  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.repository" = "assertion.repository"
    "attribute.run_id"     = "assertion.run_id"
  }
  attribute_condition = "assertion.repository == '${var.github_repository}'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "ci_becomes_apply" {
  service_account_id = google_service_account.apply.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.ci.name}/attribute.repository/${var.github_repository}"
}

output "broker_url" {
  value = google_cloud_run_v2_service.broker.uri
}
output "apply_service_account" {
  value = google_service_account.apply.email
}
output "state_bucket" {
  value = google_storage_bucket.state.name
}
output "workload_identity_provider" {
  value = google_iam_workload_identity_pool_provider.github.name
}
