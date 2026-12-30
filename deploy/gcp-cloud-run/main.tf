# The upds approval broker on Cloud Run, and the identities around it.
#
# After this, the only standing right to grant in the project belongs to the broker's service
# account, and it is limited to the upds roles. The apply identity holds nothing until a person
# approves a run on their phone. Apply this once by hand, as a project owner; it is the one
# deployment that cannot go through the broker itself.
#
# With organization_id, an organization policy stands above the broker: the upds roles of the
# project can be bound to the apply identity and to nobody else, whoever asks. Applying that
# part also needs the Organization Policy Administrator role on the organization.

terraform {
  required_version = ">= 1.5"
  required_providers {
    google = { source = "hashicorp/google", version = ">= 6.0" }
  }
}

variable "project" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9.:-]+$", var.project))
    error_message = "Give the project's ID: lower-case letters, digits and dashes."
  }
}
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
  description = "Target names the broker grants for; each gets custom roles upds_<name>, upds_<name>_1, ..."
  type        = list(string)
  default     = ["prod"]
}
variable "slots" {
  description = "Grant slots per target (the broker config's slots): runs that may hold a grant at once"
  type        = number
  default     = 3
}
variable "deploy_workflow" {
  description = "The workflow file that deploys; no other workflow can become the apply identity"
  type        = string
  default     = ".github/workflows/deploy.yml"
}
variable "deploy_ref" {
  description = "The branch the deploy workflow runs on"
  type        = string
  default     = "refs/heads/main"
}
variable "organization_id" {
  description = "Numeric ID of the organization the project belongs to. With it, an organization policy lets the upds roles of the project be bound to the apply identity only: a ceiling the broker cannot change. Applying it needs the Organization Policy Administrator role on the organization. Leave empty for a project without an organization, which cannot have this ceiling"
  type        = string
  default     = ""
  validation {
    condition     = var.organization_id == "" || can(regex("^[0-9]+$", var.organization_id))
    error_message = "Give the organization's numeric ID, without the organizations/ prefix."
  }
}
variable "grant_member_prefixes" {
  description = "With organization_id: further members a grant may go to, as the start of their names. For grants to the run itself, the pool's run members: principalSet://iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/"
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for m in var.grant_member_prefixes : can(regex("^principal(Set)?://iam\\.googleapis\\.com/projects/[0-9]+/locations/global/workloadIdentityPools/[a-z0-9-]+/[A-Za-z0-9._/-]+$", m))])
    error_message = "Name members of a workload identity pool, such as principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/. A whole pool is not a member a grant should go to."
  }
}
variable "github_app" {
  description = "Approvers from GitHub teams and the sign-in with GitHub: secrets for the GitHub App's private key and client secret"
  type        = bool
  default     = false
}
variable "github_webhook" {
  description = "A gate, by which GitHub holds the job that applies: a secret for the GitHub App's webhook secret. Needs github_app"
  type        = bool
  default     = false
}
variable "sweep_by_scheduler" {
  description = "Call the service's sweep every minute from Cloud Scheduler. Cloud Run by default gives a service CPU only while it answers a request, so the service's own clock does not tick in between. A gate needs the sweep to come by: it tries an answer to GitHub again and rejects a job whose request has ended"
  type        = bool
  default     = false
}

locals {
  # Every grant slot's role: upds_<target> for slot 0, upds_<target>_<n> for the others.
  roles = flatten([for t in var.targets : [
    for n in range(var.slots) : "projects/${var.project}/roles/upds_${replace(t, "-", "_")}${n == 0 ? "" : "_${n}"}"
  ]])
  workflow_ref = "${var.github_repository}/${var.deploy_workflow}@${var.deploy_ref}"
  # The apply identity as an allow policy names it. Written out, so that it is known before the
  # account exists.
  apply_member = "serviceAccount:terraform-apply@${var.project}.iam.gserviceaccount.com"
  # The ceiling, in the functions Google's custom constraints for allow policies offer. They
  # have no "not", so the rule says what is allowed: a change to an allow policy passes when
  # every binding it adds is either a predefined or organization role, which this rule leaves
  # alone, or a upds role of this project bound to the apply identity and nobody else.
  ceiling_members = join(" || ", concat(
    ["MemberSubjectMatches(member, ['${local.apply_member}'])"],
    length(var.grant_member_prefixes) == 0 ? [] : ["MemberSubjectStartsWith(member, [${join(", ", [for m in var.grant_member_prefixes : "'${m}'"])}])"],
  ))
  ceiling_condition = join("", [
    "resource.bindings.all(binding, ",
    "RoleNameStartsWith(binding.role, ['roles/', 'organizations/']) || ",
    "(RoleNameStartsWith(binding.role, ['projects/${var.project}/roles/upds_']) && ",
    "binding.members.all(member, ${local.ceiling_members}))",
    ")",
  ])
  # A constraint's name is letters and digits, and one organization holds them all. A project ID
  # has no capitals, so a capital can stand for each sign it may hold without two IDs meeting.
  ceiling_name = "custom.updsCeiling${replace(replace(replace(var.project, "-", "H"), ".", "D"), ":", "C")}"
}

# The broker: the only identity that may grant, and only the upds roles. Both roles are
# predefined, so the broker cannot add permissions to its own roles. Role Administrator lets it
# write the upds custom roles; Google Cloud cannot limit that to some custom roles, so keep the
# custom roles other identities use at organization level or in another project (the broker logs
# a warning at start for every other custom role it finds here).
resource "google_service_account" "broker" {
  project      = var.project
  account_id   = "upds-broker"
  display_name = "upds approval broker"
}

resource "google_project_iam_member" "broker_roles" {
  project = var.project
  role    = "roles/iam.roleAdmin"
  member  = google_service_account.broker.member
}

resource "google_project_iam_member" "broker_grants" {
  project = var.project
  role    = "roles/resourcemanager.projectIamAdmin"
  member  = google_service_account.broker.member
  condition {
    title       = "only the upds roles"
    description = "setIamPolicy may add or remove bindings of the upds roles only"
    expression  = "api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(${jsonencode(local.roles)})"
  }
}

# The ceiling above the broker. The broker's own condition says which roles it may bind. This
# says to whom they may be bound, and it is not the broker's to change: an organization policy
# is changed by the organization's policy administrators only. A broker that was taken over can
# then bind a upds role to the apply identity and to nobody else, itself included.
#
# The rule also stops project-level custom roles other than the upds roles from being bound in
# this project. Keep such roles at the organization, where the broker cannot write them either.
# A new policy takes up to 15 minutes to apply.
resource "google_org_policy_custom_constraint" "ceiling" {
  count          = var.organization_id == "" ? 0 : 1
  parent         = "organizations/${var.organization_id}"
  name           = local.ceiling_name
  display_name   = "upds: the grant roles of ${var.project} go to the apply identity only"
  description    = "The upds roles of project ${var.project} carry what an approved run may do. They can be bound to the identity that runs the apply only. Other custom roles of the project cannot be bound here: keep them at the organization."
  action_type    = "ALLOW"
  condition      = local.ceiling_condition
  method_types   = ["CREATE", "UPDATE"]
  resource_types = ["iam.googleapis.com/AllowPolicy"]

  lifecycle {
    precondition {
      condition     = length(local.ceiling_condition) <= 1500
      error_message = "Google accepts a condition of up to 1,500 characters. Name fewer members."
    }
  }
}
resource "google_org_policy_policy" "ceiling" {
  count  = var.organization_id == "" ? 0 : 1
  name   = "projects/${var.project}/policies/${google_org_policy_custom_constraint.ceiling[0].name}"
  parent = "projects/${var.project}"
  spec {
    rules {
      enforce = "TRUE"
    }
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
      matches_prefix = ["requests/", "sessions/", "runs/", "open/", "enroll-used/", "orders/", "receipts/", "polls/", "gate/", "gate-open/", "gate-run/"]
    }
    action { type = "Delete" }
  }
  # Saved plans, sealed: of the comment flow, useless once their lock (7 days) is gone, and of
  # requests at a gate, which the service deletes itself when the request ends.
  lifecycle_rule {
    condition {
      age            = 30
      matches_prefix = ["plans/"]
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

# With github_app: the GitHub App's private key (PEM) and client secret. Add their values by hand:
#   gcloud secrets versions add upds-broker-github-key --data-file=app.private-key.pem
#   printf %s "$CLIENT_SECRET" | gcloud secrets versions add upds-broker-github-client-secret --data-file=-
# With github_webhook: the secret GitHub signs the app's events with (webhook: true in broker.yaml):
#   openssl rand -hex 32 | tr -d '\n' | gcloud secrets versions add upds-broker-github-webhook-secret --data-file=-
# The same value goes into the app's settings as its webhook secret, and the webhook URL there is
# the broker's URL followed by /api/v1/github/webhook.
locals {
  github_secrets = merge(
    var.github_app ? {
      UPDS_GITHUB_APP_KEY       = "upds-broker-github-key"
      UPDS_GITHUB_CLIENT_SECRET = "upds-broker-github-client-secret"
    } : {},
    var.github_app && var.github_webhook ? {
      UPDS_GITHUB_WEBHOOK_SECRET = "upds-broker-github-webhook-secret"
    } : {},
  )
}

resource "google_secret_manager_secret" "github" {
  for_each  = local.github_secrets
  project   = var.project
  secret_id = each.value
  replication {
    auto {}
  }
}

resource "google_secret_manager_secret_iam_member" "broker_reads" {
  for_each = merge(
    { key = google_secret_manager_secret.key.id, config = google_secret_manager_secret.config.id },
    { for env, s in google_secret_manager_secret.github : env => s.id },
  )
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
      dynamic "env" {
        for_each = local.github_secrets
        content {
          name = env.key
          value_source {
            secret_key_ref {
              secret  = google_secret_manager_secret.github[env.key].secret_id
              version = "latest"
            }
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
    "google.subject"         = "assertion.sub"
    "attribute.repository"   = "assertion.repository"
    "attribute.workflow_ref" = "assertion.workflow_ref"
    "attribute.run_id"       = "assertion.run_id"
  }
  # Only the deploy workflow on the deploy branch gets a token here at all: another workflow or
  # branch of the repository cannot use a grant made for an approved run.
  attribute_condition = "assertion.repository == '${var.github_repository}' && assertion.workflow_ref == '${local.workflow_ref}'"
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "ci_becomes_apply" {
  service_account_id = google_service_account.apply.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.ci.name}/attribute.repository/${var.github_repository}"
}

# With sweep_by_scheduler: a job that calls the service's sweep every minute. The call carries no
# identity and needs none: it makes the service do what it does by itself, at most once in half a
# minute, and the answer tells nothing.
resource "google_cloud_scheduler_job" "sweep" {
  count            = var.sweep_by_scheduler ? 1 : 0
  project          = var.project
  region           = var.region
  name             = "upds-broker-sweep"
  description      = "Makes the upds approval service sweep"
  schedule         = "* * * * *"
  attempt_deadline = "60s"
  http_target {
    http_method = "POST"
    uri         = "${google_cloud_run_v2_service.broker.uri}/api/v1/sweep"
  }
}

output "ceiling_constraint" {
  description = "The organization policy constraint that is the ceiling, or empty when the project has none"
  value       = var.organization_id == "" ? "" : google_org_policy_custom_constraint.ceiling[0].name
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
