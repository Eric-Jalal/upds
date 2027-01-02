# One AWS target for upds: the deploy role, the ceiling above it, and what the grantor may do.
#
# After this, the role that runs Terraform holds nothing between runs. The most it can ever hold
# is fixed by a permissions boundary that neither the role nor the grantor can change. The
# grantor can write a grant onto that one role and cannot become it.
#
# Apply this once per account and repository, by hand or in the step that makes the account. It
# is a guard rail, so the pipeline it guards must never be the one that applies it.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.0" }
  }
}

variable "name" {
  description = "Name of the deploy role: the broker target's aws.role"
  type        = string
  default     = "terraform-apply"
  validation {
    condition     = can(regex("^[A-Za-z0-9+=,.@_-]{1,48}$", var.name))
    error_message = "The name must be a valid IAM role name of at most 48 characters."
  }
}

variable "target_name" {
  description = "Name of the target in the broker's policy: lower-case letters, digits and dashes. Empty: the role name, which must then have that shape"
  type        = string
  default     = ""
  validation {
    condition     = var.target_name == "" || can(regex("^[a-z0-9][a-z0-9-]{0,62}$", var.target_name))
    error_message = "A target name is made of lower-case letters, digits and dashes, and starts with a letter or digit."
  }
}

variable "github_repository" {
  description = "owner/name of the repository whose deploy workflow may become the deploy role"
  type        = string
  validation {
    condition     = can(regex("^[^/*?\\s]+/[^/*?\\s]+$", var.github_repository))
    error_message = "Give one repository as owner/name, without wildcards."
  }
}

variable "github_repository_ids" {
  description = "The ids of the repository's owner and of the repository, as OWNER-ID/REPOSITORY-ID, where the subject of its tokens carries them. GitHub writes them for a repository created after 15 July 2026, for an older one that was renamed or transferred since, and for one that opted in. Leave empty for a repository whose subjects have its name alone"
  type        = string
  default     = ""
  validation {
    condition     = can(regex("^$|^[1-9][0-9]*/[1-9][0-9]*$", var.github_repository_ids))
    error_message = "Give both ids as OWNER-ID/REPOSITORY-ID, such as 123456/456789, or leave it empty."
  }
}

variable "github_environment" {
  description = "The GitHub environment the deploy job runs in. With it, only a job that passed the environment's rules can become the role. Leave empty to trust a branch instead"
  type        = string
  default     = ""
}

variable "github_ref" {
  description = "The branch whose runs may become the role when no environment is named"
  type        = string
  default     = "refs/heads/main"
}

variable "job_workflow_ref" {
  description = "The workflow file that deploys, as owner/repo/.github/workflows/file.yml@ref. With it, no other workflow of the repository can become the role"
  type        = string
  default     = ""
}

variable "oidc_provider_arn" {
  description = "ARN of the account's IAM OIDC provider for token.actions.githubusercontent.com"
  type        = string
}

variable "audience" {
  description = "The audience the workflow's AWS login step asks GitHub for"
  type        = string
  default     = "sts.amazonaws.com"
}

variable "ceiling_allow" {
  description = "The most the deploy role may ever hold, outside IAM: action patterns such as s3:* or ec2:Describe*, on every resource. There is no default, because a ceiling of everything is no ceiling. IAM and STS actions do not go here (see iam_allow)"
  type        = list(string)
  validation {
    condition     = length(var.ceiling_allow) > 0 && alltrue([for a in var.ceiling_allow : can(regex("^[a-z0-9-]+:[A-Za-z0-9*?-]+$", a))])
    error_message = "Name actions as service:Action, with the service in lower case and written out. A ceiling of * is no ceiling."
  }
  validation {
    condition     = alltrue([for a in var.ceiling_allow : !contains(["iam", "sts"], split(":", a)[0])])
    error_message = "IAM and STS actions are allowed only on what the stack owns: put them in iam_allow, with iam_resources."
  }
}

variable "ceiling_deny" {
  description = "Actions the deploy role may never hold, even where ceiling_allow would cover them"
  type        = list(string)
  default     = []
}

variable "iam_allow" {
  description = "IAM and STS actions the stack may use, such as iam:CreateRole or iam:PassRole. They are allowed on iam_resources only, never on every resource"
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for a in var.iam_allow : can(regex("^(iam|sts):[A-Za-z0-9*?]+$", a))])
    error_message = "Name IAM and STS actions as iam:Action or sts:Action."
  }
}

variable "iam_resources" {
  description = "What the stack owns in IAM, as ARN patterns: a path only this stack uses, such as arn:aws:iam::111122223333:role/shop/*. Whatever matches can be changed and passed to services by the deploy role, so a pattern must not cover roles the stack does not own"
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for r in var.iam_resources : can(regex("^arn:[a-z-]+:iam::[0-9]{12}:[a-z-]+/.*[^*/]", r))])
    error_message = "Give IAM ARNs of one account that name a path or a name, such as arn:aws:iam::111122223333:role/shop/*. Every role of the account (role/*) is not a path."
  }
}

variable "iam_read_everywhere" {
  description = "Also let the stack read IAM outside what it owns (iam:Get*, iam:List*): for data sources that look up existing roles and policies"
  type        = bool
  default     = false
}

variable "policy_name" {
  description = "Name of the inline policy that carries a grant: the broker target's aws.policy_name"
  type        = string
  default     = ""
}

variable "grantor_role_arn" {
  description = "ARN of the role in this account that writes grants: the role the approval broker runs as, or the one it assumes here. The ceiling protects it from the deploy role, so it is always needed"
  type        = string
  validation {
    condition     = can(regex("^arn:[a-z-]+:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", var.grantor_role_arn))
    error_message = "Give the full ARN of one role, with its path if it has one."
  }
}

variable "attach_grantor_policy" {
  description = "Attach the right to write a grant onto the deploy role to the grantor. Set to false to attach the policy yourself (output grantor_policy)"
  type        = bool
  default     = true
}

data "aws_caller_identity" "this" {}
data "aws_partition" "this" {}

locals {
  account   = data.aws_caller_identity.this.account_id
  partition = data.aws_partition.this.partition
  iam       = "arn:${local.partition}:iam::${local.account}"
  # Every deploy role and every ceiling this module makes lives under one path, so one statement
  # protects all of them, in every target of the account.
  path = "/upds/"
  # The role and the boundary name each other, so their ARNs are written out, not looked up.
  role_arn     = "${local.iam}:role${local.path}${var.name}"
  ceiling_arn  = "${local.iam}:policy${local.path}${var.name}-ceiling"
  target       = var.target_name == "" ? var.name : var.target_name
  grantor_name = element(split("/", var.grantor_role_arn), length(split("/", var.grantor_role_arn)) - 1)

  # How the subject of a token names the repository: by its name alone, or with the id of the
  # owner and of the repository behind each part of the name. GitHub's reference page on the
  # token gives the second form for a branch, and says that the ids are part of the subject's
  # repo segment. So an environment is written here as in the first form.
  repository_ids = split("/", var.github_repository_ids)
  repository = join("/", [
    for i, name in split("/", var.github_repository) :
    var.github_repository_ids == "" ? name : "${name}@${element(local.repository_ids, i)}"
  ])
  subject = var.github_environment != "" ? "repo:${local.repository}:environment:${var.github_environment}" : "repo:${local.repository}:ref:${var.github_ref}"

  # Who may become the deploy role: one repository, one branch or environment, and where it is
  # named, one workflow file.
  trust_conditions = merge(
    {
      "token.actions.githubusercontent.com:aud" = var.audience
      "token.actions.githubusercontent.com:sub" = local.subject
    },
    var.job_workflow_ref == "" ? {} : { "token.actions.githubusercontent.com:job_workflow_ref" = var.job_workflow_ref },
  )

  # Changes to a role or a user that AWS can tie to the boundary the role or user carries.
  under_the_ceiling_only = [
    "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy",
    "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription", "iam:DeleteRole",
    "iam:AttachUserPolicy", "iam:DetachUserPolicy", "iam:PutUserPolicy", "iam:DeleteUserPolicy",
  ]

  # The ceiling. A permissions boundary grants nothing. It limits what any policy on the role can
  # grant, so a grant the broker writes is in effect only where the boundary allows it too. What
  # no statement here allows can never be granted, so IAM is allowed by name and by resource.
  ceiling = {
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid      = "TheMostThisRoleMayEverHold"
        Effect   = "Allow"
        Action   = var.ceiling_allow
        Resource = "*"
      }],
      length(var.iam_allow) == 0 || length(var.iam_resources) == 0 ? [] : [{
        Sid      = "IamOnlyOnWhatTheStackOwns"
        Effect   = "Allow"
        Action   = var.iam_allow
        Resource = var.iam_resources
      }],
      var.iam_read_everywhere ? [{
        Sid      = "IamMayBeRead"
        Effect   = "Allow"
        Action   = ["iam:Get*", "iam:List*"]
        Resource = "*"
      }] : [],
      length(var.ceiling_deny) == 0 ? [] : [{
        Sid      = "NeverThese"
        Effect   = "Deny"
        Action   = var.ceiling_deny
        Resource = "*"
      }],
      [
        {
          # No deploy role of this module, in any target, and no grantor can be changed, passed
          # to a service or assumed by a deploy role. Grants come from the grantor only. These
          # hold even where iam_resources would cover the role.
          Sid      = "TheGuardRailsStay"
          Effect   = "Deny"
          Action   = ["iam:*", "sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]
          Resource = ["${local.iam}:role${local.path}*", var.grantor_role_arn]
        },
        {
          Sid      = "TheCeilingsStay"
          Effect   = "Deny"
          Action   = ["iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"]
          Resource = "${local.iam}:policy${local.path}*"
        },
        {
          # A stack that manages IAM could otherwise create a role with no boundary and step into
          # it. Every role or user it creates must carry this same boundary.
          Sid       = "WhatItCreatesIsUnderTheCeilingToo"
          Effect    = "Deny"
          Action    = ["iam:CreateRole", "iam:CreateUser", "iam:PutRolePermissionsBoundary", "iam:PutUserPermissionsBoundary"]
          Resource  = "*"
          Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.ceiling_arn } }
        },
        {
          # A role or user that is not under this ceiling is not changed, even where
          # iam_resources would cover it: one that existed before, or another target's.
          Sid       = "WhatIsNotUnderTheCeilingIsLeftAlone"
          Effect    = "Deny"
          Action    = local.under_the_ceiling_only
          Resource  = "*"
          Condition = { StringNotEquals = { "iam:PermissionsBoundary" = local.ceiling_arn } }
        },
        {
          Sid      = "NoBoundaryIsTakenOff"
          Effect   = "Deny"
          Action   = ["iam:DeleteRolePermissionsBoundary", "iam:DeleteUserPermissionsBoundary"]
          Resource = "*"
        },
      ],
    )
  }

  # All the grantor may do: read, write and delete inline policies of the deploy role. It is not
  # in the role's trust policy, so it cannot become the role.
  grantor = {
    Version = "2012-10-17"
    Statement = [{
      Sid      = "WriteAGrantOntoTheDeployRole"
      Effect   = "Allow"
      Action   = ["iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy"]
      Resource = local.role_arn
    }]
  }
}

resource "aws_iam_policy" "ceiling" {
  name        = "${var.name}-ceiling"
  path        = local.path
  description = "upds: the most the deploy role ${var.name} may ever hold. Changed by people only."
  policy      = jsonencode(local.ceiling)

  lifecycle {
    precondition {
      condition     = length(var.iam_allow) == 0 || length(var.iam_resources) > 0
      error_message = "iam_allow needs iam_resources: IAM actions are allowed only on what the stack owns."
    }
  }
}

# The deploy role: no policies of its own. What it holds during a run is the inline policy the
# broker writes, which ends at its own expiry.
resource "aws_iam_role" "deploy" {
  name        = var.name
  path        = local.path
  description = "upds: runs Terraform for ${var.github_repository}. Holds nothing between runs."
  # The boundary's ARN is written out, as in the boundary itself, so that it is known when the
  # role is planned. The policy has to exist before the role can name it.
  permissions_boundary = local.ceiling_arn
  depends_on           = [aws_iam_policy.ceiling]
  max_session_duration = 3600
  # A grant the broker wrote is not in this configuration. It must not stop the role's removal.
  force_detach_policies = true
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OneDeployWorkflow"
      Effect    = "Allow"
      Principal = { Federated = var.oidc_provider_arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = { StringEquals = local.trust_conditions }
    }]
  })
}

resource "aws_iam_role_policy" "grantor" {
  count  = var.attach_grantor_policy ? 1 : 0
  name   = "upds-grantor-${var.name}"
  role   = local.grantor_name
  policy = jsonencode(local.grantor)
}

output "deploy_role_arn" {
  description = "The role the pipeline assumes (the role-to-assume of the AWS login step)"
  value       = aws_iam_role.deploy.arn
}

output "ceiling_policy_arn" {
  value = aws_iam_policy.ceiling.arn
}

output "grantor_policy" {
  description = "The whole of what the approval broker needs on this target, as an IAM policy document"
  value       = jsonencode(local.grantor)
}

output "broker_target" {
  description = "The target to add to the broker's policy"
  value = {
    name     = local.target
    platform = "aws"
    aws      = { role = var.name, policy_name = var.policy_name == "" ? "upds-${local.target}" : var.policy_name }
    claims = merge(
      { repository = var.github_repository },
      var.github_environment != "" ? { environment = var.github_environment } : { ref = var.github_ref },
      var.job_workflow_ref == "" ? {} : { job_workflow_ref = var.job_workflow_ref },
    )
  }

  precondition {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,62}$", local.target))
    error_message = "The broker names a target in lower-case letters, digits and dashes. The role name does not have that shape, so set target_name."
  }
}
