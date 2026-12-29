# One AWS target for upds: the deploy role, the ceiling above it, and what the grantor may do.
#
# After this, the role that runs Terraform holds nothing between runs. The most it can ever hold
# is fixed by a permissions boundary that neither the role nor the grantor can change. The
# grantor can write one kind of grant onto that one role and cannot become it.
#
# Apply this once per account and repository, by hand or in the step that makes the account. It
# is a guard rail, so the pipeline it guards must never be the one that applies it.

terraform {
  required_version = ">= 1.7"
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

variable "github_repository" {
  description = "owner/name of the repository whose deploy workflow may become the deploy role"
  type        = string
  validation {
    condition     = can(regex("^[^/*?\\s]+/[^/*?\\s]+$", var.github_repository))
    error_message = "Give one repository as owner/name, without wildcards."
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

variable "ceiling_allow" {
  description = "The most the deploy role may ever hold: IAM action patterns such as s3:* or ec2:Describe*. There is no default, because a ceiling of everything is no ceiling"
  type        = list(string)
  validation {
    condition     = length(var.ceiling_allow) > 0 && !contains(var.ceiling_allow, "*") && !contains(var.ceiling_allow, "*:*")
    error_message = "Name the services and actions the stack may use. A ceiling of * is no ceiling."
  }
}

variable "ceiling_deny" {
  description = "Actions the deploy role may never hold, even where ceiling_allow would cover them"
  type        = list(string)
  default     = []
}

variable "policy_name" {
  description = "Name of the inline policy that carries a grant: the broker target's aws.policy_name"
  type        = string
  default     = ""
}

variable "grantor_role_name" {
  description = "Name of the role the approval broker runs as. It gets the right to write a grant onto the deploy role, and nothing else. Leave empty to attach the policy yourself (output grantor_policy)"
  type        = string
  default     = ""
}

data "aws_caller_identity" "this" {}
data "aws_partition" "this" {}

locals {
  account   = data.aws_caller_identity.this.account_id
  partition = data.aws_partition.this.partition
  # The role and the boundary name each other, so their ARNs are written out, not looked up.
  role_arn    = "arn:${local.partition}:iam::${local.account}:role/${var.name}"
  ceiling_arn = "arn:${local.partition}:iam::${local.account}:policy/${var.name}-ceiling"
  grantor_arn = var.grantor_role_name == "" ? [] : ["arn:${local.partition}:iam::${local.account}:role/${var.grantor_role_name}"]

  subject = var.github_environment != "" ? "repo:${var.github_repository}:environment:${var.github_environment}" : "repo:${var.github_repository}:ref:${var.github_ref}"

  # Who may become the deploy role: one repository, one branch or environment, and where it is
  # named, one workflow file. The audience is the one GitHub's own login action asks for.
  trust_conditions = merge(
    {
      "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
      "token.actions.githubusercontent.com:sub" = local.subject
    },
    var.job_workflow_ref == "" ? {} : { "token.actions.githubusercontent.com:job_workflow_ref" = var.job_workflow_ref },
  )

  # The ceiling. A permissions boundary grants nothing. It limits what any policy on the role can
  # grant, so a grant the broker writes is in effect only where the boundary allows it too.
  ceiling = {
    Version = "2012-10-17"
    Statement = concat(
      [{
        Sid      = "TheMostThisRoleMayEverHold"
        Effect   = "Allow"
        Action   = var.ceiling_allow
        Resource = "*"
      }],
      length(var.ceiling_deny) == 0 ? [] : [{
        Sid      = "NeverThese"
        Effect   = "Deny"
        Action   = var.ceiling_deny
        Resource = "*"
      }],
      [
        {
          # The role cannot change itself or the grantor: not its policies, not its trust, not
          # its boundary. Grants come from the grantor only.
          Sid    = "TheGuardRailsStay"
          Effect = "Deny"
          Action = [
            "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:AttachRolePolicy", "iam:DetachRolePolicy",
            "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
            "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:DeleteRole", "iam:TagRole", "iam:UntagRole",
          ]
          Resource = concat([local.role_arn], local.grantor_arn)
        },
        {
          Sid      = "TheCeilingStays"
          Effect   = "Deny"
          Action   = ["iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion"]
          Resource = local.ceiling_arn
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
  description = "upds: the most the deploy role ${var.name} may ever hold. Changed by people only."
  policy      = jsonencode(local.ceiling)
}

# The deploy role: no policies of its own. What it holds during a run is the inline policy the
# broker writes, which ends at its own expiry.
resource "aws_iam_role" "deploy" {
  name        = var.name
  description = "upds: runs Terraform for ${var.github_repository}. Holds nothing between runs."
  # The boundary's ARN is written out, as in the boundary itself, so that it is known when the
  # role is planned. The policy has to exist before the role can name it.
  permissions_boundary = local.ceiling_arn
  depends_on           = [aws_iam_policy.ceiling]
  max_session_duration = 3600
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
  count  = var.grantor_role_name == "" ? 0 : 1
  name   = "upds-grantor-${var.name}"
  role   = var.grantor_role_name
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
    name     = var.name
    platform = "aws"
    aws      = { role = var.name, policy_name = var.policy_name == "" ? "upds-${var.name}" : var.policy_name }
    claims = merge(
      { repository = var.github_repository },
      var.github_environment != "" ? { environment = var.github_environment } : { ref = var.github_ref },
      var.job_workflow_ref == "" ? {} : { job_workflow_ref = var.job_workflow_ref },
    )
  }
}
