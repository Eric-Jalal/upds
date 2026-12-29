# These tests run without AWS: the provider is a stand-in, and the module writes its policies as
# plain documents, so what is checked is the text that would be sent.

mock_provider "aws" {}

override_data {
  target          = data.aws_caller_identity.this
  override_during = plan
  values          = { account_id = "111122223333" }
}

override_data {
  target          = data.aws_partition.this
  override_during = plan
  values          = { partition = "aws" }
}

variables {
  github_repository = "acme/infra"
  oidc_provider_arn = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
  ceiling_allow     = ["s3:*", "ec2:*", "iam:CreateRole", "iam:PassRole"]
  grantor_role_name = "upds-broker"
}

run "the_deploy_role_is_empty_and_pinned" {
  command = plan

  assert {
    condition     = aws_iam_role.deploy.permissions_boundary == "arn:aws:iam::111122223333:policy/terraform-apply-ceiling"
    error_message = "The deploy role is not under its ceiling."
  }
  assert {
    condition     = length(jsondecode(aws_iam_role.deploy.assume_role_policy).Statement) == 1
    error_message = "The deploy role is trusted by more than one statement."
  }
  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:acme/infra:ref:refs/heads/main"
    error_message = "The trust does not name the repository and the branch."
  }
  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Principal.Federated == "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
    error_message = "The deploy role trusts something other than GitHub's identity provider."
  }
}

run "the_grantor_can_write_a_grant_and_nothing_else" {
  command = plan

  assert {
    condition     = toset(jsondecode(aws_iam_role_policy.grantor[0].policy).Statement[0].Action) == toset(["iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy"])
    error_message = "The grantor holds more than the three actions it needs."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.grantor[0].policy).Statement[0].Resource == "arn:aws:iam::111122223333:role/terraform-apply"
    error_message = "The grantor may write onto something other than the deploy role."
  }
  assert {
    condition     = length(jsondecode(aws_iam_role_policy.grantor[0].policy).Statement) == 1
    error_message = "The grantor's policy has more than one statement."
  }
}

run "the_ceiling_protects_itself_and_what_the_role_creates" {
  command = plan

  assert {
    condition     = jsondecode(aws_iam_policy.ceiling.policy).Statement[0].Action == ["s3:*", "ec2:*", "iam:CreateRole", "iam:PassRole"]
    error_message = "The ceiling does not allow exactly what was given."
  }
  assert {
    condition     = jsondecode(aws_iam_policy.ceiling.policy).Statement[0].Effect == "Allow"
    error_message = "The first statement of the ceiling is not the allow list."
  }
  # The statements are picked by their name first. Each one is then checked on its own.
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Effect if s.Sid == "TheGuardRailsStay"] == ["Deny"]
    error_message = "The ceiling has no statement that keeps the guard rails."
  }
  assert {
    condition     = toset([for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "TheGuardRailsStay"][0]) == toset(["arn:aws:iam::111122223333:role/terraform-apply", "arn:aws:iam::111122223333:role/upds-broker"])
    error_message = "The guard rails do not cover the deploy role and the grantor."
  }
  assert {
    condition     = length(setsubtract(["iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DeleteRolePermissionsBoundary", "iam:PutRolePermissionsBoundary", "iam:UpdateAssumeRolePolicy"], [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "TheGuardRailsStay"][0])) == 0
    error_message = "The deploy role could change its own policies, trust or boundary."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "TheCeilingStays" && s.Effect == "Deny"] == ["arn:aws:iam::111122223333:policy/terraform-apply-ceiling"]
    error_message = "The deploy role could rewrite its own ceiling."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Condition.StringNotEquals["iam:PermissionsBoundary"] if s.Sid == "WhatItCreatesIsUnderTheCeilingToo" && s.Effect == "Deny"] == ["arn:aws:iam::111122223333:policy/terraform-apply-ceiling"]
    error_message = "The deploy role could create a role that is not under the ceiling."
  }
  assert {
    condition     = contains([for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "WhatItCreatesIsUnderTheCeilingToo"][0], "iam:CreateRole")
    error_message = "Creating a role is not tied to the ceiling."
  }
}

run "an_environment_and_a_workflow_narrow_the_trust" {
  command = plan

  variables {
    github_environment = "production"
    job_workflow_ref   = "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
    ceiling_deny       = ["s3:DeleteBucket"]
    grantor_role_name  = ""
  }

  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:acme/infra:environment:production"
    error_message = "The trust does not name the environment."
  }
  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:job_workflow_ref"] == "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
    error_message = "The trust does not name the workflow file."
  }
  assert {
    condition     = length(aws_iam_role_policy.grantor) == 0
    error_message = "A grantor policy was attached although no grantor role was named."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "NeverThese" && s.Effect == "Deny"] == [["s3:DeleteBucket"]]
    error_message = "The ceiling's own deny list is missing."
  }
  assert {
    condition     = output.broker_target.claims.environment == "production" && output.broker_target.aws.policy_name == "upds-terraform-apply"
    error_message = "The broker target does not match the role."
  }
}

run "a_ceiling_of_everything_is_refused" {
  command = plan

  variables {
    ceiling_allow = ["*"]
  }

  expect_failures = [var.ceiling_allow]
}

run "a_wildcard_repository_is_refused" {
  command = plan

  variables {
    github_repository = "acme/*"
  }

  expect_failures = [var.github_repository]
}
