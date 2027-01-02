# These tests run without AWS: the provider is a stand-in, and the module writes its policies as
# plain documents, so what is checked is the text that would be sent. Runs that check a document
# apply against the stand-in, because the account is known only then. Runs that expect a refusal
# stop at the plan.

mock_provider "aws" {}

override_data {
  target = data.aws_caller_identity.this
  values = { account_id = "111122223333" }
}

override_data {
  target = data.aws_partition.this
  values = { partition = "aws" }
}

variables {
  github_repository = "acme/infra"
  oidc_provider_arn = "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
  ceiling_allow     = ["s3:*", "ec2:*", "lambda:*"]
  iam_allow         = ["iam:CreateRole", "iam:DeleteRole", "iam:PutRolePolicy", "iam:PassRole"]
  iam_resources     = ["arn:aws:iam::111122223333:role/shop/*"]
  grantor_role_arn  = "arn:aws:iam::111122223333:role/service/upds-broker"
}

run "the_deploy_role_is_empty_and_pinned" {
  command = apply

  assert {
    condition     = aws_iam_role.deploy.permissions_boundary == "arn:aws:iam::111122223333:policy/upds/terraform-apply-ceiling"
    error_message = "The deploy role is not under its ceiling."
  }
  assert {
    condition     = aws_iam_role.deploy.path == "/upds/" && aws_iam_policy.ceiling.path == "/upds/"
    error_message = "The deploy role and its ceiling are not under the path the guard rails name."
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
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com"
    error_message = "The trust does not name the audience."
  }
  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Principal.Federated == "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
    error_message = "The deploy role trusts something other than GitHub's identity provider."
  }
  assert {
    condition     = aws_iam_role.deploy.force_detach_policies
    error_message = "A grant left on the role would stop its removal."
  }
}

run "the_grantor_can_write_a_grant_and_nothing_else" {
  command = apply

  assert {
    condition     = toset(jsondecode(aws_iam_role_policy.grantor[0].policy).Statement[0].Action) == toset(["iam:GetRolePolicy", "iam:PutRolePolicy", "iam:DeleteRolePolicy"])
    error_message = "The grantor holds more than the three actions it needs."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.grantor[0].policy).Statement[0].Resource == "arn:aws:iam::111122223333:role/upds/terraform-apply"
    error_message = "The grantor may write onto something other than the deploy role."
  }
  assert {
    condition     = length(jsondecode(aws_iam_role_policy.grantor[0].policy).Statement) == 1
    error_message = "The grantor's policy has more than one statement."
  }
  assert {
    condition     = aws_iam_role_policy.grantor[0].role == "upds-broker"
    error_message = "The policy is not attached to the grantor by its name, without its path."
  }
}

run "iam_is_allowed_only_on_what_the_stack_owns" {
  command = apply

  assert {
    condition     = jsondecode(aws_iam_policy.ceiling.policy).Statement[0].Action == ["s3:*", "ec2:*", "lambda:*"] && jsondecode(aws_iam_policy.ceiling.policy).Statement[0].Effect == "Allow"
    error_message = "The ceiling does not allow exactly what was given."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "IamOnlyOnWhatTheStackOwns" && s.Effect == "Allow"] == [["arn:aws:iam::111122223333:role/shop/*"]]
    error_message = "IAM actions are not tied to what the stack owns."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "IamOnlyOnWhatTheStackOwns"] == [["iam:CreateRole", "iam:DeleteRole", "iam:PutRolePolicy", "iam:PassRole"]]
    error_message = "The IAM actions of the ceiling are not the ones given."
  }
  # No statement allows an IAM or STS action on every resource: passing a role to a service
  # cannot be tied to a boundary, so it is tied to names.
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Sid if s.Effect == "Allow" && try(tostring(s.Resource), "") == "*" && anytrue([for a in flatten([s.Action]) : startswith(lower(a), "iam:") || startswith(lower(a), "sts:")])] == []
    error_message = "An IAM or STS action is allowed on every resource."
  }
}

run "the_ceiling_protects_itself_the_grantor_and_what_exists" {
  command = apply

  # The statements are picked by their name first. Each one is then checked on its own.
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Effect if s.Sid == "TheGuardRailsStay"] == ["Deny"]
    error_message = "The ceiling has no statement that keeps the guard rails."
  }
  assert {
    condition     = toset([for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "TheGuardRailsStay"][0]) == toset(["arn:aws:iam::111122223333:role/upds/*", "arn:aws:iam::111122223333:role/service/upds-broker"])
    error_message = "The guard rails do not cover every deploy role and the grantor by its full ARN."
  }
  assert {
    condition     = length(setsubtract(["iam:*", "sts:AssumeRole"], [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "TheGuardRailsStay"][0])) == 0
    error_message = "A deploy role could change, pass or assume a deploy role or the grantor."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "TheCeilingsStay" && s.Effect == "Deny"] == ["arn:aws:iam::111122223333:policy/upds/*"]
    error_message = "A deploy role could rewrite a ceiling."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Condition.StringNotEquals["iam:PermissionsBoundary"] if s.Sid == "WhatItCreatesIsUnderTheCeilingToo" && s.Effect == "Deny"] == ["arn:aws:iam::111122223333:policy/upds/terraform-apply-ceiling"]
    error_message = "The deploy role could create a role that is not under the ceiling."
  }
  assert {
    condition     = contains([for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "WhatItCreatesIsUnderTheCeilingToo"][0], "iam:CreateRole")
    error_message = "Creating a role is not tied to the ceiling."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Condition.StringNotEquals["iam:PermissionsBoundary"] if s.Sid == "WhatIsNotUnderTheCeilingIsLeftAlone" && s.Effect == "Deny" && s.Resource == "*"] == ["arn:aws:iam::111122223333:policy/upds/terraform-apply-ceiling"]
    error_message = "A role that is not under the ceiling could be changed."
  }
  assert {
    condition     = length(setsubtract(["iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:AttachUserPolicy"], [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "WhatIsNotUnderTheCeilingIsLeftAlone"][0])) == 0
    error_message = "The trust or the policies of a role or user outside the ceiling could be changed."
  }
}

run "an_environment_and_a_workflow_narrow_the_trust" {
  command = apply

  variables {
    github_environment    = "production"
    job_workflow_ref      = "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
    audience              = "sts.amazonaws.com.cn"
    ceiling_deny          = ["s3:DeleteBucket"]
    iam_read_everywhere   = true
    attach_grantor_policy = false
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
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:aud"] == "sts.amazonaws.com.cn"
    error_message = "The trust does not take the audience that was given."
  }
  assert {
    condition     = length(aws_iam_role_policy.grantor) == 0
    error_message = "A grantor policy was attached although that was switched off."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "NeverThese" && s.Effect == "Deny"] == [["s3:DeleteBucket"]]
    error_message = "The ceiling's own deny list is missing."
  }
  assert {
    condition     = [for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Action if s.Sid == "IamMayBeRead" && s.Effect == "Allow"] == [["iam:Get*", "iam:List*"]]
    error_message = "Reading IAM everywhere allows something other than reads."
  }
  # The grantor is protected even when its policy is attached by hand.
  assert {
    condition     = contains([for s in jsondecode(aws_iam_policy.ceiling.policy).Statement : s.Resource if s.Sid == "TheGuardRailsStay"][0], "arn:aws:iam::111122223333:role/service/upds-broker")
    error_message = "The guard rails do not name the grantor when its policy is attached by hand."
  }
  assert {
    condition     = output.broker_target.claims.environment == "production" && output.broker_target.aws.policy_name == "upds-terraform-apply" && output.broker_target.name == "terraform-apply"
    error_message = "The broker target does not match the role."
  }
}

# GitHub writes the subject with the ids of the owner and of the repository for repositories
# created after 15 July 2026, and for older ones that were renamed, transferred or opted in.
run "the_ids_of_a_repository_are_part_of_the_subject" {
  command = apply

  variables {
    github_repository_ids = "123456/456789"
  }

  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy).Statement[0].Condition.StringEquals["token.actions.githubusercontent.com:sub"] == "repo:acme@123456/infra@456789:ref:refs/heads/main"
    error_message = "The trust does not name the repository with its ids."
  }
}

# Three documents the module writes for this setup are kept as files: the trust policy, the
# boundary and the grantor's policy. upds doctor is tested against those same files, and the
# documentation site prints the doctor's report on them. So those three cannot change in the
# module without this run failing.
run "the_documents_are_the_ones_the_doctor_is_tested_with" {
  command = apply

  variables {
    github_repository_ids = "123456/456789"
    github_environment    = "production"
    job_workflow_ref      = "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
  }

  assert {
    condition     = jsondecode(aws_iam_role.deploy.assume_role_policy) == jsondecode(file("${path.module}/tests/expected/trust.json"))
    error_message = "The trust policy is not the one in tests/expected/trust.json."
  }
  assert {
    condition     = jsondecode(aws_iam_policy.ceiling.policy) == jsondecode(file("${path.module}/tests/expected/ceiling.json"))
    error_message = "The boundary is not the one in tests/expected/ceiling.json."
  }
  assert {
    condition     = jsondecode(aws_iam_role_policy.grantor[0].policy) == jsondecode(file("${path.module}/tests/expected/grantor.json"))
    error_message = "The grantor's policy is not the one in tests/expected/grantor.json."
  }
}

run "a_role_name_the_broker_would_refuse_gets_its_own_target_name" {
  command = apply

  variables {
    name        = "TerraformApply.prod"
    target_name = "prod"
  }

  assert {
    condition     = output.broker_target.name == "prod" && output.broker_target.aws.role == "TerraformApply.prod" && output.broker_target.aws.policy_name == "upds-prod"
    error_message = "The broker target does not take the target name."
  }
}

run "a_role_name_the_broker_would_refuse_is_refused_without_a_target_name" {
  command = plan

  variables {
    name = "TerraformApply.prod"
  }

  expect_failures = [output.broker_target]
}

run "a_ceiling_of_everything_is_refused" {
  command = plan

  variables {
    ceiling_allow = ["*"]
  }

  expect_failures = [var.ceiling_allow]
}

run "iam_in_the_open_ceiling_is_refused" {
  command = plan

  variables {
    ceiling_allow = ["s3:*", "iam:PassRole"]
  }

  expect_failures = [var.ceiling_allow]
}

run "iam_in_capitals_is_refused_too" {
  command = plan

  variables {
    ceiling_allow = ["s3:*", "IAM:*"]
  }

  expect_failures = [var.ceiling_allow]
}

run "iam_actions_without_owned_resources_are_refused" {
  command = plan

  variables {
    iam_resources = []
  }

  expect_failures = [aws_iam_policy.ceiling]
}

run "every_role_of_the_account_is_not_what_a_stack_owns" {
  command = plan

  variables {
    iam_resources = ["arn:aws:iam::111122223333:role/*"]
  }

  expect_failures = [var.iam_resources]
}

run "a_grantor_without_a_full_arn_is_refused" {
  command = plan

  variables {
    grantor_role_arn = "upds-broker"
  }

  expect_failures = [var.grantor_role_arn]
}

run "one_id_without_the_other_is_refused" {
  command = plan

  variables {
    github_repository_ids = "456789"
  }

  expect_failures = [var.github_repository_ids]
}

run "a_wildcard_repository_is_refused" {
  command = plan

  variables {
    github_repository = "acme/*"
  }

  expect_failures = [var.github_repository]
}
