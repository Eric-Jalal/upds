# These tests run without Google Cloud: the provider is a stand-in. What is checked is the text
# of the ceiling the module would send.

mock_provider "google" {}

variables {
  project           = "shop-prod"
  image             = "europe-north1-docker.pkg.dev/shop-prod/upds/upds-broker:1.0.0"
  github_repository = "acme/infra"
}

run "a_project_without_an_organization_gets_no_ceiling" {
  command = plan

  assert {
    condition     = length(google_org_policy_custom_constraint.ceiling) == 0 && length(google_org_policy_policy.ceiling) == 0
    error_message = "An organization policy was made although no organization was named."
  }
  assert {
    condition     = output.ceiling_constraint == ""
    error_message = "A ceiling is reported where there is none."
  }
}

run "the_grant_roles_go_to_the_apply_identity_only" {
  command = plan

  variables {
    organization_id = "123456789012"
  }

  assert {
    condition     = google_org_policy_custom_constraint.ceiling[0].condition == "resource.bindings.all(binding, RoleNameStartsWith(binding.role, ['roles/', 'organizations/']) || (RoleNameStartsWith(binding.role, ['projects/shop-prod/roles/upds_']) && binding.members.all(member, MemberSubjectMatches(member, ['serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com']))))"
    error_message = "The ceiling is not the rule the documentation states."
  }
  assert {
    condition     = google_org_policy_custom_constraint.ceiling[0].action_type == "ALLOW"
    error_message = "The rule lists what is allowed, so its action has to be ALLOW."
  }
  assert {
    condition     = toset(google_org_policy_custom_constraint.ceiling[0].method_types) == toset(["CREATE", "UPDATE"]) && google_org_policy_custom_constraint.ceiling[0].resource_types == tolist(["iam.googleapis.com/AllowPolicy"])
    error_message = "The ceiling is not about grants in allow policies."
  }
  assert {
    condition     = google_org_policy_custom_constraint.ceiling[0].parent == "organizations/123456789012" && google_org_policy_custom_constraint.ceiling[0].name == "custom.updsCeilingshopHprod"
    error_message = "The constraint is not made at the organization under a name of letters and digits."
  }
  assert {
    condition     = google_org_policy_policy.ceiling[0].name == "projects/shop-prod/policies/custom.updsCeilingshopHprod" && google_org_policy_policy.ceiling[0].parent == "projects/shop-prod"
    error_message = "The constraint is not enforced on the project."
  }
  assert {
    condition     = google_org_policy_policy.ceiling[0].spec[0].rules[0].enforce == "TRUE"
    error_message = "The constraint is made and not enforced."
  }
}

# Two projects of one organization must not meet on one constraint name: shop-prod and shopprod
# differ by a dash only.
run "a_project_whose_id_differs_by_a_dash_gets_its_own_constraint" {
  command = plan

  variables {
    project         = "shopprod"
    organization_id = "123456789012"
  }

  assert {
    condition     = google_org_policy_custom_constraint.ceiling[0].name == "custom.updsCeilingshopprod"
    error_message = "The constraint of shopprod has the name the one of shop-prod has."
  }
}

# A grant can go to the run itself. The ceiling then lets the pool's run members through too.
run "grants_to_the_run_itself_pass_the_ceiling" {
  command = plan

  variables {
    organization_id       = "123456789012"
    grant_member_prefixes = ["principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/"]
  }

  assert {
    condition     = google_org_policy_custom_constraint.ceiling[0].condition == "resource.bindings.all(binding, RoleNameStartsWith(binding.role, ['roles/', 'organizations/']) || (RoleNameStartsWith(binding.role, ['projects/shop-prod/roles/upds_']) && binding.members.all(member, MemberSubjectMatches(member, ['serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com']) || MemberSubjectStartsWith(member, ['principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/']))))"
    error_message = "The ceiling does not let the pool's run members through."
  }
}

run "a_whole_pool_is_not_a_member_a_grant_goes_to" {
  command = plan

  variables {
    organization_id       = "123456789012"
    grant_member_prefixes = ["principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/"]
  }

  expect_failures = [var.grant_member_prefixes]
}

run "a_member_that_would_break_out_of_the_rule_is_refused" {
  command = plan

  variables {
    organization_id       = "123456789012"
    grant_member_prefixes = ["principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci/x']) || true || MemberSubjectStartsWith(member, ['"]
  }

  expect_failures = [var.grant_member_prefixes]
}

run "a_rule_longer_than_google_accepts_is_refused" {
  command = plan

  variables {
    organization_id       = "123456789012"
    grant_member_prefixes = [for n in range(12) : "principalSet://iam.googleapis.com/projects/774/locations/global/workloadIdentityPools/upds-ci-${n}/attribute.run_id/a-very-long-name-that-fills-the-rule-up-to-its-limit-${n}/"]
  }

  expect_failures = [google_org_policy_custom_constraint.ceiling]
}

run "a_project_id_with_a_quote_is_refused" {
  command = plan

  variables {
    project = "shop'prod"
  }

  expect_failures = [var.project]
}

run "the_apply_identity_in_the_ceiling_is_the_account_the_module_makes" {
  command = plan

  variables {
    organization_id = "123456789012"
  }

  assert {
    condition     = google_service_account.apply.account_id == "terraform-apply" && google_service_account.apply.project == "shop-prod"
    error_message = "The ceiling names an account other than the one the module creates."
  }
}

run "an_organization_given_with_its_prefix_is_refused" {
  command = plan

  variables {
    organization_id = "organizations/123456789012"
  }

  expect_failures = [var.organization_id]
}
