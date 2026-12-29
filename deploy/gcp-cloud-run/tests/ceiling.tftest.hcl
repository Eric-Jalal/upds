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
    condition     = google_org_policy_custom_constraint.ceiling[0].parent == "organizations/123456789012" && google_org_policy_custom_constraint.ceiling[0].name == "custom.updsCeilingshopprod"
    error_message = "The constraint is not made at the organization under a name of letters and digits."
  }
  assert {
    condition     = google_org_policy_policy.ceiling[0].name == "projects/shop-prod/policies/custom.updsCeilingshopprod" && google_org_policy_policy.ceiling[0].parent == "projects/shop-prod"
    error_message = "The constraint is not enforced on the project."
  }
  assert {
    condition     = google_org_policy_policy.ceiling[0].spec[0].rules[0].enforce == "TRUE"
    error_message = "The constraint is made and not enforced."
  }
  assert {
    condition     = length(google_org_policy_custom_constraint.ceiling[0].condition) <= 1500
    error_message = "Google accepts conditions of up to 1,500 characters."
  }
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
