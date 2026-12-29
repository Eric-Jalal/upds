# An AWS target

Sets up one upds target in an AWS account: the role that runs Terraform, the ceiling above it,
and the right the approval broker needs to grant to it.

| What | How |
|---|---|
| The deploy role holds nothing between runs | It is created with no policies. What it holds during a run is the inline policy the broker writes, which ends at its own expiry. |
| Only one deploy workflow can become it | Its trust policy names GitHub's identity provider, one repository, one branch or environment, and, when given, one workflow file. |
| A ceiling the platform enforces | A permissions boundary. A boundary grants nothing. It limits what any policy on the role can grant, so a grant is in effect only where the boundary allows it too. |
| Nobody can lift the ceiling from inside | The boundary denies the role any change to its own policies, trust and boundary, to the grantor, and to the boundary policy itself. A role or user the stack creates must carry the same boundary, and no boundary can be taken off. |
| The grantor cannot use what it grants | The broker's role gets three actions on the deploy role: read, write and delete its inline policies. It is not in the role's trust policy. |

```hcl
module "prod" {
  source = "github.com/Eric-Jalal/upds//deploy/aws-target"

  name               = "terraform-apply"
  github_repository  = "acme/infra"
  github_environment = "production"
  job_workflow_ref   = "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
  oidc_provider_arn  = aws_iam_openid_connect_provider.github.arn

  # The most this stack may ever hold. There is no default.
  ceiling_allow = ["s3:*", "ec2:*", "lambda:*", "iam:CreateRole", "iam:PassRole"]
  ceiling_deny  = ["iam:CreateUser", "iam:CreateAccessKey"]

  grantor_role_name = "upds-broker"   # the role the approval broker runs as
}

output "broker_target" { value = module.prod.broker_target }
```

`broker_target` is the target to add to the broker's policy. Give the target a `ceiling` there
too ([zero standing rights](../../docs/zero-standing.md#a-ceiling-per-target)): the broker's own
ceiling refuses a request before anyone is asked, and this one holds even if the broker is taken
over.

## Apply it by hand

This module is a guard rail. Apply it once per account and repository, by a person or in the
step that creates the account. The pipeline it guards must never be the one that applies it, and
the deploy role is denied every change to it.

## What it does not do

* It does not create the account's identity provider for GitHub. One per account is enough, so
  it is passed in.
* It does not bind a grant to one run. AWS cannot test a run's id in a trust policy, so while a
  grant is live another run of the same workflow holds it too. A concurrency group per target in
  the workflow keeps that to one run at a time.
* The broker and the deploy role are in one account here. A broker that grants in other accounts
  needs a role to assume in each, which this module does not set up yet.

## Checked

`terraform test` runs the module against a stand-in provider and checks the documents it would
send: the trust, the boundary and the grantor's policy (`tests/target.tftest.hcl`). CI runs it.
It has not been applied to a real account.
