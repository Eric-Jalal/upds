# An AWS target

Sets up one upds target in an AWS account: the role that runs Terraform, the ceiling above it,
and the right the approval broker needs to grant to it.

| What | How |
|---|---|
| The deploy role holds nothing between runs | It is created with no policies. What it holds during a run is the inline policy the broker writes, which ends at its own expiry. |
| Only one deploy workflow can become it | Its trust policy names GitHub's identity provider, one repository, one branch or environment, and, when given, one workflow file. |
| A ceiling the platform enforces | A permissions boundary. A boundary grants nothing. It limits what any policy on the role can grant, so a grant is in effect only where the boundary allows it too. |
| IAM only on what the stack owns | IAM and STS actions are allowed by name and on named resources (`iam_allow` on `iam_resources`), never on every resource. So the deploy role cannot pass a role that already exists to a service, change it, or assume it. |
| Nobody can lift the ceiling from inside | The boundary denies every IAM action on the deploy roles and ceilings this module makes, in every target of the account, and on the grantor. A role or user the stack creates must carry the same boundary, one that does not carry it is left alone, and no boundary can be taken off. |
| The grantor cannot use what it grants | The grantor gets three actions on the deploy role: read, write and delete its inline policies. It is not in the role's trust policy. |

```hcl
module "prod" {
  source = "github.com/Eric-Jalal/upds//deploy/aws-target"

  name               = "terraform-apply"
  github_repository  = "acme/infra"
  github_environment = "production"
  job_workflow_ref   = "acme/infra/.github/workflows/deploy.yml@refs/heads/main"
  oidc_provider_arn  = aws_iam_openid_connect_provider.github.arn

  # The most this stack may ever hold. There is no default.
  ceiling_allow = ["s3:*", "ec2:*", "lambda:*"]

  # IAM, only on what the stack owns: a path that nothing else uses.
  iam_allow     = ["iam:CreateRole", "iam:DeleteRole", "iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:PassRole"]
  iam_resources = ["arn:aws:iam::111122223333:role/shop/*"]

  # The role that writes grants: the one the approval broker runs as.
  grantor_role_arn = "arn:aws:iam::111122223333:role/upds-broker"
}

output "broker_target" { value = module.prod.broker_target }
```

`broker_target` is the target to add to the broker's policy. Give the target a `ceiling` there
too ([zero standing rights](../../docs/zero-standing.md#a-ceiling-per-target)): the broker's own
ceiling refuses a request before anyone is asked, and this one holds even if the broker is taken
over.

The deploy role and its ceiling are created under the IAM path `/upds/`. The role keeps its name,
and its ARN reads `role/upds/<name>` (output `deploy_role_arn`).

## Why IAM is handled apart

A boundary can be tied to creating a role and to changing one: AWS tells the policy which
boundary the role carries. It cannot be tied to passing a role to a service. So a ceiling that
allowed `iam:PassRole` on every resource would let a run start a function or a machine as any
role of the account that trusts that service, and act as it. The module therefore allows IAM
actions on named resources only and refuses them in `ceiling_allow`.

`iam_resources` is what the deploy role may change and pass. Name a path only this stack uses.
A pattern that covers roles the stack does not own gives them to the stack: their policies and
trust stay safe as long as they do not carry this ceiling, but they could still be passed to a
service.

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
* The grantor is a role in the same account as the deploy role. A broker that grants in many
  accounts needs such a role in each, with a trust of its own, which this module does not set up.
* A boundary does not limit what a resource's own policy gives to a session of the role by name.
  AWS documents this for bucket policies, key policies and the like. Nothing here can change it.
* Service-linked roles are AWS's own and carry no boundary. `iam:CreateServiceLinkedRole` is an
  IAM action like any other here: allowed only where `iam_allow` and `iam_resources` name it.

## Checked

`terraform test` runs the module against a stand-in provider and checks the documents it would
send: the trust, the boundary and the grantor's policy, and that slips are refused
(`tests/target.tftest.hcl`). CI validates the module on Terraform 1.5.7, the oldest it supports,
and runs the tests on 1.7.5 and on the newest, because the stand-in provider of the test
framework came with 1.7. It has not been applied to a real account.
