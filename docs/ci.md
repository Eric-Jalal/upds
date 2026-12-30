# Using upds in CI

Three ways to use upds, from least to most change to an existing pipeline. Each builds on the one
before.

1. [Show the permissions in every pull request](#1-show-the-permissions-in-every-pull-request)
2. [Replace broad standing roles with generated least-privilege roles](#2-least-privilege-standing-roles)
3. [Grant the permissions only for the apply](#3-time-boxed-grants)

All of them start from the plan in JSON:

```bash
terraform plan -out tf.plan
terraform show -json tf.plan > plan.json
```

`tofu` works the same way; pass `--tool opentofu`.

## 1. Show the permissions in every pull request

```yaml
# .github/workflows/plan.yml
on: pull_request
permissions:
  contents: read
  pull-requests: write   # to comment
  id-token: write        # for the cloud login below
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
      # log in with a read-only identity: the plan only reads
      - run: terraform init && terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
      - uses: Eric-Jalal/upds/integrations/github-action@v1.0.0
        with:
          plan-json: plan.json
          fail-closed: "true"     # stop if a resource type has no declaration
```

The comment lists, risky ones first, every permission the change needs and the operation behind
it, says which resources are destroyed, and folds the full operation chain per resource. It is
updated in place on every push.

`fail-on-risk: "true"` fails the check when the change needs a risky permission: one that can
widen access, act as another identity or read secrets (`*.setIamPolicy`,
`iam.serviceAccounts.actAs`, `iam:PassRole`, ...), or one its manifest marks as sensitive. It is a
simple way to require a security review for exactly those changes.

## 2. Least-privilege standing roles

Most pipelines run Terraform with Owner, Editor or AdministratorAccess because nobody can state
what it needs. upds can:

```bash
# what the plan identity needs: the refresh reads of everything in the stack
upds role plan.json --identity plan --format terraform --role-id terraform_plan > plan-role.tf

# what the apply identity needs for this change
upds role plan.json --identity apply --format yaml > apply-role.yaml
gcloud iam roles create terraform_apply --project my-project --file apply-role.yaml

# AWS
upds role plan.json --platform aws > apply-policy.json
```

For a standing role that covers a whole stack rather than one change, plan the stack in an empty
scratch workspace, where every resource is planned for creation, and generate the role from that
plan. Regenerate it when the stack gains resource types.

```bash
terraform workspace new upds-scratch
terraform plan -out full.plan && terraform show -json full.plan > full.json
terraform workspace select default && terraform workspace delete upds-scratch
upds role full.json --identity apply --format terraform --role-id terraform_apply
```

## 3. Time-boxed grants

> [!TIP]
> The recommended setup is the [approval broker](zero-standing.md): the pipeline holds nothing,
> an approver confirms the exact permission set on their phone, and only the broker may grant.
> The jobs below do the same with GitHub's environment approval instead of a phone, and with a
> grant identity inside your CI.

The apply identity holds nothing at rest. When a change is approved, upds grants it exactly the
permissions of that change, the apply runs, and the grant is revoked. Every grant also carries an
expiry condition, so a run that dies before revoking leaves nothing behind.

Keep the right to grant away from the job that runs Terraform: plan-time code from the pull
request (providers, modules, external data sources) runs in the plan job, and a job that could
grant would let that code grant itself anything. Three jobs:

| Job | Runs | Identity | Holds |
|---|---|---|---|
| plan | Terraform plan, upds report | plan identity | read access |
| grant | only upds, on the plan artifact | grant identity | the right to edit one role binding (or one inline policy) |
| apply | Terraform apply | apply identity | nothing, until the grant |

The grant job runs in a GitHub environment with required reviewers, so the approval of the
deployment is the approval of the permission set shown in the pull request.

### Google Cloud

```yaml
# .github/workflows/deploy.yml
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: plan@my-project.iam.gserviceaccount.com
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init && terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
      - uses: Eric-Jalal/upds/integrations/github-action@v1.0.0
        with:
          plan-json: plan.json
          comment: "false"
      - uses: actions/upload-artifact@v4
        with:
          name: plan
          path: |
            tf.plan
            plan.json

  grant:
    needs: plan
    runs-on: ubuntu-latest
    environment: production          # required reviewers approve here
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: plan
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: granter@my-project.iam.gserviceaccount.com
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0
      - run: |
          upds grant plan.json --gcp-project my-project \
            --gcp-member serviceAccount:apply@my-project.iam.gserviceaccount.com \
            --ttl 1h --reason "${{ github.repository }}@${{ github.sha }}" -o upds-grant.json
      - uses: actions/upload-artifact@v4
        with:
          name: grant
          path: upds-grant.json

  apply:
    needs: grant
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/download-artifact@v4
        with:
          name: plan
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: apply@my-project.iam.gserviceaccount.com
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0
      - run: upds wait plan.json --gcp-project my-project --timeout 5m
      - uses: hashicorp/setup-terraform@v3
      - run: terraform init && terraform apply tf.plan

  revoke:
    needs: [grant, apply]
    if: always() && needs.grant.result == 'success'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: grant
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: granter@my-project.iam.gserviceaccount.com
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0
      - run: upds revoke --record upds-grant.json
```

What each identity needs:

* **plan**: the output of `upds role plan.json --identity plan` (refresh reads), or `roles/viewer`
  to start with, plus read access to the state bucket.
* **granter**: `iam.roles.get`, `iam.roles.create`, `iam.roles.update`, `iam.roles.undelete` and
  `resourcemanager.projects.getIamPolicy` / `setIamPolicy` on the project, with the binding for
  `setIamPolicy` limited to the one role:
  `api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['projects/my-project/roles/upds_apply'])`.
  The workload identity pool should only let the `production` environment of this repository
  impersonate it (attribute condition on `assertion.environment`).
* **apply**: no roles, plus read and write on the state bucket (`--extra` adds it to the grant
  instead, if you prefer).

`upds wait` runs as the apply identity and polls `testIamPermissions` until the grant is in
effect: IAM changes usually take under a minute, sometimes a few.

One apply at a time per apply identity: a grant replaces the permissions of the identity's role,
so two overlapping applies through the same identity would share one permission set. Use a
GitHub concurrency group per stack (Atlantis locks per project already), or give each stack its
own apply identity and `--gcp-role-id`.

### AWS

The same three jobs, with `aws-actions/configure-aws-credentials`:

* **grant** assumes a role that may only `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on the
  apply role, and runs
  `upds grant plan.json --aws-role terraform-apply --ttl 1h -o upds-grant.json`. Every statement
  of the inline policy carries `DateLessThan aws:CurrentTime`, so it stops working on time even if
  nobody deletes it.
* **apply** assumes `terraform-apply`, which has no other policies.
* **revoke** runs `upds revoke --record upds-grant.json` with the grant role.

### AWS without a grant job: scoped credentials

When separate jobs are too much, `upds exec` narrows the credentials Terraform gets to the plan:

```yaml
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::123456789012:role/terraform
          aws-region: eu-north-1
      - run: upds exec plan.json -- terraform apply tf.plan
```

upds scopes the current session down with STS `GetScopedCredentials` (or assumes
`--aws-role-arn` with a session policy) and starts Terraform with only those credentials. It
removes every other way to credentials from Terraform's environment: profiles, web identity
files, container credentials, the instance metadata service, and GitHub's
`ACTIONS_ID_TOKEN_REQUEST_*` variables, with which a step could request a new OIDC token and
assume the broad role again. Providers, modules and `local-exec` provisioners then cannot do more
than the reviewed plan declared.

Session policies are limited to 2,048 characters. upds lists the actions exactly when they fit.
Otherwise it replaces the read-only actions of services whose reads return no data with service
wildcards (`elasticloadbalancing:Describe*`) and says so. It never widens write actions, and never
the reads of services where a read returns data or secrets (S3, Secrets Manager, SSM, KMS,
DynamoDB, Lambda, ECR, logs and others). A change that still does not fit needs the grant setup
above, and upds says that too.

## State backends

The plan does not say where the state lives. Add the backend's permissions with `--extra`, for
example for a GCS backend:

```bash
upds grant plan.json ... --extra storage.objects.get --extra storage.objects.create \
  --extra storage.objects.delete --extra storage.objects.list
```
