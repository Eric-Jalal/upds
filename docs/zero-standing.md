# Zero standing rights: the approval broker

A deployment pipeline that holds Owner, Editor or AdministratorAccess between deploys is an
attack surface that never closes: anyone who gets code into the pipeline, its runners or its
secrets gets the cloud. upds closes it. The pipeline's identity holds nothing at rest. For each
run, a person reviews the exact permissions the plan needs, with the reason for each, and
approves on their phone. Exactly that set is granted to that run, for minutes, and taken away
when the apply ends.

```text
pipeline (holds nothing)            upds broker (the only one who may grant)         approver's phone
──────────────────────────          ────────────────────────────────────────          ────────────────
terraform plan -out tf.plan
upds request plan.json ──────────▶  verifies the run's OIDC token (repo, branch, run)
  (plan without secrets)            derives the permissions from the plan itself
                                    stores the request, notifies ──────────────────▶  link: 31 permissions,
                                                                                      3 risky, 1 destroy,
                                                                                      the reason for each
                                    checks the passkey signature  ◀──────────────────  Face ID: approve
                                    grants exactly that set to the
                                    run's identity, expiring in 30 min
  ◀────────────── granted ─────────
terraform apply tf.plan
upds done ───────────────────────▶  takes the grant away (it also expires on its own)
```

## What each party holds

| Party | At rest | During an approved run |
|---|---|---|
| Pipeline | an OIDC token from its CI system, and the right to become the apply identity | the same |
| Apply identity | **nothing** | the approved permissions, until the grant expires (default 30 minutes) |
| Broker | the right to edit and bind the `upds_*` roles only | the same |
| Approver | a passkey on their phone | the same |

The broker is the one standing privilege left, and it is narrow: a project-level role that can
create and bind custom roles, with an IAM condition that limits its bindings to the `upds_*`
roles. It runs no Terraform and no code from the repository.

## The approval

The approval page shows what a reviewer needs to decide: the repository, branch, commit and who
started the run, what will be created, changed and destroyed, every permission with the API call
that needs it and why, the risky ones first (those that edit access, act as another identity or
read secrets), and resources upds has no declaration for.

The approver confirms with a **passkey** (Face ID, fingerprint or phone PIN). The passkey signs a
challenge derived from the request's digest (every permission, the grantee, the plan's SHA-256,
the grant length) and the decision. The signature is stored with the request, so an approval can
be shown later to cover exactly what was granted. A **one-time code** from an authenticator app
is the fallback. Codes are accepted once, and five wrong codes lock the approver's codes for 15
minutes.

Per target, the broker's configuration can require:

* `approvals: 2`: two people;
* `approvals_risky: 2`: two people only when the plan needs a risky permission;
* `distinct_approver: true`: the person who started the run cannot approve it;
* `deny_risky: true`: risky permissions are refused outright;
* `fail_closed: true`: plans with resources upds has no declaration for are refused.

## Setting it up (Google Cloud)

1. **Deploy the broker** once, as a project owner, with [deploy/gcp-cloud-run](../deploy/gcp-cloud-run):
   a Cloud Run service with its own service account, a state bucket, two secrets, the apply
   service account (no roles) and workload identity federation for the repository. It is the one
   deployment that cannot go through the broker itself; `upds permissions` on its plan lists the
   31 permissions it needs.
2. **Configure** it: copy [broker.example.yaml](../deploy/gcp-cloud-run/broker.example.yaml), set
   the targets and approvers, store it as the `upds-broker-config` secret, and add a broker key:
   `openssl rand -base64 32 | gcloud secrets versions add upds-broker-key --data-file=-`.
3. **Enroll the approvers.** For each person, `upds-broker enroll-link --config broker.yaml
   --approver alex` prints a link that works once, for 15 minutes. Open it on that person's phone
   and create the passkey. `--method totp` enrolls an authenticator app instead.
4. **Use it in the pipeline:**

```yaml
# .github/workflows/deploy.yml
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write          # the run's identity, for the cloud and for the broker
concurrency: deploy-prod   # one apply per target at a time
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      UPDS_BROKER: ${{ vars.UPDS_BROKER }}   # https://upds-broker-....run.app
      UPDS_TARGET: prod
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: stable }
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@main
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: terraform-apply@my-project.iam.gserviceaccount.com
      - uses: hashicorp/setup-terraform@v3
        with: { terraform_wrapper: false }

      - run: terraform init -backend=false          # modules and providers, no cloud access
      - name: Reads for the plan
        run: upds request --phase plan              # granted at once with plan_reads: auto
      - run: terraform init && terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
      - name: Approve on your phone
        run: upds request plan.json --plan-file tf.plan
      - run: terraform apply tf.plan
      - name: End the grant
        if: always()
        run: upds done
```

`upds request` prints the approval link in the job log and the job summary, and the broker sends
it to the configured chat webhooks and [ntfy](https://ntfy.sh) topics, which push it to phones.
The step waits (30 minutes by default) and fails with exit status 5 if the request is denied or
nobody decides. When the job is cancelled, the request is withdrawn. On Google Cloud it also waits
until the grant is in effect for the apply identity before Terraform starts.

**Reads before the plan.** `terraform plan` reads every resource it manages, so it needs read
access first. `upds request --phase plan` asks for exactly the reads of the resource types in the
configuration and its modules. With `plan_reads: auto`, the broker grants them without a person
when none of them is risky; reading secret values is risky, so a configuration that manages
secret versions still waits for a person. The state backend's permissions go under `extra:` in
the target and come with every grant.

**One grant per run.** When the apply's request is granted, the broker first takes away the same
run's earlier grant (the plan's reads). Each target has one role; while one run's grant is live,
another run's grant is refused, so use a concurrency group per target, as above.

**Binding the grant to one run.** With direct workload identity federation (no service
account), the grant can go to the run itself:
`member: principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/{run_id}`.
Another run of the same repository then holds nothing, even during the grant. Not every Google
Cloud service accepts federated identities directly; check the service before relying on it.

## AWS

The target names an IAM role the pipeline assumes through GitHub's OIDC provider, with no
policies of its own:

```yaml
targets:
  - name: prod-aws
    platform: aws
    aws: { role: terraform-apply }
    claims: { repository: acme/infra, ref: refs/heads/main }
```

The broker attaches an inline policy to the role with exactly the approved actions, every
statement conditioned on `aws:CurrentTime` before the expiry, and deletes it when the run is
done. Its own role needs `iam:GetRolePolicy`, `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on
the apply role only. IAM changes apply to sessions that already exist, so the pipeline can assume
the role before the grant.

## Threats, and what stops them

| If someone... | then |
|---|---|
| gets code into the pipeline | it can ask, but cannot grant. The approver sees exactly what is asked and why, and a request from a branch or repository the target does not name is refused before anyone sees it. |
| steals the pipeline's identity between runs | it holds nothing. |
| changes the plan after approval | the grant holds only the approved permissions. An apply that needs more fails. The approval page shows the SHA-256 of the saved plan. |
| sends a plan with a forged permission list | the broker never takes a list from the pipeline. It derives the list from the plan with its own declarations. |
| steals a request's poll token | it can see that request's status and end it early, nothing else. |
| phishes an approver | a passkey works only on the broker's own domain. One-time codes can be phished, so prefer passkeys and keep codes as the fallback. |
| replays an approval | every ceremony is single use, its challenge covers the request digest and the decision, and a code is accepted once. |
| approves their own change | `distinct_approver: true` refuses it. |
| leaves a grant behind (the run dies) | the grant carries its own expiry in the IAM condition. The broker's sweep removes it after expiry. |

**The broker itself is the trust anchor.** Whoever controls it can grant the `upds_*` roles
anything. Keep it small (one Go binary, about 2,600 lines of broker code on top of the grant
code, readable in an afternoon), keep its configuration in Secret Manager, and restrict who can
deploy it. One limit to
know: Google Cloud cannot restrict `iam.roles.update` to some custom roles, so the broker can
edit any custom role defined in the project. Define the custom roles other identities use at
organization level or in another project.

## Limits

* Google Cloud grants are project-level. Permissions that exist only at organization, folder or
  billing-account level are reported and not granted.
* IAM changes take seconds to a few minutes to apply. `upds request` waits on Google Cloud. On
  AWS it waits 10 seconds.
* One live grant per target at a time.
* The broker keeps its state in Cloud Storage (or a directory, for one instance). An AWS-hosted
  broker can use the directory store on a single task for now.
* No Azure grants yet. The declarations and reports cover Azure. The grant does not.
