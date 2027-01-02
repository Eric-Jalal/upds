# upds

**Permissions for infrastructure changes: declared by the providers that make the calls, shown in
the plan, and granted only to the run that needs them.**

Deployment pipelines run with Owner, Editor or AdministratorAccess, because nobody can say what a
change needs, and the access stays there between deploys. That standing access is an attack
surface that never closes. UPDS removes the reason for it in two parts.

## 1. A declaration every provider can ship

A mobile app declares the permissions it needs in a manifest inside the app. UPDS is the same
idea for Terraform and OpenTofu providers. A provider declares, next to its code, which API calls
each resource makes, under which configuration, and which permissions each call needs. The
declaration is compiled into the provider binary. A provider that adopts it makes `terraform plan`
say, under each block, what the apply will need, why, and whether the identity running the plan
holds it:

```text
Warning: UPDS: applying this updsdemo_topic needs 4 permissions; this identity lacks 4

  with updsdemo_topic.events,
  on main.tf line 9, in resource "updsdemo_topic" "events":

✗ demo.topics.setIamPolicy [permission-management]
      create PUT /v1/topics/{name}/iam: say who may publish
✗ demo.topics.create
      create POST /v1/topics: create the topic
✗ demo.topics.get
      read GET /v1/topics/{name}: refresh the topic
✗ demo.topics.update
      create POST /v1/topics (labels): the service checks label rights when a topic is created with labels
```

With `UPDS_CHECK=enforce` the plan fails instead, before anything is touched. Adoption is a YAML
file per resource type, `upds bundle` in the build, and one call in `ModifyPlan`
([guide for provider authors](docs/providers.md)). The [demo provider](examples/provider-demo)
shows all of it against a fake cloud that enforces every permission, and CI runs it through
`terraform plan` and `apply` on every commit.

## 2. Zero standing rights

The pipeline's identity holds nothing. For each run, the [approval broker](docs/zero-standing.md)
derives the exact permissions from the plan, sends the approver a link, and shows every
permission with the API call that needs it and why. The approver confirms with a passkey on their
phone. The broker grants exactly that set to that run's identity, with an expiry built into the
grant, and takes it away when the apply ends.

```bash
terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
upds request plan.json --plan-file tf.plan   # prints the link, waits for the phone approval
terraform apply tf.plan
upds done                                    # the grant is gone (it also expires on its own)
```

The passkey signs a digest of exactly what was approved: the permissions, the grantee, the plan's
SHA-256 and the grant length. Targets can require two approvers for risky changes, refuse
self-approval, and refuse resources upds knows nothing about. The broker runs on Cloud Run
([deploy/gcp-cloud-run](deploy/gcp-cloud-run)). Its own standing rights are two predefined roles
it cannot change, and its IAM edits are conditioned to the `upds_*` roles.

Approval comes in levels, so that a person is asked only when there is something new to decide:
reads for a plan need nobody, a set that people approved for the same target a short while ago
can be let through as a repeat, something new needs one person, something risky two
([docs](docs/zero-standing.md#approval-in-levels)).

Who may approve and what may be granted is a policy file in the infrastructure repository. A
merge proposes it to the broker (`upds policy propose`), the policy's admins approve it on their
phones, and it applies at once: no image to rebuild, no restart. Approvers can also come from
GitHub teams: adding someone is a team membership change, and they enroll their own passkey by
signing in with GitHub.

For teams used to Atlantis, [pull request comments](docs/pr-comments.md) (`/upds plan`,
`/upds apply`, `/upds unlock`) work the same way without a Terraform server: Terraform runs on
GitHub's runners, the broker locks the target for the pull request, keeps the saved plan sealed,
and grants an apply only of that plan, after an approval on a phone. See
[changing approvers and targets](docs/zero-standing.md#changing-approvers-and-targets-without-a-restart).

For teams that keep their Atlantis server, a [workflow](integrations/atlantis) puts the same
approval in front of `atlantis apply`: the server holds nothing between runs, and an apply gets
the permissions of its plan for the time it runs.

On GitHub no runner has to wait for the approval. With a [gate](docs/gate.md), the job that
applies names a GitHub environment and GitHub holds it. The approval service tells GitHub to
start it once the grant is made, and the job then takes over the request and the saved plan,
which the service kept sealed in between.

## Useful before providers adopt it

Until a provider ships its own declaration, upds uses catalogs it builds from what is public:

| Provider | Types | Fully declared | Built from |
|---|---|---|---|
| `hashicorp/google` 8.12.0 | 1,421 | 899 | the provider's own source code |
| `hashicorp/aws` 6.66.0 | 1,725 | 1,646 | AWS's IAM Policy Autopilot model of the provider source |
| `hashicorp/awscc` 1.112.0 | 1,773 | 1,756 | AWS's own declarations: the handler permissions in the CloudFormation schemas the provider is generated from |

The third row needs no analysis at all. AWS already declares, for every CloudFormation resource
type, the permissions each of its handlers needs and the properties whose change replaces the
resource. `upds-gen awscc` converts those declarations ([catalog/README.md](catalog/README.md)).

For Google Cloud, the generator follows each resource's create, read, update and delete functions
through the helpers they call, recovers every request, and maps it to an IAM permission through
Google's API discovery documents and published permission lists. Checks the provider makes in
code (`d.HasChange("labels")`) become conditions. For AWS, it builds on the operation model of
AWS's own [IAM Policy Autopilot](https://github.com/awslabs/iam-policy-autopilot) and the
[AWS Service Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html).
[Curated manifests](manifests) refine both. A provider's own declaration takes precedence over
all of them. Every report says where each declaration came from and which ones are incomplete,
and `--fail-closed` stops a pipeline on resources with no declaration.

The same derivation also serves pipelines that keep standing roles:

* **in the pull request**: `upds permissions plan.json` writes a comment with every permission
  the change needs, the risky ones first, and what gets destroyed;
* **as a role**: `upds role plan.json` writes a least-privilege Google Cloud custom role or AWS
  policy for the plan identity or the apply identity ([docs/ci.md](docs/ci.md)).

## Checked against what providers actually do

`upds verify` compares the declared permissions with the calls a provider made, read from its
debug log. On the AWS example stack (seven resources), applied against a local AWS emulator:

| Phase | Permission recall | Permission precision |
|---|---|---|
| create | 100 % | 58 % |
| update with a replacement | 100 % | 75 % |
| destroy | 100 % | 81 % |

A recall of 100 % means no call needed a permission outside the derived set, so the apply would
have succeeded with exactly that set. Precision below 100 % comes from declaring what a provider
*may* do: calls that depend on remote state, checks made inside other calls, and code paths the
configuration did not take. CI repeats this on every commit.

## The specification

UPDS is three documents: the permission manifest a provider ships, the permission request people
approve, and the grant order a grantor carries out. [`spec/`](spec/README.md) has their rules,
numbered, for an implementation in any language.

[`spec/conformance/`](spec/conformance/README.md) holds the documents to test one with: manifests
to take and to refuse, planned changes with the permissions they need, requests with their
digests, and signed orders, receipts and polls. This implementation is run against all of them
on every commit. How the specification changes is in [GOVERNANCE.md](GOVERNANCE.md).

Holding the implementation to the specification made it stricter in places. What that means for
a setup that runs v1.0.0 is in [docs/upgrading.md](docs/upgrading.md).

## Speed

Deriving the permissions adds little to a plan step. `go run ./scripts/bench` repeats the resource
changes of the AWS example plan under new names and times the whole command: process start,
reading the plan, loading the declarations of the plan's resource types from the built-in
catalogs (4,919 resource types in three catalogs), the derivation and the JSON report.

| Resource changes | Plan JSON | Median time |
|---|---|---|
| 7 | 25 kB | 0.03 s |
| 105 | 258 kB | 0.04 s |
| 1,001 | 2.4 MB | 0.12 s |
| 10,003 | 23.9 MB | 0.98 s |

Median of five runs on a laptop (Apple M2 Pro, macOS, Go 1.26). Only the declarations a plan
needs are decoded, so the size of the catalogs does not add to the time. The time grows with the
size of the plan.

## Install

```bash
go install github.com/Eric-Jalal/upds/cmd/upds@latest          # the CLI
go install github.com/Eric-Jalal/upds/cmd/upds-broker@latest   # the approval broker
```

The broker's container image is built from [Dockerfile.broker](Dockerfile.broker).

## Commands

| Command | |
|---|---|
| `upds permissions plan.json` | report for a pull request (`--format json`, `--baseline`, `--fail-closed`, `--fail-on-risk`) |
| `upds role plan.json` | Google Cloud custom role, AWS policy or Kubernetes roles with the objects' names ([docs](docs/kubernetes.md)), for `--identity plan` or `apply` |
| `upds request plan.json --plan-file tf.plan` | ask the broker for the apply's permissions; wait for the phone approval |
| `upds request --phase plan` | ask for the reads a plan needs, before planning |
| `upds done` | end the run's grant |
| `upds request plan.json --plan-file tf.plan --gate` | ask and return at once: GitHub holds the job that applies until the grant is made ([docs](docs/gate.md)) |
| `upds request --claim --plan-file tf.plan` | in the job GitHub held: take the run's request over, with the saved plan the service kept |
| `upds run plan.json --plan-file tf.plan -- terraform apply tf.plan` | ask, run the command once granted, and end the grant when it is over, whatever it did. For runners with no step that always runs last, such as [Atlantis](integrations/atlantis) |
| `upds grant`, `wait`, `revoke`, `exec` | time-boxed grants without a broker ([docs/ci.md](docs/ci.md)) |
| `upds verify plan.json apply.log` | declared versus observed permissions |
| `upds doctor aws`, `upds doctor gcp` | read a real setup: is the deploy identity empty, under a ceiling, and safe from its grantor ([docs](docs/zero-standing.md#checking-a-setup-upds-doctor)) |
| `upds bundle upds/ -o upds.bundle` | pack a provider's declarations for its binary |
| `upds explain <type>`, `upds catalog`, `upds validate` | what upds knows, coverage, manifest checks |
| `upds-broker serve`, `enroll-link`, `reset`, `check` | run the broker, enroll an approver's phone |
| `upds-broker repeats` | count, from the requests the broker keeps, what `repeat_within` would have granted without a person |
| `upds-grantor run`, `key`, `check` | write the grants of one target on signed orders, beside the account, project or cluster it guards ([docs](docs/grantor.md)) |

## Limits

* The generated catalogs cover the Google provider and the two AWS providers. Azure and Kubernetes have a few
  curated manifests. Any provider can declare its own.
* Declarations describe one provider version. A provider's own declaration always matches its
  release. The generated catalogs are regenerated per release ([catalog/README.md](catalog/README.md)).
* Generated declarations over-approximate. Conditions narrow them where the source states them.
* Broker grants exist for Google Cloud (project level) and AWS (an inline policy on a role). Azure
  is not granted yet.

## License

Apache License 2.0. The generated catalogs include data derived from iann0036/iam-dataset (MIT),
awslabs/iam-policy-autopilot (Apache-2.0), Google API discovery documents, the AWS Service
Reference and the CloudFormation resource type schemas; see [NOTICE](NOTICE).
