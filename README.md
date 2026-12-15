# upds

**The permissions an Infrastructure-as-Code change needs, derived before it runs.**

A Terraform plan says which resources will change. It does not say which API calls the provider
will make to get there, or which permissions those calls need. So pipelines run with Owner,
Editor or AdministratorAccess, because nobody can state anything smaller, and the access stays
forever.

upds reads the plan and answers that question:

* **in the pull request**: every permission the change needs, the operation behind each one, and
  the ones that can widen access or act as another identity, on top;
* **as a role**: a least-privilege Google Cloud custom role or AWS policy for the plan identity
  (refresh reads only) or the apply identity;
* **as a grant**: exactly those permissions, given to the apply identity for the length of the
  apply, with an expiry built into the grant itself, then taken away.

```console
$ terraform show -json tf.plan > plan.json
$ upds permissions plan.json
## UPDS permission report

**12** to create. This change needs **53 permissions** (32 write, 21 read) on gcp.

> [!WARNING]
> **5 permissions can widen access, act as another identity or read secrets.**
>
> | Permission | Risk | Needed by |
> |---|---|---|
> | `pubsub.topics.setIamPolicy` | permission-management | google_pubsub_topic_iam_member.api_publishes: create pubsub.projects.topics.setIamPolicy |
> | `iam.serviceAccounts.actAs` | impersonation | google_cloud_run_v2_service.api: create iam.serviceAccounts.actAs (Server side check that the deployer may act as the service identity,… |
> ...
```

## Coverage

| Provider | Types | Fully declared | Built from |
|---|---|---|---|
| `hashicorp/google` 8.12.0 | 1,421 | 892 | the provider's own source code |
| `hashicorp/aws` 6.66.0 | 1,725 | 1,646 | AWS's IAM Policy Autopilot model of the provider source |

`upds catalog` prints the current numbers, and every report lists the resources whose declaration
is incomplete, so a gap is never silent. Types without any declaration stop the pipeline with
`--fail-closed`.

## How the permissions are known

Nobody writes the bulk of these declarations by hand, and nobody has to keep them up to date by
hand.

**Google Cloud.** The generator parses the source of `terraform-provider-google`. For each
resource it follows the create, read, update and delete functions through the helpers they call,
recovers every request's HTTP method and URL template (or typed client call), and matches it to a
method in Google's API discovery documents. Methods map to IAM permissions through the
[iam-dataset](https://github.com/iann0036/iam-dataset) method map; where that map has no entry,
the conventional permission name is used only if Google's published permission list contains it.
The provider's own checks become conditions: an update guarded by `d.HasChange("labels")` is
declared as needing `setLabels` only when the labels change.

Google also checks permissions inside a call, on resources the request references: the service
account a resource runs as (`iam.serviceAccounts.actAs`), the tag values bound to it, the network
it joins. No request reveals these, so a small set of rules adds them, each guarded by the
attribute that triggers it.

**AWS.** AWS's own [IAM Policy Autopilot](https://github.com/awslabs/iam-policy-autopilot)
already traces every handler of `terraform-provider-aws` to the SDK operations it calls and
refreshes that model weekly. upds turns it into declarations: operations map to IAM actions
through the [AWS Service Reference](https://docs.aws.amazon.com/service-authorization/latest/reference/service-reference.html),
the provider's tagging interceptor and forward-access calls (a table encrypted with your KMS key)
are added, and the reference's annotations mark permission-management actions.

**Curated manifests** in [`manifests/`](manifests) refine the generated ones where a person has
written down conditions the source does not express. They are authoritative for every permission
they mention; the generated declaration adds whatever they do not.

All of it uses one open format, [UPDS](docs/manifest-format.md): per resource type and lifecycle
action, the API operations, the permissions each needs, the condition under which it runs, and
where the knowledge came from. Your own manifests in a directory passed with `--manifests` refine
the built-in ones the same way.

## Checked against what providers actually do

`upds verify` compares the declared permissions with the calls a provider made while applying the
plan, read from its debug log. On the AWS example stack (seven resources: KMS key, S3 bucket,
DynamoDB table, SQS queue, IAM role, Lambda function, security group), applied against a local
AWS emulator:

| Phase | Permission recall | Permission precision |
|---|---|---|
| create | 100 % | 58 % |
| update with a replacement | 100 % | 75 % |
| destroy | 100 % | 81 % |

Recall of 100 % means no call needed a permission outside the derived set: the apply would have
succeeded with exactly that set. Precision below 100 % is the price of declaring what a provider
*may* do: calls that depend on remote state (emptying a bucket that turns out to be empty), checks
made inside other calls that no client log shows, and code paths the configuration did not take.
CI repeats this check on every commit.

Run it on your own stacks:

```bash
TF_LOG=DEBUG TF_LOG_PATH=apply.log terraform apply tf.plan
upds verify plan.json apply.log
```

Debug logs contain request bodies, which can contain secrets. upds reads only method names, paths
and resource types from them; keep the logs on the runner and do not upload them.

## Install

```bash
go install github.com/Eric-Jalal/upds/cmd/upds@main
```

Release binaries for Linux, macOS and Windows will be attached to tagged releases, with checksums.

## Commands

| Command | |
|---|---|
| `upds permissions plan.json` | report for a pull request (`--format json`, `--baseline` to show only what is new, `--fail-closed`, `--fail-on-risk`) |
| `upds role plan.json` | Google Cloud custom role (`yaml`, `json`, `terraform`) or AWS policy, for `--identity plan` or `apply` |
| `upds grant plan.json` | time-boxed grant to the apply identity (`--gcp-project --gcp-member` or `--aws-role`) |
| `upds wait plan.json` | as the apply identity, wait until a Google Cloud grant is in effect |
| `upds revoke` | remove a grant (it also expires on its own) |
| `upds exec plan.json -- terraform apply tf.plan` | run with AWS credentials scoped to the plan |
| `upds verify plan.json apply.log` | declared versus observed permissions |
| `upds observe apply.log` | the API calls a provider made |
| `upds explain google_pubsub_topic` | everything upds knows about a type |
| `upds catalog`, `upds validate` | coverage and manifest checks |

[docs/ci.md](docs/ci.md) shows each step in GitHub Actions and Atlantis, including a setup where
the identity that runs Terraform holds nothing between applies. There is also a ready
[GitHub Action](integrations/github-action/action.yml) and an
[Atlantis workflow](integrations/atlantis/repos.yaml).

## Limits

* The catalogs cover the Google and AWS providers. Azure and Kubernetes have a few curated
  manifests only.
* Declarations describe one provider version (see `upds catalog`). Behaviour can change between
  releases; regenerating the catalog for a new provider release is one command
  ([catalog/README.md](catalog/README.md)).
* Generated declarations over-approximate: they list what a provider may do. Conditions narrow
  this where the source states them.
* Checks a cloud makes inside a call on referenced resources are covered by rules and curated
  manifests, not by source analysis, and cannot be seen in debug logs either. Google Cloud's audit
  logs record them (`authorizationInfo`), which is the next verification source.

## License

Apache License 2.0. The generated catalogs include data derived from iann0036/iam-dataset (MIT),
awslabs/iam-policy-autopilot (Apache-2.0), Google API discovery documents and the AWS Service
Reference; see [NOTICE](NOTICE).
