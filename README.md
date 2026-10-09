# UPDS — Universal Permission Declaration Standard

UPDS is a manifest format in which an Infrastructure-as-Code (IaC) provider
declares, per cloud resource type, **which API operations it performs** to
create, read, update and delete the resource, **which permissions each
operation needs**, under **which configuration conditions** they apply, and
**how the resource behaves on update** (in-place, replace, conditional).

The standard is independent of any single IaC tool or cloud. A manifest
describes a *cloud resource* (e.g. `aws/s3/bucket`) and lists aliases for the
IaC tools that manage it (Terraform/OpenTofu type, Pulumi token,
CloudFormation/CDK type, Bicep type, Crossplane kind). Permissions are
expressed in the native vocabulary of the platform's access-control model
(AWS IAM actions, GCP IAM permissions, Azure RBAC operations, Kubernetes RBAC
verbs/resources).

This repository contains:

* `schema/upds-1.0.schema.json` — the manifest schema (the standard).
* `manifests/<platform>/...` — manifests for common resource types, derived
  from provider documentation and platform authorization references.
* `upds/` — a reference extractor: reads a plan (`terraform show -json`,
  `tofu show -json`, `pulumi preview --json`), correlates every planned change
  with its manifest, evaluates conditional rules against the planned
  configuration, and emits a permission report (Markdown for pull-request
  comments, JSON for automation).
* `integrations/` — Atlantis custom-workflow step and GitHub Action.

```
pip install -e .
terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
upds extract plan.json --format markdown
upds validate
upds stats
```
