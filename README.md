# UPDS: Universal Permission Declaration Standard

Infrastructure-as-Code tools show *what* a change will do to cloud resources. They do not
show *how* the provider will do it, or which permissions those API calls need. UPDS is a
protocol between the two parties of every IaC execution:

* the **provider**, the component that sends API calls to the cloud (AWS, Google Cloud,
  Azure, a Kubernetes cluster, anything with an API server), which **declares** per resource
  type the operations it performs on create, read, update and delete, the permission each
  operation needs, the configuration conditions under which it runs, and how updates are
  carried out (in place or by replacement);
* the **runner**, whatever executes plan and apply (a CI pipeline, an Atlantis server, a
  developer workstation), which **derives** the exact permission set for a planned change,
  presents it for review, holds it for the duration of the apply, and gives it back.

The goal is that no deployment identity has to hold broad, standing access.

## Contents

| Path | What it is |
|---|---|
| `schema/upds-1.0.schema.json` | The manifest schema (the standard) |
| `manifests/<platform>/<service>/<resource>.yaml` | 19 manifests for AWS, GCP, Azure and Kubernetes resource types, derived from provider documentation, platform authorization references and provider source, each independently checked |
| `upds/` | Reference extractor: `terraform show -json`, `tofu show -json` and `pulumi preview --json` adapters, condition evaluation, Markdown/JSON reports, corpus statistics |
| `integrations/atlantis/` | Atlantis custom workflow that posts the permission report as a pull-request comment |
| `integrations/github-action/` | Composite GitHub Action doing the same |
| `examples/aws-localstack/` | Seven-resource Terraform stack with real create, update and destroy plans (generated against a local AWS emulator) |
| `examples/aws-pulumi/` | The same resources as a Pulumi program with its preview |
| `reference/` | Pike community mappings used as a cross-check, and the log of corrections made by the independent check |
| `tests/` | Unit tests |

## Quick start

```bash
pip install -e .
upds validate                         # every manifest against the schema
upds stats                            # what the declarations reveal, per resource type
upds extract examples/aws-localstack/plan-create.json --format markdown
upds extract examples/aws-pulumi/preview.json --tool pulumi --format json
```

In a pipeline:

```bash
terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
upds extract plan.json --fail-closed -o upds-report.md   # exit 2 if a resource has no manifest
```

## Manifest in one screen

```yaml
upds: "1.0"
resource: aws/s3/bucket            # canonical, tool-independent id
platform: aws
permission_model: aws-iam          # permissions use the platform's own vocabulary
aliases:
  terraform: [aws_s3_bucket]
  pulumi: ["aws:s3/bucketV2:BucketV2"]
  cloudformation: ["AWS::S3::Bucket"]
lifecycle:
  update_strategy: conditional
  replace_triggers: [bucket, object_lock_enabled]
  data_loss_on_replace: true
actions:
  create:
    operations:
      - call: s3:CreateBucket
        permissions: [s3:CreateBucket]
      - call: s3:PutBucketTagging
        permissions: [s3:PutBucketTagging]
        when: {attr: tags, op: exists}
  read:                              # refresh on every plan and apply
    operations:
      - call: s3:HeadBucket
        permissions: [s3:ListBucket]
  delete:
    operations:
      - call: s3:DeleteObjects
        permissions: [s3:DeleteObject, s3:DeleteObjectVersion]
        destructive: true
        when: {attr: force_destroy, op: truthy}
      - call: s3:DeleteBucket
        permissions: [s3:DeleteBucket]
provenance:
  method: documentation            # documentation | observed | hybrid | vendor-declared
  sources: [...]
  last_reviewed: "2026-10-09"
```

Conditions are evaluated against the planned configuration. An attribute counts as
configured only when the author wrote it in source (the plan's `configuration` block), so
optional-and-computed attributes that Terraform marks "known after apply" do not trigger
permissions the deployment will never use.

## Status

Reference implementation accompanying a research submission. Manifests are derived from
documentation and provider source, not yet verified against observed API traffic. See the
`provenance` block of each manifest.

## License

Apache License 2.0.
