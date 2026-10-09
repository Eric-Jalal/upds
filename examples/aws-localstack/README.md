# Seven-resource demo stack and differential check

`main.tf` (initial state) and `main.tf.updated` (changed state) define a KMS key, an S3 bucket,
a DynamoDB table, an SQS queue, an IAM role, a Lambda function and a security group. Plans were
produced against a local AWS API emulator (moto server on port 4566, driven through `tflocal`):

* `plan-create.json`  - initial creation (7 creates)
* `plan-update.json`  - the changed configuration (3 updates, 1 replacement, 3 untouched)
* `plan-destroy.json` - full destruction

`logs/` holds the provider debug logs (`TF_LOG_PROVIDER=debug`) of the plan and apply of each
state. Every outgoing request appears as a `HTTP Request Sent` record with `rpc.service`,
`rpc.method`, `tf_rpc` and `tf_resource_type`.

`upds.differential` compares, per resource, the operations the manifests declare for the planned
actions with the operations observed in the logs, at the operation level (call names) and at the
permission level (observed methods mapped to IAM actions through `reference/iam-map.json`).

* `differential-before.json` - the check as first run, with the manifests as drafted and
  independently reviewed. These are the numbers reported in the paper.
* `differential-after.json`  - after adding the one missing operation the check found
  (`kms:DescribeKey` for a CMK-encrypted DynamoDB table) and renaming the S3 operations to their
  API names.

Reproduce:

    moto_server -p 4566 &
    export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=eu-north-1
    TF_LOG_PROVIDER=debug TF_LOG_PATH=logs/create-apply.log tflocal apply -auto-approve
    python -c "from upds.differential import run; from pathlib import Path; print(run(Path('plan-create.json'), [Path('logs/create-apply.log')])['summary'])"
