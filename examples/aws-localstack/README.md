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

`upds verify` compares the permissions derived for each plan with the calls observed in its logs.
CI runs it on every commit and fails if an observed call needed a permission the plan was not
declared to need.

* `differential-before.json`, `differential-after.json`: results of the first version of this
  check (October 2026, curated manifests only), kept for reference.

With the generated AWS catalog and the curated manifests combined, `upds verify` reports
permission recall of 100 % for all three plans and precision of 58 % (create), 75 % (update) and
81 % (destroy).

Two kinds of declared permissions can never be observed in client traffic and therefore lower the
measured precision without being wrong: permissions a service evaluates on the caller's behalf
during another call (for example the `kms:CreateGrant` and `kms:Decrypt` a table or function with
a customer-managed key needs), and operations whose condition depends on remote state the plan
cannot see (emptying a bucket that holds objects, detaching network interfaces a security group
has, removing a role from instance profiles it belongs to). The manifests declare the latter
unconditionally on purpose.

Check:

    upds verify plan-create.json logs/create-plan.log logs/create-apply.log

Reproduce the logs (local emulator, test credentials only):

    moto_server -p 4566 &
    export AWS_ACCESS_KEY_ID=test AWS_SECRET_ACCESS_KEY=test AWS_DEFAULT_REGION=eu-north-1
    TF_LOG_PROVIDER=debug TF_LOG_PATH=logs/create-apply.log tflocal apply -auto-approve
