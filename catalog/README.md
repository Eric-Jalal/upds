# Generated catalogs

One UPDS manifest per line, per platform, built into the `upds` binary.

| File | What |
|---|---|
| `gcp.jsonl` | every resource and IAM resource type of `hashicorp/google` |
| `gcp-coverage.json` | what the Google generator could and could not resolve, per type |
| `gcp-methods.jsonl.idx` | URL patterns of the Google API methods the catalog uses (for `upds observe`) |
| `aws.jsonl` | every resource type of `hashicorp/aws` |
| `aws-coverage.json` | coverage of the AWS generator |
| `awscc.jsonl` | every resource type of `hashicorp/awscc`, converted from AWS's own declarations |
| `awscc-coverage.json` | what the conversion produced and what it could not |

Each manifest's `provenance` names the provider version and data it was generated from, each
operation's `evidence` names the provider function (or rule) it came from, and
`permission_source` says how its permissions were found:

* `documented`: the platform's reference names them for this API method;
* `convention`: the reference has no entry, the permission name follows Google's or AWS's naming
  rule and exists in the platform's published permission list;
* `rule`: a check the platform makes inside a call on a referenced resource (see
  `internal/gen/gcp/rules.go`);
* `none`: nothing is known; the type then lists the method under `gaps`.

## The awscc catalog: converted, not analysed

A CloudFormation resource type schema has to list the IAM permissions each of its handlers needs
(`handlers.create.permissions` and so on) and the properties whose change replaces the resource
(`createOnlyProperties`). The `hashicorp/awscc` provider is generated from these schemas and
manages every resource through the Cloud Control API, which runs the handlers with the caller's
credentials. So the declaration exists, written by AWS. `upds-gen awscc` converts it:

* each action gets the Cloud Control calls the provider makes for it (the request, the wait for
  it, the read back into state, read from the provider's `internal/generic/resource.go`), with
  their IAM actions, which carry the `cloudformation:` prefix;
* each action gets the permissions of the handlers Cloud Control runs for it. Create and update
  read the resource back, so they carry the read handler's permissions too;
* a type with no update handler is always replaced. Create-only properties become replace
  triggers, under the attribute names the provider gives them, including its two renames of
  top-level names (`Id` becomes `<type>_id`, `Provider` becomes `provider_name`);
* the list handler serves data sources, so its permissions are in no action.

What the conversion cannot say, because the schema does not: the order of the calls, the
configuration under which a permission is needed, and the reason for it. A handler's permissions
are one flat list. A curated manifest, or the provider's own, can refine a type.

Read `awscc-coverage.json` with this in mind:

* `types_with_gaps`: a handler declares no permissions, or names something that is not an IAM
  action (`s3:REST.PUT.OBJECT`);
* `wildcard_permissions`: some schemas declare wildcards such as `s3:*` or `ec2:Describe*`. They
  are kept as declared. A grant made from one is broader than a list of actions, so a wildcard
  is classed as risky in every report, and a target with a ceiling refuses it;
* `permissions_not_in_service_reference`: declared permissions that AWS's published reference
  of IAM actions does not list, whatever their letter case. They are kept as declared. A
  permission the reference does list is written in the reference's spelling (schemas write
  `s3:getObject` and `s3:GetObject` for one action);
* when the provider is configured with `role_arn`, Cloud Control assumes that role to run the
  handlers. The handler permissions are then needed by that role, and the caller needs
  `iam:PassRole` on it.

## Regenerating

Maintainers only. The generator caches downloads in `$UPDS_CACHE` (default: the user cache
directory).

Google, from a provider checkout at a release tag:

```bash
git clone --depth 1 --branch v8.12.0 https://github.com/hashicorp/terraform-provider-google
go run ./cmd/upds-gen gcp -provider terraform-provider-google -version v8.12.0 \
  -iam-dataset <iann0036/iam-dataset commit> -out catalog
```

AWS, from a commit of awslabs/iam-policy-autopilot (its Terraform model names the provider
version it was traced from):

```bash
go run ./cmd/upds-gen aws -autopilot <commit> -out catalog
```

The awscc provider, from a checkout at a release tag (only the schemas and the mapping file are
read):

```bash
git clone --depth 1 --branch v1.112.0 --filter=blob:none --sparse https://github.com/hashicorp/terraform-provider-awscc
git -C terraform-provider-awscc sparse-checkout set internal/service/cloudformation/schemas internal/provider
go run ./cmd/upds-gen awscc -provider terraform-provider-awscc -version v1.112.0 -out catalog
```

Then `go test ./...` and `go run ./cmd/upds validate`. One manifest per line keeps the diff of a
provider upgrade readable per resource type.

The current catalogs were generated on 2026-12-16 from terraform-provider-google v8.12.0 with
iam-dataset `ef8d42f31316`, and from iam-policy-autopilot `32f2c034f856` (terraform-provider-aws
v6.66.0). The awscc catalog was converted on 2026-12-29 from terraform-provider-awscc v1.112.0.

## Held against Google's own list

A grant on Google Cloud is a custom role, and Google refuses a role that names something that is
no permission. So every permission the Google catalog names is held against Google's table of
permissions (`internal/grant/gcp-custom-role-support.txt`, made by `upds-gen gcp-custom-roles`
from the page "Custom roles permission support levels") by a test:

* each name has the shape of a permission;
* each name is in Google's table, except the ones in [`gcp-unlisted.txt`](gcp-unlisted.txt). That
  list can only get shorter: a new name that is not in the table fails the test, and so does a
  listed name that is no longer missing.

On 2026-12-29 that check found 25 names that were no permissions, and they were corrected in
`gcp.jsonl` by the rules the generator has since then:

| What the dataset wrote | What Google's name is |
|---|---|
| `iam.googleapis.com-workloadIdentityPools.create` (a dash) | `iam.googleapis.com/workloadIdentityPools.create`: Google writes the permissions of workload identity pools and workforce pools with the service's address and a slash |
| `looker.googleapis.com/looker.instances.get` | `looker.instances.get` |
| `CALLBACK`, `No permissions required.` | not names at all, left out |
| `iam.permissions.none` | a placeholder that stands where no permission is written down for a method, and not in Google's table. The naming rule is asked instead: the agent gateway's methods get `networkservices.agentGateways.create` and the like, which the table has |
| workload identity pool providers given `workforcePoolProviders.update`, and workforce pool providers given `workloadIdentityPoolProviders.update` | each kind of pool its own: the dataset has the two patch methods the wrong way round |

A method the reference marks as needing no permission is written with no permissions, and is no
gap. On the three workforce pool IAM types and the agent gateway, the mark for a permission of
another service went away with the names that had caused it.

Where the plain name is no permission, the naming rule now tries the name with the service's
address. That gave 41 operations of seven IAM types their permission: updating a workload
identity pool and setting its attestation rules, the pool's IAM bindings, the pool's namespaces
and the OAuth clients of workforce identity. Six of those types have no gap left. The coverage
file was brought in step, and its counts agree with a count over the catalog.

The catalog was corrected line by line, not generated anew: 17 of its lines changed. Each of them
says so in its provenance: corrected by hand, against which table, and on which day. 34 names that
the generator made by its naming rule are still not in Google's table and are listed in
`gcp-unlisted.txt`. The approval service shows such a name to the approver, with what follows if
it is no permission, and says it in the run's own output and in the announcement.

Three more tests hold the catalog to what was learned: each manifest names the permissions the
risk rules call risky as sensitive, a method on one kind of pool is given no permission of the
other kind, and every name in Google's table is one the grant code takes.

## Conditions

Where the provider source guards a request with a check on the configuration, the generator
turns the guard into a `when` condition. In the Google catalog, 755 of 11,079 operations carry
one, in 179 resource types. The AWS model names no guards, so the AWS catalog has no conditions
and the curated manifests add them. To count:

```bash
jq -c '.actions[]?.operations[]?' catalog/gcp.jsonl | wc -l                  # operations
jq -c '.actions[]?.operations[]? | select(.when)' catalog/gcp.jsonl | wc -l  # with a condition
```

## Reading the gaps

`gcp-coverage.json` counts the requests the generator could not explain, by reason:

* **no permission known for method**: the API method is known, but neither the method map nor
  the naming rule gives a permission that exists. Mostly newer or niche APIs.
* **ambiguous discovery match**: the URL template matches several API methods equally well and
  the resource's other calls do not break the tie. upds does not guess.
* **no discovery document**: the API publishes no discovery document upds could fetch.
* **URL not recoverable from source**: the URL is built at run time from values the source does
  not show (an operation's self link, a value read from the API).
* **client not analysed**: the resource talks to its API through a client the generator does not
  follow (DCL-based or gRPC admin clients).

A type with gaps still declares everything else it does; the report names the gaps for every
planned resource of that type.
