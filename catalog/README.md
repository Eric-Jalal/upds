# Generated catalogs

One UPDS manifest per line, per platform, built into the `upds` binary.

| File | What |
|---|---|
| `gcp.jsonl` | every resource and IAM resource type of `hashicorp/google` |
| `gcp-coverage.json` | what the Google generator could and could not resolve, per type |
| `gcp-methods.jsonl.idx` | URL patterns of the Google API methods the catalog uses (for `upds observe`) |
| `aws.jsonl` | every resource type of `hashicorp/aws` |
| `aws-coverage.json` | coverage of the AWS generator |

Each manifest's `provenance` names the provider version and data it was generated from, each
operation's `evidence` names the provider function (or rule) it came from, and
`permission_source` says how its permissions were found:

* `documented`: the platform's reference names them for this API method;
* `convention`: the reference has no entry, the permission name follows Google's or AWS's naming
  rule and exists in the platform's published permission list;
* `rule`: a check the platform makes inside a call on a referenced resource (see
  `internal/gen/gcp/rules.go`);
* `none`: nothing is known; the type then lists the method under `gaps`.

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

Then `go test ./...` and `go run ./cmd/upds validate`. One manifest per line keeps the diff of a
provider upgrade readable per resource type.

The current catalogs were generated on 2026-12-16 from terraform-provider-google v8.12.0 with
iam-dataset `ef8d42f31316`, and from iam-policy-autopilot `32f2c034f856` (terraform-provider-aws
v6.66.0).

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
