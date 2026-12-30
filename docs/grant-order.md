# The grant order

A grant order is a signed statement: these permissions, to this identity, until this time,
approved by these people. An approval service writes it. A grantor that runs beside the account,
project or cluster it guards carries it out, and answers with a signed receipt.

It is the third document of UPDS. A permission manifest goes from a provider to a runner. A
permission request goes from a run to an approver. A grant order goes from the approval service
to the platform's grantor.

The rules are in [document 3 of the specification](../spec/3-grant-order.md), and
[`spec/conformance/order/`](../spec/conformance/order/) holds signed orders, receipts and polls
that a grantor and an approval service in any language can be tested with. This page describes
the reference implementation.

```
approval service ──── grant order (signed by the service) ────▶ grantor ──▶ the platform's IAM
        ▲                                                          │
        └──────────── receipt (signed by the grantor) ─────────────┘
```

## Why a document and not an API call

Today's broker approves and grants in one process, so it holds the right to write grants in
every account it serves. With grant orders the two halves come apart:

| Part | Holds | Does not hold |
|---|---|---|
| The approval service | people, passkeys, the policy, one signing key | any cloud credential |
| A grantor | the right to write one kind of grant onto one deploy identity, and the service's public key | any way in from outside. It asks for its orders |

A service that was taken over can still sign orders. Each grantor then decides alone what it
carries out, by the rules below, under the ceiling of its platform.

## The envelope

Orders and receipts travel in [DSSE](https://github.com/secure-systems-lab/dsse) envelopes, the
envelope that in-toto attestations use, signed with Ed25519. Any DSSE verifier can check one.

```json
{
  "payloadType": "application/vnd.upds.grant-order+json",
  "payload": "<the order, as JSON, in base64>",
  "signatures": [{"keyid": "<first 16 hex digits of the SHA-256 of the public key>", "sig": "<base64>"}]
}
```

The payload type is part of what is signed, so a signature over an order cannot be shown as a
signature over a receipt.

| Payload type | Signed by | Read by |
|---|---|---|
| `application/vnd.upds.grant-order+json` | the approval service | the grantor |
| `application/vnd.upds.grant-receipt+json` | the grantor | the approval service |
| `application/vnd.upds.grant-poll+json` | the grantor | the approval service |

## The order

```json
{
  "upds_order": "1",
  "id": "r-7f3c2a9e",
  "action": "grant",
  "issuer": "https://approve.example.com",
  "target": "prod",
  "platform": "aws",
  "grantee": "terraform-apply",
  "permissions": ["ec2:RunInstances", "s3:CreateBucket"],
  "issued": "2027-01-12T10:05:00Z",
  "not_after": "2027-01-12T10:15:00Z",
  "expires": "2027-01-12T10:35:00Z",
  "plan_sha256": "…",
  "request_hash": "…",
  "run": {"repository": "acme/infra", "run_id": "9001"},
  "approvals": [{"approver": "alex", "method": "passkey", "at": "2027-01-12T10:04:00Z"}]
}
```

| Field | |
|---|---|
| `upds_order` | the version of this format, `"1"` |
| `id` | the approved request. The grant a grantor writes bears it |
| `action` | `grant`, or `end` to take a grant away before it ends by itself |
| `issuer` | the approval service |
| `target` | the grantor's name for what it guards |
| `platform` | `aws`, `gcp`, `kubernetes` |
| `grantee` | who receives the grant, in the platform's own words |
| `permissions` | exactly what is granted: sorted, each once. Absent in an order to end |
| `slot` | the grant slot, for a target that holds several grants at once |
| `issued`, `not_after` | when the order was signed, and the latest moment a grantor may start on it |
| `expires` | when the grant ends. Absent in an order to end |
| `plan_sha256` | the digest of the plan the permissions were worked out from |
| `request_hash` | the digest the approvers signed |
| `run` | who asked: the claims of the run's token |
| `approvals` | who said yes, how and when |

## What a grantor must check

A grantor carries an order out only when all of this holds. The reference code is
`internal/order`. Rules 1 to 6 are checked there and have tests. Rule 7 is kept by the grantor.

1. The envelope has the order's payload type and a valid signature by a key the grantor was
   given. A signature that names a trusted key and does not verify is an error. It is never
   skipped in favour of another. A key id is a hint: a signature with none is tried against each
   trusted key.
2. The payload is one JSON value that every reader reads the same way: no field the grantor does
   not know, every name spelled exactly as in this document, and no name twice in one object in
   any spelling. A grantor must not carry out an order it only half understands, and two readers
   of the same signed bytes must not read two orders.
3. `target` and `platform` are the grantor's own, and `issuer` is the approval service the
   grantor asks. Two services that share a key must not reach each other's grantors.
4. `issued` is not in the future, and now is not after `not_after`. Two clocks may differ by two
   minutes, at both ends. An order may wait for at most one hour.
5. A grant has permissions, sorted, each once, at most 3,000. It names at least one approval,
   with who, how and when, and the digest that was approved. It ends after it was issued, at most
   12 hours later, and it has not ended yet.
6. An order to end a grant carries no permissions and no end time.
7. Each order is carried out once. An order is named by its `id` and its `action`, so an order
   to end is a carrying-out of its own. The grantor remembers what it carried out, in a place
   that outlives a restart, until the order's `not_after` and the clock tolerance have passed.
   From then on rule 4 refuses the order anyway. The grant alone is not that memory: once an
   order to end has removed the grant, a second copy of the order to grant would find nothing in
   its way.

Three more checks are the grantor's own business, with what it was configured with:

* The `grantee` is the deploy identity this grantor was set up for. A grantor does not take the
  grantee from the order.
* The permissions lie under the grantor's own ceiling, where it has one.
* The platform's ceiling stands above all of it: a permissions boundary on AWS, an organization
  policy on Google Cloud, an admission policy on Kubernetes.

## The receipt

```json
{
  "upds_receipt": "1",
  "order": "r-7f3c2a9e",
  "order_sha256": "<SHA-256 of the order's payload>",
  "target": "prod",
  "platform": "aws",
  "status": "granted",
  "detail": "inline policy upds-prod on role terraform-apply",
  "at": "2027-01-12T10:05:07Z"
}
```

`status` is `granted`, `failed` or `ended`. The approval service accepts a receipt only for the
order it answers: signed by the key of that target's grantor, with the order's id, the digest of
the order's payload as it was sent, the same target and platform, and a time not before the
order was issued. So yesterday's "granted" cannot answer today's order, and neither can a receipt
for an order with the same id and another content. A run is told that it holds its grant only
when such a receipt says so.

Order and receipt together are the record of a grant: who asked, who approved, what was signed,
and what was written, each signed by the party that did it.

## Asking for orders

A grantor asks. Nothing reaches into the account. The request is a signed poll, so that orders,
which name people and permissions, go to the grantor of that target only:

```json
{"upds_poll": "1", "issuer": "https://approve.example.com", "target": "prod",
 "at": "2027-01-12T10:05:05Z", "nonce": "9b1d6c0e5a7f4c3e8d2a1b0c9f8e7d6c"}
```

A poll names the approval service it is for, so it is worth nothing at another one. It is fresh
for two minutes either way, and the service answers each nonce once in that time, so a copied
poll is worth nothing either.

## Keys

A key is written as `ed25519:` and 32 bytes in base64: the public key, or for a private key its
seed. A key id is the first 16 hex digits of the SHA-256 of the public key. A grantor may trust
more than one key of the approval service, so that a key can be replaced without a gap.

## How the broker uses it

A target with a `grantor` in the policy is granted by its own grantor:

```yaml
targets:
  - name: prod
    platform: aws
    aws: {role: terraform-apply}
    grantor:
      keys: ["ed25519:…"]     # the grantor's public key
```

For such a target the broker writes nothing on the platform and needs no credentials for it.
After the approval it signs a grant order, keeps it for the grantor, and waits up to 45 seconds
for the receipt. The run is told it holds its grant when the receipt says `granted`. When the run
is done, the broker issues an order to end the grant and does not wait for it: the grant ends by
itself. An order to end names the grant by its id alone. The grantor removes what it wrote for
that id.

On AWS the grantee of an order is the role's name, as in the example above. On Google Cloud it is
the member. On Kubernetes it is the subject: `User:ci:9001`.

| | |
|---|---|
| `upds-broker order-key` | prints the public key the broker signs orders with. It follows from the broker key |
| `POST /api/v1/grantor/orders` | body: a signed poll. Answer: `{"orders": [envelope, …]}`, the orders that wait for that target |
| `POST /api/v1/grantor/receipts` | body: a signed receipt. Answer: 204 |

Neither endpoint takes a token. The signature is the proof: a poll that is not signed by the
grantor of the target it names gets nothing, and the answer does not say why. Orders to end come
first in an answer, so that a slot is free before the next grant is written into it.

| If | then |
|---|---|
| the grantor answers `failed` | the request fails with the grantor's reason |
| the grantor does not answer in time | the request fails, and the run is told it holds nothing. In the same step the order is marked as given up, is no longer handed out, and an order to end goes out for the same id. So a grant that was written and not reported is removed, and a grantor that has not started yet finds the end first and does not start. A late receipt is still taken and written into the request's history |
| a receipt lands in the moment the broker gives up | exactly one of the two sees the other: the waiting broker reads the receipt, or the receipt finds the mark. Either way a grant nobody waits for gets its order to end |
| a receipt comes from another key, for no order, or with another content | it is refused, and the order keeps waiting |
| the same receipt comes twice | it is taken again and finishes what the first try may have left undone |
| the policy changes while an order waits | the order can still be fetched and answered with the grantor's keys as they were when it was signed. An order to end has to reach whoever wrote the grant |
| a rule of the policy approved, not a person (reads for a plan) | the order's one approval says so: approver `policy`, method `rule` |
| the policy gets a grantor, loses it, or gets a new grantor key | the change is marked as loosening on the approval page of the policy change, and waiting requests of that target lapse |

A `grantor:` line with nothing under it is refused. YAML would read it as no grantor, and the
broker would then write the grants itself, which is the opposite of what the line was for.

## State

The format, its checks, the broker's side and [the grantor](grantor.md) are in the repository,
for AWS, Google Cloud and Kubernetes. On each of the three the real broker and the real grantor
are tested together over HTTPS, against a stand-in for the platform. None of it has run against a
real account or cluster yet.
