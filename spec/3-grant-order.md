# 3. The grant order

A grant order is a signed statement: grant these permissions, to this identity, until this time,
approved by these people. An approval service writes it. A grantor that runs beside the account,
project or cluster it guards carries it out, and answers with a signed receipt.

```
approval service ──── grant order (signed by the service) ────▶ grantor ──▶ the platform
        ▲                                                          │
        └──────────── receipt (signed by the grantor) ─────────────┘
```

The order is what lets the two halves of granting come apart. The approval service holds people,
a policy and one signing key, and no cloud credential. The grantor holds the right to write one
kind of grant for one deploy identity, and no way in from outside: it asks for its orders. A
service that was taken over can still sign orders. Each grantor then decides alone what it
carries out, by the rules of this document.

This document is normative. Rules are numbered `O-n`.

## 3.1 The envelope

**O-1.** Orders, receipts and polls travel in [DSSE](https://github.com/secure-systems-lab/dsse)
envelopes, signed with Ed25519 (RFC 8032):

```json
{
  "payloadType": "application/vnd.upds.grant-order+json",
  "payload": "<the document, as JSON, in base64>",
  "signatures": [{"keyid": "<key id>", "sig": "<the signature, in base64>"}]
}
```

What is signed is DSSE's pre-authentication encoding: the ASCII text `DSSEv1`, a space, the
length of the payload type in bytes as decimal digits, a space, the payload type, a space, the
length of the payload in bytes, a space, and the payload. So the payload type is part of what is
signed, and a signature over an order cannot be shown as a signature over a receipt. A reader
takes base64 in the standard and in the URL-safe alphabet, with or without padding.

| Payload type | Signed by | Read by |
|---|---|---|
| `application/vnd.upds.grant-order+json` | the approval service | the grantor |
| `application/vnd.upds.grant-receipt+json` | the grantor | the approval service |
| `application/vnd.upds.grant-poll+json` | the grantor | the approval service |

**O-2.** A key is written as `ed25519:` and 32 bytes in base64: a public key, or for a private
key its seed. A key id is the first 16 hexadecimal digits of the SHA-256 of the public key. A
reader that is given several keys trusts each of them, so that a key can be replaced without a
gap.

**O-3.** A reader accepts an envelope when it has the payload type the reader expects and at
least one valid signature by a key the reader was given. A key id is a hint:

* a signature whose key id is that of a trusted key MUST verify with that key. If it does not,
  the envelope is refused, whatever other signatures it carries,
* a signature whose key id is left out, or names none of the reader's keys, is tried against
  each of them, and passed over when none fits.

An envelope with no signature is refused.

**O-4.** The payload is one JSON object that every reader reads the same way. A reader MUST
refuse a payload that has:

* a member this document does not define, at any level,
* a member whose name differs from this document's in the case of a letter,
* the same name twice in one object, in any spelling. This holds also in an object whose names
  are free, as in `run`,
* null where a value belongs. Null is not a value any member takes,
* objects and lists nested deeper than 100 levels, where the payload itself is the first. A
  reader must not be harmed by a text of nothing but opening brackets,
* bytes that are not UTF-8, or an escape that names half a character: a surrogate with no
  partner, as `\ud800` alone. One reader puts a replacement character there and another keeps
  the half, and the two have read two texts,
* anything after the object.

Two readers of the same signed bytes must not read two different documents. The envelope
itself is not signed. Nothing in it but the payload, its type and the signatures means anything.

## 3.2 The order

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

**O-5.** An order has these members:

| Member | In a grant | In an end | Meaning |
|---|---|---|---|
| `upds_order` | required | required | the version of this format, `"1"` |
| `id` | required | required | the approved request. The grant a grantor writes bears it |
| `action` | required | required | `grant`, or `end` to take a grant away before it ends by itself |
| `issuer` | required | required | the approval service |
| `target` | required | required | the grantor's name for what it guards |
| `platform` | required | required | the platform of the target |
| `grantee` | required | required | who receives the grant, or whose grant is ended, in the platform's own words |
| `permissions` | required | absent | exactly what is granted: sorted, each once |
| `slot` | optional | optional | which of the target's grants this is, where a target holds several at once. A whole number that is not negative |
| `issued` | required | required | when the order was signed |
| `not_after` | required | required | the latest moment a grantor may start to carry the order out |
| `expires` | required | absent | when the grant ends |
| `plan_sha256` | optional | optional | the digest of the plan the permissions were derived from |
| `request_hash` | required | optional | the digest of the request that was approved (document 2, R-14) |
| `run` | optional | optional | who asked: what the pipeline's token says about the run, as texts by name |
| `approvals` | required | optional | who said yes, how and when |

`id` is at most 128 bytes and holds no white space and no slash. An approval is
`{"approver": …, "method": …, "at": …}`, and in a grant each has all three. An order that a rule of the service
approved and no person (document 2, R-24) says so: its approver is `policy`, and its method
names the rule.

## 3.3 What a grantor checks

A grantor carries an order out only when all of this holds.

**O-6.** The envelope is accepted by O-3, with the order's payload type, and the payload is read
by O-4 and has the members of O-5.

**O-7.** `target` and `platform` are the grantor's own, and `issuer` is the approval service the
grantor asks. Two services that share a key must not reach each other's grantors.

**O-8.** `issued` is not in the future, and now is not after `not_after`. The clocks of the two
parties may differ by two minutes, at both ends. An order waits for at most one hour:
`not_after` is not before `issued` and at most one hour after it.

**O-9.** A grant has permissions: at least one and at most 3,000, sorted by code point, each
once, none empty and none with white space (document 1, M-9). It names at least one approval,
each with an approver, a method, and a time that is not after `issued` by more than the two
minutes of O-8. It names the digest that was approved. It ends after it was issued, at most 12
hours later, and it has not ended yet.

**O-10.** An order to end a grant carries no permissions and no end time.

**O-11.** Each order is carried out once. An order is named by its `id` and its `action`, so an
order to end is a carrying-out of its own. A grantor remembers what it carried out, in a place
that outlives a restart, until the order's `not_after` and the two minutes have passed. After
that, O-8 refuses the order anyway. The grant itself is not that memory: once an order to end
has removed the grant, a second copy of the order to grant would find nothing in its way. An
order that comes under a name the grantor knows, with another content, is not the order it
carried out or set out to carry out, and is not carried out.

**O-12.** The grantee is the deploy identity the grantor was set up for. A grantor MUST NOT take
the identity to grant to from the order alone: it compares the order's `grantee` with its own
configuration and refuses another.

**O-13.** The permissions lie under the grantor's own ceiling, where it has one: a list, set by
the people who run the grantor, of what may ever be granted through it. An order that reaches
beyond it is refused whole, whoever signed it, and the refusal is written where the approval
service cannot change it.

**O-14.** A grantor writes exactly the permissions of the order, for the grantee, with the end of
`expires` written into the grant wherever the platform can enforce an end by itself. Where the
platform cannot, the grantor removes the grant at that time, and what it wrote says when that is,
so that the grant can be found and removed also by a grantor that has lost its own memory. After
`expires` the identity holds nothing of the grant, with no further order.

**O-15.** A grantor carries out an order to end by removing what it wrote for that `id`, and
nothing else. An order to end may arrive before the grant it ends has been written. The grant is
then not written.

## 3.4 The receipt

```json
{
  "upds_receipt": "1",
  "order": "r-7f3c2a9e",
  "order_sha256": "<the SHA-256 of the order's payload>",
  "target": "prod",
  "platform": "aws",
  "status": "granted",
  "detail": "inline policy upds-prod on role terraform-apply",
  "at": "2027-01-12T10:05:07Z"
}
```

**O-16.** A receipt has the members above. All are required but `detail`, which is for people
and at most 2,000 bytes. `status` is `granted`, `failed` or `ended`. `order_sha256` is the
SHA-256 of the order's payload, the bytes that were signed.

**O-17.** An approval service accepts a receipt only for the order it answers:

* it is signed by a key of the grantor of the order's target (O-3), under the receipt's payload
  type, and read by O-4,
* it names the order's `id` and the digest of the order's payload as it was sent,
* it has the order's target and platform,
* its time is not before the order was issued and not in the future, give or take the two
  minutes of O-8,
* its status fits the order: `granted` does not answer an order to end, and `ended` does not
  answer an order to grant.

Yesterday's `granted` cannot answer today's order, and neither can a receipt for an order with
the same id and another content.

**O-18.** A run is told that it holds its grant only when such a receipt says `granted`. A
service that gives up waiting tells the run that it holds nothing, hands the order out no longer,
and issues an order to end for the same `id`, so that a grant that was written after all does not
stay.

Order and receipt together are the record of a grant: who asked, who approved, what was signed
and what was written, each signed by the party that did it.

## 3.5 Asking for orders

A grantor asks for its orders. Nothing reaches into the account, project or cluster.

```json
{"upds_poll": "1", "issuer": "https://approve.example.com", "target": "prod",
 "at": "2027-01-12T10:05:05Z", "nonce": "9b1d6c0e5a7f4c3e8d2a1b0c9f8e7d6c"}
```

**O-19.** A poll has the members above, all required, and is signed by the grantor. Its `nonce`
has 16 to 128 characters and is new with every poll. An approval service hands the orders of a
target only to a poll that:

* is signed by a key of that target's grantor (O-3), under the poll's payload type, and read by
  O-4. The target is read before the signature is checked, only to find whose key to check with,
* names this service as `issuer`,
* is no older and no newer than two minutes,
* carries a nonce the service has not answered in that time.

Orders name people and permissions: they go to the grantor of their target and to nobody else. A
poll that fails any of this gets nothing, and the answer does not say why.

**O-20.** Orders to end come before orders to grant in an answer, and a grantor carries the
orders to end of one answer out first, in whatever order they came.

How the bytes travel is not specified. The reference uses two HTTPS requests,
`POST /api/v1/grantor/orders` with a signed poll and `POST /api/v1/grantor/receipts` with a
signed receipt, and neither takes a token: the signature is the proof.

## 3.6 Above the grantor: the ceiling

**O-21.** A deployment SHOULD have a limit on the platform itself that neither the approval
service nor the grantor can change: the most that can ever be granted to the deploy identity. It
is set by people, once, with the platform's own means: a permissions boundary on AWS, an
organization policy on Google Cloud, admission policies on Kubernetes. Such a ceiling holds also
when the approval service and the grantor are both taken over. Without it, the grantor's right
to write grants is a way to any permission the grantor may write.

**O-22.** A grantor SHOULD NOT be able to use what it grants: it cannot become the deploy
identity, and it runs no code from any repository.

## 3.7 Security considerations

* **A signed statement is as exact as its reader** (O-4). A JSON reader that matches names
  without regard to case, lets the last of two members win, or takes null for a missing member
  reads another order than the one that was signed. Read strictly.
* **Carried out once needs a memory that outlives what it wrote** (O-11).
* **A receipt is checked against the order, not only against the signer** (O-17).
* **The order's time is a moment, not a length.** `expires` is when the grant ends. A grantor
  MUST NOT add a length to its own clock.
* **The key of the approval service is worth every grant under every ceiling.** Keep the
  ceilings low (O-13, O-21), and the key where the service alone reads it. The orders a taken-over
  service can sign are still bound by what each grantor checks alone.
* **A grantor that is down keeps nothing alive.** On a platform that ends a grant by itself, a
  grant ends on time whatever the grantor does. Where the platform has no end (Kubernetes), a
  grant stays until the grantor is back, and what it wrote says when it should have ended (O-14).
