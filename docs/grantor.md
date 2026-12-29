# The grantor

`upds-grantor` writes the grants of one target. It runs beside the account or project it guards
and holds one narrow right there: to write a grant onto one deploy identity. The approval broker
then needs no credentials for that target at all.

```
approval broker                      account 111122223333
(no cloud credentials)               ┌──────────────────────────────────────────┐
        ▲      │                     │  upds-grantor ──▶ role terraform-apply   │
        │      └── signed orders ──▶ │  (three IAM actions on that one role)    │
        └────── signed receipts ──── │                                          │
                                     └──────────────────────────────────────────┘
   the grantor asks. Nothing reaches into the account.
```

One broker can serve many accounts this way and hold a right in none of them. A broker that was
taken over can sign orders. Each grantor then decides alone what it carries out.

## What it does with an order

It fetches the orders that wait for its target with a signed poll, and for each one:

1. It checks the order the way [the grant order's document](grant-order.md) asks: a signature
   by a key of the broker that it was given, no field it does not know, its own target and
   platform, not from the future, not waited too long, a grant that ends within 12 hours.
2. It checks the order against its own configuration. The grantee has to be the one deploy
   identity this grantor was set up for. An order that names another identity is answered
   `failed`, whoever signed it. So is one for a slot it does not have.
3. It carries the order out once. Where it is about to write is written down in its state
   directory first, and the receipt after. A second copy of an order gets the same receipt again
   and nothing is written twice. This holds after a restart and after the grant was ended: an
   ended grant is not written again from a copy of its order.
4. It answers with a signed receipt: `granted` and where, `failed` and why, or `ended`.

Orders to end are carried out before orders to grant, so a slot is free before the next grant
is written into it. An order to end that comes before its grant was written stops that grant:
its order is not carried out when it comes.

When a grant has ended by itself, the grantor removes what is left of it, so the role is tidy
for the next one.

A grant ends at the moment the order says, to the second, and never later. The grantor does not
add a length to its own clock.

| If the grantor | then |
|---|---|
| is stopped while the platform call is on its way, or the call runs out of time | the order is not answered: whether the call took effect is not known. The next round does it again under the same grant id, which finds the work done or does it |
| was stopped after it wrote the grant and before it wrote that down | an order to end still removes the grant: where it was about to write was written down first |
| gets an answer "no" from the platform | that is the answer to the order: `failed`, with the platform's reason. It is not tried again behind the broker's back |

## Setting one up

**1. Make its key**, on the machine it will run on:

```
upds-grantor key --out /etc/upds/grantor.key
```

The private key goes to the file, readable by its owner only. The public key is printed.

**2. Tell the broker.** Put the public key into the target, in the broker's policy. On the
approval page of that policy change a new grantor key is marked as loosening: its holder
receives the target's orders, and its receipts are believed.

```yaml
targets:
  - name: prod
    platform: aws
    aws: {role: terraform-apply}
    grantor:
      keys: ["ed25519:…"]
```

**3. Get the broker's key** for orders: `upds-broker order-key`.

**4. Write its configuration:**

```yaml
# /etc/upds/grantor.yaml
broker: https://approve.example.com
broker_keys: ["ed25519:…"]          # from upds-broker order-key
target: prod
platform: aws
aws: {role: terraform-apply}        # the one role it writes grants onto
key_file: /etc/upds/grantor.key
state: /var/lib/upds-grantor        # must outlive a restart
```

On Google Cloud:

```yaml
platform: gcp
gcp:
  project: shop-prod
  member: serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com
  role_id: upds_prod
```

On Kubernetes, where the grantor runs as a pod in the cluster it grants in
([Kubernetes](kubernetes.md), [the manifests](../deploy/kubernetes-grantor)):

```yaml
platform: kubernetes
kubernetes:
  subject: "User:ci:{run_id}"     # who a grant goes to
  namespaces: [shop]              # where it may grant
```

**A ceiling of its own.** A grantor can carry the most it will ever write, in its own
configuration:

```yaml
ceiling:
  allow: ["s3:*", "ec2:*", "lambda:*"]
  deny: ["iam:*", "s3:DeleteBucket"]
```

It is written like the [ceiling of a target](zero-standing.md#a-ceiling-per-target) in the
approval service's policy, in the words of the platform. An order that holds a permission outside
it is not carried out, whoever signed and approved it. The approval service's ceiling is a rule
of the service. This one is set by the people who run the grantor, on the grantor's own machine,
so it holds when the service or its key is no longer to be trusted.

The receipt names the first five permissions that were outside and says how many more there
are. The grantor's own log has all of them, as a warning under the event `order.outside_ceiling`,
with the order and who approved it. An approved order that reaches beyond the ceiling is worth
looking at: the receipt goes to the approval service, and the log is for the people who run the
grantor.

Three things about how it is read:

* A key with nothing under it is refused, the `ceiling:` key itself and `allow:` or `deny:`
  inside it. A list that someone emptied or commented out must not pass for no list: an empty
  allow list would let through everything that is not denied.
* A permission that is itself a wildcard, such as `ec2:Describe*`, is always outside a ceiling,
  whatever the ceiling allows. Under one, permissions have to be named. Some declarations hold
  such wildcards, and an order with one is refused with that reason.
* On Kubernetes a pattern that names a namespace the grantor does not grant in is refused: it
  could match nothing there, and in a deny list that is most often a misspelled name.

`upds-grantor check` writes the ceiling out as it will be read.

Prefer patterns that allow. The grantor carries no catalog of the platform's permissions, so it
cannot tell a misspelled pattern, as the approval service does for its own ceilings. A misspelled
allow pattern refuses what it was meant to let through, which is noticed at the first grant. A
misspelled deny pattern lets through what it was meant to refuse, and nothing says so.

`upds-grantor check --config /etc/upds/grantor.yaml` reads all of it and says what this grantor
would do, without touching the platform.

**5. Give it its rights**, and nothing else:

| Platform | What the grantor's own identity needs |
|---|---|
| AWS | `iam:GetRolePolicy`, `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on the one deploy role. [deploy/aws-target](../deploy/aws-target) gives exactly that to the role named in `grantor_role_arn`, and puts the deploy role under a permissions boundary the grantor cannot change |
| Google Cloud | Role Administrator, and Project IAM Admin limited by a condition to the grant roles, as [deploy/gcp-cloud-run](../deploy/gcp-cloud-run) gives the broker today |
| Kubernetes | create, get, list and delete on roles and rolebindings in the namespaces it grants in, with `escalate` and `bind` on roles. [deploy/kubernetes-grantor](../deploy/kubernetes-grantor) gives exactly that, under admission policies that limit what it may write |

**6. Run it**: `upds-grantor run --config /etc/upds/grantor.yaml`. It needs to reach the broker
over HTTPS, and nothing needs to reach it. It writes one line of JSON per event to standard
error.

## What it trusts, and what it does not

| It trusts | For |
|---|---|
| its own configuration | where a grant goes: one role, one member of one project, or one kind of subject in named namespaces. And, with a ceiling of its own, the most a grant may hold. No order can change either |
| the broker's key | that an order was approved. It still holds the order to its own rules and to its configuration |
| its state directory | what it carried out already. Keep it on storage that outlives a restart, readable by the grantor only |
| the platform's ceiling | what a grant may hold at most, whatever the grantor writes: the permissions boundary, the organization policy or the admission policy above it decides what can ever take effect. It holds even when the grantor itself is taken over, which the grantor's own ceiling does not |

It does not trust the network, the time on the broker, or an order's word about who the grantee
is.

## Limits

* One grantor serves one target. Several targets in one account run several grantors, or one
  process each.
* A grantor that is down delays grants, and the broker fails a request after 45 seconds without
  an answer. On AWS and Google Cloud it does not make anything less safe: grants end by
  themselves there.
* On Kubernetes a grant's end depends on the grantor running, because a binding has no end of
  its own there. The grantor removes a grant at its end, tries a removal that failed again in
  every round, never gives up a grant that may still be in the cluster, and finds its grants by
  their name and label in the cluster when its own record is lost, at their end and when their
  end is ordered. A grantor that stays down leaves an ended grant in place until it is back.
* A grant is written whole or not at all. Where a platform refuses part of it, what was written
  before is taken back.
* A slot is a place for a grant on AWS and Google Cloud, where the grants of a target share one
  role or one project. On Kubernetes every grant has objects of its own, so the grantor does not
  hold an order to its slot. The target's `slots` in the approval service still limits how many
  grants the target holds at once, on every platform.
* It has been tested against stand-ins for the three platforms and, end to end on each of them,
  with the real broker over HTTPS. It has not run against a real account or cluster.
