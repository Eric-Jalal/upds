# A grantor in a cluster

Two files set up `upds-grantor` in a Kubernetes cluster, with the ceiling above it.

| File | What it is |
|---|---|
| `ceiling.yaml` | The namespace `upds-system`, and admission policies on what the grantor's service account may write. Apply it first |
| `grantor.yaml` | The grantor: its service account, the right to write roles and bindings in the namespaces it is bound in, its configuration, its state, and the process |

## Why the ceiling is not optional here

The grantor writes a Role for each grant, and a role may hold more than the grantor holds itself.
Kubernetes allows that only to someone with the verbs `escalate` and `bind`. So the grantor has
them, and without a limit it could write any role in its namespaces and bind it to anyone.

The ceiling is that limit, and the API server enforces it. The grantor's service account may
write:

| | |
|---|---|
| a Role | named after a grant (`upds-o-…`) and labelled as the grantor's. No `*` in its verbs, groups or resources, also not inside a name such as `*/token`. No rule for roles and bindings. No `impersonate`, and no tokens of service accounts |
| a RoleBinding | named after a grant and labelled as the grantor's. It gives the Role of the same name and no other role, never a ClusterRole. Its subjects start with the prefix in the `upds-grantor-ceiling` ConfigMap (`User:ci:`) |

The grantor has no right to change the policies. A grantor that was taken over can still write
only what a grant could hold, and give it only to the pipeline's identities.

The policies cover what the grantor writes, not what it removes. It may delete any Role and
RoleBinding in a namespace it is bound in, because it has to remove grants. A grantor that was
taken over could remove others' roles and bindings there. That takes access away and gives none.
A policy on deletes is not in these files: a mistake in one would keep the grantor from removing
grants, and no API server has read these expressions yet.

The grantor's own configuration says the same things (`kubernetes.namespaces`, `kubernetes.subject`,
no permission-management and no impersonation unless allowed), and it refuses an order that
reaches further before it calls the API server. It can also carry a ceiling of its own
(`ceiling:` in its configuration, as patterns over permissions), for the case where the approval
service is no longer trusted. The admission policies here are for the case where the grantor
itself is not.

## Where a grant can be written

`grantor.yaml` binds the grantor's role in one namespace (`shop`). Add a RoleBinding for each
namespace it may grant in. There is no cluster-wide binding: a namespace that has none is out of
the grantor's reach, whatever an order says. Grants that are in no namespace (`cluster: true` in
the grantor's configuration) need the same verbs on `clusterroles` and `clusterrolebindings` and
a second pair of policies, which these files do not hold.

## A grant's end

Kubernetes has no end on a binding. The grantor removes a grant when its time is up, and when the
approval service orders its end. A grantor that is down at that moment removes the grant when it
is back. So on Kubernetes a grant's end depends on the grantor running, which it does not on AWS
or Google Cloud.

The grantor does not rely on its own memory alone for that. Every object it writes is named
after its grant (`upds-o-…`) and carries the grantor's label
(`app.kubernetes.io/managed-by: upds-grantor`), the grant's id (`upds.dev/grant`) and the grant's
end (`upds.dev/expires`). When it starts, and every five minutes after, it asks the cluster for
the objects under its label in its namespaces and removes the grants whose time is up, bindings
first. So a grant ends also after the grantor's state was lost. That is what the verb `list` in
`grantor.yaml` is for. A grant with no end that can be read is removed too. Only an object that
is named after the grant its own label says counts as a grant: the grantor's own binding,
`upds-grantor`, is never one, whatever labels it carries.

An order to end a grant the grantor has no record of is looked for in the same way, by the name
that follows from the order, and removed if it is there.

A removal that fails is tried again in every round, and the grantor never gives a grant up while
it may still be in the cluster.

The label and the end are written on the objects themselves. Someone who may change roles and
bindings in the namespace could move a grant's end or take its label off, and a grantor that had
lost its state would then leave that grant alone. The grantor's own record does not depend on
either.

Where the cluster knows a pipeline run by its own token (structured authentication, stable since
Kubernetes 1.34), a grant can go to the run itself: `User:ci:{run_id}`. A binding to a run that is
over gives nothing to anyone, because nothing can be that run again.

## Setting it up

All of it as a cluster administrator, and in this order: the ceiling is there before the grantor.

1. `kubectl apply -f ceiling.yaml`. It makes the namespace `upds-system` and the policies.
2. Build the image from `Dockerfile.grantor` and put its name into `grantor.yaml`.
3. Make the grantor's key and keep it as a secret:
   `upds-grantor key --out grantor.key` and
   `kubectl -n upds-system create secret generic upds-grantor-key --from-file=key=grantor.key`.
4. Put the approval service's address and its order key (`upds-broker order-key`) into the
   ConfigMap in `grantor.yaml`, and the grantor's public key into the target of the service's
   policy (`grantor.keys`).
5. `kubectl apply -f grantor.yaml`.

## State

Written and read by tests that hold the two files against each other and against what the grantor
writes: the service account the policies name is the one the grantor runs as, the configuration in
the ConfigMap is one the grantor accepts, the objects of a grant have the names, the label and the
role reference the policies ask for, the namespace is made by the file that is applied first, the
pod runs as the user the image has, by number, and the state directory is one of the grantor's
own inside the volume.

**Not applied to a cluster.** No API server has read these policies, so their expressions have
not been evaluated. Apply them to a test cluster and try a grant before relying on them.
