# A grantor in a cluster

Two files set up `upds-grantor` in a Kubernetes cluster, with the ceiling above it.

| File | What it is |
|---|---|
| `ceiling.yaml` | Admission policies on what the grantor's service account may write. Apply it first |
| `grantor.yaml` | The grantor: its service account, the right to write roles and bindings in the namespaces it is bound in, its configuration, its state, and the process |

## Why the ceiling is not optional here

The grantor writes a Role for each grant, and a role may hold more than the grantor holds itself.
Kubernetes allows that only to someone with the verbs `escalate` and `bind`. So the grantor has
them, and without a limit it could write any role in its namespaces and bind it to anyone.

The ceiling is that limit, and the API server enforces it. The grantor's service account may
write:

| | |
|---|---|
| a Role | named after a grant (`upds-o-…`) and labelled as the grantor's. No wildcard in its verbs, groups or resources. No rule for roles and bindings. No `impersonate`, and no tokens of service accounts |
| a RoleBinding | named after a grant and labelled as the grantor's. It gives the Role of the same name and no other role, never a ClusterRole. Its subjects start with the prefix in the `upds-grantor-ceiling` ConfigMap (`User:ci:`) |

The grantor has no right to change the policies. A grantor that was taken over can still write
only what a grant could hold, and give it only to the pipeline's identities.

The grantor's own configuration says the same things (`kubernetes.namespaces`, `kubernetes.subject`,
no permission-management and no impersonation unless allowed), and it refuses an order that
reaches further before it calls the API server. The ceiling is for the case where the grantor
itself is no longer trusted.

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

Where the cluster knows a pipeline run by its own token (structured authentication, stable since
Kubernetes 1.34), a grant can go to the run itself: `User:ci:{run_id}`. A binding to a run that is
over gives nothing to anyone, because nothing can be that run again.

## Setting it up

1. Build the image from `Dockerfile.grantor` and put its name into `grantor.yaml`.
2. Make the grantor's key and keep it as a secret:
   `upds-grantor key --out grantor.key` and
   `kubectl -n upds-system create secret generic upds-grantor-key --from-file=key=grantor.key`.
3. Put the approval service's address and its order key (`upds-broker order-key`) into the
   ConfigMap in `grantor.yaml`, and the grantor's public key into the target of the service's
   policy (`grantor.keys`).
4. `kubectl apply -f ceiling.yaml`, then `kubectl apply -f grantor.yaml`, as a cluster
   administrator.

## State

Written and read by tests that hold the two files against each other and against what the grantor
writes: the service account the policies name is the one the grantor runs as, the configuration in
the ConfigMap is one the grantor accepts, and the objects of a grant have the names, the label and
the role reference the policies ask for.

**Not applied to a cluster.** No API server has read these policies, so their expressions have
not been evaluated. Apply them to a test cluster and try a grant before relying on them.
