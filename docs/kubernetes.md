# Kubernetes

On Kubernetes a permission is a verb on a resource, and a plan names every object it touches. So
the permissions of a change can be exact down to the object, with no catalog in between.

## A permission and its place

A manifest declares a permission without a place, as on every platform:

```
apps/deployments:patch
```

For a planned change, upds adds the place the plan names:

| Permission | Means |
|---|---|
| `apps/deployments:patch@shop#web` | patch the Deployment `web` in the namespace `shop` |
| `core/secrets:create@shop` | create Secrets in the namespace `shop` |
| `core/namespaces:delete#shop` | delete the Namespace `shop`, which is in no namespace |
| `core/nodes:list` | list Nodes, across the cluster |

`@namespace` is absent for what is not in a namespace. `#name` is absent where a rule with a name
would not work, and where the name is not known before the apply (`generate_name`).

| Verb | Can a rule carry the object's name? |
|---|---|
| `get`, `update`, `patch`, `delete` | yes |
| `create` on a resource | no: the new object's name is not known when the request is authorized |
| `create` on a subresource, such as `pods/exec` | yes: it names an object that exists |
| `list`, `watch` | only for a client that asks for that one name with a selector. A provider that lists does not, so upds leaves the name out |
| `deletecollection` | no |

These rules are Kubernetes' own, from its
[RBAC reference](https://kubernetes.io/docs/reference/access-authn-authz/rbac/#referring-to-resources),
read on 2026-12-29.

The place depends on the action. A create is of the planned object and a delete of the one that
exists. A read is of both when a change has both, because the refresh reads the existing object
and the read-back the new one: they differ when a replacement moves an object to another
namespace or gives it another name.

The namespace and the name go onto permissions for the resource a manifest is about, which is
the one its read action reads. A Secret's manifest also lists Events, to report why a wait
failed. Events are not named after the Secret, so that permission gets the namespace and no name.
A permission for a resource that is not in a namespace at all, such as a PersistentVolume in a
claim's manifest, gets no place.

A name is one path segment, as Kubernetes has it: a role may be called `system:auth-delegator`.
A name that cannot be written in a permission is left out, and the permission then reaches the
namespace.

## Exact roles from a plan

`upds role plan.json` writes the RBAC roles that grant exactly what the plan needs: a `Role` for
each namespace, and a `ClusterRole` for what is not in one.

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
    name: upds-deployer
    namespace: shop
rules:
    - apiGroups: [""]
      resources: [secrets]
      verbs: [create, get]
    - apiGroups: [apps]
      resources: [deployments]
      verbs: [delete, get]
      resourceNames: [old]
    - apiGroups: [apps]
      resources: [deployments]
      verbs: [get, patch]
      resourceNames: [web]
```

Nothing is widened to make the rules shorter. A rule names one resource of one group, and objects
share a rule only when they share the same verbs. No rule holds a wildcard. A test draws 300 random
sets of permissions and checks that the roles give each set exactly: nothing more, nothing less,
and the same roles whatever order the permissions come in.

In the example above the Secret rule has no names. One of the plan's Secrets gets its name from
the API server, so reading it back cannot be tied to a name, and that reaches every Secret of the
namespace. The report says so: `core/secrets:get@shop` is listed as reading secret material.

## What needs a second look

| Permission | Why |
|---|---|
| any write on roles or bindings, and the verbs `bind` and `escalate` | they decide who may do what |
| `impersonate`, and creating a service account's token | they act as someone else |
| reading Secrets | secret material |
| creating or patching workloads | marked in the manifests: a pod can mount any Secret of its namespace and run as any of its service accounts |

## The four parts on Kubernetes

| Part | On Kubernetes | State |
|---|---|---|
| Empty deploy identity | the run's own identity where the cluster can see it, or a service account made for the run | designed |
| Ceiling | an admission policy on what the grantor may write: which namespaces, never roles or bindings, never wildcards | designed |
| Grantor | `upds-grantor` in the cluster: it fetches signed orders and needs no way in from outside | the grantor is built for AWS and Google Cloud. Kubernetes as its third platform is designed |
| Grant | the roles above, bound to the run. Kubernetes has no expiry on a binding, so the grantor removes it at the grant's end | the roles are built. Writing them into a cluster is designed |

## State

Built and tested: the placed permissions, the roles, the classes above, for the resource types
that have a manifest: `kubernetes_secret_v1` with its unversioned name `kubernetes_secret`, and
`kubernetes_deployment_v1`. Nothing has been sent to a cluster. The plan the tests use was written by
hand in the shape `terraform show -json` prints.
