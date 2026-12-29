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

## A target in a cluster

A target on Kubernetes names who a grant goes to, and the grantor of its cluster:

```yaml
# the approval service's policy
targets:
  - name: prod
    platform: kubernetes
    kubernetes:
      subject: "User:ci:{run_id}"        # User:<name>, Group:<name> or ServiceAccount:<namespace>:<name>
    claims: {repository: acme/infra, run_id: "*"}
    ceiling:
      allow: ["*/*:*@shop"]              # everything in the namespace shop, and in no other
      deny: ["core/secrets:get", "core/secrets:list", "core/secrets:watch"]   # in every place
    grantor:
      keys: ["ed25519:…"]
```

The approval service writes nothing into a cluster itself, so such a target needs a grantor. A
claim in the subject, such as the run's id, makes the grant go to one run.

### A ceiling's patterns

A ceiling is written in the words of a permission, and each part of a pattern is held against the
same part of the permission. A `*` stands for any run of characters inside its own part and never
reaches into the next one.

| Pattern | What it speaks of |
|---|---|
| `*/*:*@shop` | everything in the namespace `shop`. Not `shop-admin` |
| `*/*:*@shop-*` | everything in the namespaces whose names start with `shop-` |
| `apps/deployments:*@shop` | every verb on Deployments in `shop`, whatever the name |
| `core/secrets:get` | reading a Secret, in every namespace and across the cluster |
| `core/secrets:get@shop#token` | reading the Secret `token` in `shop` |
| `core/pods/*:*` | every subresource of Pods, such as `pods/exec` |

A pattern with no namespace speaks of every place. One with no name speaks of every name. The
resource follows RBAC's own rules: `pods` is not `pods/exec`, `pods/*` is every subresource of
pods, `*/scale` is that subresource of every resource, and `*` alone is every resource with every
subresource.

The two lists are read differently, each in the safe direction:

* An **allow** pattern has to hold all that the permission gives. A permission for every Secret
  of a namespace is not inside a pattern that names one Secret, and a permission across the
  cluster is not inside a pattern for one namespace.
* A **deny** pattern refuses a permission that gives any of what the pattern names. A permission
  for every Secret of `shop` is refused by `deny: ["core/secrets:get@shop#token"]`, because it
  gives that one too.

[The grantor](grantor.md) runs in the cluster, as a pod. For an approved order it writes a Role
and a RoleBinding in each namespace the order names, all under one name for the grant, labelled
as its own and with the grant's end in an annotation. The role is written before its binding, and
removed after it. If the cluster refuses one of the objects, what was written before is taken
back at once, so that a grant is never half given. Where that cannot be done either, the receipt
says so and every round tries again until it is gone.

```yaml
# the grantor's configuration, in the cluster
platform: kubernetes
kubernetes:
  subject: "User:ci:{run_id}"            # the only kind of subject it binds to
  namespaces: [shop]                     # the only namespaces it grants in
```

The grantor refuses an order for another subject, for another namespace, for the whole cluster
(unless `cluster: true`), and for a write on roles and bindings or for acting as someone else
(unless `allow` names the kind). It reads no kubeconfig: it reaches the API server as the service
account of its pod.

## The four parts on Kubernetes

| Part | On Kubernetes | State |
|---|---|---|
| Empty deploy identity | the run's own identity where the cluster can see it, or a service account made for the run | the cluster's own setup |
| Ceiling | admission policies on what the grantor may write: only the roles of a grant, no wildcard, no rule for roles and bindings, bindings only to the pipeline's identities | written ([deploy/kubernetes-grantor](../deploy/kubernetes-grantor)). Not applied to a cluster |
| Grantor | `upds-grantor` in the cluster: it fetches signed orders and needs no way in from outside | built |
| Grant | a Role and a RoleBinding per namespace, bound to the run. Kubernetes has no expiry on a binding, so the grantor removes them at the grant's end | built |

On Kubernetes a grant's end depends on the grantor running. A grantor that is down at that moment
removes the grant when it is back. It finds the grants in two ways: in its own record, and in the
cluster itself, where every object it wrote is named after its grant and carries its label and
the grant's end. So a grant ends also after the grantor's state was lost, at its end and when its
end is ordered. A removal that fails is tried again in every round,
and a grant is never given up while it may still be in the cluster. An order to end a grant early
waits an hour for the grantor. A grantor that was away for longer removes the grant at its own
end.

Where the cluster knows a pipeline run by its own token, a binding to a run that is over gives
nothing to anyone, because nothing can be that run again.

## State

Built and tested: the placed permissions, the roles, the classes above, the target in the
approval service, and the grantor's Kubernetes platform. The approval service and the grantor are
tested together over HTTPS, against a stand-in for the API server that keeps roles and bindings.
Resource types with a manifest: `kubernetes_secret_v1` with its unversioned name
`kubernetes_secret`, and `kubernetes_deployment_v1`.

Nothing has been sent to a real cluster. The plan the tests use was written by hand in the shape
`terraform show -json` prints. The admission policies have not been read by an API server.
