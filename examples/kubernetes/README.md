# A change on Kubernetes

`plan.json` is a plan in the shape `terraform show -json` prints, for the `hashicorp/kubernetes`
provider. It was written by hand: no cluster and no Terraform run stand behind it. It is here to
show what upds makes of a change on Kubernetes.

The change, in the namespace `shop`: a Secret `token` is created, a Secret with a generated name
is created, the Deployment `web` is updated and the Deployment `old` is deleted. A Secret `key`
in the namespace `billing` is only read.

```bash
upds permissions examples/kubernetes/plan.json                 # each permission with its place
upds role examples/kubernetes/plan.json --platform kubernetes  # the exact roles, as YAML
```

The roles name the verbs on the objects of the plan, namespace by namespace, and nothing else.
See [docs/kubernetes.md](../../docs/kubernetes.md).
