# upds with Atlantis

Atlantis runs `terraform plan` and `terraform apply` on a server of your own, from comments on a
pull request. Two workflow files add upds to it.

| File | What it does |
|---|---|
| [`repos.yaml`](repos.yaml) | With the approval service. The server holds no rights to the cloud between runs. A plan gets its reads for the time of the plan. An apply gets the permissions of the planned change after a person approved them on a phone, and loses them when the apply is over |
| [`repos-direct.yaml`](repos-direct.yaml) | Without the approval service. The server grants to its apply identity itself. Nobody approves, and the server holds the right to grant all the time |

## With the approval service

### The two stages

| Stage | Step | What it does |
|---|---|---|
| plan | `terraform init -input=false -backend=false` | modules and providers, with no access to the cloud |
| | `upds request --phase plan --ttl 10m --atlantis --token-file …` | asks for the reads a plan of this configuration needs, for ten minutes. A target with `plan_reads: auto` gives plain reads without a person |
| | `init`, `plan` | Atlantis's own steps. A current Atlantis records the plan file's hash and applies no other file |
| | `upds done` | ends the reads |
| | `terraform show -json`, `upds permissions` | the permission report, under the plan in the same comment. `--fail-closed` stops a plan with a resource type nobody declared |
| apply | `terraform show -json $PLANFILE > $SHOWFILE` | reads the plan that is about to be applied again |
| | `upds run … -- terraform apply -input=false $PLANFILE` | asks for the permissions of that plan, waits for the approval, applies, and ends the grant |

Atlantis runs no step after one that failed. So the apply and the end of its grant are one step:
`upds run` starts the command once the grant is in effect, and ends the grant when the command
is over, whether it worked, failed or was stopped. Its exit status is the command's.

### What the server needs

The `upds` binary, and three variables: `UPDS_BROKER` (the approval service's address),
`UPDS_TARGET` (the server's target in the policy) and `UPDS_TOKEN_FILE`.

`UPDS_TOKEN_FILE` is the server's own identity for the approval service: a service account token
that Kubernetes projects into the pod, with the service's address as its audience.

```yaml
# in the Atlantis pod
volumes:
  - name: upds-token
    projected:
      sources:
        - serviceAccountToken:
            audience: https://approve.example.com
            expirationSeconds: 3600
            path: token
containers:
  - name: atlantis
    env:
      - {name: UPDS_BROKER, value: "https://approve.example.com"}
      - {name: UPDS_TARGET, value: atlantis-prod}
      - {name: UPDS_TOKEN_FILE, value: /var/run/secrets/upds/token}
    volumeMounts:
      - {name: upds-token, mountPath: /var/run/secrets/upds, readOnly: true}
```

The approval service trusts the cluster's issuer, and a target names the server's service
account. The service has to reach the issuer's discovery document and keys over HTTPS.

```yaml
# the approval service's configuration
issuers:
  - issuer: https://oidc.example.com/id/CLUSTER      # the issuer of the cluster Atlantis runs in

# its policy
targets:
  - name: atlantis-prod
    platform: gcp
    gcp: {project: shop-prod, member: "serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com"}
    claims: {sub: "system:serviceaccount:atlantis:atlantis"}
    plan_reads: auto
    approvals: 2
```

Terraform runs as the empty deploy identity, which the server may become and which holds nothing
between runs:

| Platform | How the server becomes the deploy identity |
|---|---|
| Google Cloud | the server's own Google identity may impersonate the deploy service account and holds nothing else: `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` |
| AWS | the deploy role's trust names the server's identity. [deploy/aws-target](../../deploy/aws-target) writes a trust for a GitHub workflow today. A trust for an Atlantis server is not in the module yet |
| Kubernetes | the target's subject is the server's own service account: `kubernetes.subject: "ServiceAccount:atlantis:atlantis"` |

### What the approver is told, and what that is worth

On GitHub Actions a run has a token of its own, which says which repository, which branch, which
run and who started it. An Atlantis server has one identity for every pull request it serves. Its
token says that the request comes from this server, and nothing about the run.

So `--atlantis` sends what Atlantis tells a step about the run: the pull request and its address,
the commit, the branch, who commented, the author, the repository, the project and the workspace.
The approval page shows them under "The runner says", with the note that the runner's token does
not prove them. The message to the approvers says "The runner reports", and names only the pull
request's number and who started the run.

The server runs code from pull requests, so the approval service takes these values in narrow
shapes only: a pull request is a number, a commit is a hash, a name has no spaces, the address is
an https address with no query. A value of another shape is left out, the page and the step's
output say which detail is missing, and the run goes on. The page writes the pull request's
address out beside its number, so the approver sees where the link goes before following it.

What follows from that:

* What is granted is exactly the list on the approval page. The service derives it from the plan
  it was sent and grants nothing else, whatever the server says about the run.
* The plan's SHA-256 on the page is computed on the server, from the file `terraform apply` is
  given.
* Who started the run is the server's word. A target with `distinct_approver` refuses every
  approval of a run from Atlantis, because the service cannot tell who started it and does not
  take the server's word for a rule. Ask for two approvals instead.
* A server that was taken over can ask for a grant, as any run can. It cannot approve one.

### Where the approval link goes

The approval service sends the link to its chat webhooks and phone topics. Atlantis writes its
comment when the command is over, so while a run waits the link is in Atlantis's live log and not
in the pull request.

### When something fails

| What happens | What becomes of the grant |
|---|---|
| the apply fails | `upds run` ends the grant. The step fails with terraform's status |
| someone denies, or nobody decides in time | nothing was granted. The request is withdrawn and the step fails |
| the approval service cannot be told that the run is over | the step's output says so in capitals. The grant lasts until its own end, and the record of the request stays in the project's directory. The next `upds request` or `upds run` there hands it to the service, which ends that grant |
| the server is killed during an apply | the same: the record is still there for the next request |
| the plan fails | no step runs after it, so its reads are not ended by a step. They end with the next plan of the project, or at their own end after ten minutes |

### What this does and does not protect

Between runs the server and its deploy identity hold nothing. A plan can read and nothing else.
An apply holds what the reviewed plan needs, for minutes, after a person approved exactly that.

Everything inside one Atlantis server is one trust domain. Plan runs code from the pull request
(providers, modules, external data sources) in the same process and on the same disk as every
other project the server serves. upds cannot separate the projects inside it. Code from a pull
request that runs during a plan can ask the approval service as the server, and a person then
sees a request they did not expect. Where that is not enough, run each stack's Terraform on
runners that are separate by design: see [docs/zero-standing.md](../../docs/zero-standing.md).

### State

**Not run on an Atlantis server.** A test in the repository
(`cmd/upds/atlantis_test.go`) runs the steps of `repos.yaml` the way Atlantis runs them: each
`run` step through `sh -c` in the project's directory with the variables Atlantis gives a step,
no step after one that failed, and stand-ins for Atlantis's own `init` and `plan`. It runs them
against the real approval service with a stand-in for terraform: a plan, an approved apply, an
apply that fails, an apply that is denied, and a plan that fails. A second test checks that every
upds command and flag the two files name exists.

The names of Atlantis's variables, the rule that a failed step ends the workflow, and the hash
Atlantis keeps of a plan file are from Atlantis's documentation of custom workflows, read on
2026-12-29.

## Without the approval service

[`repos-direct.yaml`](repos-direct.yaml) needs no service. The server grants and removes itself:

* **plan**: after the plan, `upds permissions` prints the permission report under it.
* **apply**: `upds grant` gives the apply identity exactly the permissions of the planned change
  for an hour. `upds wait` blocks until Google Cloud reports them in effect. The apply and
  `upds revoke` are one step, so the grant is removed also when the apply fails.

| Identity | Holds at rest | Used for |
|---|---|---|
| Atlantis server | read access for plans, permission to grant the `upds_apply` role to the apply identity | plan, grant, revoke |
| Apply identity (`APPLY_SA`) | nothing | apply, through `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` |

Limit the server's grant right to the one role with an IAM condition on the binding that lets it
edit the project policy:

```
api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['projects/MY_PROJECT/roles/upds_apply'])
```

Between applies the apply identity holds nothing, and during an apply it holds only what the plan
declared. The server itself can grant at any time, and it also runs code from pull requests. A
server that was taken over can therefore use its grant right directly. That is the difference to
the setup with the approval service.
