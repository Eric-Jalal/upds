# upds with Atlantis

Atlantis runs `terraform plan` on every pull request and posts the result as a comment.
[`repos.yaml`](repos.yaml) adds upds to that workflow:

* **plan**: after the plan, `upds permissions` prints the permission report. Atlantis includes the
  output of `run` steps in its plan comment, so reviewers see what changes and which access the
  change needs in one place. `--fail-closed` stops the plan when a resource type has no
  declaration, so nothing reaches apply with permissions nobody could state.
* **apply**: `upds grant` gives the apply identity exactly the permissions of the planned change,
  with an expiry. `upds wait` blocks until Google Cloud reports them in effect (IAM changes take
  up to a few minutes). After the apply, `upds revoke` removes the grant. If the apply fails,
  Atlantis does not run the remaining steps, and the grant expires by itself.

## Identities

| Identity | Holds at rest | Used for |
|---|---|---|
| Atlantis server | read access for plans, permission to grant the `upds_apply` role to the apply identity | plan, grant, revoke |
| Apply identity (`APPLY_SA`) | nothing | apply, through `GOOGLE_IMPERSONATE_SERVICE_ACCOUNT` |

Limit the server's grant right to the one role with an IAM condition on the binding that lets it
edit the project policy:

```
api.getAttribute('iam.googleapis.com/modifiedGrantsByRole', []).hasOnly(['projects/MY_PROJECT/roles/upds_apply'])
```

## What this does and does not protect

Between applies the apply identity holds nothing, and during an apply it holds only what the
reviewed plan declared. A leaked apply credential is worth little, a mistake in one stack cannot
touch resources of another, and the access log shows every grant with its pull request.

Atlantis runs every step as one server process, and that process also runs plan-time code from
the pull request (providers, modules, external data sources). A compromised server can therefore
use its grant right directly. Where that matters, run the grant step outside the process that runs
Terraform: see the three-job GitHub Actions setup in [docs/ci.md](../../docs/ci.md).
