# Pull request comments: /upds plan, /upds apply, /upds unlock

Teams used to Atlantis drive Terraform from pull request comments: `plan`, look at it, `apply`,
merge. upds offers the same commands, without a Terraform server:

| | Atlantis | upds comments |
|---|---|---|
| Where Terraform runs | a long-lived server or container you keep patched | GitHub's runners, a fresh machine per command |
| Cloud rights | the server holds them, always | the run holds nothing; each apply is granted after a phone approval and taken away after |
| Who may apply | repository permissions plus server configuration files | write access to the repository, an approving review, and an approver's passkey |
| Changing who may approve | edit the server's configuration, restart | a policy change, approved on phones ([live policy](zero-standing.md#changing-approvers-and-targets-without-a-restart)) |
| Where plans are kept | on the server's disk | at the broker, sealed with its key |
| Locks | on the server | at the broker, one pull request per target |

The only service is the approval broker. It runs no Terraform, executes no pull request code, and
holds only the right to grant the `upds_*` roles.

```text
comment "/upds plan"  ──▶ workflow (from the default branch): may this person? not a fork?
                           lock the target for this pull request at its head
                           reads for the plan (granted at once with plan_reads: auto)
                           terraform plan; the saved plan goes to the broker, sealed
                           comment: the plan and the permissions it needs

comment "/upds apply" ──▶ workflow: still the same head? an approving review of it?
                           fetch the sealed plan; ask the broker for exactly what it needs
                           the approver's phone: passkey ──▶ granted, for minutes
                           terraform apply of that plan; comment the result; grant taken away

comment "/upds unlock", or the pull request closes ──▶ the lock and the saved plan are gone
```

## Commands

| Comment | What happens |
|---|---|
| `/upds plan` | Locks the target for this pull request, plans its head, keeps the plan and comments it, with every permission it needs and why. Planning again replaces it. |
| `/upds apply` | Applies exactly the plan `/upds plan` made, if the pull request has not moved since and has an approving review of its latest commit by someone with write access other than its author, after an approver confirms on their phone. |
| `/upds unlock` | Lets the target go. `/upds unlock force` (maintainers) frees a lock another pull request holds. |

Closing or merging the pull request lets the target go too. A lock expires after 7 days without
a new plan.

## Setting it up

1. **The target.** In the broker's policy, a target for the comment workflow:

   ```yaml
   targets:
     - name: prod
       platform: gcp
       gcp:
         project: my-project
         member: serviceAccount:terraform-apply@my-project.iam.gserviceaccount.com
       claims:
         repository: acme/infra
         workflow_ref: acme/infra/.github/workflows/upds-comments.yml@refs/heads/main
       require_lock: true        # only /upds plan and /upds apply, only the locked plan
       distinct_approver: true   # the commenter cannot approve their own apply
       extra: [storage.objects.get, storage.objects.create, storage.objects.delete, storage.objects.list]
   ```

   With `require_lock`, the broker refuses any request that is not from a pull request holding
   the target's lock, and any apply that is not of the plan `/upds plan` kept for it, before
   anyone is asked to approve.
2. **The cloud identity.** In [deploy/gcp-cloud-run](../deploy/gcp-cloud-run), set
   `deploy_workflow = ".github/workflows/upds-comments.yml"`: the workload identity pool then lets
   only this workflow, from the default branch, become the apply identity.
3. **The workflow.** Copy [upds-comments.yml](../examples/github-comments/upds-comments.yml) to
   `.github/workflows/` in the infrastructure repository. Set the repository variables
   `UPDS_BROKER` (the broker's URL) and `WIF_PROVIDER`, and the service account and target in the
   file. `REQUIRE_REVIEW: "true"` (the default) asks for an approving review by a writer before an
   apply; `REVIEW_BEFORE_PLAN: "true"` asks for it before a plan too, so no unreviewed code runs.

## What keeps it safe

* **The workflow cannot be changed by the pull request.** Comment events (`issue_comment`) and
  closing (`pull_request_target`) always run the workflow file from the default branch, and the
  token the broker sees names that workflow (`workflow_ref`). A pull request that edits the
  workflow changes nothing until it is merged.
* **Who may run commands.** Only people with write access to the repository; only maintainers
  and admins (by their role) can force an unlock. Pull requests from forks are refused. The comment's text is passed to the
  script through the environment, never pasted into it.
* **Apply is of the plan that was shown.** The broker computes the saved plan's SHA-256 itself,
  and derives from its JSON the permissions an apply of it needs; the plan comment shows the
  digest. Only the run that took the lock may keep a plan in it, and a run keeps a plan for a
  target once, ever, so a second upload (a swap after the plan was shown) is refused and fails
  the plan, which then lets the target go. `/upds apply` checks that the kept plan is the one the
  last plan comment shows, gets it back, and the broker grants only an apply of that digest, for
  the pull request that holds the lock, needing exactly the permissions it derived when the plan
  was kept: an apply whose plan JSON asks for more or other is refused before anyone is asked.
  An apply waiting for a phone lapses if the lock is released, taken by another pull request or
  given a new plan meanwhile. New commits after the plan need a new plan.
* **Plans stay private.** A saved plan holds sensitive values in the clear. upds never leaves it
  as a CI artifact (which anyone who can read the repository could download): the broker keeps it
  sealed with its key, gives it only to this workflow for the pull request that holds the lock,
  and deletes it with the lock (or after 30 days, by the bucket's lifecycle). The JSON sent along
  is reduced first: sensitive values never leave the runner in it.
* **Two people.** An approving review of the latest commit by someone with write access other
  than the author (checked through GitHub's API, so an outside account's review does not count;
  each reviewer's latest verdict counts, so an approval withdrawn or dismissed does not),
  and an approver's passkey on top. With `distinct_approver`, the person who commented
  `/upds apply` cannot be that approver.

**What it does not stop.** `/upds plan` and `/upds apply` run the pull request's code (providers,
modules, external data sources) on the runner, as Atlantis does on its server. While the job
runs, that code can do what the workflow can: it runs with the run's cloud identity, and it can
mint the run's OIDC token and act toward the broker as this workflow (take or release this
target's lock, ask for grants, and fetch the kept plan of the pull request that holds the lock:
a comment's token names no pull request, so the broker cannot tell which one a run is for).
GitHub gives a job's credentials to every step of it, so this cannot be fenced off inside the
job. What it cannot do is get anything granted without an approver's passkey, on a page that
shows exactly what is asked and why. So:

* the review rules are the workflow's: they keep honest mistakes out, not a writer who runs
  hostile code. Set `REVIEW_BEFORE_PLAN: "true"` so no code runs before someone else has
  reviewed it;
* the GitHub token is given only to the steps that comment, not to the steps that run Terraform;
* keep `plan_reads: approve` for targets whose reads are sensitive, so even the plan waits for a
  person, and keep `distinct_approver` on;
* pin `UPDS_VERSION` to a release tag or a commit, as the actions are pinned.

## Limits

* One target per copy of the workflow (`UPDS_TARGET`). For several targets, copy it or use a
  matrix over targets.
* Plans up to 30 MiB (Cloud Run takes requests up to 32 MiB).
* The workflow runs Terraform at the repository's root. For another directory, set
  `defaults.run.working-directory` in the workflow.
