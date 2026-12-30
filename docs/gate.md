# A gate: GitHub holds the job, and no runner waits

In the [plain workflow](zero-standing.md#setting-it-up-google-cloud) the job that asks waits for
the approval itself. A runner sits idle for as long as a person takes, up to `--wait`.

With a gate, the workflow has two jobs. The first plans, asks, and ends. The second names a GitHub
environment, and GitHub does not start it. GitHub asks the approval service about it, and the
service answers when the request is decided. Nothing runs in between.

```
 job that plans           approval service             GitHub              job that applies
 (no environment)                                                          (environment: production)
       |                         |                        |                         .
       |-- request, saved plan ->|                        |                         .
       |   ends                  |                        |-- holds the job, no runner
       .                         |<-- a job waits --------|                         .
       .                         |-- where to approve --->|                         .
       .                         |                        |                         .
       .            people approve on their phones        |                         .
       .                         |   the grant is made    |                         .
       .                         |-- approved ----------->|-- starts the job ------>|
       .                         |<-------------- takes the request over -----------|
       .                         |--------------- the request, the saved plan ----->|
       .                         |                        |          terraform apply|
       .                         |<-------------- done: the grant is taken away ----|
```

What decides a grant has not changed: approvals of the request, on the approvers' phones.
GitHub's question only says that a job waits.

## What it takes

**1. The GitHub App.** The approval service answers GitHub as a GitHub App, the one its
`github:` settings name ([approvers from GitHub teams](zero-standing.md#approvers-from-github-teams)).
For a gate the app also has:

* the repository permissions "Deployments: read and write" and "Actions: read-only" (with the
  second the service asks GitHub which attempt a run is in),
* a subscription to the event "Deployment protection rule",
* its webhook URL set to the service's URL followed by `/api/v1/github/webhook`, with a secret,
* an installation on the repository.

**2. The approval service.** It gets `webhook: true` under `github:`, and the webhook's secret in
`UPDS_GITHUB_WEBHOOK_SECRET` (16 characters or more, for example from `openssl rand -hex 32`).
It does not start without the secret. In the Cloud Run example that is `github_webhook = true`.
A service that runs without `webhook: true` while its policy still has a gate refuses a request
for that gate, and says so in its log when it starts: GitHub's question would never reach it.

```yaml
# broker.yaml
github:
  app_id: "123456"
  installation_id: 7890123
  client_id: Iv23liREPLACE
  webhook: true
```

At its start the service reads the app's installation and logs what it lacks: a permission, or
the event.

**The sweep has to come by.** Once a minute the service looks at every job that still waits. It
tries an answer GitHub did not take again, and it rejects a job whose request has ended or never
came. Where the service runs all the time, its own clock does that. Cloud Run by default gives a
service CPU only while it answers a request, so there something outside has to call
`POST /api/v1/sweep` once a minute. In the Cloud Run example `sweep_by_scheduler = true` adds a
Cloud Scheduler job that does. Anyone can call that address: it makes the service do what it does
by itself, at most once in half a minute, and the answer tells nothing. One sweep runs at a time.
A call that finds a sweep under way waits for it and then returns, so that the service keeps its
CPU until that sweep is over.

**3. The environment.** In the repository: Settings, Environments, the environment, and under
"Deployment protection rules" the box beside the app, then "Save protection rules"
([GitHub's page on creating such a rule](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/create-custom-protection-rules)
has the app's side).

**4. The policy.** The target names the environment as its gate:

```yaml
targets:
  - name: prod
    platform: gcp
    gcp:
      project: shop-prod
      member: serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com
    claims:
      repository: acme/infra        # one repository, written out
      ref: refs/heads/main
    plan_reads: auto
    gate:
      environment: production
```

A target with a gate names one repository under `claims`, with no pattern: GitHub asks about a
repository and an environment, and the target is found by the two. It cannot pin the claims `sub`
and `environment`, because the job that asks runs outside the environment and the job that
applies inside it, and the two differ in exactly these. No two targets share a repository and an
environment, and a target with `require_lock` has no gate. GitHub takes the name of an
environment without regard to case, and so does the service.

**5. The workflow.**

```yaml
# .github/workflows/deploy.yml
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write
concurrency: deploy-prod
env:
  UPDS_BROKER: ${{ vars.UPDS_BROKER }}
  UPDS_TARGET: prod
jobs:
  plan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      # ... install upds and terraform, sign in to the cloud, as in the plain workflow
      - run: terraform init -backend=false
      - name: Reads for the plan
        run: upds request --phase plan
      - run: terraform init && terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
      - name: Ask, and do not wait
        run: upds request plan.json --plan-file tf.plan --gate
      - name: End the reads
        if: always()
        run: upds done

  apply:
    needs: plan
    runs-on: ubuntu-latest
    environment: production          # GitHub holds the job here
    steps:
      - uses: actions/checkout@v4
      # ... install upds and terraform, sign in to the cloud
      - name: Take the approved request over
        run: upds request --claim --plan-file tf.plan
      - run: terraform init && terraform apply tf.plan
      - name: End the grant
        if: always()
        run: upds done
```

`upds run --claim --plan-file tf.plan -- <command>` does the last three steps in one: it takes
the request over, runs the command, and ends the grant whatever the command did.

A target can get its gate before its workflows change. A request goes through the gate only when
it asks to, with `--gate`. One that does not is waited for by its own job, as before.

## The two commands

**`upds request plan.json --plan-file tf.plan --gate`** makes the request as ever, prints the
approval link, and returns at once. Two things differ from a request that waits.

* It sends the saved plan to the approval service, which keeps it sealed with its own key. The
  service takes the plan only if it has the SHA-256 the request was made with, the one the
  approval page shows. A saved plan holds sensitive values in the clear, so it should not travel
  as an artifact of the run: GitHub lets anyone with read access to a repository download its
  artifacts. If the service cannot keep the plan, the request is withdrawn and the step fails.
  If the request cannot be withdrawn either, the step says so: it then still stands until
  somebody denies it or its time runs out. GitHub is told to start the job only once the plan is
  kept.
* It keeps nothing of the request in the job. The request belongs to the job that applies. So a
  later `upds done` in the same job ends the plan's reads and leaves the new request alone.

For a target with no gate the service refuses the request: nothing would ever start the job
that applies.

If the step is run once more in the same attempt, because its first answer never arrived, the
request is made anew and the first one gives way. The service knows the same job by the same
plan. Another plan in the same attempt is another job, and is refused.

**`upds request --claim --plan-file tf.plan`** takes the run's request over. The job proves with
its own token that it belongs to the same repository and run as the request, to the attempt the
request was made in or a later one, and that it runs in the gate's environment. GitHub writes
the environment into the token of a job it let in, so a job that was not held cannot claim to be
one. Then:

* If `tf.plan` is not there, the job gets the plan the service keeps, checks its SHA-256 against
  the approved one, and writes it for its owner alone. A fresh runner needs nothing else. The
  file appears under its name only when every byte is written.
* If `tf.plan` is there, its SHA-256 is sent, and the service hands nothing over for another
  plan than the approved one. The tool compares the two once more itself before anything runs.

A job that takes its request over a second time holds the same request as before: a step that
is run again, or `upds run --claim` after `upds request --claim`. The tool sends the claim once
more with the poll token in its record, and nothing is ended. The second time is for the approved
plan as the first was: with another file under the plan's name the claim is refused.

A request the job took over and a request the job made itself do not replace each other. A job
that holds the one ends it with `upds done` before it takes or makes the other. The tool does not
write over the record of either, because that grant would stay with nobody left to end it, and it
ends neither by itself: a step that is refused has changed nothing.

The job makes a poll token of its own up and sends the service its digest. The token of the job
that asked stops working, and a request is taken once. If the answer to the claim is lost on its
way, the tool asks again with the same digest and is told the same, which no other job can do.
From here on everything is as without a gate: the command waits until the grant is in effect,
`upds done` ends it, and the plan the service kept is deleted when the request ends.

A job that GitHub did not hold, because the environment has no rule yet, starts at once. It takes
the request over all the same and waits on its runner. No grant is made before the approval
either way.

## Who can become the identity that applies

Without a gate the job that asks is the job that applies, so the cloud has to trust a job that
nothing held. With a gate the job that applies runs in an environment, and its token says so:
by [GitHub's page on OpenID Connect](https://docs.github.com/en/actions/reference/security/oidc)
the subject of a job that references an environment names that environment, and the claim
`environment` carries the name too.

So the cloud's trust for the identity that applies can ask for the environment. A job of the
repository that did not pass the gate can then not become that identity at all, and GitHub lets a
job pass only when the approval service said so for its run.

The job that plans runs outside the environment and still needs the plan's reads. Under such a
trust it cannot be the identity that applies. It gets an identity and a target of its own:

```yaml
targets:
  - name: prod-plan                  # the reads of a plan, for the job that plans
    platform: gcp
    gcp: {project: shop-prod, member: "serviceAccount:terraform-plan@shop-prod.iam.gserviceaccount.com"}
    claims: {repository: acme/infra, ref: refs/heads/main}
    plan_reads: auto
  - name: prod                       # the apply, for the job GitHub holds
    platform: gcp
    gcp: {project: shop-prod, member: "serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com"}
    claims: {repository: acme/infra, ref: refs/heads/main}
    gate: {environment: production}
```

The job that plans then asks with `upds request --phase plan --target prod-plan`, and with
`upds request plan.json --plan-file tf.plan --gate --target prod`.

How the trust is written is the cloud's matter. On AWS the role's trust policy has a condition
on the token's subject, and the [AWS target example](../deploy/aws-target) writes it when
`github_environment` is set. On Google Cloud the binding that lets a federated identity act as
the service account names the subject of the environment's jobs and not the whole repository.

Check the form of the subject against a token of your own repository. The example writes the
form GitHub's page gives for older repositories, and the page says that repositories created
after 15 July 2026 get another default form, one that carries the ids of the owner and of the
repository.

## What GitHub is told

What the service tells GitHub is shown on the page of the run, and the page of a run of a public
repository is public. So it says the state in plain words and names no person and no permission.

| The request of the run | GitHub is told |
|---|---|
| waits for a person | nothing yet. Once, a line for the run's page with the approval link, which the log of the job that plans shows already |
| is granted, and its plan is kept | approved, and the job starts |
| is denied, expired, withdrawn or replaced, or its grant failed | rejected, with which of these it was |
| has not come yet | nothing yet. Rejected if none comes within the service's `approval_window` |
| was taken by a job of an earlier attempt, or ended in an earlier attempt | nothing yet. A line for the run's page that the job waits for the job that plans to ask again. Rejected if no new request comes within `approval_window` |
| was taken by another job of the same attempt | rejected at once: one job of a run goes through a gate |

A question about an environment that is no target's gate is answered with a rejection, so that
its job does not wait for good. A run that waits at several such environments is answered for
each.

The service asks GitHub which attempt of the run a held job is of. If GitHub does not say, a
request that ended or was taken before GitHub asked is treated as an earlier attempt's, and
waited out.

A job that already runs is never rejected. If it took its request over and the service has no
answer on record, because someone with the right let the job pass the environment's rules, or
because the answer was delivered and could not be written down, the service writes down that the
job got through and tells GitHub nothing.

GitHub's question arrives signed with the webhook's secret, and an event with another signature
is refused. An event that is forged all the same, or delivered twice, can at most make the
service tell GitHub what the request's state already is. The service never calls an address an
event carries. It reads the run out of the callback address, which has to be GitHub's own for
that repository, and builds the address itself.

GitHub's question is written down before anything is told, and the writing is tried three
times: GitHub does not send an event again by itself. An answer GitHub does not take is tried
again each time the sweep comes by: an approval for an hour, a rejection for ten minutes, each
counted from its own first failure. After that the gate is given up and the service's log says
so. A job that gets no answer waits up to 30 days and then fails, by
[GitHub's page on configuring these rules](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/configure-custom-protection-rules).

## Running again

A request stands for one apply: the first job of its run that takes it, of the attempt it was
made in or a later one.

* **The whole workflow again.** The job that plans asks again. The request the earlier attempt
  left is ended, with its grant if it had one, and the gate goes by the new request. It does not
  matter which of the two jobs GitHub starts first: a job that is asked about before the new
  request is there waits for it.
* **Only the jobs that failed, and the job that plans is not among them.** GitHub keeps what the
  job that plans did. The job that applies takes the request the earlier attempt made, if no job
  has taken it and it has not ended.
* **The job that applies alone, after it failed before it took its request.** It is let go
  again, for the same request.
* **The job that applies alone, after it took its request.** The approval was used. The job
  waits for a new request that will not come, the run's page says so at once, and the job is
  rejected when the `approval_window` is over. Cancel it, and run the workflow again from the
  job that plans.
* **A run that is cancelled while it waits.** GitHub does not tell the service. The request
  expires at its deadline like any other. If people approve it before that, the grant lasts
  until its own end, and nobody takes it over.

## Limits

* By [GitHub's page on deployments and environments](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments),
  custom deployment protection rules are available only for public repositories on the Free, Pro
  and Team plans. The pages read for this do not say what holds for private repositories or for
  Enterprise. GitHub marks the rules as a public preview that may change, and an environment can
  have at most 6 of them.
* One job of a run asks at a gate. A second request at the gate by the same run and attempt for
  the same target is refused. Several jobs that apply to one target in one run, such as a matrix
  over directories, each need a target of their own, or wait themselves by asking without
  `--gate`.
* The sweep has to come by for a job to be rejected or an answer to be tried again (above).
* A gate whose answer was given up is tried again when GitHub is made to send the event once
  more, from the list of the app's deliveries.
* The service keeps a saved plan of up to 31 MiB. `upds request --gate` says so for a larger
  one before it asks anybody.
* On GitHub Enterprise Server the `api:` setting under `github:` is the address GitHub's
  callback has to begin with.
* **Not verified against GitHub.** No GitHub App was made for this. The service is tested
  against a stand-in built from GitHub's pages: the event's members, the signature (with the
  example of GitHub's own page), and the call that answers. What GitHub answers to an approval of
  a run with nothing waiting, whether one event comes for each job of a run, and how the trust of
  a cloud reads the new form of the subject are not known from a real run.
