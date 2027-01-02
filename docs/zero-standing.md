# Zero standing rights: the approval broker

A deployment pipeline that holds Owner, Editor or AdministratorAccess between deploys is an
attack surface that never closes: anyone who gets code into the pipeline, its runners or its
secrets gets the cloud. upds closes it. The pipeline's identity holds nothing at rest. For each
run, a person reviews the exact permissions the plan needs, with the reason for each, and
approves on their phone. Exactly that set is granted to that run, for minutes, and taken away
when the apply ends.

```text
pipeline (holds nothing)            upds broker (the only one who may grant)         approver's phone
──────────────────────────          ────────────────────────────────────────          ────────────────
terraform plan -out tf.plan
upds request plan.json ──────────▶  verifies the run's OIDC token (repo, branch, run)
  (plan without secrets)            derives the permissions from the plan itself
                                    stores the request, notifies ──────────────────▶  link: 31 permissions,
                                                                                      3 risky, 1 destroy,
                                                                                      the reason for each
                                    checks the passkey signature  ◀──────────────────  Face ID: approve
                                    grants exactly that set to the
                                    run's identity, expiring in 30 min
  ◀────────────── granted ─────────
terraform apply tf.plan
upds done ───────────────────────▶  takes the grant away (it also expires on its own)
```

## What each party holds

| Party | At rest | During an approved run |
|---|---|---|
| Pipeline | an OIDC token from its CI system, and the right to become the apply identity | the same |
| Apply identity | **nothing** | the approved permissions, until the grant expires (default 30 minutes) |
| Broker | Role Administrator, and Project IAM Admin conditioned to binding the `upds_*` roles only | the same |
| Approver | a passkey on their phone | the same |

The broker is the one standing privilege left, and it is narrow: two predefined roles (which
nobody can edit, so the broker cannot raise its own rights), one of them conditioned so that its
`setIamPolicy` can only add or remove bindings of the `upds_*` roles. It runs no Terraform and no
code from the repository.

## The approval

The approval page shows what a reviewer needs to decide: the repository, branch, commit and who
started the run, what will be created, changed and destroyed, every permission with the API call
that needs it and why, the risky ones first (those that edit access, act as another identity or
read secrets, and those a manifest's author marked as sensitive), and resources upds has no
declaration for.

The approver confirms with a **passkey** (Face ID, fingerprint or phone PIN). The passkey signs a
challenge derived from the request's digest (every permission, the grantee, the plan's SHA-256,
the grant length) and the decision. The digest is taken over a plain text that any program
writes the same way: [document 2 of the specification](../spec/2-permission-request.md) has it. The signature is stored with the request, so an approval can
be shown later to cover exactly what was granted. A **one-time code** from an authenticator app
is the fallback. Codes are accepted once. A code is looked at only for a pending request the
approver may decide, so a stranger cannot spend an approver's attempts. Five wrong codes on one
request stop codes on that request (the passkey still works), and ten in an hour lock the
approver's codes for an hour.

Per target, the broker's configuration can require:

* `approvals: 2`: two people;
* `approvals_risky: 2`: two people only when the plan needs a risky permission;
* `distinct_approver: true`: the person who started the run cannot approve it (every approver of
  the target then needs a `login`, their user name at the CI system);
* `deny_risky: true`: risky permissions are refused outright;
* `fail_closed: true`: plans with resources upds has no declaration for are refused;
* `ceiling`: the most the target may ever be granted (below);
* `repeat_within: 168h`: a request is granted without a person when people approved everything
  it asks for a short while ago (below).

### Approval in levels

A person is asked only when there is something new to decide. Asking for every apply does not
scale: people who are asked three hundred times a day stop reading.

| What a request asks for | Who decides | Set with |
|---|---|---|
| only the reads a plan needs, nothing risky | nobody. Granted at once | `plan_reads: auto` |
| what people approved for the same target a short while ago | nobody. Granted as a repeat | `repeat_within` |
| something new | one person of the target's approvers | `approvals` |
| something risky: editing access, acting as another identity, reading secrets | two people | `approvals_risky` |

**The repeat rule** is off unless a target sets `repeat_within`, to between one hour and thirty
days. With it, an apply is granted without a person when all of this holds:

* its permissions hold nothing risky, and its plan destroys nothing. The same goes for the
  earlier request it rests on: an approval of a risky request does not stand, not even for the
  plain part of it, because its page does not tell the approvers that it would;
* every permission it asks for was in **one** earlier request of the same target, not gathered
  from several;
* it comes from the same pipeline as that request: every claim of its token is the same, except
  the ones that number a run (the run's id, the commit, the machine it ran on) and the ones that
  say who started it. That is the issuer and the subject, the repository, branch, environment
  and workflow where the token names them, how the run was started (a push, by hand, on a
  schedule), and also any claim that upds has never heard of: an unknown claim narrows what
  counts as the same pipeline, and never widens it. The claims are compared as they came, also
  where one is too long or of a shape that the request does not keep. A target that lets several repositories or
  branches ask does not let one of them rest on an approval given to another. On a target that takes requests from pull request comments
  (`require_lock`), the run of every comment has the same token, so the pull request that
  holds the target's lock is part of it: what people approved for one pull request does not
  stand for another. A runner with one token for all its pull requests, such as an Atlantis
  server, reports which pull request a run is for, and that is compared as well. A runner that
  does neither is one pipeline to this rule, whatever its pull requests. A run whose reported
  branch, repository or pull request was not taken for its shape is like no other run;
* its grant goes to the same identity. A grantee that the target builds from the run's id is
  that one run, of the same pipeline every time. A grantee built from anything else, such as
  who started the run, has to be the same one that people approved for;
* its grant lasts no longer than the one people approved;
* people approved that request and its grant was made, within the time the target sets, and
  within the time the approval's own page said. The time counts from when the first of them
  decided. A request writes down, when it is made, how
  long an approval of it stands at most, and its page says that number to every approver,
  whatever the policy says at that moment. A rule that is turned on or made longer while a
  request waits changes nothing for that request: nobody was told. A rule that is made shorter
  or turned off does, at once: an approval stands for the shorter of the two;
* nobody has denied a request of the target since. A person who denies has seen something they
  did not like. Which other runs that says something about, the service cannot tell, so
  everything that stood for the target ends: every pipeline of it is asked for once more,
  whichever branch, pull request or way of starting the denied run had. The denial is recorded
  only once that has taken hold. An approval that was decided before a denial, or at the very
  same moment, does not come to stand afterwards either, when its grant was still being made. A denial that loses to an
  approval given at the very same moment is not recorded on the request, and ends what stood
  all the same: the log says so;
* as many of those people as the target asks for today are still approvers of the target, each
  under the same enrolment as then: a name that was reset or given to someone else since is not
  the person who approved. Which enrolment decided is noted at the moment of the decision. On a
  target with `distinct_approver`, whoever started this run does not count among them, and
  neither does whoever started the run they approved then, also if the target did not ask for
  that yet. A run whose starter cannot be told is never a repeat, and no repeat rests on one;
* the target is what it was then: where grants go, who may ask, its ceiling.

The approver is told before deciding. On a target with the rule, the page of a request whose
approval would stand says for how long it stands, for what, and that a denial ends it. How long
is part of what an approval covers, like the permissions and the grantee. The page and history
of a request that was granted as a repeat say of which request, approved by whom and when. A
grant made by this rule is not itself something to repeat: when the time has passed since
people last approved, a person is asked again.

What the rule does not look at is the plan. People approved a set of permissions for a change
they could see. A repeat gives the same permissions, or fewer, to a change that nobody looked at
on the approval page. The review of the pull request is where that change is looked at. That is
the trade the rule makes, which is why each target chooses it for itself, and why a policy
change that turns it on or makes it longer is marked as one that lets more through.

Off is off. On a target without the rule, making a request looks nothing up for it, and an
approval keeps nothing. Only a denial still does something there: it ends what may stand from a
time when the rule was on, and writes down when it was. If that cannot be written, the denial
is recorded all the same and the log says so. On a target with the rule it is the other way
round: a denial that cannot take back what stands is not recorded, and the approver is told to
try again.

Before turning the rule on, its effect can be counted from a team's own history. The broker
keeps every request, and a command plays them again:

```console
$ upds-broker repeats --config broker.yaml --target prod
target prod, requests made in the last 30 days (since 2026-11-30 07:00 UTC):
  412 applies were granted, 380 of them with nothing risky and nothing destroyed
  repeat_within 24h: 118 granted without a person (28 %), 294 still asked for
  repeat_within 168h: 301 granted without a person (73 %), 111 still asked for
  repeat_within 720h: 340 granted without a person (82 %), 72 still asked for
The target's repeat_within is off today. Counted as the rule itself works, from the requests the
broker keeps. The rule never decides a risky or a destroying apply: those are among the ones still
asked for. Approvers are taken as they were: whether each is still one today is not asked.
```

The figures above are made up to show the shape of the output. The count follows the rule: an
apply that is counted as a repeat is no approval to rest on, a person's denial of any request of
the target ends what stood, an approval stands only from the moment its grant was made, of each
set of permissions only the latest approvals are kept, another pipeline or another state of the
target is no repeat, and on a target with `distinct_approver` an approver who started this run
or the run they approved does not count.

It reads, and changes nothing. It reads every request the broker keeps, once, sixteen at a time,
since only a request itself says which target and which day it is of: on a store with a year of
requests that takes a while. If the store fails on the way, the command fails: a count over a
part of the history would look like one over all of it. Requests that were stored before the
broker kept a digest of the token's claims are counted, and the output says how many they are:
which pipeline they are of is told less exactly. `--within` takes other times, `--days` another
span, and `--json` gives the numbers to draw.

The rule needs a token that stays the same from one commit to the next, apart from the claims
that number a run. Where an issuer puts the commit into the subject of its tokens, or something
else that differs from run to run into a claim upds does not know as a run's number, every run
is another pipeline to this rule, and a person is asked every time. The rule then helps
nothing, and lets nothing through.

What the broker keeps for the rule is one small document per target: the sets of permissions
people approved, at most 200 of them, of each the latest two approvals per pipeline, at most
64, and the time of the last denial. A pipeline is kept as a digest, an approver as a name with
a digest of their enrolment, and of who started a run the login and the id that such a check
compares, no address and no groups. Nothing older than thirty
days stays, and of a target that has left the policy nothing that people approved: its
document stays, small and empty. A document that cannot be read is replaced by an empty one:
nothing of it stands. Looking for a repeat reads that document
once and each approver it names once, however many applies a target has had.

### A ceiling per target

An approver decides whether a change gets what it asks for. The ceiling decides what can be
asked for at all. It is written in the policy, so it changes only the way the policy does, by a
proposal that the admins approve.

```yaml
targets:
  - name: prod
    ceiling:
      allow: ["compute.*", "storage.*", "pubsub.*", "run.*", "iam.serviceAccounts.actAs"]
      deny: ["*.setIamPolicy", "iam.roles.*"]
```

A permission is under the ceiling when it matches one of the `allow` patterns (or there are
none) and matches no `deny` pattern. A `*` stands for any run of characters except a slash. On
AWS the comparison ignores case, as IAM does. On Google Cloud names are matched exactly.

A permission that is itself a wildcard, such as `s3:*`, is always outside a ceiling. It stands
for actions nobody wrote down, and some of them may be denied. Under a ceiling, permissions
have to be named.

A pattern has to fit the platform: `service:Action` on AWS, `service.resource.verb` on Google
Cloud. A `ceiling` key with nothing under it is refused, so that commenting out its patterns
cannot quietly remove the ceiling. A pattern that matches no permission upds knows is most
often misspelled, and a misspelled `deny` pattern denies nothing. The broker says so at start
and on the approval page of the policy change that brings it in.

A request that needs a permission outside the ceiling is refused when it arrives, with the
permissions named. No approver is notified, so nobody can be talked into approving it, and code
that got into the pipeline cannot even ask. The refusal is written to the broker's log
(`request.refused`). The target's `extra` permissions must lie under its
own ceiling. A change to the ceiling ends requests that wait under the old one. On the approval
page of a policy change, whatever lets more through is marked as loosening: the ceiling removed,
a new `allow` pattern, a `deny` pattern gone.

This ceiling is the broker's own rule. It holds as long as the broker does. A limit the platform
enforces holds even if the broker is taken over: a permissions boundary on the AWS role
([deploy/aws-target](../deploy/aws-target)), an organization policy on Google Cloud
([a ceiling above the broker](#threats-and-what-stops-them)). Use both where you can.

### A grantor per target

A target can have a grantor of its own: a small process beside the account, project or cluster,
known to the broker by its public key (`grantor.keys`). The broker then holds no credentials for
that target at all. It signs a [grant order](grant-order.md), and the grantor, which asks for its
orders and lets nothing in from outside, writes the grant and answers with a signed receipt. One
broker can serve many accounts this way without holding a right in any of them.
[The grantor](grantor.md) says how to set one up.

A grantor can carry a ceiling of its own, in its own configuration. So there are up to three,
each set by other people and each holding against a different failure:

| Ceiling | Where it is | Who sets it | It still holds when |
|---|---|---|---|
| the target's | the approval service's policy | the policy's admins, with approvals | a pipeline asks for too much, or an approver would be talked into it |
| the grantor's own | the grantor's configuration, beside the account, project or cluster | whoever runs the grantor there | the approval service or its signing key is taken over |
| the platform's | a permissions boundary, an organization policy, admission policies | an administrator of the platform, once | the grantor is taken over too |

## Setting it up (Google Cloud)

1. **Deploy the broker** once, as a project owner, with [deploy/gcp-cloud-run](../deploy/gcp-cloud-run):
   a Cloud Run service with its own service account, a state bucket, two secrets, the apply
   service account (no roles) and workload identity federation for the repository. It is the one
   deployment that cannot go through the broker itself; `upds permissions` on its plan lists the
   27 permissions it needs. With `organization_id` it also sets the ceiling above the broker
   (below). That part needs the Organization Policy Administrator role on the organization and
   the Organization Policy API (`orgpolicy.googleapis.com`) enabled. With a person's own
   credentials that API usually wants a project to count requests against: set
   `user_project_override = true` and a `billing_project` in the Google provider.
2. **Configure** it: copy [broker.example.yaml](../deploy/gcp-cloud-run/broker.example.yaml)
   (the URL, the state bucket, the trusted issuers, notifications), store it as the
   `upds-broker-config` secret, and add a broker key:
   `openssl rand -base64 32 | gcloud secrets versions add upds-broker-key --data-file=-`.
3. **Write the first policy**: copy [policy.example.yaml](../deploy/gcp-cloud-run/policy.example.yaml)
   (approvers, targets, and the admins who approve later changes) into the infrastructure
   repository, then `upds-broker policy init --config broker.yaml --file upds/policy.yaml
   --reason "first policy" --repo acme/infra --commit <the commit's full SHA> --path
   upds/policy.yaml`. The git location lets the first proposal be checked for who changed the
   file since. Every later change goes through a proposal (below).
4. **Enroll the approvers.** For each person, `upds-broker enroll-link --config broker.yaml
   --approver alex` prints a link that works once, for 15 minutes. Open it on that person's phone
   and create the passkey. `--method totp` enrolls an authenticator app instead.
5. **Use it in the pipeline:**

```yaml
# .github/workflows/deploy.yml
on:
  push:
    branches: [main]
permissions:
  contents: read
  id-token: write          # the run's identity, for the cloud and for the broker
concurrency: deploy-prod   # one apply per target at a time
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      UPDS_BROKER: ${{ vars.UPDS_BROKER }}   # https://upds-broker-....run.app
      UPDS_TARGET: prod
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: stable }
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0
      - uses: google-github-actions/auth@v2
        with:
          workload_identity_provider: ${{ vars.WIF_PROVIDER }}
          service_account: terraform-apply@my-project.iam.gserviceaccount.com
      - uses: hashicorp/setup-terraform@v3
        with: { terraform_wrapper: false }

      - run: terraform init -backend=false          # modules and providers, no cloud access
      - name: Reads for the plan
        run: upds request --phase plan              # granted at once with plan_reads: auto
      - run: terraform init && terraform plan -out tf.plan && terraform show -json tf.plan > plan.json
      - name: Approve on your phone
        run: upds request plan.json --plan-file tf.plan
      - run: terraform apply tf.plan
      - name: End the grant
        if: always()
        run: upds done
```

For plan and apply from pull request comments instead of a merge to `main`, see
[pull request comments](pr-comments.md). On an Atlantis server, see
[upds with Atlantis](../integrations/atlantis/README.md). To have GitHub hold the job that
applies, so that no runner waits for the approval, see [a gate](gate.md).

`upds request` prints the approval link in the job log and the job summary, and the broker sends
it to the configured chat webhooks and [ntfy](https://ntfy.sh) topics, which push it to phones.
The step waits (30 minutes by default) and fails with exit status 5 if the request is denied or
nobody decides. When the job is cancelled, the request is withdrawn. On Google Cloud it also waits
until the grant is in effect for the apply identity before Terraform starts.

**Reads before the plan.** `terraform plan` reads every resource it manages, so it needs read
access first. `upds request --phase plan` asks for exactly the reads of the resource types in the
configuration and its modules. With `plan_reads: auto`, the broker grants them without a person
when none of them is risky; reading secret values is risky, so a configuration that manages
secret versions still waits for a person. If the broker cannot take that decision at the moment
the request arrives, the request waits for a person too: the approvers are told, and the run
has its request. Data sources upds has no declaration for are listed,
never granted for: many make no calls, and one that does fails the plan for lack of permission.
The state backend's permissions go under `extra:` in the target and come with every grant.

**One grant per job.** `upds request` keeps the job's request in `.upds-request.json` and
proves it to the broker with the next request, so the apply's request replaces the plan's: when
it is granted, the plan's reads are taken away first, and when it is denied, expires or the job
ends, they go too. Parallel jobs of one run cannot prove each other's requests and never touch
each other's grants.

**Overlapping runs.** Each target has `slots` grant slots (default 3), each with its own role
(`upds_prod`, `upds_prod_1`, ...) or inline policy, so that many runs can hold grants at once. A
run that finds every slot busy fails after the approval with a clear message. A concurrency group
per target, as above, avoids that.

**Binding the grant to one run.** With direct workload identity federation (no service
account), the grant can go to the run itself:
`member: principalSet://iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/upds-ci/attribute.run_id/{run_id}`.
Another run of the same repository then holds nothing, even during the grant. Not every Google
Cloud service accepts federated identities directly; check the service before relying on it.

**Runners with one identity for every run.** A server such as Atlantis has one token for every
pull request it serves, so its token cannot say which run a request is for. `upds request
--reported name=value` sends what the runner knows about the run (`pull_request`,
`pull_request_url`, `commit`, `branch`, `commenter`, `author`, `repository`, `project`,
`workspace`, `runner`), and `--atlantis` takes these from Atlantis's own variables. The approval
page shows them under "The runner says", with the note that the runner's token does not prove
them. Each value has to have the shape of its detail: a pull request is a number, a commit a
hash, a name has no spaces, the address is an https address with no query. A value of another
shape is left out and the page says which detail is missing, so that what a runner reports
cannot carry a sentence or a link of its own to the approver. No rule rests on reported details:
a target with `distinct_approver` refuses every approval of such a run, because the service
cannot tell who started it. With `--token-file` the runner's token is
read from a file, such as a service account token that Kubernetes projects into a pod.

**Runners with no step that always runs last.** `upds run plan.json --plan-file tf.plan --
terraform apply tf.plan` asks, starts the command once the grant is in effect, and ends the grant
when the command is over, whether it worked, failed or was stopped. Its exit status is the
command's. Right before it starts the command it takes the plan file's hash again, and runs
nothing if the file is no longer the one the approver was shown. A signal reaches the command
once, as terraform needs it, and the grant is ended only after the command has ended. The record
of the request stays while the command runs. One that is still there afterwards was left by a
run that was killed, and the next request under the same record hands it to the broker, which
ends that grant too.

## Changing approvers and targets without a restart

With `policy: store` in the configuration, the broker keeps who may approve and what may be
granted (the policy) in its state bucket, and the configuration file holds only what is set once:
the URL, the bucket, the trusted issuers and the notifications. The policy changes while the
broker runs, the same way production does: a pipeline proposes it, people approve it on their
phones.

```text
upds/policy.yaml in the infra repository
  pull request, review, merge to main
        │
        ▼
upds policy propose ──▶ broker: checks the proposer, parses and checks the new policy,
                        lists every change in words, marks those that loosen it ──▶ admins' phones
                        applies it after admins.approvals approvals ◀────────────── passkey or code
                        every instance uses it from the next request on: no restart, no new image
```

```yaml
# upds/policy.yaml
approvers:
  - name: alex
    login: alex-gh
  - name: sam
    login: sam-gh
admins:                      # who approves changes to this file
  approvals: 2               # default: 2 (1 with a single admin)
  proposers:                 # which pipeline may propose them
    repository: acme/infra
    ref: refs/heads/main
    workflow_ref: acme/infra/.github/workflows/upds-policy.yml@refs/heads/main
targets:
  - name: prod
    # as in the configuration file
```

```yaml
# .github/workflows/upds-policy.yml
on:
  push:
    branches: [main]
    paths: [upds/policy.yaml]
permissions:
  contents: read
  id-token: write
concurrency: upds-policy
jobs:
  propose:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version: stable }
      - run: go install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0
      - run: upds policy propose upds/policy.yaml --broker ${{ vars.UPDS_BROKER }}
```

The approval page lists each change in words ("approver dana added", "target prod: approvals 2 →
1", "target prod: every grant also carries iam.serviceAccounts.actAs") and marks the ones that
loosen the policy: more people may approve, fewer approvals, wider claims, longer grants, more
permissions, grants going somewhere else, a safety switch turned off. Below it is the text
compared line by line. A passkey approval signs the proposal's digest, which covers the proposed
text and the version it replaces.

The rules:

* A proposal applies only onto the version it was made against. If the policy changes first, it
  lapses and has to be proposed again, so nobody approves a change against a policy they did not
  see.
* A newer proposal replaces an undecided older one, and proposing the policy in force (a revert)
  closes the undecided one.
* The person whose push or merge started the proposing run cannot approve it (every admin needs
  a `login`). With the broker's GitHub App (below), the broker also reads every commit that
  changed the policy file since the version in force: the file's history from the proposing
  commit, less its history from the commit the version in force came from (each version records
  it). For those commits:
  * whoever **opened** the pull requests they came through cannot approve. This is reliable: it
    is the GitHub account that opened them;
  * the authors and committers the commits name are shown, not blocked: git metadata is chosen
    by whoever commits, so blocking on it would let anyone with a commit keep chosen admins from
    approving;
  * where who changed the file is **not known in full** (commits that came in without a pull
    request, commits in a pull request that name someone other than its opener as maker, or a
    history that could not be read in full), the change needs at least two approvals, so at
    least one approver is not its unknown author. This applies only when two admins who may
    approve it remain (not its pusher, not an opener), so a change never waits for approvals
    nobody can give. The page says why.

  One gap git cannot close: someone who pushes a commit into another person's pull request and
  writes that person's name into it looks like the opener. With `admins.approvals: 2` every
  change has a second approver whatever the history says: that is the strict two-person rule.

  The file at the proposing commit must hold exactly the proposed text, so the history read is
  the policy file's. If GitHub cannot be asked, the proposal is refused rather than taken without
  the check: a missing permission is reported as such (424); GitHub being unavailable, rate
  limiting or unreachable asks for a retry (503). If the history since the version in force cannot be read in full (no recorded
  commit because the operator set it without `--commit`, a rewritten history, a file history of
  more than 3000 commits, more than 200 changes), what could be read is checked (the newest
  changes, or the file's latest change), the page says so and two approvals are needed: a
  proposal is never blocked for good. The lookup is bounded to 90 seconds; past that the
  pipeline is asked to try again. Only commits on a branch are recorded as the next base, not a pull
  request's merge ref. Without the app, GitHub's token names
  only who pushed or merged, so keep `admins.approvals` at 2 (the default with two or more
  admins): a second admin always looks.
* A change is decided under the rules in force. Lowering `admins.approvals` from 2 to 1 still
  takes two approvals.
* It applies at once. An approver who is removed cannot decide any more, and approvals they gave
  to pending requests stop counting. A request waiting for approval lapses if its target is
  removed or changes what it grants or who may ask (project, member, claims, grant length, extra
  permissions, `deny_risky`, `fail_closed`); the run asks again. Grants already made are still
  taken away when they end.
* Proposing a file equal to the policy in force does nothing, and the job succeeds.

Every version is kept in the bucket under `policy/versions/` with who approved it and the run
that proposed it. `upds-broker policy show` prints the one in force.

**When no admin can approve** (they left, or lost their phones), `upds-broker policy set --file
upds/policy.yaml --reason "..."` writes a version with the operator's own access to the bucket,
recorded as set by the operator with the reason. It needs write access to the state bucket, which
only the broker and the project's owners have.

With `policy: file` (the default), approvers and targets are written in the configuration file
itself, and a change needs a new secret version and a restart.

## Approvers from GitHub teams

Instead of listing every approver by name, the policy can name GitHub teams. Their members are
approvers while they are in the team. Adding someone becomes a team membership change, made
where the organisation already manages people, and they enroll their own passkey.

```yaml
# upds/policy.yaml
teams: [acme/infra-approvers, acme/sre]
approvers:                    # named approvers still work alongside teams
  - name: alex
    login: alex-gh
    github_id: 1234567        # optional: lets alex enroll by signing in (a login alone proves nothing)
admins:
  approvers: ["team:acme/infra-approvers"]
  proposers: { repository: acme/infra, ref: refs/heads/main }
targets:
  - name: prod
    approvers: ["team:acme/sre", alex]   # empty: every approver
    # ...
```

**Enrolling.** A new approver opens `https://<broker>/enroll` on their phone and signs in with
GitHub. If they are in one of the policy's teams, or named in it with their `github_id`, they
create a passkey (or add a code app) right there. A named approver without `github_id` enrolls
with an operator's link, as before: a login can be freed by a rename and claimed by someone else,
so it does not prove who signed in. This works for the first factor only. Adding another
device takes an operator's link (`upds-broker enroll-link`), so someone who takes over a GitHub
account cannot quietly add their own passkey to an approver who already has one. Every
enrollment is announced to the notification channels.

**How membership is checked.** The broker records the GitHub user ID at enrollment, and at every
decision checks that this ID is still in one of the teams, so a renamed or reused login changes
nothing. Team lists are read at most once a minute: someone removed from the team loses the
right to decide within a minute, and approvals they gave to pending requests stop counting. If
GitHub cannot be read, team members cannot decide and their approvals do not count until it can;
named approvers still decide. A team that cannot be read (deleted, renamed) does not stop the
members of the other teams. Members of child teams count as members, as GitHub lists them.
`distinct_approver` and the policy's self-approval rule refuse a person whose login is the run's
actor, or whose GitHub user ID is the run's `actor_id` when the run comes from the same GitHub as
the app.

**Setting it up.** Create a GitHub App on the organisation with:

* the organisation permission **Members: read**, to read the approver teams;
* the repository permissions **Contents: read** and **Pull requests: read**, installed on the
  repository that proposes policy changes, to read who changed the policy file (the file, its
  history and the pull requests it came through; the broker reads nothing else there). The broker warns at start about any
  permission the installation lacks;
* the callback URL `https://<broker>/enroll/github/callback`;
* no webhook.

Install it on the organisation. Then add its IDs to the configuration, and its private key and
client secret as secrets (with `github_app = true` in [deploy/gcp-cloud-run](../deploy/gcp-cloud-run)):

```yaml
# broker.yaml
github:
  app_id: "123456"
  installation_id: 7890123
  client_id: Iv23liEXAMPLE
```

The broker reads the private key from `UPDS_GITHUB_APP_KEY` and the client secret from
`UPDS_GITHUB_CLIENT_SECRET`. For GitHub Enterprise Server, set `api`, `web` and, if its Actions
issuer is not `https://HOST/_services/token`, `actions_issuer`. It uses the app to read team members and to sign people in. The
user token from a sign-in is used once, to read who signed in, and then revoked.

## AWS

The target names an IAM role the pipeline assumes through GitHub's OIDC provider, with no
policies of its own:

```yaml
targets:
  - name: prod-aws
    platform: aws
    aws: { role: terraform-apply }
    claims: { repository: acme/infra, ref: refs/heads/main }
```

The broker attaches an inline policy to the role with exactly the approved actions, every
statement conditioned on `aws:CurrentTime` before the expiry, and deletes it when the run is
done. Its own role needs `iam:GetRolePolicy`, `iam:PutRolePolicy` and `iam:DeleteRolePolicy` on
the apply role only. IAM changes apply to sessions that already exist, so the pipeline can assume
the role before the grant.

[deploy/aws-target](../deploy/aws-target) sets all of this up: the role with a trust that names
one deploy workflow, a permissions boundary as the ceiling that AWS itself enforces (it holds
even if the broker is taken over), and the three actions for the broker's role.

## Checking a setup: upds doctor

A setup that looks right in its Terraform can still be wrong on the platform: a policy someone
attached by hand, a trust that accepts every branch, a key nobody deleted. `upds doctor` reads the
platform itself and reports, part by part, what holds and what does not.

```
upds doctor aws --role terraform-apply --grantor upds-broker
upds doctor gcp --project shop-prod \
  --member serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com \
  --grantor serviceAccount:upds-broker@shop-prod.iam.gserviceaccount.com
```

```
AWS: deploy role arn:aws:iam::111122223333:role/upds/terraform-apply

The deploy identity holds nothing between runs
  ok    the role has no managed policy and no inline policy of its own

Only the pipeline can become the deploy identity
  ok    only repo:acme/infra:environment:production can become the role, through token.actions.githubusercontent.com, and only in the workflow acme/infra/.github/workflows/deploy.yml@refs/heads/main

A ceiling that people set
  warn  under the boundary the role may use actions that no ceiling limits, on named resources: iam:PassRole on arn:aws:iam::111122223333:role/shop/*
        Fix: Check that these patterns cover only what the stack owns.
  ok    the role is under the boundary arn:aws:iam::111122223333:policy/upds/terraform-apply-ceiling: a grant cannot let it change itself, lift the ceiling, or make or change what is not under it

The grantor cannot use what it grants
  ok    the grantor arn:aws:iam::111122223333:role/service/upds-broker can write a grant onto the deploy role, and cannot change the role's trust, its ceiling, or itself

Every grant ends by itself
  ok    no grant is written on the role now

A grant belongs to one run
  warn  AWS cannot name a run in a trust policy: while a grant is live, every run that can become the role holds it
        Fix: Give the deploy job a concurrency group per target, so that one run at a time holds a grant.

Not seen from here
  Who else in the account can write a policy onto the deploy role (iam:PutRolePolicy, iam:AttachRolePolicy).
  Policies of resources such as buckets and keys that name the deploy role or a session of it.
  Service control policies of the organisation, which can only narrow what is reported here.

5 kept, 2 weak
```

| It reports | When |
|---|---|
| `ok` | the rule holds, as far as the platform shows |
| `FAIL` | the rule is broken. The exit status is 5, so a scheduled check can tell a broken setup from one that could not be read (status 1) |
| `warn` | not broken, and weaker than it could be |
| `?` | it could not be judged from here. A rule is never reported as kept when it was not checked |

What it looks for:

| Part | AWS | Google Cloud |
|---|---|---|
| The deploy identity holds nothing between runs | no managed policy, no inline policy other than a grant | no role on the project other than a grant role |
| Only the pipeline can become it | the trust policy names one repository with one branch or environment, with `StringEquals`. No account, role, service or sign-in provider is trusted | the service account is bound to the pipeline's pool with one repository named, and the pool's providers have an attribute condition. Nobody holds a role that lets them act as it, on the account or on the project, and it has no key |
| A ceiling that people set | a permissions boundary that does not allow everything and that the role cannot lift. Under it, whatever the role makes or changes carries the ceiling, no ceiling can be taken off, and the actions AWS cannot tie to a ceiling (passing or assuming a role, keys and passwords of users, versions of policies, groups) are allowed on named resources only | not read yet: the ceiling there is an organisation policy |
| The grantor cannot use what it grants | it can write a grant onto the deploy role and cannot change the role's trust, the ceiling, or itself | it may bind the grant roles only, and holds no role that lets it act as a service account |
| Every grant ends by itself | every statement of a grant carries an end time, no further away than the longest grant upds writes | every binding of a grant role carries an end time as its only condition, no further away than that |
| A grant belongs to one run | not possible on AWS, and said so | the member names the run (direct federation) |

It only reads, and it should not run as the pipeline or as an administrator. It needs
`iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`, `iam:GetRolePolicy`,
`iam:GetPolicy` and `iam:GetPolicyVersion` on AWS, and `resourcemanager.projects.getIamPolicy`,
`iam.serviceAccounts.getIamPolicy`, `iam.serviceAccountKeys.list` and
`iam.workloadIdentityPoolProviders.list` on Google Cloud. `--json` prints the report for a
scheduled check.

A grant is known by its shape, whatever its name: everything it gives ends at a time. So a
grant that `upds grant` wrote by hand is read as a grant, and a policy with no end is read as a
standing right even under a grant's name.

Conditions in IAM policies are not evaluated. Where an answer depends on one, the doctor says
that it could not judge, with one exception: a denial that holds unless a role carries the
boundary, which is how a ceiling is tied to what a stack creates. A ceiling is judged pattern
against pattern: a denial closes a permission only when it covers every resource the permission
names, so a narrow denial cannot hide a wide permission.

The checks are tested against made-up accounts and projects that answer the way the platforms'
APIs are documented to. The command has not been run against a real account or project yet.

## Threats, and what stops them

| If someone... | then |
|---|---|
| gets code into the pipeline | it can ask, but cannot grant. The approver sees exactly what is asked and why, and a request from a branch or repository the target does not name is refused before anyone sees it. |
| steals the pipeline's identity between runs | it holds nothing. |
| runs another workflow or branch of the repository during a grant | the deployment's workload identity pool gives tokens only to the deploy workflow on the deploy branch, so nothing else can become the apply identity. For isolation between runs of that workflow too, grant to the run's own principal (above). |
| changes the plan after approval | the grant holds only the approved permissions. An apply that needs more fails. The approval page shows the SHA-256 of the saved plan. |
| sends a plan with a forged permission list | the broker never takes a list from the pipeline. It derives the list from the plan with its own declarations. |
| gets a plan merged that needs far more than the stack ever should | the target's ceiling refuses it before an approver sees it. |
| steals a request's poll token | it can see that request's status and end it early. For a request that was taken over at [a gate](gate.md), and until that request ends, it can also read the saved plan the service keeps, with the sensitive values in it. |
| phishes an approver | a passkey works only on the broker's own domain. One-time codes can be phished, so prefer passkeys and keep codes as the fallback. |
| replays an approval | every ceremony is single use, its challenge covers the request digest and the decision, and a code is accepted once. |
| approves their own change | `distinct_approver: true` refuses it. |
| takes over an approver's GitHub account | the sign-in enrolls a first factor only, so an approver who already has a passkey is not affected, and every enrollment is announced. |
| leaves the approver team | within a minute they can decide nothing, and their approvals on pending requests stop counting. |
| gets a change to the policy file merged | it is only a proposal: the admins see every change, with the loosening ones marked, and must approve it on their phones. With the GitHub App, whoever opened the pull requests that changed the file since the version in force cannot approve it, even if someone else merged it. |
| proposes a policy change and approves it themselves | whoever pushed or merged it cannot approve it. With the GitHub App, neither can whoever opened a pull request that changed the file since the version in force, and where that is not known in full (direct pushes, a partial history) the change needs a second approver. Two people who collude (one opens, the other approves) are not stopped: `admins.approvals: 2` keeps a second admin in every change. |
| guesses one-time codes | five tries per request and ten per hour per approver, on pending requests only. |
| leaves a grant behind (the run dies) | the grant carries its own expiry in the IAM condition. The broker's sweep removes it after expiry. |
| forges GitHub's question about a held job, or sends a real one again ([a gate](gate.md)) | the event is taken only with the signature of the webhook's secret, and it decides nothing: the answer is read off the request of that run. The service calls no address an event carries. |
| starts another job in the gate's environment | GitHub holds it until the request of its own run is granted. A request is handed to one job of the same run, of the attempt it was made in or a later one, once, and only for the approved plan. |
| gets a request's record into the repository (`.upds-request.json`) | the job that applies takes its run's request over with a token it makes up then. A token out of a file gets back only what that token took. |
| reads the artifacts of the run | the saved plan is not among them. The approval service keeps it sealed and hands it to the job that took the request over. |

**The broker itself is the trust anchor.** Whoever controls it can grant the `upds_*` roles
anything. Keep it small (one Go binary, readable in an afternoon), keep its configuration in
Secret Manager, and restrict who can deploy it and who can write its state bucket: the bucket
holds the policy, and writing it directly (as `upds-broker policy set` does) needs no approval.
One limit to
know: Google Cloud cannot restrict `iam.roles.update` to some custom roles, so the broker can
edit any custom role defined in the project. Define the custom roles other identities use at
organization level or in another project. The broker logs a warning at start for every other
custom role it can reach.

**A ceiling above the broker.** The broker's condition says which roles it may bind. It does
not say to whom, so a broker that was taken over could bind a `upds_*` role to itself. An
organization policy closes that. With `organization_id`, the module creates a custom constraint
on allow policies and enforces it on the project:

```
resource.bindings.all(binding,
  RoleNameStartsWith(binding.role, ['roles/', 'organizations/']) ||
  (RoleNameStartsWith(binding.role, ['projects/shop-prod/roles/upds_']) &&
   binding.members.all(member,
     MemberSubjectMatches(member, ['serviceAccount:terraform-apply@shop-prod.iam.gserviceaccount.com']))))
```

A change to an allow policy passes when every binding it adds is a predefined or organization
role, which the rule leaves alone, or a `upds_*` role of the project bound to the apply identity
and nobody else. The rule is written as what is allowed because these conditions have no "not".
Only the organization's policy administrators can change it. The broker cannot.

* It limits who can be given a grant. It does not limit what a grant holds: that is the ceiling
  in the approval policy.
* A target whose grants go to the run itself (`member: principalSet://.../attribute.run_id/{run_id}`,
  above) needs those members in the rule, or every approved grant is refused. Name the start of
  their names in `grant_member_prefixes`.
* Other custom roles of the project can no longer be bound in the project. Keep them at the
  organization, which the paragraph above asks for anyway.
* A project without an organization cannot have it.
* A new policy takes up to 15 minutes to apply.

The rule's text is tested in CI. It has not been applied to a real organization, so that Google
Cloud reads it as intended is not verified.

## Limits

* Google Cloud grants are project-level. Permissions that exist only at organization, folder or
  billing-account level are reported and not granted. That includes organization policies and
  workforce pools, which belong to an organization. The approval page says which permissions
  those are before anyone decides, and the run is told. A request whose grant would hold
  nothing at all is refused when it arrives. On a target with `extra` permissions the grant
  holds those, which a run may need for its state, and the change gets the rest from somewhere
  else or fails.
* A Google Cloud grant is a custom role, and a custom role cannot hold every permission. The
  broker carries Google's table of what a custom role can hold (read on the day
  `upds-broker check` names). A request that needs a permission the table marks as not supported
  is refused when it arrives, with the permission named, and not after people approved. In the
  generated catalog that is four resource types: domain registration, the GKE hub fleet, and IAM
  deny and access boundary policies. (Organization policies are in Google's table as not
  supported too. They are above the project and left out of a grant anyway.) A permission the
  table does not have at all may be newer than the table, or no permission: the request is made,
  and the approval page shows the name and says that Google refuses the whole grant if it is
  none. The run's own output and the announcement say it too. A target's `extra` permissions
  are held against the same table: `upds-broker check`, the page of a proposed policy change
  and the service's log name one that a custom role cannot hold, for which every request of
  that target is refused, and one the table does not have. The policy is read all the same, so that its other targets go on
  working. The table is as old as the build of the service: a permission Google has since
  opened to custom roles stays refused until the service carries a newer table.
* A grantor takes an order only when it knows every name in it as a permission. A grantor built
  before upds knew the names with an address refuses an order that holds one, and it does so
  after people approved. Where a target has a grantor, bring the grantor up to date before the
  approval service.
* Google writes the permissions of a few services, and of some partners, with an address before
  a slash, such as `iam.googleapis.com/workloadIdentityPools.create`. The rules that are written
  for the common shape hold for them: creating a workload identity pool is a risky change under
  either name, and in a ceiling a pattern for the service (`iam.*`) or for a verb (`*.delete`)
  speaks of them too. Google's list has some permissions under both names, and the address is
  not always the service's name: the BigQuery reservation permissions are written with
  `bigqueryreservation.googleapis.com` and as `bigquery.reservations.*`. A deny pattern speaks
  of a permission under each spelling the list has for it, whichever spelling the pattern has.
  An address belongs to a service only when every one of its names is in the list under that
  service too: a partner's address is another product than Google's of a like name. A deny
  pattern that names one address outright also speaks of every plain name of the service of
  that name, and of that service's permissions under its other address. One whose address has
  a wildcard (`*.googleapis.com/*`) speaks of the plain names only where the list has them
  with an address as well. An allow pattern is read narrowly: written with an address, it
  allows the names written with that address and no others, and written for a service
  (`compute.*`), nothing under an address that merely begins with the service's name. Only an
  allow pattern that begins with a wildcard, such as `*.get`, speaks of names with any address.
* IAM changes take seconds to a few minutes to apply. `upds request` waits on Google Cloud. On
  AWS it waits 10 seconds.
* At most `slots` runs per target hold a grant at the same time.
* A [gate](gate.md) is not verified against GitHub: no GitHub App was made for it, and the
  service is tested against a stand-in built from GitHub's pages. One job of a run asks at a
  gate. GitHub offers the rules a gate is made of for public repositories on its Free, Pro and
  Team plans, as a preview. A gate needs the service's sweep to come by once a minute, which on
  Cloud Run something outside has to see to.
* An AWS grant is an inline policy of the role, and AWS takes at most 10,240 characters for all
  inline policies of a role together. A request whose grant is larger than that by itself is
  refused when it arrives, with its size: such a change has to be split. The grants that runs
  of one target hold at the same time share that room. Where a grant takes more than an even
  share of it, the approval page says so before anyone decides: another run's grant may then
  not fit, and would fail after its approval. The repository's own example of seven resources
  is a policy of 3,339 characters: three such grants at a time fill 98 % of the room, and a
  change a little larger does not fit three times. A target with large changes is better off
  with `slots: 1` or `slots: 2`. Grants as managed policies, which have more room, are not
  built.
* The broker keeps its state in Cloud Storage (or a directory, for one instance). An AWS-hosted
  broker can use the directory store on a single task for now.
* No Azure grants yet. The declarations and reports cover Azure. The grant does not.
