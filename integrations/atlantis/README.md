# UPDS as an Atlantis custom workflow step

Atlantis runs `terraform plan` on every pull request and posts the result as a comment.
UPDS adds one step after the plan: it converts the plan to JSON, derives the permission
report and posts it as a second comment. Reviewers then see both what will change and
what access the change requires. Approval of the permission request is a comment
(`atlantis approve-permissions` or a `/approve-permissions` IssueOps command handled by
a bot), which is one of several possible approval channels (ticketing, ChatOps, cloud PIM
request are others).

```yaml
# repos.yaml (server side)
repos:
  - id: /.*/
    workflow: upds
workflows:
  upds:
    plan:
      steps:
        - init
        - plan
        - run: terraform show -json $PLANFILE > $PLANFILE.json
        - run: upds extract $PLANFILE.json --fail-closed --format markdown -o upds-report.md
        - run: gh pr comment $PULL_NUM --repo $BASE_REPO_OWNER/$BASE_REPO_NAME --body-file upds-report.md
    apply:
      steps:
        - run: upds-gate check $PULL_NUM        # refuse unless the permission request was approved
        - apply
        - run: upds-gate revoke $PULL_NUM       # remove the ephemeral grant, always
```

`--fail-closed` makes the plan step fail when any resource lacks a UPDS manifest: an
undeclared provider cannot be deployed through the pipeline.
