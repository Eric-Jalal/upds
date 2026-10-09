from pathlib import Path

from upds.adapters import terraform
from upds.extract import extract
from upds.manifest import load_manifests

PLAN = Path(__file__).parent.parent / "examples" / "aws-localstack" / "plan-create.json"


def test_s3_create_permissions():
    reg = load_manifests()
    changes = terraform.parse(PLAN)
    rep = extract(changes, reg)
    s3 = [r for r in rep.records if r.type_name == "aws_s3_bucket"]
    perms = {p for r in s3 for p in r.permissions}
    assert "s3:CreateBucket" in perms
    assert "s3:PutBucketTagging" in perms          # tags set in the demo stack
    assert "s3:PutBucketPolicy" not in perms       # no inline policy configured
    assert {r.action for r in s3} == {"create", "read"}   # the provider reads the bucket back after creating it
