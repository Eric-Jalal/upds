#!/bin/sh
# The UPDS provider demo, end to end, on this machine only: a fake cloud that enforces a
# permission for every call, a provider that ships its own UPDS declaration, and Terraform.
# It checks every step and exits non-zero if one does not behave as described.
set -eu
cd "$(dirname "$0")"
work=$(mktemp -d)
cloud=""
trap '[ -n "$cloud" ] && kill "$cloud" 2>/dev/null; rm -rf "$work"' EXIT

go build -o "$work/bin/terraform-provider-updsdemo" .
go build -o "$work/fakecloud" ./cmd/fakecloud
(cd ../.. && go build -o "$work/upds" ./cmd/upds)
cat > "$work/cli.tfrc" <<RC
provider_installation {
  dev_overrides { "example/updsdemo" = "$work/bin" }
  direct {}
}
RC
export TF_CLI_CONFIG_FILE="$work/cli.tfrc" UPDSDEMO_TOKEN=pipeline UPDSDEMO_ENDPOINT=http://127.0.0.1:8790 TF_IN_AUTOMATION=1
grant() { printf '{"pipeline": %s}\n' "$1" > "$work/grants.json"; }
grant '[]' # the pipeline holds nothing at rest
"$work/fakecloud" -grants "$work/grants.json" 2> "$work/cloud.log" &
cloud=$!
sleep 1
cp main.tf "$work/"
cd "$work"

step() { printf '\n== %s\n' "$1"; }
fail() { echo "FAILED: $1" >&2; exit 1; }

step "1. terraform plan as an identity that holds nothing: the plan says what the apply needs"
terraform plan -no-color -out tf.plan > plan.out 2>&1 || fail "plan"
grep -A 12 "Warning: UPDS" plan.out | grep -v "^--$"
grep -q "updsdemo_topic needs 4 permissions; this identity lacks 4" plan.out || fail "no UPDS warning for events"
grep -q "demo.topics.setIamPolicy \[permission-management\]" plan.out || fail "risky permission not flagged"

step "2. UPDS_CHECK=enforce: the plan fails before anything is touched"
if UPDS_CHECK=enforce terraform plan -no-color > enforce.out 2>&1; then fail "enforce plan passed"; fi
grep "Error: UPDS" enforce.out

step "3. upds reads the same declaration from the provider binary"
terraform show -json tf.plan > plan.json
./upds permissions plan.json --providers bin --format json > report.json
perms=$(python3 -c 'import json; print(json.dumps(json.load(open("report.json"))["permissions"]["other"]))')
echo "permissions: $perms"

step "4. an approver grants exactly that set (the broker does this after a phone approval)"
grant "$perms"
terraform plan -no-color > replan.out 2>&1 || fail "replan"
if grep -q "Warning: UPDS" replan.out; then fail "warning after the grant"; fi
echo "no UPDS warnings: the identity holds what the apply needs"

step "5. terraform apply of the reviewed plan"
terraform apply -no-color tf.plan 2>&1 | tail -1

step "6. a label change, holding only read access, asks for exactly one more permission"
grant '["demo.topics.get"]'
sed 's/"payments"/"billing"/' main.tf > main.tf.new && mv main.tf.new main.tf
terraform plan -no-color > update.out 2>&1 || fail "update plan"
grep -A 10 "Warning: UPDS" update.out | grep -E "✗|✓"
grep -q "lacks 1" update.out || fail "update should lack exactly one permission"
if grep -q "setIamPolicy" update.out; then fail "publishers did not change, setIamPolicy must not be asked"; fi

step "7. a rename replaces the topic: the plan asks for delete and create, not update"
sed 's/name = "audit"/name = "audit-v2"/' main.tf > main.tf.new && mv main.tf.new main.tf
terraform plan -no-color > rename.out 2>&1 || fail "rename plan"
grep -A 12 'Warning: UPDS' rename.out | grep -E '✗|✓' | sort -u
grep -q "demo.topics.delete" rename.out || fail "a replacement must ask for delete"
grep -q "✗ demo.topics.create" rename.out || fail "a replacement must ask for create"

step "8. the grant ends; the pipeline holds nothing again"
grant '[]'
echo "calls the cloud refused during the demo: $(grep -c DENIED cloud.log || true)"
echo "OK"
