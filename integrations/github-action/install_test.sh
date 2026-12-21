#!/usr/bin/env bash
# Tests install.sh with stand-ins for curl, uname and go, so no network and no platform is needed.
#   bash integrations/github-action/install_test.sh
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

# The tools install.sh needs, and nothing else, so that "go" exists only when a test provides it.
tools="$work/tools"
mkdir -p "$tools"
for tool in bash awk tar gzip mkdir cat cp rm sha256sum shasum; do
  if path=$(command -v "$tool"); then
    ln -s "$path" "$tools/$tool"
  fi
done

stubs="$work/stubs"
mkdir -p "$stubs"
cat >"$stubs/uname" <<'EOF'
#!/usr/bin/env bash
case "$1" in
  -s) echo "$FAKE_OS" ;;
  -m) echo "$FAKE_ARCH" ;;
esac
EOF
# curl -fsSL -o <file> <url>: serves files from $FAKE_RELEASES, fails for anything else.
cat >"$stubs/curl" <<'EOF'
#!/usr/bin/env bash
out="" url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -*) ;;
    *) url=$1 ;;
  esac
  shift
done
echo "$url" >>"$CALLS/curl"
src="$FAKE_RELEASES/${url#stub://}"
[ -f "$src" ] || exit 22
cp "$src" "$out"
EOF
gostub="$work/gostub"
mkdir -p "$gostub"
cat >"$gostub/go" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$CALLS/go"
echo "GOSUMDB=$GOSUMDB GONOSUMDB=$GONOSUMDB GOPRIVATE=$GOPRIVATE GOINSECURE=$GOINSECURE GOFLAGS=$GOFLAGS GOENV=$GOENV GOPROXY=$GOPROXY" >"$CALLS/go-env"
echo built >"$GOBIN/upds"
EOF
chmod +x "$stubs/uname" "$stubs/curl" "$gostub/go"

# A release with binaries for linux/amd64, darwin/arm64 and windows/amd64.
releases="$work/releases"
mkdir -p "$releases/v1.0.0" "$work/payload"
echo released >"$work/payload/upds"
echo released >"$work/payload/upds.exe"
tar -czf "$releases/v1.0.0/upds_linux_amd64.tar.gz" -C "$work/payload" upds
tar -czf "$releases/v1.0.0/upds_darwin_arm64.tar.gz" -C "$work/payload" upds
tar -czf "$releases/v1.0.0/upds_windows_amd64.tar.gz" -C "$work/payload" upds.exe
sum() {
  if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
(cd "$releases/v1.0.0" && sum ./*.tar.gz | sed 's|\./||' >checksums.txt)

# run <name> <version> <os> <arch> <with go: yes|no>: runs install.sh, leaves status, bin and calls.
# TEMP_NAME names the temporary directory (default: tmp). ACTION_REF is the ref the action is
# used at. The job's Go settings are hostile on purpose.
run() {
  name=$1
  bin="$work/$name/bin"
  export CALLS="$work/$name/calls"
  temp="$work/$name/${TEMP_NAME:-tmp}"
  mkdir -p "$CALLS" "$temp"
  path="$stubs:$tools"
  if [ "$5" = yes ]; then
    path="$stubs:$gostub:$tools"
  fi
  status=0
  PATH="$path" UPDS_VERSION=$2 UPDS_ACTION_REF="${ACTION_REF:-}" FAKE_OS=$3 FAKE_ARCH=$4 UPDS_BIN="$bin" RUNNER_TEMP="$temp" \
    UPDS_RELEASES="stub:/" FAKE_RELEASES="$releases" \
    GOSUMDB=off GONOSUMDB='github.com/*' GOPRIVATE='github.com/*' GOINSECURE='*' GOFLAGS=-insecure GOPROXY=https://proxy.example \
    "$tools/bash" "$here/install.sh" >"$work/$name/output" 2>&1 || status=$?
}

check() {
  if ! eval "$2"; then
    echo "FAIL $name: $1"
    sed 's/^/    /' "$work/$name/output"
    failures=$((failures + 1))
  fi
}

run released-linux v1.0.0 Linux x86_64 no
check "exit status 0" '[ "$status" = 0 ]'
check "the released binary is installed" '[ "$(cat "$bin/upds")" = released ]'

run released-macos v1.0.0 Darwin arm64 no
check "the released binary is installed" '[ "$(cat "$bin/upds")" = released ]'

run released-windows v1.0.0 MINGW64_NT-10.0-20348 x86_64 no
check "upds.exe is installed" '[ "$(cat "$bin/upds.exe")" = released ]'

# A Windows runner's temporary directory has a drive colon and backslashes. GNU sha256sum marks
# the hash of such a file name and GNU tar reads the colon as a remote host, so neither may be
# given the path as a name.
TEMP_NAME='D:\a\_temp' run windows-temp-path v1.0.0 MINGW64_NT-10.0-20348 x86_64 no
check "exit status 0" '[ "$status" = 0 ]'
check "upds.exe is installed" '[ "$(cat "$bin/upds.exe")" = released ]'

run no-binary-for-platform v1.0.0 Linux aarch64 yes
check "exit status 0" '[ "$status" = 0 ]'
check "built from source at the same version" 'grep -q "install github.com/Eric-Jalal/upds/cmd/upds@v1.0.0" "$CALLS/go"'
check "says why" 'grep -q "building it from source" "$work/$name/output"'

run unknown-platform v1.0.0 FreeBSD amd64 yes
check "built from source" '[ "$(cat "$bin/upds")" = built ]'
check "no download is tried" '[ ! -f "$CALLS/curl" ]'

run release-not-published v9.9.9 Linux x86_64 yes
check "built from source" '[ "$(cat "$bin/upds")" = built ]'

run git-ref main Linux x86_64 yes
check "built from source at the ref" 'grep -q "upds@main" "$CALLS/go"'
check "no download is tried" '[ ! -f "$CALLS/curl" ]'
check "the build checks the public checksum database whatever the job set" \
  '[ "$(cat "$CALLS/go-env")" = "GOSUMDB=sum.golang.org GONOSUMDB= GOPRIVATE= GOINSECURE= GOFLAGS= GOENV=off GOPROXY=https://proxy.example" ]'

# No version asked for: the upds of the ref the action is used at.
ACTION_REF=v1.0.0 run version-of-the-action-release "" Linux x86_64 no
check "the released binary of that tag is installed" '[ "$(cat "$bin/upds")" = released ]'
check "it asked for that release" 'grep -q "stub://v1.0.0/upds_linux_amd64.tar.gz" "$CALLS/curl"'

ACTION_REF=3f2c1ab9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8 run version-of-the-action-commit "" Linux x86_64 yes
check "built from source at that commit" 'grep -q "upds@3f2c1ab9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8" "$CALLS/go"'

ACTION_REF=v1.0.0 run asked-version-wins main Linux x86_64 yes
check "the version asked for is used" 'grep -q "upds@main" "$CALLS/go"'

run local-action "" Linux x86_64 yes
check "an action without a ref builds main" 'grep -q "upds@main" "$CALLS/go"'

run source-without-go main Linux x86_64 no
check "fails" '[ "$status" != 0 ]'
check "says it needs Go" 'grep -q "needs Go" "$work/$name/output"'

# A tampered archive: the checksum no longer matches, with Go at hand to tempt a fallback.
echo tampered >"$work/payload/upds"
tar -czf "$releases/v1.0.0/upds_linux_amd64.tar.gz" -C "$work/payload" upds
run tampered-binary v1.0.0 Linux x86_64 yes
check "fails" '[ "$status" != 0 ]'
check "nothing is installed" '[ ! -e "$bin/upds" ]'
check "no build replaces it" '[ ! -f "$CALLS/go" ]'
check "names the checksum" 'grep -q "checksum" "$work/$name/output"'

# An archive the checksums file does not list.
grep -v darwin "$releases/v1.0.0/checksums.txt" >"$releases/v1.0.0/checksums.new"
mv "$releases/v1.0.0/checksums.new" "$releases/v1.0.0/checksums.txt"
run unlisted-binary v1.0.0 Darwin arm64 yes
check "fails" '[ "$status" != 0 ]'
check "nothing is installed" '[ ! -e "$bin/upds" ]'

if [ "$failures" -gt 0 ]; then
  echo "$failures checks failed"
  exit 1
fi
echo "install.sh: all checks passed"
