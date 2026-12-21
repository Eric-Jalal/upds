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
for tool in bash awk tar gzip mkdir cat cp rm grep tr sha256sum shasum; do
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
# go install <module>@<version> writes $GOBIN/upds, go build ... -o <file> writes that file. Both
# record their arguments, the directory they ran in and the Go settings they saw. go env GOPROXY
# answers with the proxy of the job: $CONFIGURED_PROXY stands for one set with `go env -w`.
gostub="$work/gostub"
mkdir -p "$gostub"
cat >"$gostub/go" <<'EOF'
#!/usr/bin/env bash
if [ "$1" = env ]; then
  echo "${CONFIGURED_PROXY:-$GOPROXY}"
  exit 0
fi
echo "$*" >>"$CALLS/go"
echo "$PWD" >"$CALLS/go-dir"
echo "GOSUMDB=$GOSUMDB GONOSUMDB=$GONOSUMDB GOPRIVATE=$GOPRIVATE GOINSECURE=$GOINSECURE GOFLAGS=$GOFLAGS GOENV=$GOENV GOPROXY=$GOPROXY GOOS=$GOOS GOARCH=$GOARCH" >"$CALLS/go-env"
out="$GOBIN/upds"
while [ $# -gt 0 ]; do
  if [ "$1" = -o ]; then
    out=$2
  fi
  shift
done
echo built >"$out"
EOF
chmod +x "$stubs/uname" "$stubs/curl" "$gostub/go"

# A release with binaries for linux/amd64, darwin/arm64 and windows/amd64. Its version is one
# the real project will not reach soon, so it is never mistaken for a pin of a real release.
rel=v90.0.0
releases="$work/releases"
mkdir -p "$releases/$rel" "$work/payload"
echo released >"$work/payload/upds"
echo released >"$work/payload/upds.exe"
tar -czf "$releases/$rel/upds_linux_amd64.tar.gz" -C "$work/payload" upds
tar -czf "$releases/$rel/upds_darwin_arm64.tar.gz" -C "$work/payload" upds
tar -czf "$releases/$rel/upds_windows_amd64.tar.gz" -C "$work/payload" upds.exe
sum() {
  if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
(cd "$releases/$rel" && sum ./*.tar.gz | sed 's|\./||' >checksums.txt)

# The repository an action comes with. PWD of the build is compared with its real path.
mkdir -p "$work/action-source"
action_source=$(cd "$work/action-source" && pwd -P)
echo "module github.com/Eric-Jalal/upds" >"$action_source/go.mod"

# run <name> <version> <os> <arch> <with go: yes|no>: runs install.sh, leaves status, bin and calls.
# Set before the call: ACTION_REF, the ref the action is used at, ACTION_REPOSITORY, where it
# comes from, ACTION_SOURCE, the repository it came with, TEMP_NAME, the name of the temporary
# directory, CONFIGURED_PROXY, a proxy set with `go env -w`. The job's Go settings are hostile
# on purpose, and it cross-compiles for another platform.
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
  PATH="$path" UPDS_VERSION=$2 UPDS_ACTION_REF="${ACTION_REF:-}" UPDS_ACTION_SOURCE="${ACTION_SOURCE:-}" \
    UPDS_ACTION_REPOSITORY="${ACTION_REPOSITORY:-}" CONFIGURED_PROXY="${CONFIGURED_PROXY:-}" \
    FAKE_OS=$3 FAKE_ARCH=$4 UPDS_BIN="$bin" RUNNER_TEMP="$temp" \
    UPDS_RELEASES="stub:/" FAKE_RELEASES="$releases" \
    GOSUMDB=off GONOSUMDB='github.com/*' GOPRIVATE='github.com/*' GOINSECURE='*' GOFLAGS=-insecure GOPROXY=https://proxy.example \
    GOOS=plan9 GOARCH=mips \
    "$tools/bash" "$here/install.sh" >"$work/$name/output" 2>&1 || status=$?
}

check() {
  if ! eval "$2"; then
    echo "FAIL $name: $1"
    sed 's/^/    /' "$work/$name/output"
    failures=$((failures + 1))
  fi
}

built_from_action_source() {
  [ "$(cd "$(cat "$CALLS/go-dir")" && pwd -P)" = "$action_source" ] && grep -q "^build " "$CALLS/go"
}

# --- a release the workflow asks for ---

run released-linux $rel Linux x86_64 no
check "exit status 0" '[ "$status" = 0 ]'
check "the released binary is installed" '[ "$(cat "$bin/upds")" = released ]'

run released-macos $rel Darwin arm64 no
check "the released binary is installed" '[ "$(cat "$bin/upds")" = released ]'

run released-windows $rel MINGW64_NT-10.0-20348 x86_64 no
check "upds.exe is installed" '[ "$(cat "$bin/upds.exe")" = released ]'

# A Windows runner's temporary directory has a drive colon and backslashes. GNU sha256sum marks
# the hash of such a file name and GNU tar reads the colon as a remote host, so neither may be
# given the path as a name.
TEMP_NAME='D:\a\_temp' run windows-temp-path $rel MINGW64_NT-10.0-20348 x86_64 no
check "exit status 0" '[ "$status" = 0 ]'
check "upds.exe is installed" '[ "$(cat "$bin/upds.exe")" = released ]'

run no-binary-for-platform $rel Linux aarch64 yes
check "exit status 0" '[ "$status" = 0 ]'
check "built from source at the same version" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@$rel\$" "$CALLS/go"'
check "says why" 'grep -q "building it from source" "$work/$name/output"'

run unknown-platform $rel FreeBSD amd64 yes
check "built from source" '[ "$(cat "$bin/upds")" = built ]'
check "no download is tried" '[ ! -f "$CALLS/curl" ]'

run release-not-published v91.0.0 Linux x86_64 yes
check "built from source" '[ "$(cat "$bin/upds")" = built ]'

# --- a git ref the workflow asks for ---

run git-ref main Linux x86_64 yes
check "built from source at the ref" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@main\$" "$CALLS/go"'
check "no download is tried" '[ ! -f "$CALLS/curl" ]'
check "the build checks the public checksum database and builds for this runner, whatever the job set" \
  '[ "$(cat "$CALLS/go-env")" = "GOSUMDB=sum.golang.org GONOSUMDB= GOPRIVATE= GOINSECURE= GOFLAGS= GOENV=off GOPROXY=https://proxy.example GOOS= GOARCH=" ]'

# A proxy the runner's owner set with `go env -w` is still the proxy of the build.
CONFIGURED_PROXY=https://mirror.corp run configured-proxy main Linux x86_64 yes
check "the build uses the configured proxy" 'grep -q " GOPROXY=https://mirror.corp " "$CALLS/go-env"'
check "and still the public checksum database" 'grep -q "^GOSUMDB=sum.golang.org " "$CALLS/go-env"'

run source-without-go main Linux x86_64 no
check "fails" '[ "$status" != 0 ]'
check "says it needs Go" 'grep -q "needs Go" "$work/$name/output"'

ACTION_REF=$rel ACTION_SOURCE="$action_source" run asked-version-wins main Linux x86_64 yes
check "the version asked for is installed" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@main\$" "$CALLS/go"'

# --- no version asked for: the upds the action came with ---

ACTION_REF=$rel ACTION_SOURCE="$action_source" run action-at-a-release "" Linux x86_64 no
check "the released binary of that tag is installed" '[ "$(cat "$bin/upds")" = released ]'
check "it asked for that release" 'grep -q "stub://$rel/upds_linux_amd64.tar.gz" "$CALLS/curl"'

ACTION_REF=$rel ACTION_SOURCE="$action_source" run action-at-a-release-without-binary "" Linux aarch64 yes
check "built from the action's own source" built_from_action_source
check "the build is installed" '[ "$(cat "$bin/upds")" = built ]'

ACTION_REF=3f2c1ab9d0e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8 ACTION_SOURCE="$action_source" run action-at-a-commit "" Linux x86_64 yes
check "built from the action's own source" built_from_action_source
check "no download is tried" '[ ! -f "$CALLS/curl" ]'

# Go cannot resolve a branch name with a slash, so the name must never reach it.
ACTION_REF=fix/installer ACTION_SOURCE="$action_source" run action-at-a-branch-with-a-slash "" Linux x86_64 yes
check "exit status 0" '[ "$status" = 0 ]'
check "built from the action's own source" built_from_action_source
check "the branch name is not given to go" '! grep -q "fix/installer" "$CALLS/go"'
check "the build checks the public checksum database, for this runner" \
  'grep -q "^GOSUMDB=sum.golang.org GONOSUMDB= .* GOOS= GOARCH=\$" "$CALLS/go-env"'

ACTION_SOURCE="$action_source" run action-from-a-local-path "" MINGW64_NT-10.0-20348 x86_64 yes
check "built from the action's own source" built_from_action_source
check "as upds.exe" '[ "$(cat "$bin/upds.exe")" = built ]'

run no-ref-and-no-source "" Linux x86_64 yes
check "falls back to main" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@main\$" "$CALLS/go"'

ACTION_REF=feature ACTION_SOURCE="$work/not-a-repository" run source-that-is-no-repository "" Linux x86_64 yes
check "the ref is installed with go install" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@feature\$" "$CALLS/go"'

# The action copied into another Go repository and used from there: two directories up is that
# repository, which is not upds and must not be built.
mkdir -p "$work/other-repository"
echo "module example.com/other" >"$work/other-repository/go.mod"
ACTION_SOURCE="$work/other-repository" run copied-into-another-repository "" Linux x86_64 yes
check "upstream main is installed" 'grep -q "^install github.com/Eric-Jalal/upds/cmd/upds@main\$" "$CALLS/go"'
check "nothing is built in the other repository" '! grep -q "^build " "$CALLS/go"'

# A checkout on Windows can give go.mod carriage returns.
mkdir -p "$work/crlf-source"
crlf_source=$(cd "$work/crlf-source" && pwd -P)
printf 'module github.com/Eric-Jalal/upds\r\n\r\ngo 1.26.0\r\n' >"$crlf_source/go.mod"
ACTION_SOURCE="$crlf_source" run source-with-carriage-returns "" Linux x86_64 yes
check "built from that source" '[ "$(cd "$(cat "$CALLS/go-dir")" && pwd -P)" = "$crlf_source" ] && grep -q "^build " "$CALLS/go"'

# A fork's own tag is not an upstream release: the fork gets what it holds.
ACTION_REPOSITORY=someone/upds ACTION_REF=$rel ACTION_SOURCE="$action_source" run fork-at-its-own-tag "" Linux x86_64 yes
check "built from the fork's own source" built_from_action_source
check "no upstream binary is downloaded" '[ ! -f "$CALLS/curl" ]'

ACTION_REPOSITORY=eric-jalal/UPDS ACTION_REF=$rel ACTION_SOURCE="$action_source" run upstream-in-other-letter-case "" Linux x86_64 no
check "the released binary is installed" '[ "$(cat "$bin/upds")" = released ]'

# --- checksums ---

# A tampered archive: the checksum no longer matches, with Go at hand to tempt a fallback.
echo tampered >"$work/payload/upds"
tar -czf "$releases/$rel/upds_linux_amd64.tar.gz" -C "$work/payload" upds
ACTION_SOURCE="$action_source" run tampered-binary $rel Linux x86_64 yes
check "fails" '[ "$status" != 0 ]'
check "nothing is installed" '[ ! -e "$bin/upds" ]'
check "no build replaces it" '[ ! -f "$CALLS/go" ]'
check "names the checksum" 'grep -q "checksum" "$work/$name/output"'

# An archive the checksums file does not list.
grep -v darwin "$releases/$rel/checksums.txt" >"$releases/$rel/checksums.new"
mv "$releases/$rel/checksums.new" "$releases/$rel/checksums.txt"
run unlisted-binary $rel Darwin arm64 yes
check "fails" '[ "$status" != 0 ]'
check "nothing is installed" '[ ! -e "$bin/upds" ]'

if [ "$failures" -gt 0 ]; then
  echo "$failures checks failed"
  exit 1
fi
echo "install.sh: all checks passed"
