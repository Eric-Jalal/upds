#!/usr/bin/env bash
# Installs upds for the action into $UPDS_BIN.
#
# The version is $UPDS_VERSION, or else the ref the action itself is used at ($UPDS_ACTION_REF: a
# release tag, a branch or a commit), so the upds that runs always belongs to the action that
# runs it. An action used from a local path has no ref and gets main.
#
# For a release (vX.Y.Z) it takes the released binary for this platform and checks it against
# the release's checksums. Where a release has no binary for the platform, or the release cannot
# be reached, it builds that version from source, which needs Go (actions/setup-go). Any other
# git ref is always built from source.
#
# A binary whose checksum does not match is an error. It is never used and never replaced by a
# build.
set -euo pipefail

version=${UPDS_VERSION:-${UPDS_ACTION_REF:-main}}
bin=${UPDS_BIN:?UPDS_BIN is not set}
tmp=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
# The action sets UPDS_RELEASES itself, so nothing a workflow puts in the environment moves the
# download, and the checksums that vouch for it, to another place. Tests point it at a stand-in.
releases=${UPDS_RELEASES:-https://github.com/Eric-Jalal/upds/releases/download}
mkdir -p "$bin"

from_source() {
  if ! command -v go >/dev/null; then
    echo "::error::building upds $version from source needs Go (actions/setup-go)"
    exit 1
  fi
  # Whatever the job's environment or an earlier `go env -w` says, the module is checked against
  # the public checksum database. The proxy stays the job's choice: it cannot pass off other code.
  GOENV=off GOFLAGS="" GOSUMDB=sum.golang.org GONOSUMDB="" GONOSUMCHECK="" GOPRIVATE="" GONOPROXY="" GOINSECURE="" \
    GOBIN="$bin" go install "github.com/Eric-Jalal/upds/cmd/upds@$version"
}

if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  from_source
  exit 0
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) os="" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) arch="" ;;
esac
exe=upds
if [ "$os" = windows ]; then
  exe=upds.exe
fi
archive="upds_${os}_${arch}.tar.gz"

fetched=no
if [ -n "$os" ] && [ -n "$arch" ]; then
  # -q first: curl then reads no .curlrc.
  if curl -q -fsSL -o "$tmp/$archive" "$releases/$version/$archive" &&
    curl -q -fsSL -o "$tmp/upds-checksums.txt" "$releases/$version/checksums.txt"; then
    fetched=yes
  fi
fi
if [ "$fetched" = no ]; then
  echo "::notice::no released upds $version binary for this platform, building it from source"
  from_source
  exit 0
fi

# The archive is read from standard input below. A Windows runner's temporary directory is a
# path like D:\a\_temp: sha256sum marks the hash of a file name with a backslash, and tar takes
# a name with a colon for a remote host.
want=$(awk -v name="$archive" '$2 == name || $2 == "*" name {print $1}' <"$tmp/upds-checksums.txt")
if command -v sha256sum >/dev/null; then
  got=$(sha256sum <"$tmp/$archive" | awk '{print $1}')
else
  got=$(shasum -a 256 <"$tmp/$archive" | awk '{print $1}')
fi
if [ -z "$want" ] || [ "$want" != "$got" ]; then
  echo "::error::the checksum of $archive does not match the checksums.txt of release $version"
  exit 1
fi
tar -xzf - -C "$bin" "$exe" <"$tmp/$archive"
