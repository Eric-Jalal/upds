#!/usr/bin/env bash
# Installs upds for the action into $UPDS_BIN.
#
# Which upds: the version the workflow asked for ($UPDS_VERSION), or else the one the action
# itself came with, so the upds that runs always belongs to the action that runs it.
#
# * A release (vX.Y.Z), asked for or as the ref the action is used at ($UPDS_ACTION_REF): the
#   released binary for this platform, checked against the release's checksums. Where a release
#   has no binary for the platform, or cannot be reached, that version is built from source.
# * The action's own version when its ref is no release (a branch, a commit, a local path), or
#   when the action comes from a fork ($UPDS_ACTION_REPOSITORY), whose tags are not upstream's
#   releases: built from the repository the action came with ($UPDS_ACTION_SOURCE). No name has
#   to be resolved, so a branch called fix/something works too. A directory that is not the upds
#   module, such as the root of a repository the action was copied into, is not built.
# * Any other version asked for: `go install` of that git ref.
#
# Building needs Go (actions/setup-go) and checks every module against the public checksum
# database, sum.golang.org, reached directly or through the job's Go proxy. A binary whose
# checksum does not match is an error. It is never used and never replaced by a build.
set -euo pipefail

upstream=Eric-Jalal/upds
bin=${UPDS_BIN:?UPDS_BIN is not set}
tmp=${RUNNER_TEMP:-${TMPDIR:-/tmp}}
# The action sets UPDS_RELEASES itself, so nothing a workflow puts in the environment moves the
# download, and the checksums that vouch for it, to another place. Tests point it at a stand-in.
releases=${UPDS_RELEASES:-https://github.com/$upstream/releases/download}
mkdir -p "$bin"

lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

version=${UPDS_VERSION:-}
source_dir=""
download=yes
if [ -z "$version" ]; then
  version=${UPDS_ACTION_REF:-}
  source_dir=${UPDS_ACTION_SOURCE:-}
  if [ -z "$source_dir" ] || ! grep -Eq "^module github\.com/$upstream[[:space:]]*\$" "$source_dir/go.mod" 2>/dev/null; then
    source_dir=""
  fi
  repository=${UPDS_ACTION_REPOSITORY:-}
  if [ -n "$repository" ] && [ "$(lower "$repository")" != "$(lower "$upstream")" ]; then
    download=no
  fi
  if [ -z "$version" ] && [ -z "$source_dir" ]; then
    version=main
  fi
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

# Runs go for this runner and with every module checked against the public checksum database,
# whatever the job's environment or an earlier `go env -w` says. The proxy stays the job's
# choice, also one set with `go env -w`: under that check it cannot pass off other code.
checked_go() {
  local proxy
  proxy=$(go env GOPROXY)
  GOENV=off GOFLAGS="" GOPROXY="$proxy" GOSUMDB=sum.golang.org GONOSUMDB="" GONOSUMCHECK="" GOPRIVATE="" GONOPROXY="" GOINSECURE="" \
    GOOS="" GOARCH="" go "$@"
}

from_source() {
  if ! command -v go >/dev/null; then
    echo "::error::building upds from source needs Go (actions/setup-go)"
    exit 1
  fi
  if [ -n "$source_dir" ]; then
    (cd "$source_dir" && checked_go build -trimpath -buildvcs=false -o "$bin/$exe" ./cmd/upds)
  else
    GOBIN="$bin" checked_go install "github.com/$upstream/cmd/upds@$version"
  fi
}

if [ "$download" = no ] || [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  from_source
  exit 0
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
