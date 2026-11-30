#!/usr/bin/env bash
# Download a heimdall release binary into DIR and check it against the
# release's SHA256SUMS, for the GitHub Actions.
#
#   REPO=owner/name VERSION=v0.6.0|latest [GH_TOKEN=...] scripts/install-heimdall.sh DIR
#
# GH_TOKEN is needed only for a private repository. Linux runners only (the
# release publishes heimdall-linux-amd64 and -arm64).
set -euo pipefail
dir="${1:?usage: install-heimdall.sh DIR}"
: "${VERSION:=latest}"
[ -n "${REPO:-}" ] || {
  echo "install-heimdall.sh: REPO is empty; set the action's 'repository' input to owner/name (github.action_repository is empty when the action is used from a local path)." >&2
  exit 2
}
[ "$(uname -s)" = "Linux" ] || { echo "install-heimdall.sh: Linux runners only" >&2; exit 2; }
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "install-heimdall.sh: unsupported runner arch $(uname -m)" >&2; exit 2 ;;
esac
asset="heimdall-linux-${arch}"
if [ "$VERSION" = "latest" ]; then
  base="https://github.com/${REPO}/releases/latest/download"
else
  base="https://github.com/${REPO}/releases/download/${VERSION}"
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
# The token goes to curl on stdin, not on its command line.
fetch() {
  local url="$base/$1"
  if [ -n "${GH_TOKEN:-}" ]; then
    printf 'header = "Authorization: Bearer %s"\n' "$GH_TOKEN" | curl -fsSL -K - -o "$tmp/$1" "$url"
  else
    curl -fsSL -o "$tmp/$1" "$url"
  fi || {
    echo "install-heimdall.sh: could not download $url; check the 'repository' and 'version' inputs (a private repository also needs a token that can read it)." >&2
    exit 2
  }
}
fetch "$asset"
fetch SHA256SUMS
want="$(awk -v a="$asset" '$2 == a { print $1 }' "$tmp/SHA256SUMS")"
[ -n "$want" ] || { echo "install-heimdall.sh: $asset is not listed in $base/SHA256SUMS" >&2; exit 2; }
if command -v sha256sum >/dev/null; then
  got="$(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
else
  got="$(shasum -a 256 "$tmp/$asset" | cut -d' ' -f1)"
fi
[ "$got" = "$want" ] || {
  echo "install-heimdall.sh: $asset has SHA-256 $got, but SHA256SUMS says $want; not installing it." >&2
  exit 2
}
mkdir -p "$dir"
mv "$tmp/$asset" "$dir/heimdall"
chmod +x "$dir/heimdall"
