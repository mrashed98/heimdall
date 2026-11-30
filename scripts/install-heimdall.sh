#!/usr/bin/env bash
# Download a heimdall release binary into DIR, for the GitHub Actions.
#
#   REPO=owner/name VERSION=v0.6.0|latest GH_TOKEN=... scripts/install-heimdall.sh DIR
#
# Linux runners only (the release publishes heimdall-linux-amd64 and -arm64).
set -euo pipefail
dir="${1:?usage: install-heimdall.sh DIR}"
: "${VERSION:=latest}"
[ -n "${REPO:-}" ] || {
  echo "heimdall action: the 'repository' input is empty (github.action_repository is not set for local or some runner uses). Set repository: owner/name." >&2
  exit 2
}
[ "$(uname -s)" = "Linux" ] || { echo "heimdall action: Linux runners only" >&2; exit 2; }
case "$(uname -m)" in
  x86_64) arch=amd64 ;;
  aarch64 | arm64) arch=arm64 ;;
  *) echo "heimdall action: unsupported runner arch $(uname -m)" >&2; exit 2 ;;
esac
asset="heimdall-linux-${arch}"
if [ "$VERSION" = "latest" ]; then
  url="https://github.com/${REPO}/releases/latest/download/${asset}"
else
  url="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
fi
mkdir -p "$dir"
auth=()
[ -n "${GH_TOKEN:-}" ] && auth=(-H "Authorization: Bearer ${GH_TOKEN}")
curl -fsSL ${auth[@]+"${auth[@]}"} -o "$dir/heimdall" "$url"
chmod +x "$dir/heimdall"
