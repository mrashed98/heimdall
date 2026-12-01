#!/usr/bin/env bash
# Install syft, pinned and checksum-verified, into DIR.
#
#   scripts/install-syft.sh DIR
#
# Used by CI's `licenses` job and by both GitHub Actions (action.yml,
# .github/actions/gate). Checksums come from syft_<version>_checksums.txt on
# the syft GitHub release; bump the version and all four together.
set -euo pipefail
SYFT_VERSION=1.57.1
dir="${1:?usage: install-syft.sh DIR}"

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) asset=linux_amd64 sha=bf52519eb57f675d47c07d43213cb6dff6449f3d6d1147ff6701ed91f44eef0c ;;
  Linux/aarch64 | Linux/arm64) asset=linux_arm64 sha=aa3d3e07344f590bcce8d31043b752daa76c8a56c2aa34ceeee63c6168152582 ;;
  Darwin/arm64) asset=darwin_arm64 sha=e0a74a5d2688d1254b4e17b71f068a83215e3625f846265bf6614c7ba06f3a96 ;;
  Darwin/x86_64) asset=darwin_amd64 sha=2355758c1142982a67b309604c5d75effdbe638a57c771979ea8fd1a16656abc ;;
  *) echo "install-syft.sh: no pinned syft for $(uname -s)/$(uname -m)" >&2; exit 2 ;;
esac

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
curl -fsSL -o "$tmp/syft.tgz" \
  "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_${asset}.tar.gz"
if command -v sha256sum >/dev/null; then
  echo "${sha}  $tmp/syft.tgz" | sha256sum -c -
else
  echo "${sha}  $tmp/syft.tgz" | shasum -a 256 -c -
fi
tar -xzf "$tmp/syft.tgz" -C "$tmp" syft
mkdir -p "$dir"
mv "$tmp/syft" "$dir/syft"
