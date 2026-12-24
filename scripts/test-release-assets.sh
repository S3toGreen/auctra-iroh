#!/usr/bin/env bash
# Regression test for the action-gh-release@v3 path-resolution failure:
# `Pattern './SHA256SUMS' does not match any files.`
#
# Recreates the release-assets layout in a temp workspace, runs the real
# collect script, then checks every emitted pattern the same way v3 does
# (glob relative to GITHUB_WORKSPACE, not the step's cwd).
set -euo pipefail

cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/release-assets"
for name in linux-x86_64.tar.gz macos.tar.gz android-arm64.tar.gz; do
  printf 'stub %s\n' "$name" > "$tmp/release-assets/auctra-iroh-sdk-0.1.3-$name"
done
printf 'stub windows\n' > "$tmp/release-assets/auctra-iroh-sdk-0.1.3-windows-x86_64.zip"

(
  cd "$tmp"
  GITHUB_OUTPUT="$tmp/output" bash "$OLDPWD/scripts/collect-release-assets.sh" release-assets >/dev/null
)

patterns="$(sed -n '/^files<<EOF$/,/^EOF$/p' "$tmp/output" | sed '1d;$d')"
test -n "$patterns"

(
  cd "$tmp"
  while IFS= read -r pattern; do
    # v3's patternFiles(): bare basenames are taken directly, everything else
    # is globbed from the workflow workspace root.
    if [[ "$pattern" =~ ^[a-z0-9_-][a-z0-9_.-]*$ ]]; then
      test -f "$pattern"
    else
      compgen -G "$pattern" >/dev/null
    fi
  done <<< "$patterns"
)

# SHA256SUMS lines must be bare file names (verifiable in the download dir),
# while the emitted upload patterns stay workspace-relative.
grep -q '  auctra-iroh-sdk-0.1.3-linux-x86_64.tar.gz$' "$tmp/release-assets/SHA256SUMS"
grep -q '  auctra-iroh-sdk-0.1.3-windows-x86_64.zip$' "$tmp/release-assets/SHA256SUMS"
! grep -q 'release-assets/' "$tmp/release-assets/SHA256SUMS"
# And the checksums must actually verify from inside the assets directory.
(cd "$tmp/release-assets" && sha256sum -c SHA256SUMS >/dev/null)
printf 'emitted patterns:\n%s\n' "$patterns"
echo 'release-assets test OK'
