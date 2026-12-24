#!/usr/bin/env bash
# Collect downloaded SDK archives for softprops/action-gh-release@v3.
#
# action-gh-release resolves `files` globs relative to GITHUB_WORKSPACE (not
# the cwd of the step that generated the list). Emitting `./...` paths after
# `cd release-assets` makes every pattern unmatched and fails the publish with
# `Pattern './SHA256SUMS' does not match any files`. Keep all paths relative
# to the workspace root; the action uploads by basename.
set -euo pipefail

assets_dir="${1:-release-assets}"
output="${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"

test -d "$assets_dir"
# Hash from inside the assets dir so SHA256SUMS carries bare file names:
# consumers download the archives + SHA256SUMS into one directory and run
# `sha256sum -c SHA256SUMS` there.
(
  cd "$assets_dir"
  find . -type f \( -name '*.tar.gz' -o -name '*.zip' \) -printf '%P\0' \
    | LC_ALL=C sort -z \
    | xargs -0 sha256sum > SHA256SUMS
)
cat "$assets_dir/SHA256SUMS"

files=$(find "$assets_dir" -type f \
  \( -name '*.tar.gz' -o -name '*.zip' -o -name 'SHA256SUMS' \) | LC_ALL=C sort)
test -n "$files"
{
  echo "files<<EOF"
  echo "$files"
  echo "EOF"
} >> "$output"
