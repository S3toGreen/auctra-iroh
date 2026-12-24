#!/usr/bin/env bash
# Local pre-push smoke gate for auctra-iroh: mirrors ci.yml + the sdk-release
# check job so failures surface before pushing, not in GitHub Actions.
#
# The single-crate clippy pass matters: workspace builds unify features
# (host/ enables iroh-services), which can compile cfg-gated test code out
# and mask dead-code/type errors that the plain `-p auctra-iroh` build hits.
#
# Set SKIP_RELEASE=1 to skip the release-artifact build (slow on cold trees).
set -euo pipefail

cd "$(dirname "$0")/.."

step() { printf '\n==> %s\n' "$1"; }

step 'workflow action runtimes (no Node-20 actions)'
# Node-24 majors: upload-artifact >=v6, download-artifact >=v7, action-gh-release >=v3.
if grep -rnE 'upload-artifact@v[0-5]([^0-9]|$)|download-artifact@v[0-6]([^0-9]|$)|action-gh-release@v2([^0-9]|$)' .github/workflows/; then
    echo 'ci-local: Node-20 action reference found above — bump to the Node-24 major' >&2
    exit 1
fi

step 'release-assets path collection (action-gh-release workspace-relative globs)'
bash scripts/test-release-assets.sh

step 'format check'
cargo fmt --all -- --check

step 'clippy (workspace, unified features)'
cargo clippy --workspace --all-targets -- -D warnings

step 'clippy (client crate alone, no feature unification)'
cargo clippy -p auctra-iroh --all-targets -- -D warnings

step 'test client (default features)'
cargo test -p auctra-iroh

step 'test client (--features iroh-services)'
cargo test -p auctra-iroh --features iroh-services

step 'test client (--no-default-features)'
cargo test -p auctra-iroh --no-default-features

step 'test workspace (SDK + host sidecar)'
cargo test --workspace

step 'feature matrix check'
cargo check -p auctra-iroh --no-default-features
cargo check -p auctra-iroh --features iroh-services

if [ "${SKIP_RELEASE:-0}" != "1" ]; then
    step 'release artifacts build'
    cargo build --release --workspace
    test -f target/release/libauctra_iroh.so
    test -x target/release/auctra-iroh
else
    step 'release artifacts build (skipped: SKIP_RELEASE=1)'
fi

step 'ci-local verified'
