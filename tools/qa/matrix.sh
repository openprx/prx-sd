#!/usr/bin/env bash
# Split QA matrix runner for Sylvode SD (Q1).
#
# Usage:
#   bash tools/qa/matrix.sh <lane>
# Lanes:
#   v00_release_no_hooks | v01_restricted_mount | v02_trusted_non_root | v04_privileged_linux

set -euo pipefail

LANE="${1:-}"
if [ -z "$LANE" ]; then
    echo "usage: $0 <v00_release_no_hooks|v01_restricted_mount|v02_trusted_non_root|v04_privileged_linux>" >&2
    exit 2
fi

run_v00() {
    git rev-parse HEAD
    rustc -Vv
    cargo fmt --all -- --check
    cargo check --workspace --locked
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo build --locked -p sd
    # Verify default build excludes test-hooks
    if cargo tree -p sd --locked -f "{p} {f}" | grep -q "test-hooks"; then
        echo "ERROR: default sd build must not enable test-hooks" >&2
        exit 1
    fi
}

run_v01() {
    cargo test --locked -p sd --test data_dir_trust
    cargo test --locked -p sd --test cli_integration strict_exit_
    cargo test --locked -p sd --test cli_integration report_accepts_json_object
    cargo test --locked -p sd --test cli_integration daemon_update_hours_zero
}

run_v02() {
    # Trusted tmpdir preflight: failure indicates environment block, never silently skipped.
    if ! cargo test --locked -p prx-sd-core --lib datadir::tests::test_environment_temporary_directory_is_trusted; then
        echo "BLOCKED: test environment temporary directory is not trusted" >&2
        exit 3
    fi
    for named in \
        "limits::tests::region_scan_uses_the_per_file_limits" \
        "orchestrator_tests::hash_engine_finds_sha1_and_sized_md5_entries" \
        "orchestrator_tests::hash_short_circuit_policy" \
        "orchestrator_tests::oversized_known_bad_object_is_malicious"
    do
        cargo test --locked -p prx-sd-core "$named" -- --exact
    done
    cargo test --workspace --locked --no-fail-fast
}

run_v04() {
    if [ "$(uname -s)" != "Linux" ]; then
        echo "BLOCKED: v04_privileged_linux requires Linux" >&2
        exit 3
    fi
    cargo build --release --locked -p sd --features ebpf
}

case "$LANE" in
    v00_release_no_hooks) run_v00 ;;
    v01_restricted_mount) run_v01 ;;
    v02_trusted_non_root) run_v02 ;;
    v04_privileged_linux) run_v04 ;;
    *)
        echo "unknown lane: $LANE" >&2
        exit 2
        ;;
esac
