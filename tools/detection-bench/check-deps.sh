#!/usr/bin/env bash
# Dependency separation of the detection-quality harness packages (design P010-H 4.4, M5).
#
# Every query uses `-e normal,build --target all`: it covers what ships in the binaries on every target
# and ignores dev-dependencies (R2-F3).
#
# Pass and fail: for `cargo tree -i`, an empty output and the error "package ID specification ... did not
# match any packages" both mean the crate is absent and pass. Any printed path fails. Any other error fails.
#
# The workspace `reqwest` is declared with `default-features = false` and `json, rustls-tls` only, without
# `gzip`, `brotli`, `deflate` or `zstd` (root Cargo.toml). `flate2` therefore stays out of the fetcher only
# while those features stay off; the `flate2` query below catches a change.
set -euo pipefail

cd "$(dirname "$0")/../.."

fail=0

# absent <package> <crate>: the crate must not be reachable from the package through normal or build edges.
errf=$(mktemp)
trap 'rm -f "$errf"' EXIT

absent() {
    local pkg=$1 crate=$2 out rc
    set +e
    out=$(cargo tree --locked -e normal,build --target all -i "$crate" -p "$pkg" 2>"$errf")
    rc=$?
    set -e
    if [ -n "$out" ]; then
        echo "FAIL: $crate reachable from $pkg:"
        printf '%s\n' "$out"
        fail=1
    elif [ "$rc" -eq 0 ] || grep -q 'did not match any packages' "$errf"; then
        echo "ok: $crate absent from $pkg"
    else
        echo "FAIL: cargo tree error for $pkg / $crate:"
        cat "$errf"
        fail=1
    fi
}

for c in zip aes flate2 miniz_oxide zune-inflate tar; do absent detection-bench-fetch "$c"; done
for c in reqwest hyper ureq h2; do absent detection-bench-scan "$c"; done
for c in zip aes reqwest hyper ureq; do absent detection-bench-tool "$c"; done
for c in zip aes tar reqwest hyper ureq; do absent detection-bench-schema "$c"; done
for c in zip aes tar reqwest hyper ureq h2; do absent detection-bench-selfcheck "$c"; done
for c in zip aes tar reqwest hyper ureq h2; do absent detection-bench-allowlist "$c"; done
for c in zip aes tar reqwest hyper ureq; do absent detection-bench-frame "$c"; done

# No prx-sd-* crate in the scan package.
set +e
tree=$(cargo tree --locked -e normal,build --target all -p detection-bench-scan --prefix none 2>&1)
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    echo "FAIL: cargo tree error for detection-bench-scan:"
    printf '%s\n' "$tree"
    fail=1
elif printf '%s\n' "$tree" | grep -q '^prx-sd-'; then
    echo "FAIL: prx-sd-* crate in detection-bench-scan:"
    printf '%s\n' "$tree" | grep '^prx-sd-'
    fail=1
else
    echo "ok: no prx-sd-* crate in detection-bench-scan"
fi

# `zip` may appear in the fetch package only under [dev-dependencies] (AES fixtures for the walker tests).
manifest=tools/detection-bench/fetch/Cargo.toml
bad_sections=$(awk '
    /^\[/ { section = $0; next }
    /^[[:space:]]*zip[[:space:]]*=/ || /^[[:space:]]*zip\.workspace/ {
        if (section != "[dev-dependencies]") print section
    }
' "$manifest")
if [ -n "$bad_sections" ]; then
    echo "FAIL: zip declared outside [dev-dependencies] in $manifest: $bad_sections"
    fail=1
else
    echo "ok: zip only in [dev-dependencies] of $manifest"
fi

if [ "$fail" -ne 0 ]; then
    echo "check-deps: FAIL"
    exit 1
fi
echo "check-deps: pass"
