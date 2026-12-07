#!/usr/bin/env bash
# The allow-exemption check of the path-call check (P002 batch 1e design
# 14.7 item 2). Run from anywhere; CI runs it in the `check` job.
#
# The path-call check (clippy with tools/path-call-check/clippy.toml) is
# only as strong as the `#![deny(clippy::disallowed_methods)]` it relies on:
# an `allow` or `expect` of that lint, or of a group that contains it
# (`clippy::all`, `clippy::style`), or of `warnings`, silences it. This script
# fails when a production source file in a checked directory names any of
# them more often than tools/path-call-check/exemptions.txt allows.
#
# - Every `*.rs` file under the checked directories is read, except unit
#   test files (`*_tests.rs`), which are not compiled into the library.
# - Whitespace is removed before counting, so an attribute split over
#   several lines, `clippy :: all` and `cfg_attr(.., allow(..))` are counted
#   like any other. An exact `#![deny(clippy::disallowed_methods)]` is not
#   counted.
# - A `*_tests.rs` file must be included only under `#[cfg(test)]`, so the
#   naming convention cannot hide production code from this script.
# - A `#[path = ..]` attribute may name only a file in the same directory.
# - An exemption line for a file that does not exist fails too.
# - Batch 1e-4 adds two single files whose modules carry the deny, the SDK
#   settings and the TUI preferences; a missing one fails.
#
# `--self-test` proves the check catches a silencing attribute in each of
# the single files: it copies the checked sources and the exemption list
# into a temporary tree, expects a clean run there, then adds
# `#[allow(clippy::disallowed_methods)]` to a function in each single file
# in turn and expects the run to fail. CI runs both modes.
#
# Bash 3.2 compatible (macOS).
set -euo pipefail
export LC_ALL=C

script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
# CHECK_ALLOWS_ROOT: the tree to check (the self-test's copy); the
# repository root by default.
cd "${CHECK_ALLOWS_ROOT:-$(dirname "$0")/../..}"

dirs=(crates/safefs/src crates/quarantine/src)
single_files=(crates/sdk/src/settings.rs crates/tui/src/prefs.rs)
list=tools/path-call-check/exemptions.txt
status=0

if [ "${1:-}" = "--self-test" ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    for d in "${dirs[@]}"; do
        mkdir -p "$tmp/$d"
        cp -R "$d/." "$tmp/$d/"
    done
    for f in "${single_files[@]}" "$list"; do
        mkdir -p "$tmp/$(dirname "$f")"
        cp "$f" "$tmp/$f"
    done
    if ! CHECK_ALLOWS_ROOT="$tmp" bash "$script" > "$tmp/baseline.log" 2>&1; then
        cat "$tmp/baseline.log"
        echo "check-allows self-test: the unchanged copy did not pass"
        exit 1
    fi
    for f in "${single_files[@]}"; do
        cp "$f" "$tmp/$f"
        printf '\n#[allow(clippy::disallowed_methods)]\nfn check_allows_self_test_probe() {}\n' >> "$tmp/$f"
        if CHECK_ALLOWS_ROOT="$tmp" bash "$script" > "$tmp/probe.log" 2>&1 \
            || ! grep -q "check-allows: $f names a silencing lint attribute" "$tmp/probe.log"; then
            cat "$tmp/probe.log"
            echo "check-allows self-test: an allow added to $f was not caught"
            exit 1
        fi
        cp "$f" "$tmp/$f"
        echo "check-allows self-test: an allow in $f is caught"
    done
    echo "check-allows self-test: ok"
    exit 0
fi

for f in "${single_files[@]}"; do
    if [ ! -f "$f" ]; then
        echo "check-allows: checked file missing: $f"
        status=1
    fi
done

expected() {
    awk -F'\t' -v f="$1" '!/^#/ && NF >= 2 && $1 == f { print $2; found = 1; exit } END { if (!found) print 0 }' "$list"
}

count() {
    tr -d '[:space:]' < "$1" \
        | sed 's/#!\[deny(clippy::disallowed_methods)\]//g' \
        | { grep -oE 'clippy::disallowed_methods|clippy::(all|style)([^A-Za-z0-9_]|$)|(allow|expect)\(warnings' || true; } \
        | wc -l | tr -d ' '
}

files=$({ find "${dirs[@]}" -name '*.rs' ! -name '*_tests.rs'; for f in "${single_files[@]}"; do if [ -f "$f" ]; then echo "$f"; fi; done; } | sort)

for f in $files; do
    have=$(count "$f")
    want=$(expected "$f")
    if [ "$have" != "$want" ]; then
        echo "check-allows: $f names a silencing lint attribute $have time(s), exemptions.txt allows $want:"
        grep -nE 'disallowed_methods|clippy[[:space:]]*::|warnings' "$f" | grep -v '^[0-9]*:[[:space:]]*#!\[deny(clippy::disallowed_methods)\][[:space:]]*$' || true
        status=1
    fi
done

while IFS="$(printf '\t')" read -r file _rest; do
    case "$file" in '' | '#'*) continue ;; esac
    if [ ! -f "$file" ]; then
        echo "check-allows: exemptions.txt names a file that does not exist: $file"
        status=1
    fi
done < "$list"

for t in $(find "${dirs[@]}" -name '*_tests.rs' | sort); do
    dir=$(dirname "$t")
    base=$(basename "$t")
    stem=${base%.rs}
    # Every line that includes the file: a `#[path = "<base>"]` attribute or
    # a `mod <stem>` declaration. Each needs `#[cfg(test)]` within the three
    # lines before it.
    refs=$(grep -nE "\"$base\"|(^|[^A-Za-z0-9_])mod[[:space:]]+$stem([^A-Za-z0-9_]|$)" "$dir"/*.rs || true)
    while IFS= read -r ref; do
        [ -n "$ref" ] || continue
        src=${ref%%:*}
        rest=${ref#*:}
        line=${rest%%:*}
        from=$((line > 3 ? line - 3 : 1))
        if ! sed -n "${from},${line}p" "$src" | grep -q '#\[cfg(test)\]'; then
            echo "check-allows: $t is included without #[cfg(test)] at $src:$line"
            status=1
        fi
    done <<EOF
$refs
EOF
done

paths=$(grep -nE '#\[path[[:space:]]*=' $files $(find "${dirs[@]}" -name '*_tests.rs') | grep -E '"[^"]*(/|\\)[^"]*"' || true)
if [ -n "$paths" ]; then
    echo "check-allows: a #[path] attribute names a file outside its directory:"
    echo "$paths"
    status=1
fi

if [ "$status" -eq 0 ]; then
    echo "check-allows: ok ($(echo "$files" | wc -l | tr -d ' ') files)"
fi
exit "$status"
