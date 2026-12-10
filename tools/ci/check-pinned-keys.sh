#!/usr/bin/env bash
# The placement check of the pinned-key guard (P007-update-format 3.3, S8;
# B4 acceptance 2). Run from anywhere; CI runs it in the `check` job.
#
# clippy.toml disallows PinnedKeys::new, Pin::new, Keyring::from_table and the
# leak functions, so only an allow of clippy::disallowed_methods can reach
# them. This script checks where those allows are:
#
# 1. An `allow` or `expect` naming clippy::disallowed_methods (comments
#    removed, whitespace ignored, so split attributes and cfg_attr count) may
#    appear only
#    - by rule: in crates/updater/src/keys.rs, crates/crypto/src/pinned.rs,
#      files under a crate-level tests/ directory, crates/tui/src/gate_probe.rs,
#      and a file named tests.rs whose parent module declares it with
#      `#[cfg(test)]` on the line directly above `mod tests;` (an ungated
#      declaration makes it product code);
#    - or in a file listed in tools/ci/disallowed-methods-allow.txt, with
#      exactly the listed count. A listed file that is missing or whose count
#      differs fails, so the list cannot rot.
#    A `#[path = ...]` attribute or an `include!` naming a tests.rs file must
#    sit directly below `#[cfg(test)]`.
# 2. crates/updater/src/keys.rs names none of std::env, std::fs,
#    include_bytes!, include_str!, LazyLock, OnceLock, lazy_static.
# 3. No environment variable, config key or flag names a key: every hit of
#    (trusted|pinned|public|signing)[_-]?keys? in crates/**/*.rs outside
#    crates/crypto/, keys.rs, tests/ directories and tests.rs files must match
#    the fixed per-file counts below; a new hit fails until the list is
#    changed in review.
#
# `--self-test` copies the checked sources into a temporary tree, expects a
# clean run there, then plants one violation of each kind in turn and
# expects each to fail. CI runs both modes.
#
# Bash 3.2 compatible (macOS).
set -euo pipefail
export LC_ALL=C

script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
# CHECK_PINNED_ROOT: the tree to check (the self-test's copy); the repository
# root by default.
cd "${CHECK_PINNED_ROOT:-$(dirname "$0")/../..}"

list=tools/ci/disallowed-methods-allow.txt
pin_module=crates/updater/src/keys.rs
status=0

# Item 3: the reviewed hits, one `<file> <count>` per line.
item3_allowed='crates/models/src/fingerprint/verify.rs 4
crates/trust/src/trustdata.rs 14
crates/updater/src/lib.rs 1'

fail() {
    echo "check-pinned-keys: $*"
    status=1
}

rust_files() {
    find . \( -name target -o -name .git \) -prune -o -type f -name '*.rs' -print | sed 's|^\./||' | sort
}

# Number of allow or expect attributes naming the lint in a file.
count_allows() {
    perl -0777 -ne 's{//[^\n]*}{}g; s{\s+}{}g; my $n = () = /\b(?:allow|expect)\([^()]*?clippy::disallowed_methods/g; print $n' "$1"
}

# Whether a tests.rs file is declared `#[cfg(test)]` directly above
# `mod tests;` in its parent module, and nowhere without it.
gated_tests_module() {
    local dir gated=1 ungated=0 parent result
    dir=$(dirname "$1")
    for parent in "$dir/mod.rs" "$dir/lib.rs" "$dir/main.rs" "$dir.rs"; do
        [ -f "$parent" ] || continue
        result=$(perl -ne '
            if (/^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+tests\s*;\s*$/) {
                print(($prev =~ /^\s*#\[cfg\(test\)\]\s*$/) ? "g" : "u");
            }
            $prev = $_;' "$parent")
        case "$result" in *u*) ungated=1 ;; esac
        case "$result" in *g*) gated=0 ;; esac
    done
    [ "$gated" -eq 0 ] && [ "$ungated" -eq 0 ]
}

allowed_by_rule() {
    case "$1" in
        crates/updater/src/keys.rs | crates/crypto/src/pinned.rs | crates/tui/src/gate_probe.rs) return 0 ;;
        crates/*/tests/* | update-server/tests/* | fuzz/tests/* | tests/*) return 0 ;;
        tests.rs | */tests.rs) gated_tests_module "$1" ;;
        *) return 1 ;;
    esac
}

if [ "${1:-}" = "--self-test" ]; then
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    rust_files > "$tmp/files"
    while IFS= read -r f; do
        mkdir -p "$tmp/tree/$(dirname "$f")"
        cp "$f" "$tmp/tree/$f"
    done < "$tmp/files"
    mkdir -p "$tmp/tree/tools/ci"
    cp "$list" "$tmp/tree/$list"
    run() { CHECK_PINNED_ROOT="$tmp/tree" bash "$script" > "$tmp/run.log" 2>&1; }
    if ! run; then
        cat "$tmp/run.log"
        echo "check-pinned-keys self-test: the unchanged copy did not pass"
        exit 1
    fi
    # Each probe: <file> <text appended> <expected message part>.
    probe() {
        local file=$1 text=$2 expect=$3
        cp "$file" "$tmp/tree/$file.orig"
        printf '%b' "$text" >> "$tmp/tree/$file"
        if run || ! grep -q -- "$expect" "$tmp/run.log"; then
            cat "$tmp/run.log"
            echo "check-pinned-keys self-test: not caught: $expect in $file"
            exit 1
        fi
        mv "$tmp/tree/$file.orig" "$tmp/tree/$file"
        echo "check-pinned-keys self-test: caught: $expect in $file"
    }
    probe crates/updater/src/update.rs \
        '\n#[allow(clippy::disallowed_methods)]\nfn probe() {}\n' "crates/updater/src/update.rs carries 1"
    probe crates/updater/src/update.rs \
        '\n#[cfg_attr(test, allow(\n    clippy::disallowed_methods // split\n))]\nfn probe() {}\n' \
        "crates/updater/src/update.rs carries 1"
    probe crates/core/src/sigdb.rs \
        '\n#[allow(clippy::disallowed_methods)]\nfn probe() {}\n' "crates/core/src/sigdb.rs carries 3"
    probe "$list" 'crates/updater/src/gone.rs\t1\tprobe\n' "listed file missing: crates/updater/src/gone.rs"
    probe "$list" 'crates/updater/src/net.rs\t1\tprobe\n' "crates/updater/src/net.rs carries 0"
    probe "$pin_module" '\nfn probe() { let _ = std :: env :: var("X"); }\n' "names std::env"
    probe crates/updater/src/update.rs '\nconst PROBE: &str = "PRX_TRUSTED_KEYS";\n' "item 3 hits in crates/updater/src/update.rs"
    mkdir -p "$tmp/tree/crates/updater/src/probe"
    printf '#![allow(clippy::disallowed_methods)]\n' > "$tmp/tree/crates/updater/src/probe/tests.rs"
    printf 'mod tests;\n' > "$tmp/tree/crates/updater/src/probe/mod.rs"
    if run || ! grep -q "crates/updater/src/probe/tests.rs carries 1" "$tmp/run.log"; then
        cat "$tmp/run.log"
        echo "check-pinned-keys self-test: an ungated tests.rs was not caught"
        exit 1
    fi
    printf '#[cfg(test)]\nmod tests;\n' > "$tmp/tree/crates/updater/src/probe/mod.rs"
    if ! run; then
        cat "$tmp/run.log"
        echo "check-pinned-keys self-test: a gated tests.rs was refused"
        exit 1
    fi
    echo "check-pinned-keys self-test: caught: ungated tests.rs; gated tests.rs passes"
    printf '#[path = "probe/tests.rs"]\nmod other;\n' >> "$tmp/tree/crates/updater/src/lib.rs"
    if run || ! grep -q "names a tests.rs file without #\[cfg(test)\]" "$tmp/run.log"; then
        cat "$tmp/run.log"
        echo "check-pinned-keys self-test: an ungated #[path] to tests.rs was not caught"
        exit 1
    fi
    echo "check-pinned-keys self-test: caught: ungated #[path] to tests.rs"
    echo "check-pinned-keys self-test: ok"
    exit 0
fi

[ -f "$list" ] || { echo "check-pinned-keys: missing $list"; exit 1; }
[ -f "$pin_module" ] || { echo "check-pinned-keys: missing $pin_module"; exit 1; }

files=$(rust_files)

# Item 1: the list itself.
listed=$(grep -v '^#' "$list" | grep -v '^[[:space:]]*$' || true)
dupes=$(printf '%s\n' "$listed" | cut -f1 | sort | uniq -d)
[ -z "$dupes" ] || fail "duplicate lines in $list: $dupes"
while IFS="$(printf '\t')" read -r file count reason; do
    [ -n "$file" ] || continue
    case "$count" in '' | *[!0-9]*) fail "bad count for $file in $list" ; continue ;; esac
    [ -n "$reason" ] || fail "no reason for $file in $list"
    if [ ! -f "$file" ]; then
        fail "listed file missing: $file"
    elif allowed_by_rule "$file"; then
        fail "listed file is allowed by rule; remove its line: $file"
    fi
done <<EOF
$listed
EOF

# Item 1: every file.
while IFS= read -r f; do
    n=$(count_allows "$f")
    if [ "$n" != 0 ] && allowed_by_rule "$f"; then
        continue
    fi
    want=$(printf '%s\n' "$listed" | awk -F'\t' -v f="$f" '$1 == f { print $2 }')
    want=${want:-0}
    if [ "$n" != "$want" ]; then
        fail "$f carries $n allow(clippy::disallowed_methods), the list allows $want"
    fi
    # #[path] or include! naming a tests.rs file only under #[cfg(test)].
    # The attribute lines stacked directly above count as "directly above".
    bad=$(perl -ne '
        if (/#\s*\[\s*path\s*=\s*"(?:[^"]*[\/\\])?tests\.rs"/ || /include!\s*\(\s*"(?:[^"]*[\/\\])?tests\.rs"/) {
            print "$.\n" unless $gated;
        }
        if (/^\s*#\[cfg\(test\)\]\s*$/) { $gated = 1 }
        elsif (!/^\s*#\[/) { $gated = 0 }' "$f")
    [ -z "$bad" ] || fail "$f line $(echo "$bad" | tr '\n' ' ')names a tests.rs file without #[cfg(test)] directly above"
done <<EOF
$files
EOF

# Item 2: the pin module reads nothing at run or build time.
for pattern in 'std::env' 'std::fs' 'include_bytes!' 'include_str!' 'LazyLock' 'OnceLock' 'lazy_static'; do
    hit=$(P="$pattern" perl -0777 -ne 's{\s+}{}g; print "hit" if index($_, $ENV{P}) >= 0' "$pin_module")
    [ -z "$hit" ] || fail "$pin_module names $pattern"
done
grouped=$(perl -0777 -ne 's{\s+}{}g; print "hit" if /std::\{[^}]*\b(?:env|fs)\b/' "$pin_module")
[ -z "$grouped" ] || fail "$pin_module names std::env or std::fs in a grouped import"

# Item 3: names of keys outside the crypto crate, the pin module and tests.
item3=$(printf '%s\n' "$files" | grep '^crates/' | grep -v '^crates/crypto/' | grep -v "^$pin_module\$" \
    | grep -v '/tests/' | grep -v '/tests\.rs$' | grep -v '^tests\.rs$' || true)
while IFS= read -r f; do
    [ -n "$f" ] || continue
    n=$(grep -c -i -E '(trusted|pinned|public|signing)[_-]?keys?([^A-Za-z0-9_]|$)' "$f" || true)
    want=$(printf '%s\n' "$item3_allowed" | awk -v f="$f" '$1 == f { print $2 }')
    want=${want:-0}
    if [ "$n" != "$want" ]; then
        grep -n -i -E '(trusted|pinned|public|signing)[_-]?keys?([^A-Za-z0-9_]|$)' "$f" | sed "s|^|  $f:|"
        fail "item 3 hits in $f: $n, the reviewed list allows $want"
    fi
done <<EOF
$item3
EOF
while read -r f _; do
    [ -f "$f" ] || fail "item 3 list names a missing file: $f"
done <<EOF
$item3_allowed
EOF

if [ "$status" -eq 0 ]; then
    echo "check-pinned-keys: ok"
fi
exit "$status"
