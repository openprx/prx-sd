#!/usr/bin/env bash
# Repository sample check (design P010-H 17.1): no committed file may have the SHA-256 of a corpus object
# or delivered archive listed in corpus-hashes.txt. Prints counts only; any hit fails.
#
# corpus-hashes.txt holds raw SHA-256 values, one per line, `#` for comments (Q5 decided). Its first
# non-comment directive `# mode: raw` is required; any other mode fails closed, because an HMAC list
# (17.1 option a) needs its own key handling and is not configured.
set -euo pipefail
# Never exit non-zero without a FAIL line (an unexpected command failure under -e lands here).
trap 'rc=$?; [ "$rc" -ne 0 ] && echo "check-repo-hashes: FAIL: unexpected error (exit $rc) at line $LINENO"; exit "$rc"' ERR

if [ "$#" -ne 0 ]; then
    echo "usage: tools/detection-bench/check-repo-hashes.sh (takes no arguments)" >&2
    exit 2
fi

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"
list=tools/detection-bench/corpus-hashes.txt

if [ ! -f "$list" ]; then
    echo "check-repo-hashes: FAIL: $list missing"
    exit 1
fi
if ! grep -qx '# mode: raw' "$list"; then
    echo "check-repo-hashes: FAIL: $list does not declare '# mode: raw'"
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    hasher=(sha256sum)
else
    hasher=(shasum -a 256)
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Corpus hashes: lower-cased, only well-formed 64-hex lines; anything else in the list is an error.
bad_lines=$(grep -v '^#' "$list" | grep -v '^[[:space:]]*$' | grep -cvE '^[0-9a-fA-F]{64}$' || true)
if [ "$bad_lines" -ne 0 ]; then
    echo "check-repo-hashes: FAIL: malformed_lines=$bad_lines in $list"
    exit 1
fi
# An empty list (comments only) is valid until the first snapshot is generated: tolerate zero matches.
{ grep -v '^#' "$list" || true; } | { grep -E '^[0-9a-fA-F]{64}$' || true; } | tr 'A-F' 'a-f' | sort -u >"$work/corpus"

# Hashes of every tracked file present in the working tree (the list itself is excluded).
files=0
: >"$work/repo"
while IFS= read -r -d '' f; do
    [ "$f" = "$list" ] && continue
    [ -f "$f" ] || continue
    files=$((files + 1))
    "${hasher[@]}" -- "$f" | awk '{print $1}' >>"$work/repo"
done < <(git ls-files -z)
sort -u -o "$work/repo" "$work/repo"

hits=$(comm -12 "$work/corpus" "$work/repo" | wc -l | tr -d ' ')
corpus=$(wc -l <"$work/corpus" | tr -d ' ')
echo "files=$files corpus_hashes=$corpus hits=$hits"
if [ "$hits" -ne 0 ]; then
    echo "check-repo-hashes: FAIL: $hits committed file(s) match a corpus hash"
    exit 1
fi
echo "check-repo-hashes: pass"
