#!/usr/bin/env bash
# False-positive sweep: scan the host's own Mach-O / ELF files with an `sd`
# binary and write one TSV row per file. See README.md.
set -euo pipefail

usage() {
    echo "usage: $0 --sd <sd-binary> --root <dir> [--root <dir> ...] --kind macho|elf|all --out <file.tsv> [--data-dir <dir>]" >&2
    exit 2
}

sd=""
kind=""
out=""
data_dir=""
roots=()
while [ $# -gt 0 ]; do
    case "$1" in
        --sd) sd="${2:-}"; shift 2 ;;
        --root) roots+=("${2:-}"); shift 2 ;;
        --kind) kind="${2:-}"; shift 2 ;;
        --out) out="${2:-}"; shift 2 ;;
        --data-dir) data_dir="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done
[ -n "$sd" ] && [ -x "$sd" ] && [ "${#roots[@]}" -gt 0 ] && [ -n "$out" ] || usage
case "$kind" in macho | elf | all) ;; *) usage ;; esac
command -v jq >/dev/null || { echo "jq is required" >&2; exit 2; }
command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 2; }

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${TMPDIR:-/tmp}/fp-sweep.XXXXXX")"
trap 'rm -rf "$work"' EXIT
if [ -n "$data_dir" ]; then
    mkdir -p "$data_dir"
else
    data_dir="$work/data"
    mkdir -p "$data_dir"
fi
logdir="$out.logs"
mkdir -p "$logdir"

# Resolve roots to physical paths (so /lib -> /usr/lib is walked once and the
# paths match what `sd scan` reports) and drop roots nested in another root.
resolved=()
for root in "${roots[@]}"; do
    [ -d "$root" ] || { echo "skipping missing root: $root" >&2; continue; }
    resolved+=("$(cd "$root" && pwd -P)")
done
[ "${#resolved[@]}" -gt 0 ] || { echo "no usable root" >&2; exit 2; }
roots=()
for a in "${resolved[@]}"; do
    keep=1
    for b in "${resolved[@]}"; do
        [ "$a" != "$b" ] && case "$a/" in "$b"/*) keep=0 ;; esac
    done
    [ "$keep" = 1 ] && roots+=("$a")
done
[ "${#roots[@]}" -gt 0 ] || { echo "no usable root" >&2; exit 2; }
sorted=()
while IFS= read -r r; do sorted+=("$r"); done < <(printf '%s\n' "${roots[@]}" | LC_ALL=C sort -u)
roots=("${sorted[@]}")

# 1. Candidate files: regular files only, never crossing filesystems.
: >"$work/files.nul"
for root in "${roots[@]}"; do
    find "$root" -xdev \
        \( -path '*/Library/Containers' -o -path '*/Library/Group Containers' \
        -o -path /System/Volumes/Data -o -path /dev -o -path /proc -o -path /sys \
        -o -path /Volumes -o -path /net -o -path /mnt -o -path /run \) -prune -o \
        -type f -size +7c -print0 >>"$work/files.nul" 2>/dev/null || true
done
python3 -I "$here/select-magic.py" "$kind" <"$work/files.nul" | LC_ALL=C sort -t "$(printf '\t')" -k1,1 -u >"$work/selected.tsv"
total="$(wc -l <"$work/selected.tsv" | tr -d ' ')"
echo "selected $total file(s)" >&2

# 2. `sd scan` takes ONE path (file or directory), so each root is scanned
# recursively in one process and the results are filtered to the selected
# files in step 3. Embedded rules only: the scratch data directory has no
# config.json, so no VirusTotal key, and no update runs.
: >"$work/results.tsv"
n=0
for root in "${roots[@]}"; do
    n=$((n + 1))
    "$sd" --data-dir "$data_dir" --log-level error scan --json "$root" </dev/null \
        >"$work/scan.json" 2>"$work/scan.err" || true
    head -c 65536 "$work/scan.err" >"$logdir/root-$n.stderr.log"
    if jq -e 'type == "array"' "$work/scan.json" >/dev/null 2>&1; then
        # A scan error comes back as a Clean result whose details say so.
        jq -r '.[] | select(.skipped == null) | [
            .path,
            (if any(.details[]?; startswith("scan error")) then "PARSE_ERROR" else .threat_level end),
            ([.detections[]? | select(.layer == "Heuristic") | .score // 0] | max // 0),
            ([.detections[]? | "\(.layer):\(.name)"] | unique | join(","))
        ] | map(tostring) | join("\t")' "$work/scan.json" >>"$work/results.tsv"
    else
        head -c 4096 "$work/scan.json" >"$out.fail-$n.txt"
        echo "warning: no parseable JSON for root $root; first 4 KiB of stdout saved to $out.fail-$n.txt" >&2
    fi
    if grep -q 'not trusted' "$logdir/root-$n.stderr.log"; then
        echo "note: data directory not trusted by sd; scan used embedded rules and hashes only (see README)" >&2
    fi
    echo "scanned root $root" >&2
done
if grep -q . "$logdir/root-1.stderr.log" 2>/dev/null; then echo "sd stderr logged under $logdir" >&2; fi

# 3. Join with hash and kind; a selected file without a result is PARSE_ERROR.
version="$("$sd" --version 2>/dev/null | head -n 1 || echo unknown)"
commit="$(git -C "$here" rev-parse --short HEAD 2>/dev/null || echo unknown)"
{
    printf '# sd: %s (tool commit %s)\n' "$version" "$commit"
    printf '# host: %s %s %s\n' "$(uname -s)" "$(uname -r)" "$(uname -m)"
    printf '# date: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '# roots: %s\n' "${roots[*]}"
    printf '# kind: %s\n' "$kind"
    printf 'path\tsha256\tkind\tverdict\tscore\tfindings\n'
    awk -F '\t' -v OFS='\t' '
        FILENAME == ARGV[1] { verdict[$1] = $2; score[$1] = $3; findings[$1] = $4; next }
        {
            if ($1 in verdict) print $1, $2, $3, verdict[$1], score[$1], findings[$1]
            else print $1, $2, $3, "PARSE_ERROR", 0, ""
        }' "$work/results.tsv" "$work/selected.tsv"
} >"$out"
echo "wrote $out" >&2

# 4. A broken or empty sweep must never pass as "no new suspicious" (R2-09).
if [ "${total:-0}" -eq 0 ]; then
    echo "FAIL: selected 0 files from roots (${roots[*]}); empty corpus cannot pass" >&2
    exit 1
fi
bad="$(awk -F '\t' '!/^#/ && $4 == "PARSE_ERROR" { n++ } END { print n + 0 }' "$out")"
if [ $((bad * 100)) -gt $((total * 5)) ]; then
    echo "FAIL: $bad of $total selected files are PARSE_ERROR (more than 5%)" >&2
    exit 1
fi
