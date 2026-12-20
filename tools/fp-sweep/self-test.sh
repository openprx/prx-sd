#!/usr/bin/env bash
# Self-test for compare.sh on synthetic TSVs.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
tmp="$(mktemp -d "${TMPDIR:-/tmp}/fp-selftest.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT
t="$(printf '\t')"
hdr="path${t}sha256${t}kind${t}verdict${t}score${t}findings"
row() { printf '%s\t%s\tmacho\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" "$5"; }
fail=0
check() { # name expected-exit actual-exit
    if [ "$2" = "$3" ]; then echo "ok   $1 (exit $3)"; else echo "FAIL $1: expected exit $2, got $3"; fail=1; fi
}
expect_in() { # name pattern file
    if grep -q -- "$2" "$3"; then echo "ok   $1"; else echo "FAIL $1: '$2' not in output"; fail=1; fi
}

{ echo "# base"; echo "$hdr"
  row /a aa Clean 0 ""; row /b bb Suspicious 40 "Heuristic:Heuristic.Score.40"; row /c cc Clean 5 "YaraRule:X"
} >"$tmp/base.tsv"

# unchanged
cp "$tmp/base.tsv" "$tmp/same.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/same.tsv" >"$tmp/same.out" || rc=$?
check unchanged 0 "$rc"

# new suspicious, new malicious
{ echo "# new"; echo "$hdr"
  row /a aa Suspicious 35 "Heuristic:Heuristic.Score.35"; row /b bb Suspicious 40 "Heuristic:Heuristic.Score.40"
  row /c cc Malicious 90 "YaraRule:X,YaraRule:Y"
} >"$tmp/new.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/new.tsv" >"$tmp/new.out" || rc=$?
check new-suspicious 1 "$rc"
expect_in "NEW-SUSPICIOUS lists /a" '/a: Clean -> Suspicious' "$tmp/new.out"
expect_in "NEW-MALICIOUS lists /c" '/c: Clean -> Malicious' "$tmp/new.out"
expect_in "FINDING-CHANGED lists /c" 'added\[ YaraRule:Y' "$tmp/new.out"
expect_in "SCORE-CHANGED lists /c" '/c: score 5 -> 90' "$tmp/new.out"

# resolved only
{ echo "# new"; echo "$hdr"
  row /a aa Clean 0 ""; row /b bb Clean 10 ""; row /c cc Clean 5 "YaraRule:X"
} >"$tmp/res.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/res.tsv" >"$tmp/res.out" || rc=$?
check resolved 0 "$rc"
expect_in "RESOLVED lists /b" '/b: Suspicious -> Clean' "$tmp/res.out"
expect_in "SCORE-CHANGED lists /b" '/b: score 40 -> 10' "$tmp/res.out"

# same path, different hash counts as a new file
{ echo "# new"; echo "$hdr"; row /a zz Suspicious 31 ""; } >"$tmp/hash.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/hash.tsv" >"$tmp/hash.out" || rc=$?
check changed-hash 1 "$rc"

# Q2: Suspicious -> PARSE_ERROR must fail and never appear under RESOLVED
{ echo "# new"; echo "$hdr"
  row /a aa Clean 0 ""; row /b bb PARSE_ERROR 0 ""; row /c cc Clean 5 "YaraRule:X"
} >"$tmp/pe.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/pe.tsv" >"$tmp/pe.out" || rc=$?
check suspicious-to-parse-error-fails 1 "$rc"
expect_in "INCOMPLETE-REGRESSION lists /b" '/b: Suspicious -> PARSE_ERROR' "$tmp/pe.out"
expect_in "RESOLVED is zero on PARSE_ERROR" 'RESOLVED (0)' "$tmp/pe.out"
expect_in "Wilson 95% CI reported" 'ALERT_CI95' "$tmp/pe.out"

# Q2: empty input fails
{ echo "# empty"; echo "$hdr"; } >"$tmp/empty.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/empty.tsv" >"$tmp/empty.out" || rc=$?
check empty-new-fails 1 "$rc"

# Q2: duplicate key fails
{ echo "# dup"; echo "$hdr"
  row /a aa Clean 0 ""; row /a aa Clean 0 ""; row /b bb Suspicious 40 "Heuristic:Heuristic.Score.40"; row /c cc Clean 5 "YaraRule:X"
} >"$tmp/dup.tsv"
rc=0; "$here/compare.sh" "$tmp/base.tsv" "$tmp/dup.tsv" >"$tmp/dup.out" || rc=$?
check duplicate-key-fails 1 "$rc"
expect_in "DUPLICATE-KEYS lists /a" 'new duplicate: /a' "$tmp/dup.out"

# run-sweep.sh against a stub sd that reproduces the real output shape:
# `scan` takes exactly ONE path, prints a trust note on stderr and one pretty
# JSON array on stdout (a scan error is a Clean result with a "scan error" detail).
mkdir -p "$tmp/root/sub" "$tmp/data"
elf() { printf '\177ELF\002\001\001\000%s' "$2" >"$1"; }
elf "$tmp/root/good" a; elf "$tmp/root/sub/flagged" b; elf "$tmp/root/sub/missing" c; elf "$tmp/root/broken" d
printf 'not a binary, just text\n' >"$tmp/root/notes.txt"
cat >"$tmp/sd" <<'STUB'
#!/bin/sh
if [ "$1" = "--version" ]; then echo "sd 0.0.0-stub"; exit 0; fi
while [ "$1" != scan ]; do shift; done
shift
[ "$1" = "--json" ] || exit 2
shift
if [ $# -ne 1 ]; then echo "error: unexpected argument '$2' found" >&2; exit 2; fi
echo "note: Data directory /tmp/d is not trusted for this user (its file system does not enforce ownership); its signature database and rule files are not used." >&2
root="$1"
printf '[\n'
printf '  {\n    "path": "%s/good",\n    "threat_level": "Clean",\n    "details": [],\n    "detections": []\n  },\n' "$root"
printf '  {\n    "path": "%s/sub/flagged",\n    "threat_level": "Suspicious",\n    "details": ["heuristic"],\n    "detections": [{"layer": "Heuristic", "name": "Heuristic.Score.45", "score": 45}, {"layer": "YaraRule", "name": "Z", "severity": "info"}]\n  },\n' "$root"
printf '  {\n    "path": "%s/broken",\n    "threat_level": "Clean",\n    "details": ["scan error: parse failed"],\n    "detections": []\n  },\n' "$root"
printf '  {\n    "path": "%s/notes.txt",\n    "threat_level": "Clean",\n    "details": [],\n    "detections": []\n  }\n]\n' "$root"
STUB
chmod +x "$tmp/sd"
# 2 of 4 selected files are PARSE_ERROR (missing + broken): over 5%, so it must fail.
rc=0; "$here/run-sweep.sh" --sd "$tmp/sd" --root "$tmp/root" --kind elf --out "$tmp/sweep.tsv" 2>"$tmp/sweep.err" || rc=$?
check sweep-over-5pct-parse-errors 1 "$rc"
expect_in "stderr says FAIL" 'FAIL: 2 of 4' "$tmp/sweep.err"
expect_in "good is Clean" "good${t}.*${t}elf${t}Clean${t}0" "$tmp/sweep.tsv"
expect_in "flagged is Suspicious 45" "flagged${t}.*${t}Suspicious${t}45${t}Heuristic:Heuristic.Score.45,YaraRule:Z" "$tmp/sweep.tsv"
expect_in "missing is PARSE_ERROR" "missing${t}.*${t}PARSE_ERROR" "$tmp/sweep.tsv"
expect_in "scan error is PARSE_ERROR" "broken${t}.*${t}PARSE_ERROR" "$tmp/sweep.tsv"
if grep -q notes.txt "$tmp/sweep.tsv"; then echo "FAIL text file selected"; fail=1; else echo "ok   text file not selected"; fi
expect_in "stderr logged separately" 'not trusted' "$tmp/sweep.tsv.logs/root-1.stderr.log"

# Unparseable stdout: first 4 KiB saved, run fails.
cat >"$tmp/sdbad" <<'STUB'
#!/bin/sh
[ "$1" = "--version" ] && { echo stub; exit 0; }
echo "garbage that is not json"
STUB
chmod +x "$tmp/sdbad"
rc=0; "$here/run-sweep.sh" --sd "$tmp/sdbad" --root "$tmp/root" --kind elf --out "$tmp/bad.tsv" 2>/dev/null || rc=$?
check unparseable-stdout 1 "$rc"
expect_in "stdout head saved" 'garbage' "$tmp/bad.tsv.fail-1.txt"

# A clean sweep exits 0.
mkdir -p "$tmp/root2"; elf "$tmp/root2/good" a
cat >"$tmp/sdok" <<'STUB'
#!/bin/sh
[ "$1" = "--version" ] && { echo stub; exit 0; }
while [ "$1" != scan ]; do shift; done
printf '[{"path": "%s/good", "threat_level": "Clean", "details": [], "detections": []}]\n' "$3"
STUB
chmod +x "$tmp/sdok"
rc=0; "$here/run-sweep.sh" --sd "$tmp/sdok" --root "$tmp/root2" --kind elf --out "$tmp/ok.tsv" 2>/dev/null || rc=$?
check clean-sweep 0 "$rc"

exit "$fail"
