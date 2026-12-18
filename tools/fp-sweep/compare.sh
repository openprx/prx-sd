#!/usr/bin/env bash
# Compare two sweep TSVs. Exit 1 when any file became NEW-SUSPICIOUS or
# NEW-MALICIOUS, otherwise 0. See README.md.
set -euo pipefail

[ $# -eq 2 ] && [ -r "$1" ] && [ -r "$2" ] || { echo "usage: $0 <base.tsv> <new.tsv>" >&2; exit 2; }

LC_ALL=C awk -F '\t' '
function rank(v) { return v == "Malicious" ? 2 : (v == "Suspicious" ? 1 : 0) }
function fset(s,   n, a, i, r) { n = split(s, a, ","); r = ""; for (i = 1; i <= n; i++) if (a[i] != "") r = r "," a[i]; return r }
function diff(a, b,   n, x, i, r) {
    n = split(a, x, ","); r = ""
    for (i = 1; i <= n; i++) if (x[i] != "" && index("," b ",", "," x[i] ",") == 0) r = r " " x[i]
    return r
}
/^#/ || /^path\t/ { next }
NR == FNR { key = $1 "\t" $2; bv[key] = $4; bs[key] = $5; bf[key] = $6; bc[$4]++; next }
{
    key = $1 "\t" $2; nc[$4]++
    if (!(key in bv)) { bvv = "Clean"; bss = 0; bff = "" } else { bvv = bv[key]; bss = bs[key]; bff = bf[key]; seen[key] = 1 }
    if (rank($4) > rank(bvv)) {
        if ($4 == "Malicious") { nm[++nmc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6 }
        else { ns[++nsc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6 }
    } else if (rank($4) < rank(bvv)) { rs[++rsc] = $1 ": " bvv " -> " $4 }
    if ((key in bv) && ($5 - bss >= 10 || bss - $5 >= 10)) sc[++scc] = $1 ": score " bss " -> " $5
    if ((key in bv) && bff != $6) {
        a = diff($6, bff); r = diff(bff, $6)
        if (a != "" || r != "") fc[++fcc] = $1 ": added[" a " ] removed[" r " ]"
    }
}
function section(name, arr, n,   i) {
    print ""; print name " (" n ")"
    for (i = 1; i <= n; i++) print "  " arr[i]
}
END {
    print "SUMMARY (verdict: base -> new)"
    nv = split("Clean Suspicious Malicious PARSE_ERROR", vs, " ")
    for (i = 1; i <= nv; i++) printf "  %-12s %d -> %d\n", vs[i], bc[vs[i]] + 0, nc[vs[i]] + 0
    section("NEW-SUSPICIOUS", ns, nsc)
    section("NEW-MALICIOUS", nm, nmc)
    section("RESOLVED", rs, rsc)
    section("SCORE-CHANGED", sc, scc)
    section("FINDING-CHANGED", fc, fcc)
    exit (nsc + nmc > 0) ? 1 : 0
}' "$1" "$2"
