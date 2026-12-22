#!/usr/bin/env bash
# Compare two sweep TSVs with strict inner-join and data-integrity checks (Q2).
#
# Rules:
# - Inner join by content identity (path + sha256).
# - Empty input, duplicate keys, or zero valid matched pairs exit 1 (never marked improved).
# - Transitioning from Suspicious/Malicious to PARSE_ERROR is an INCOMPLETE-REGRESSION,
#   never RESOLVED.
# - Reports MISSING-IN-NEW, NEW-ONLY, DUPLICATE-KEYS, PARSE-ERROR-NEW, and Wilson 95% CIs.
# - Exits 1 on any regression or integrity error; 0 otherwise.
# - Strict release-gate mode (default): zero matched pairs, missing rows, or unexplained
#   extra rows fail closed (exit 1). Pass `--exploratory` for non-gating drift inspection.
set -euo pipefail

EXPLORATORY=0
if [ "${1:-}" = "--exploratory" ]; then
    EXPLORATORY=1
    shift
fi

[ $# -eq 2 ] && [ -r "$1" ] && [ -r "$2" ] || { echo "usage: $0 [--exploratory] <base.tsv> <new.tsv>" >&2; exit 2; }

LC_ALL=C awk -F '\t' -v exploratory="$EXPLORATORY" '
function is_valid_verdict(v) { return (v == "Clean" || v == "Suspicious" || v == "Malicious") }
function rank(v) { return v == "Malicious" ? 2 : (v == "Suspicious" ? 1 : (v == "Clean" ? 0 : -1)) }
function diff(a, b,   n, x, i, r) {
    n = split(a, x, ","); r = ""
    for (i = 1; i <= n; i++) if (x[i] != "" && index("," b ",", "," x[i] ",") == 0) r = r " " x[i]
    return r
}
function wilson95(k, n,   z, z2, p, denom, center, half, lo, hi) {
    if (n <= 0) return "N/A"
    z = 1.959963984540054
    z2 = z * z
    p = k / n
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    half = (z * sqrt((p * (1.0 - p) + z2 / (4.0 * n)) / n)) / denom
    lo = center - half; if (lo < 0.0) lo = 0.0
    hi = center + half; if (hi > 1.0) hi = 1.0
    return sprintf("%.4f [%.4f, %.4f] (n=%d)", p, lo, hi, n)
}
/^#/ || /^path\t/ || /^[[:space:]]*$/ { next }
NR == FNR {
    brows++
    key = $1 "\t" $2
    if (key in bseen) {
        dup[++dupc] = "base duplicate: " $1 " (" $2 ")"
    }
    bseen[key] = 1
    bv[key] = $4; bs[key] = $5; bf[key] = $6; bp[key] = $1; bc[$4]++
    next
}
{
    nrows++
    key = $1 "\t" $2
    if (key in nseen) {
        dup[++dupc] = "new duplicate: " $1 " (" $2 ")"
    }
    nseen[key] = 1
    nc[$4]++
    if (!(key in bseen)) {
        added[++addedc] = $1 ": " $4 " (score " $5 ")"
        if ($4 == "Malicious") nm[++nmc] = $1 ": (new) -> " $4 " (score " $5 ") " $6
        else if ($4 == "Suspicious") ns[++nsc] = $1 ": (new) -> " $4 " (score " $5 ") " $6
        else if (!is_valid_verdict($4)) pe[++pec] = $1 ": (new) -> " $4
        next
    }
    bvv = bv[key]; bss = bs[key]; bff = bf[key]
    if (!is_valid_verdict($4)) {
        pe[++pec] = $1 ": " bvv " -> " $4
        next
    }
    if (!is_valid_verdict(bvv)) {
        # Base row was incomplete/parse error; cannot claim clean regression/resolution cleanly, track separately.
        if ($4 == "Malicious") nm[++nmc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6
        else if ($4 == "Suspicious") ns[++nsc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6
        next
    }
    matched_valid++
    if ($4 != "Clean") matched_new_alerts++
    if (bvv != "Clean") matched_base_alerts++
    if (rank($4) > rank(bvv)) {
        if ($4 == "Malicious") nm[++nmc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6
        else ns[++nsc] = $1 ": " bvv " -> " $4 " (score " $5 ") " $6
    } else if (rank($4) < rank(bvv)) {
        rs[++rsc] = $1 ": " bvv " -> " $4
    }
    if ($5 - bss >= 10 || bss - $5 >= 10) sc[++scc] = $1 ": score " bss " -> " $5
    if (bff != $6) {
        a = diff($6, bff); r = diff(bff, $6)
        if (a != "" || r != "") fc[++fcc] = $1 ": added[" a " ] removed[" r " ]"
    }
}
function section(name, arr, n,   i) {
    print ""; print name " (" (n + 0) ")"
    for (i = 1; i <= n; i++) print "  " arr[i]
}
END {
    for (key in bseen) {
        if (!(key in nseen)) {
            miss[++missc] = bp[key] ": " bv[key] " -> MISSING"
        }
    }
    print "SUMMARY (verdict: base -> new)"
    nv = split("Clean Suspicious Malicious PARSE_ERROR", vs, " ")
    for (i = 1; i <= nv; i++) printf "  %-12s %d -> %d\n", vs[i], bc[vs[i]] + 0, nc[vs[i]] + 0
    printf "  %-12s base=%d new=%d matched_valid=%d\n", "ROWS", brows + 0, nrows + 0, matched_valid + 0
    printf "  %-12s base=%s\n", "ALERT_CI95", wilson95(matched_base_alerts + 0, matched_valid + 0)
    printf "  %-12s new=%s\n", "ALERT_CI95", wilson95(matched_new_alerts + 0, matched_valid + 0)
    section("NEW-SUSPICIOUS", ns, nsc)
    section("NEW-MALICIOUS", nm, nmc)
    section("INCOMPLETE-REGRESSION", pe, pec)
    section("DUPLICATE-KEYS", dup, dupc)
    section("MISSING-IN-NEW", miss, missc)
    section("NEW-ONLY", added, addedc)
    section("RESOLVED", rs, rsc)
    section("SCORE-CHANGED", sc, scc)
    section("FINDING-CHANGED", fc, fcc)

    integrity_fail = (brows + 0 == 0 || nrows + 0 == 0 || dupc + 0 > 0 || pec + 0 > 0)
    zero_valid_pairs = (matched_valid + 0 == 0)
    set_mismatch = (exploratory == 0 && (missc + 0 > 0 || addedc + 0 > 0))
    exit (nsc + nmc > 0 || integrity_fail || zero_valid_pairs || set_mismatch) ? 1 : 0
}' "$1" "$2"
