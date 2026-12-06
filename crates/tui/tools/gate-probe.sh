#!/usr/bin/env bash
# Check the type-boundary gate of the terminal UI (plan P002, batch 3b;
# security audit M1 and R2-M2).
#
# Compiles crates/tui/src/gate_probe.rs (only built with --cfg gate_probe)
# under clippy. Each probe in it names the one gate entry of
# crates/tui/clippy.toml it exercises (`// probe: <name> expects <kind>
# <path>`). The script checks that:
#   - clippy reports exactly that entry inside the probe, and no other
#     disallowed method or type (so a removed ban fails its probe, and no
#     probe is caught by a ban it does not name);
#   - every gate entry of clippy.toml has a probe (except entries marked
#     `# gate-probe: exempt <path> (<reason>)`);
#   - no finding lies outside a probe.
# Prints one line per probe and per problem. Exit codes: 0 all caught; 1 a
# probe is missed, mixed or unknown, an entry has no probe, or a finding is
# stray; 2 the probe does not compile, a configured path does not resolve, or
# clippy reported nothing from the probe file. Run from the repository root.
#
# The parsing below expects clippy's plain short format, whatever the
# environment: CI sets CARGO_TERM_COLOR=always, which wraps "error" in
# colour codes, and RUSTFLAGS=-D warnings, which turns warnings into errors
# (both levels are matched). Colour is turned off, any colour code that is
# still printed is removed, and the C locale fixes the text tools.
set -euo pipefail
export CARGO_TERM_COLOR=never LC_ALL=C
unset CLICOLOR_FORCE

probe_file=crates/tui/src/gate_probe.rs
config=crates/tui/clippy.toml
out=$(cargo clippy --color never -p prx-sd-tui --lib --message-format=short -- --cfg gate_probe 2>&1 || true)
out=$(printf '%s\n' "$out" | sed -E $'s/\x1b\\[[0-9;]*m//g')

if printf '%s\n' "$out" | grep -q 'does not refer to'; then
    printf '%s\n' "$out" | grep 'does not refer to' >&2
    echo "unresolved entry in $config" >&2
    exit 2
fi
# With --message-format=short a compiler error reads
# `<file>:<line>:<col>: error[E0433]: <message>`; without a location it
# starts the line.
if printf '%s\n' "$out" | grep -qE '(^|: )error\[E[0-9]+\]'; then
    printf '%s\n' "$out" | grep -E '(^|: )error(\[E[0-9]+\])?:' >&2
    echo "gate probe does not compile" >&2
    exit 2
fi
if ! printf '%s\n' "$out" | grep -q "^${probe_file}:"; then
    printf '%s\n' "$out" | grep -E '(^|: )error' >&2 || true
    echo "clippy reported nothing from $probe_file (was --cfg gate_probe applied?)" >&2
    exit 2
fi

# One line per finding in the probe file: `<line> <kind> <path>`.
findings=$(printf '%s\n' "$out" |
    sed -nE "s|^${probe_file}:([0-9]+):[0-9]+: (error\|warning): use of a disallowed (method\|type) \`([^\`]+)\`.*|\1 \3 \4|p")

awk -v probe_file="$probe_file" -v config="$config" '
    # Findings.
    FILENAME == "-" { if ($0 != "") { n++; fl[n] = $1; fk[n] = $2; fp[n] = $3 } ; next }
    # Gate entries of clippy.toml, by section.
    FILENAME == config {
        if ($0 ~ /^disallowed-methods/) section = "method"
        else if ($0 ~ /^disallowed-types/) section = "type"
        else if ($0 ~ /^[a-z-]+ *=/) section = ""
        if ($0 ~ /^ *# gate-probe: exempt /) { split($0, w, " "); exempt[w[4]] = 1 }
        if (section != "" && match($0, /path = "[^"]+"/)) {
            path = substr($0, RSTART + 8, RLENGTH - 9)
            if (path !~ /^std::sync::/) { e++; ek[e] = section; ep[e] = path; entry[section " " path] = 1 }
        }
        next
    }
    # Probes.
    /^\/\/ probe: / {
        k++; name[k] = $3; pk[k] = $5; pp[k] = $6; line[k] = FNR
        if ($4 != "expects" || (pk[k] != "method" && pk[k] != "type") || pp[k] == "") {
            printf "BADMARK  line %d: %s\n", FNR, $0; bad = 1
        }
    }
    END {
        for (i = 1; i <= k; i++) {
            to = (i < k) ? line[i + 1] : 1e9
            hit = 0; other = ""
            for (j = 1; j <= n; j++) {
                if (fl[j] + 0 <= line[i] || fl[j] + 0 >= to) continue
                used[j] = 1
                if (fk[j] == pk[i] && fp[j] == pp[i]) hit++
                else other = other " " fk[j] ":" fp[j]
            }
            probed[pk[i] " " pp[i]] = 1
            ok = 1
            if (!((pk[i] " " pp[i]) in entry)) { printf "UNKNOWN  %-36s expects %s %s, not in %s\n", name[i], pk[i], pp[i], config; ok = 0 }
            if (hit == 0) { printf "MISSED   %-36s expects %s %s\n", name[i], pk[i], pp[i]; ok = 0 }
            if (other != "") { printf "MIXED    %-36s expects %s %s, also:%s\n", name[i], pk[i], pp[i], other; ok = 0 }
            if (ok) printf "caught   %-36s %s %s\n", name[i], pk[i], pp[i]
            else bad = 1
        }
        for (j = 1; j <= n; j++) if (!(j in used)) { printf "STRAY    line %d: %s %s outside any probe\n", fl[j], fk[j], fp[j]; bad = 1 }
        for (i = 1; i <= e; i++) {
            if ((ek[i] " " ep[i]) in probed || ep[i] in exempt) continue
            printf "UNPROBED %s %s has no probe in %s\n", ek[i], ep[i], probe_file; bad = 1
        }
        exit bad
    }' - "$config" "$probe_file" <<<"$findings"
