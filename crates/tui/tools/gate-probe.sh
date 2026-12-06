#!/usr/bin/env bash
# Check the type-boundary gate of the terminal UI (plan P002, batch 3b).
#
# Compiles crates/tui/src/gate_probe.rs (only built with --cfg gate_probe)
# under clippy and checks that every probe in it is reported as a disallowed
# method or type. Prints one line per probe and exits 1 if any probe is not
# reported, 2 if the probe does not compile or a configured path does not
# resolve. Run from the repository root.
set -euo pipefail

probe_file=crates/tui/src/gate_probe.rs
out=$(cargo clippy -p prx-sd-tui --lib --message-format=short -- --cfg gate_probe 2>&1 || true)

if printf '%s\n' "$out" | grep -q 'does not refer to'; then
    printf '%s\n' "$out" | grep 'does not refer to' >&2
    echo "unresolved entry in crates/tui/clippy.toml" >&2
    exit 2
fi
if printf '%s\n' "$out" | grep -qE '^error\[E[0-9]+\]'; then
    printf '%s\n' "$out" | grep -E '^error\[E' >&2
    echo "gate probe does not compile" >&2
    exit 2
fi

# Map each finding in the probe file to the probe whose marker precedes it.
hits=$(printf '%s\n' "$out" |
    grep -E "^${probe_file}:[0-9]+:[0-9]+: (error|warning): (use of a )?disallowed (method|type)" |
    cut -d: -f2 || true)
awk '
    FNR == NR { if ($0 != "") h[++n] = $0; next }
    /^\/\/ probe: / { k++; name[k] = substr($0, 11); line[k] = FNR }
    END {
        missed = 0
        for (i = 1; i <= k; i++) {
            to = (i < k) ? line[i + 1] : 1e9
            c = 0
            for (j = 1; j <= n; j++) if (h[j] + 0 > line[i] && h[j] + 0 < to) c++
            if (c > 0) printf "caught   %-40s %d finding(s)\n", name[i], c
            else { printf "MISSED   %s\n", name[i]; missed = 1 }
        }
        exit missed
    }' <(printf '%s\n' "$hits") "$probe_file"
