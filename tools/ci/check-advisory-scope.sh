#!/usr/bin/env bash
# Advisory-scope guard (P010 C1; design P010-crypto-design.md section 7, audit
# follow-up F2-1).
#
# The advisory ignores in deny.toml and .cargo/audit.toml for the
# openmls_rust_crypto 0.6.0 graph apply to the whole workspace graph. They are
# justified only while the crypto provider is the sole path to the affected
# crates, and only prx-sd-crypto uses the provider. This script proves both:
#
# 1. For each ignored <crate>@<version>, the inverse tree with the two provider
#    crates pruned names no workspace member (a member can appear only through
#    another path). If the crate has left the graph, the ignore is stale.
# 2. libcrux-kem (RUSTSEC-2026-0330/0331, audit.toml only) is in Cargo.lock but
#    not in the build graph: cargo must answer "nothing to print".
# 3. The workspace members that depend directly on openmls_rust_crypto,
#    openmls_traits or hpke-rs-rust-crypto are exactly prx-sd-crypto (F2-1: the
#    prune in 1 would hide a member that depends on a provider crate directly).
#
# Run from the repository root. Needs cargo and python3; reads Cargo.lock only
# (--locked), builds nothing.
set -euo pipefail

fail=0

members=$(cargo metadata --locked --no-deps --format-version 1 |
  python3 -c 'import json, sys; print("\n".join(p["name"] for p in json.load(sys.stdin)["packages"]))')
if [ -z "$members" ]; then
  echo "advisory-scope: no workspace members found"
  exit 1
fi

# Prints the workspace members named in a `cargo tree --format '{p}'` listing.
members_in() {
  local listing=$1 name
  while read -r name _; do
    [ -n "$name" ] || continue
    if grep -qxF -- "$name" <<<"$members"; then
      echo "$name"
    fi
  done <<<"$listing"
}

# Runs cargo tree; on a package ID that matches nothing, prints "stale" and
# returns 2; on any other cargo error, prints the error and returns 1.
tree() {
  local out err rc
  err=$(mktemp)
  set +e
  out=$(cargo tree --locked --workspace --target all "$@" 2>"$err")
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    if grep -q 'did not match any packages' "$err"; then
      rm -f "$err"
      echo "stale"
      return 2
    fi
    cat "$err" >&2
    rm -f "$err"
    return 1
  fi
  if grep -q 'nothing to print' "$err"; then
    out=""
  fi
  rm -f "$err"
  printf '%s\n' "$out"
}

# 1. Ignored crates reached only through the provider.
for entry in "RUSTSEC-2026-0620 curve25519-dalek@4.1.3" "RUSTSEC-2026-0387 crypto-bigint@0.5.5"; do
  id=${entry%% *}
  spec=${entry#* }
  set +e
  out=$(tree -e normal,build,dev -i "$spec" --prune openmls_rust_crypto --prune hpke-rs-rust-crypto \
    --prefix none --format '{p}')
  rc=$?
  set -e
  if [ "$rc" -eq 2 ] || { [ "$rc" -eq 0 ] && [ -z "$(tr -d '[:space:]' <<<"$out")" ]; }; then
    echo "stale ignore: $id ($spec is no longer in the dependency graph; remove the entry)"
    fail=1
    continue
  fi
  if [ "$rc" -ne 0 ]; then
    echo "advisory-scope: cargo tree failed for $spec"
    exit 1
  fi
  found=$(members_in "$out" | sort -u)
  if [ -n "$found" ]; then
    echo "advisory-scope: $spec ($id) is reached by workspace members outside the provider:"
    printf '  %s\n' $found
    fail=1
  else
    echo "ok: $spec ($id) only through openmls_rust_crypto / hpke-rs-rust-crypto"
  fi
done

# 2. libcrux-kem is not in the build graph.
set +e
out=$(tree -e all -i libcrux-kem)
rc=$?
set -e
if [ "$rc" -eq 2 ]; then
  echo "stale ignore: RUSTSEC-2026-0330, RUSTSEC-2026-0331 (libcrux-kem is no longer in Cargo.lock; remove the entries)"
  fail=1
elif [ "$rc" -ne 0 ]; then
  echo "advisory-scope: cargo tree failed for libcrux-kem"
  exit 1
elif [ -n "$(tr -d '[:space:]' <<<"$out")" ]; then
  echo "advisory-scope: libcrux-kem is in the build graph (RUSTSEC-2026-0330/0331 are reachable):"
  printf '%s\n' "$out"
  fail=1
else
  echo "ok: libcrux-kem is not in the build graph"
fi

# 3. Only prx-sd-crypto depends directly on the provider crates.
for crate in openmls_rust_crypto openmls_traits hpke-rs-rust-crypto; do
  set +e
  out=$(tree -e normal,build,dev -i "$crate" --depth 1 --prefix none --format '{p}')
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then
    echo "advisory-scope: cargo tree failed for $crate"
    exit 1
  fi
  others=$(members_in "$out" | sort -u | grep -vxF prx-sd-crypto || true)
  if [ -n "$others" ]; then
    echo "advisory-scope: workspace members other than prx-sd-crypto depend directly on $crate:"
    printf '  %s\n' $others
    fail=1
  else
    echo "ok: no workspace member but prx-sd-crypto depends directly on $crate"
  fi
done

exit "$fail"
