#!/usr/bin/env bash
# Stable toolchain assertion (P010 C1; design P010-crypto-design.md section 7,
# guard 2). curve25519-dalek 4.1.3, pulled in by the crypto provider, compiles
# a faulty AVX-512 IFMA backend on any nightly x86_64 build (RUSTSEC-2026-0620,
# false rejection of valid Ed25519 signatures). Release and CI builds therefore
# must use a stable rustc: its release line is plain MAJOR.MINOR.PATCH, without
# a -nightly, -beta or -dev suffix.
set -euo pipefail

release=$(rustc -vV | sed -n 's/^release: //p')
if [[ ! "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "rustc release '${release}' is not a stable release; release and CI builds must use the stable channel"
  exit 1
fi
echo "ok: rustc ${release} (stable)"
