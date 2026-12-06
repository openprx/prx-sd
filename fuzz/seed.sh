#!/bin/sh
# Copy the synthetic seeds into the cargo-fuzz corpus directories.
# Usage: fuzz/seed.sh   (run from anywhere)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
for t in parse_pe parse_elf parse_macho parse_pdf parse_office parse_archive detect_magic; do
  mkdir -p "$here/corpus/$t"
  cp "$here"/seeds/common/* "$here/corpus/$t/"
done
# Mach-O regression shapes (inert, synthetic): symbol-name and load-command amplification.
cp "$here"/seeds/macho/* "$here/corpus/parse_macho/"
mkdir -p "$here/corpus/clamav_text" "$here/corpus/clamav_cvd"
cp "$here"/seeds/text/* "$here/corpus/clamav_text/"
cp "$here"/seeds/cvd/* "$here/corpus/clamav_cvd/"
