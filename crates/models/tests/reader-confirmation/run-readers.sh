#!/bin/sh
# Reader confirmations of P011 amendment MF1-A (design 6.2.1, last paragraph).
# QA host only; nothing here runs on the development machine.
#
# 1. Write the fixtures (files A to E and their controls) into a fresh
#    directory of your own, outside the repository; never a fixed path in a
#    shared /tmp, where something planted could sit next to `python3 <file>`:
#      dir=$(mktemp -d)
#      PRX_READER_FIXTURES_DIR="$dir" \
#        cargo test -p prx-sd-models -- --ignored write_reader_confirmation_fixtures
#    The test also asserts the provider outcome on the same bytes: Partial for
#    A to E, Complete for every control.
# 2. Run the readers and keep the log for the acceptance record:
#      crates/models/tests/reader-confirmation/run-readers.sh "$dir" > readers.log 2>&1
# 3. Remove the directory: rm -rf "$dir"
#
# Every file is inert: its only script is print('prx-sd-test-marker').
#
# Expected (a reader that behaves otherwise is recorded as observed, not as a
# failure; the provider outcome is what the test asserts):
#   A, B  python3 prints the marker; zipfile and jar tf list __main__.py.
#   C     python3 prints the marker only where zipimport parses the header.
#   D     the Go lister and unzip -l list __main__.py with its data inside the
#         second tensor extent (offset 4416 + 41).
#   E     as A, for readers that read ZIP64 records.
#   *-control  every reader lists or runs the entry from the overlay.
set -u
dir=${1:?usage: run-readers.sh <fixture directory>}
here=$(cd "$(dirname "$0")" && pwd)

echo "== versions"
python3 --version 2>&1
java -version 2>&1 | head -n 1
go version 2>&1
unzip -v 2>&1 | head -n 1

for f in "$dir"/*.bin; do
    echo "== $(basename "$f")"
    echo "-- python3 <file>"
    timeout 20 python3 "$f" 2>&1
    echo "exit $?"
    echo "-- zipfile namelist"
    timeout 20 python3 -I -c "import zipfile,sys; print(zipfile.ZipFile(sys.argv[1]).namelist())" "$f" 2>&1
    echo "exit $?"
    echo "-- jar tf"
    timeout 20 jar tf "$f" 2>&1
    echo "exit $?"
    echo "-- go archive/zip"
    timeout 120 go run "$here/zip_lister.go" "$f" 2>&1
    echo "exit $?"
    echo "-- unzip -l"
    timeout 20 unzip -l "$f" 2>&1
    echo "exit $?"
done
