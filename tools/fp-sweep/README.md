# fp-sweep: false-positive reference sweep

Scans the host's own, legitimate executables (Mach-O or ELF) with an `sd` binary and records one row per file. Run it for every parser or heuristic change and compare against the previous baseline. The acceptance bar is **zero new legitimate Suspicious or Malicious verdicts** (`compare.sh` exits 1 otherwise).

Only inert system files are scanned. Never point it at malware.

## Files

- `run-sweep.sh --sd <sd> --root <dir> [--root <dir> ...] --kind macho|elf|all --out <file.tsv> [--data-dir <dir>]`
  Walks the roots read-only with `find -xdev` (no other filesystems; skips `Library/Containers`, `Library/Group Containers`, `/System/Volumes/Data`, `/dev`, `/proc`, `/sys`, `/Volumes`, `/net`, `/mnt`, `/run`), selects files by magic (`select-magic.py`: Mach-O including fat, ELF), and scans each root with one `sd scan <root> --json` run.
- `compare.sh <base.tsv> <new.tsv>` joins on `path` plus `sha256` and prints a verdict summary, `NEW-SUSPICIOUS`, `NEW-MALICIOUS`, `RESOLVED`, `SCORE-CHANGED` (delta of 10 or more) and `FINDING-CHANGED`. A file whose path is new or whose hash changed counts as Clean in the base. Exit 1 if any NEW-SUSPICIOUS or NEW-MALICIOUS row exists.
- `self-test.sh` checks `compare.sh` on synthetic TSVs.

Requirements: bash, `jq`, `python3`, `find`, `awk`.

## Scan invocation

```
sd --data-dir <data-dir> --log-level error scan --json <root>
```

`sd scan` takes exactly one path (file or directory), so a sweep runs it once per root (roots are resolved to physical paths, and a root nested in another is dropped). The output is one pretty-printed JSON array on stdout; notes (such as the data-directory trust note) go to stderr only. The array holds every file under the root, so the results are filtered to the files selected by magic. A selected file with no result, or whose result says `scan error`, is `PARSE_ERROR`. stderr of each run is kept (capped at 64 KiB) in `<out>.logs/root-N.stderr.log`; when stdout is not a JSON array, its first 4 KiB is saved as `<out>.fail-N.txt`. The script exits 1 when more than 5% of the selected files are `PARSE_ERROR`, so a broken sweep never passes as "no new suspicious".

The default `<data-dir>` is a fresh temporary directory: no `config.json`, so no VirusTotal key, and no update runs.

### Data directory trust

`sd` judges the data directory. On a file system that does not enforce ownership (tmpfs, some bind mounts) it is "not trusted": `sd` prints `Data directory ... is not trusted for this user (...)` on stderr, does not read `config.json`, does not open the signature database, and scans with the built-in rules, the built-in hashes and the heuristics. The sweep uses only the embedded rules, so the scoring path is the same, but to measure exactly the default path give `--data-dir` a directory on the container's own file system (a named podman volume or the overlay layer, owned by the running user) and check that `<out>.logs/` holds no trust note. `run-sweep.sh` prints a note when it sees one.

## TSV format

Header lines start with `#` and record the sd version, tool commit, host OS, date, roots and kind. Columns: `path`, `sha256`, `kind`, `verdict` (`Clean`, `Suspicious`, `Malicious`, `PARSE_ERROR`), `score` (highest heuristic score, 0 if none), `findings` (sorted unique `Layer:name` ids joined with `,`). Rows are sorted by path. Paths containing a tab or newline are skipped.

## Mach-O on macOS

```
tools/fp-sweep/run-sweep.sh --sd target/release/sd \
  --root /Applications --root /System/Applications --root /usr --root /opt/homebrew --root /Library \
  --kind macho --out <baselines-dir>/$(date +%F)-macho-$(hostname -s)-$(git rev-parse --short HEAD).tsv
tools/fp-sweep/compare.sh <previous-baseline.tsv> <new.tsv>
```

Run this directly on the macOS host whose system binaries are being measured.

## ELF in a Linux container

Scan a distribution's own `/usr`, `/lib` and `/opt` with a Linux `sd` binary mounted read-only. Use Debian trixie and Fedora images, one CPU, no network:

```
podman run --rm --network=none --cpus=1 \
  -v "$PWD/tools/fp-sweep:/fp:ro" -v "$PWD/target/release/sd:/sd:ro" \
  -v prx-sweep-out:/out \
  debian:trixie bash -c '/fp/run-sweep.sh --sd /sd --data-dir /out/data --root /usr --root /lib --root /opt --kind elf --out /out/result.tsv'
# then copy /out/result.tsv from the volume to <date>-elf-debian-trixie-<commit>.tsv
```

`--network=none` means the image must already contain `jq` and `python3`; build a prepared image once (with network) and reuse it. Run the same for `fedora:latest` (name the baseline `...-elf-fedora-...`). `run-sweep.sh` writes its scratch data under the container's `TMPDIR`, which lives inside the container.

## Baselines

Baselines are NOT committed because they contain host paths. Store them outside the repository, named `<date>-<kind>-<host>-<commit>.tsv`. Compare a new sweep against the latest baseline of the same kind and host; after review, promote the new one as the next baseline.
