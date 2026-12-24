# CLI Reference

Sylvode SD provides the `sd` command-line tool for threat detection and system protection.

## Global Options

| Flag | Description | Default |
|------|-------------|---------|
| `--log-level <LEVEL>` | Logging verbosity: `trace`, `debug`, `info`, `warn`, `error`. Log messages go to stderr; stdout carries only the command output (for example the `--json` array) | `warn` |
| `--data-dir <PATH>` | Data directory for signatures, quarantine, config | `~/.prx-sd/`; for root on Linux, `/etc/prx-sd` when the packages installed it (the protection service's data directory) |

---

## Scanning

### `sd scan <PATH>`

Scan a file or directory for threats.

```bash
sd scan /path/to/file
sd scan /home --recursive
sd scan /tmp --auto-quarantine --remediate
sd scan /path --json
sd scan /path --json-object
sd scan /path --report report.html
sd scan /path --json-object --strict-exit
```

| Option | Description | Default |
|--------|-------------|---------|
| `-r, --recursive` | Recurse into subdirectories | on for directories |
| `--no-recursive` | Scan only the files directly in the directory; each is scanned like a single file, so with a `vt_api_key` it is also looked up on VirusTotal | |
| `--json` | Output results as JSON (an array of results) | |
| `--json-object` | Output one JSON object with the results and a summary that counts skipped files; see [JSON output](#json-output) | |
| `-t, --threads <NUM>` | Number of scanner threads | `scan_threads` of `config.json`, else the CPU count |
| `--auto-quarantine` | Automatically quarantine files whose verdict is `Malicious`; refused (exit code 2) with an [untrusted data directory](#untrusted-data-directory) | |
| `--remediate` | Auto-remediate: kill processes, quarantine, report persistence entries (report-only, see [Remediation Policy](#remediation-policy)); refused (exit code 2) with an [untrusted data directory](#untrusted-data-directory) | |
| `-e, --exclude <PATTERN>` | Glob patterns to exclude (repeatable) | |
| `--no-default-exclusions` | Scan the product's own data for this run; see [Default exclusions](#default-exclusions) | |
| `--report <PATH>` | Export results as self-contained HTML report | |
| `--strict-exit` | Report the outcome in the exit code; see [Exit codes](#exit-codes) | |

With `--json` and `--json-object`, standard output carries the JSON document and nothing else: `Report saved to <PATH>` (with `--report`) and the progress lines of `--auto-quarantine` and `--remediate` go to standard error.

#### Exit codes

Without `--strict-exit`, `sd scan` exits 0 whatever the scan found, and 1 when the command fails (2 for the refusals this page names). With `--strict-exit` the exit code is the outcome, for scripts and CI jobs:

| Code | Meaning |
|------|---------|
| `0` | Every file the scan had to cover was scanned completely, and nothing was found |
| `1` | At least one scanned file is `Suspicious` or `Malicious` on its own detections (the incomplete-scan marker and [copies of the product's rule text](#default-exclusions) do not count). A threat outranks an incomplete scan |
| `2` | The command failed or was refused (for example `--auto-quarantine` with an untrusted data directory) |
| `3` | Nothing was found, but the scan is incomplete: a file could not be scanned, a scan stopped at a time or size limit or an engine failed (`incomplete` in the `--json-object` summary), a file was too large, or a file named on the command line was skipped |

Files a directory walk skips on purpose (default exclusions, `--exclude`) do not make a scan incomplete. A scan with an [untrusted data directory](#untrusted-data-directory), which uses only the built-in rules and hashes, is judged on what it scanned; the `--json-object` summary says which hashes were used (`hash_db`).

With `--json`, each result of a file scanned on Unix carries a `file_stamp` object (`dev`, `ino`, `size`, `ctime_sec`, `ctime_nsec`): the identity of the scanned file, used to refuse acting on a file that changed after the scan. It is absent on Windows, for archive members, and when the file changed while it was read.

#### Default exclusions

A scan does not read the product's own data in its data directory: the rule files would otherwise match the rules compiled from them, and the audit log names the threats it recorded. These areas are skipped:

| Area | What is skipped |
|------|-----------------|
| Rule files (`yara/`, `yara-local/`) | Files with a `.yar`, `.yara` or `.rule` extension that the running engine compiled, or that arrived after the engine was built and compile on their own as YARA. On Windows a file counts as compiled only when its content is byte-identical to a compiled file. Any other file there (a script named `.yar`, a file that does not compile, a rule file the loader refuses because another user can change it) is scanned, and so is every file at the path of a copy of a built-in rule file that is never loaded (`yara/test/eicar.yar`, `yara/builtin/eicar.yar` and the like). |
| Audit log (`audit/`) | `.jsonl` files in which every line is an audit record the product wrote. A file with any other line is scanned. |
| Update staging (`.update-staging-*`) | Rule files in a staging directory of a running `sd update`: owned by you, less than an hour old, not a link, and the file compiles on its own as YARA. |
| Apple rule stores (macOS) | Rule files (`.yara`, `.yr`, `.yar`, at most 4 MiB, not executable) in Apple's XProtect bundles, only when every directory on the way is owned by root, not writable by group or others and has no ACL entries. |

Everything else in the data directory (`ioc/`, `adblock/`, `quarantine/`, `signatures/`, `config.json` and any other file) is scanned. The exclusions apply only to the data directory of the running command (`--data-dir`), only when that directory is [trusted](#untrusted-data-directory) and was not replaced since the engine was built, and only to directories inside it that are themselves trusted; a copy of the same files anywhere else is scanned. Paths are compared after links are resolved, so a link to a rule file is skipped and a link inside the rule area that points elsewhere is scanned.

Skipped files are counted, never reported as Clean. The text summary adds `Skipped (default exclusions): N`, `Skipped (excluded): M` (files matching `--exclude`) and `Skipped (too large): K` (files over `max_file_size`) when they are not zero, and `Default exclusions off: <reason>` when the exclusions do not apply (disabled for this run, data directory not trusted, data directory replaced). A file named on the command line that is product data is not scanned: `Skipped: <path> is product data (rule files); use --no-default-exclusions to scan it`.

`--no-default-exclusions` scans these areas for one run. It has no configuration key; `sd monitor`, `sd daemon` and `sd scan-usb` always apply the exclusions.

**Copies of the product's rule text.** A YARA detection on a file that carries a byte-identical copy of a loaded rule, with every match of that rule inside the copied rule text, is capped at `Suspicious` when the rule no longer fires once that rule text is blanked out: the file is scanned again by the same rule set with every byte of the verified rule text replaced by a space (same length, everything else unchanged). A rule that still fires through another part of its condition (`$a or uint32(0) == ...`, `filesize`, a reference to another rule) keeps its full severity, and so does every rule when that second scan does not complete. A file that is byte for byte a loaded rule file is capped without the second scan. The capped detection carries `"self_match": true`, the result `"signature_source": true` and the detail `self-match: file contains Sylvode SD's own rule text; YARA verdict capped at Suspicious`. Automatic actions (`--auto-quarantine`, `--remediate` with `on_malicious` or `on_suspicious`, the daemon, `sd monitor --block`) and the audit record are decided from the detections that are not self-matches: a file whose only detection is a self-match is not acted on, while another detection on the same file (a different rule, a hash or heuristic match) is acted on at its own level and named in the audit record. A match outside the rule text (in a comment, in appended data, in an edited rule), a rule that matched without a pattern, a file over 4 MiB, and a hash or heuristic detection keep their full severity. A built-in rule capped this way does not hide a disk rule of the same source and name that detected something else in the file.

**Exclusions from `config.json`.** The CLI commands (`sd scan`, `sd scan-usb`, `sd monitor`, `sd daemon`) read `exclude_paths` from `<data-dir>/config.json` only when they run as root and the data directory is root's own (trusted and owned by root), for example to keep a root service from reporting other users' rule stores. A user's `config.json` is not read for exclusions by the CLI; use `--exclude`.

#### Acting on the file that was scanned

`--remediate`, `--auto-quarantine`, `sd scan-usb --auto-quarantine`, the daemon's auto-quarantine and `sd monitor --block` act only on the file that was scanned. If the file at the path was replaced or modified after the scan (an editor's save, a package update, a download that finished later), the delete or quarantine is refused, the file is left where it is, and the output says why ("is not the one that was scanned"). On Unix, a `Delete` action of `--remediate` and `sd monitor --block` also refuse a file that changed while it was scanned ("no identity for the scanned file"); scan it again. A relative path is resolved against the current directory before the delete. Automatic quarantine also refuses a file larger than the scan size limit (`max_file_size`): such a file has grown since it was scanned.

When a deleted file has other hard links, only the detected name is removed and the output says so, for example `[OK] Deleted (2 other names of this file remain; its content is still on disk)`.

#### Verdicts and YARA rule severity

Every file gets one of three verdicts: `Clean`, `Suspicious` or `Malicious`. Each matching YARA rule gets a severity, `info`, `low`, `medium`, `high` or `critical`, and the verdict is the highest one any detection gives:

| Rule severity | Verdict | Effect |
|---------------|---------|--------|
| `info` | `Clean` | Recorded as an observation (packer, compiler and similar identifiers); not a threat |
| `low`, `medium` | `Suspicious` | Reported; never acted on automatically |
| `high`, `critical` | `Malicious` | Reported; `--auto-quarantine`, the daemon's auto-quarantine and `sd monitor --block` act on it |

Several matches do not add up: three `medium` rules still give `Suspicious`. Hash matches and `VirusTotal` hits are `Malicious`; heuristic scores of 60 and above are `Malicious`, 30-59 `Suspicious`, as before.

A rule's severity comes from, in this order: a user override in `config.json` (`yara_levels`, see [Configuration](#yara-rule-severity-overrides-yara_levels)); an override compiled into `sd` for known identifier rule sets; the rule's own `severity` meta (`critical`, `high`, `medium`, `low`, `info`; `test` counts as `high`); a numeric `severity` or `score` meta (0-39 `info`, 40-59 `low`, 60-79 `medium`, 80-100 `high`) or `threat_level` (0-10); an informational `category` meta (`info`, `informational`, `hunting`, `capability`, `capabilities`, `packer`, `compiler`) or tag (`PEiD`, `packer`, `PECheck`); otherwise the default of the rule's source directory (see below). Two caps then apply to a level that came from the rule's metadata or the source default, never to an override: a `confidence = "low"` meta caps it at `medium`, and so does the cap of a third-party source (see [Caps for third-party sources](#caps-for-third-party-sources)).

The source of a rule is the first directory under `<data-dir>/yara/` that holds its file (`yara/elastic/x/y.yar` is `elastic`). The built-in rules compiled into `sd` (see [Where rules come from](#where-rules-come-from)), files under `test/`, `malware/`, `packer/`, `pua/` and the downloaded `builtin/` directory are `builtin`; a file directly in `yara/`, and every file under `<data-dir>/yara-local/`, is `local`. A file in a directory whose name is not made of letters, digits, `.`, `_` and `-` (at most 64 characters; for example `My Rules/`, a name with a trailing space, or one with non-ASCII letters) is reported as source `(unattributed)`, which is capped like any unknown source (next section) and cannot be configured. Directory names are compared exactly: `ESET/` is a source of its own, not `eset`. The default applies only to rules without usable level metadata:

| Source | Default severity | Verdict |
|--------|------------------|---------|
| `eset`, `gcti`, `reversinglabs` | `high` | `Malicious` |
| `icewater` | `info` | `Clean` (observation) |
| `builtin`, `elastic`, `signature-base`, `yara-rules` | `medium` | `Suspicious` |
| `local`, `mixed`, `(unattributed)` and any other directory | `medium` | `Suspicious` |

Files of the downloaded `yara-rules` set that only identify packers, compilers, crypto constants, URLs, IP addresses, domains, base64 runs and similar (`peid`, `packer`, `crypto_signatures`, `url`, `domain` and others) are `info` whatever their metadata says, and so is the rule `android_meterpreter`.

**Change for your own rules.** A rule without a `severity` (or `score`) meta that you put in `yara/` yourself was `Malicious` before this version. It is now `medium`, so the file is reported as `Suspicious`, and `--auto-quarantine`, the daemon's auto-quarantine and `sd monitor --block` no longer act on it. To keep the old behaviour, give the rule a level, for example `severity = "high"` in its `meta:` block. Your own rules belong in `<data-dir>/yara-local/` (source `local`; no update ever writes there). Files there and files directly in `yara/` (source `local`) may instead get a default in `config.json`: `"yara_levels": {"sources": {"local": {"default": "high"}}}`. A file you put in `test/`, `malware/`, `packer/` or `pua/` counts as `builtin`, so its setting is `sources.builtin.default`. A directory of your own is a third-party source and is capped at `medium` (next section): set both its `default` and its `max`, for example `"my-rules": {"default": "high", "max": "critical"}`.

#### Caps for third-party sources

Community, generated and unknown rule sets report but never act on their own: a rule from such a source that declares itself `high` or `critical` (by `severity`, `score` or `threat_level`) is reported at `medium`, so the file is `Suspicious` and no automatic action (`--auto-quarantine`, the daemon, `sd monitor --block`) touches it. This follows common antivirus practice: third-party and community detections alert, and automatic removal is kept for vendor-curated signatures or set explicitly by the operator.

| Source | Cap |
|--------|-----|
| `yara-rules`, `icewater`, `signature-base` | `medium` |
| `mixed` (shared namespace, see below) | `medium` |
| `(unattributed)` (a directory whose name is not a valid source name) | `medium` |
| any other directory under `yara/` (a new feed, a directory of your own) | `medium` |
| `builtin`, `eset`, `gcti`, `reversinglabs`, `elastic`, `local` | none |

A detection lowered by a cap says `"capped": true` and carries `"uncapped_severity"` with the level the rule declared. Its `level_source` says which cap: `shipped_override` for the built-in cap of the source; `user_override` for a `max` in `config.json`; and the rule's own level source (for example `rule_severity`) when its low `confidence` capped it first. `capped` means "lowered", not "held back from action": after a partial lift (for example `max: "high"` on a source whose rule says `critical`) a detection is `high`, `Malicious` and acted on, and still says `"capped": true`. Two files of the downloaded built-in copy, `builtin/.../macos_malware.yar` and `builtin/.../worm.yar`, are also held at `medium` (`level_source: shipped_override`) until they pass the false-positive review; this does not affect the rules compiled into `sd`.

To let one source act, raise its cap in `config.json` with `"yara_levels": {"sources": {"yara-rules": {"max": "critical"}}}`; to let one rule act, give it a rule override such as `"yara-rules:Some_Rule": "critical"`. Use the `<source>:<rule>` form to raise a rule: a bare `<rule>` key applies to every rule of that name in every source, so it would also raise a rule of the same name in a capped feed. Rules of `mixed` and `(unattributed)` cannot be named by source (a qualified key for `(unattributed)` is rejected as malformed); only a bare key raises them. Either way, every detection the change lets through says `"level_source": "user_override"`, and `sd info` lists the raised caps. A raised source can trigger the automatic actions you switched on. Raising `default` alone does not lift a cap.

**What a cap does not protect against.** Caps are assigned by directory, and `sd update` copies the downloaded `yara/` tree as it is. Whoever publishes or controls the signature download can therefore place rules in uncapped directories (`eset/`, `elastic/`, `builtin/`, the embedded directory names, or directly in `yara/`). The caps stop a careless or over-rated community rule from triggering an automatic action; they do not protect against a compromised signature source. Only signed signature updates address that.

**Namespaces.** Each rule file is compiled in its own namespace, its path without extension: `yara/eset/foo.yar` is `eset/foo`, `yara-local/mine/x.yar` is `local/mine/x`, and a built-in file is `builtin/<path>` (for example `builtin/test/eicar`). Files with the same name in different directories (`yara/eset/foo.yar` and `yara/icewater/foo.yar`) therefore load side by side, each with its own source. The source `mixed` (default `medium`, capped at `medium`) remains only as the fail-safe for a namespace fed by two sources, which a normal load no longer produces; `sources.mixed` cannot be configured. Source names in `yara_levels.sources` are case-sensitive: a key that differs from a known source only by case (`Mixed`, `ESET`) is kept as a source of its own and logged with a warning.

#### Where rules come from

- **Built-in rules.** The built-in rule files (`test/eicar.yar`, `malware/ransomware.yar`, `malware/linux_malware.yar`, `malware/cross_platform.yar`, `packer/common_packers.yar`) are compiled from the `sd` binary itself, as a separate rule set; first-run setup writes no rule file. They load even when `yara/` is missing, and a downloaded file with a built-in rule's name and source never changes that rule's reported detection.
- **`<data-dir>/yara/`.** The downloaded rule set (`sd update`). Its copies of the built-in files (`builtin/eicar.yar`, `builtin/windows/ransomware.yar`, `builtin/linux/linux_malware.yar`, `builtin/cross-platform/cross_platform.yar`, `builtin/common_packers.yar`) are not compiled: the compiled-in version supersedes them. Copies that earlier versions of first-run setup wrote (`test/eicar.yar`, `malware/*.yar`, `packer/common_packers.yar` directly under `yara/`) are ignored; they are safe to delete, and `sd info` lists them. An edited copy is ignored as well, with one warning: put your own rules in `yara-local/`.
- **`<data-dir>/yara-local/`.** Your own rules, source `local`, loaded after `yara/`, never written by an update.

`include` statements are not allowed: a file that only holds includes (an index file) is skipped and counted, any other file with an include fails and is listed by `sd info`. Symbolic links are never followed, and a directory that another user can change (owned by someone else, or writable by group or others) is skipped with everything below it. On Unix the same holds for each rule file, as OpenSSH's `StrictModes` decides: a file that is writable by group or others, or owned by neither root nor the owner of its directory, is not loaded. `sd update` makes sure its own files pass: every run except `--check-only` removes the group and other write permission from the files and directories you own in the installed `yara/` and `ioc/` trees, without following links, both before it downloads (so an install made by an earlier version recovers even when the download fails) and after it installs (GitHub's archives carry mode `0664`). A rule file larger than 16 MiB is not read (the largest file of the downloaded set is about 2.7 MB). A file that fails to compile is skipped; the others still load. Every file that is not loaded for one of these reasons counts as failed, and `sd info` lists it with the reason. For a file another user can write, the reason ends with the command that fixes it, with the file's path (control characters replaced, quoted for the shell when needed), for example `not loaded: group-writable (mode 0664); run chmod g-w /home/me/.prx-sd/yara-local/mine.yar`; when that does not fit in the 256 characters of a reason, it says `run chmod g-w on that file` instead. Other reasons are, for example, `not loaded: owned by uid 502, which is neither root nor the owner of its directory; replace it with a copy owned by the directory's owner` and `not loaded: 16777217 bytes, larger than the 16 MiB limit for a rule file`.

#### Untrusted data directory

The data directory is trusted when only you (or root) can change it: on Unix it and every directory above it are owned by root or by you, and none is writable by group or others unless it has the sticky bit (as `/tmp` has), and the data directory lies on a file system that enforces ownership: not FUSE (which includes virtiofs shares into virtual machines and containers), not mounted `nosuid`, and on macOS not a volume with ownership ignored; on Windows it lies inside your profile directory and is not a link or junction.

Each command decides this once, when it starts, for the directory the path resolves to (links in the path are followed), and from then on reads and writes only that resolved directory, never the path as given: the configuration, the signature database, `yara/` and `yara-local/`, the quarantine vault, the YARA counts and the files `sd update` installs all come from it. Pointing a link at the path elsewhere while the command runs changes nothing for that command. A data directory that does not exist and was not created (see first-run setup below) makes the commands that scan fail with `data directory <D> does not exist or cannot be resolved`.

When it is not trusted, for example `sudo sd scan` on macOS, which keeps your `HOME`, or a `--data-dir` that others can write:

- only the built-in rules are compiled; `yara/` and `yara-local/` are not read;
- `config.json` is not read for scan settings (`yara_levels`, `vt_api_key` and the others): defaults apply;
- the directory's signature database is never opened: the scan uses only the built-in rules and the built-in hashes (and the heuristics). `sd scan`, `sd scan-usb`, `sd scan-memory` and `sd monitor` say so once on standard error before they start, also with `--json` and `--json-object`: `note: Data directory <D> is not trusted for this user (<reason>); its signature database and rule files are not used. This scan uses only the built-in rules and hashes, and results are reported, never acted on.` As root a second note follows: `note: for a full scan as root, keep signatures in a directory only root can change: sudo sd --data-dir <root-dir> update, then add the same --data-dir to this command.` (`<root-dir>` is `/var/root/.prx-sd` on macOS and `/root/.prx-sd` on Linux). The text summary adds `Signature database not used: data directory not trusted (built-in hashes only)`, and the JSON summary carries `"hash_db": {"not_used": "data_dir_untrusted"}`;
- results are reported but never acted on: each JSON result carries `"report_only": true`, and `--auto-quarantine`, `--remediate`, `sd scan-usb --auto-quarantine`, `sd monitor --block` and `sd update` are refused before anything runs, with exit code 2 and `Data directory <D> is not trusted for this user; automatic actions are off. Run as its owner, or pass --data-dir with a directory owned by you`;
- `sd daemon` runs without automatic actions and logs it once at start (`data directory not trusted for this user: the daemon uses only the built-in rules and hashes, reads no config.json and takes no automatic action`), never opens the signature database, also not when it reloads, writes no PID file and does not open the quarantine vault (the [eBPF policy actions](#ebpf-policy-actions) are unaffected: they come from root's own `--ebpf-policy` file, not from the data directory);
- first-run setup writes nothing into it, and logs that it was skipped;
- no YARA counts are written, and the scan summary and `sd info` say `Rules from untrusted data directory not loaded`;
- the commands that change it, `sd import`, `sd import-clamav`, `sd config set`, `sd config reset`, `sd policy set`, `sd policy reset`, `sd quarantine restore`, `sd quarantine delete`, `sd quarantine delete-all`, `sd quarantine migrate`, `sd webhook add`, `sd webhook remove`, `sd email-alert configure`, `sd community disable` and `sd adblock enable`, `disable` (except as root, below), `sync`, `check`, `add` and `remove`, are refused before anything is read or written, with exit code 2 and `Data directory <D> is not trusted for this user (<reason>); sd <command> writes nothing into it. Run as its owner, or pass --data-dir with a directory owned by you`;
- the commands that would act on what it holds are refused the same way before anything is read or sent, because another user could have planted the file they use: `sd webhook test` (`... sd webhook test sends nothing to the endpoints its webhooks.json names. ...`), `sd email-alert test` and `sd email-alert send` (`... sends nothing to the server its email_config.json names. ...`), `sd community enroll` (`... sd community enroll sends nothing to the server its config names. ...`) and `sd dns-proxy` (`... sd dns-proxy loads no filter list from it and writes nothing into it. ...`). On macOS, `sudo` keeps your `HOME`, so `sudo sd adblock enable` and `sudo sd dns-proxy` on your own data directory are refused: pass `--data-dir` with a directory owned by root (the query log of `sd dns-proxy` then goes into that directory too, see [`sd dns-proxy`](#sd-dns-proxy));
- as root, `sd adblock disable` on an untrusted data directory still removes Sylvode SD's own marked lines from the hosts file, so `sudo sd adblock disable` undoes blocking that an earlier version enabled with your `HOME`. It reads nothing in the data directory and changes nothing there (the `enabled` flag stays, so `sd adblock stats` may still say enabled), and says so: `note: Data directory <D> is not trusted for this user (<reason>); sd adblock disable removed only Sylvode SD's lines from the hosts file and read and changed nothing in the data directory`. Without root it is refused like the others;
- the commands that only show it, `sd status`, `sd quarantine list`, `sd quarantine stats`, `sd config show`, `sd policy show`, `sd webhook list`, `sd community status`, `sd adblock stats` and `sd adblock log`, still show it, after `note: Data directory <D> is not trusted for this user (<reason>); shown read-only, nothing in it is used or changed` on standard error. They create nothing in it (a missing vault is shown as empty), and on Unix they follow no link that another user could have put in it and read no file larger than 4 MiB. Text from its files (webhook names and URLs, the community server URL and machine ID, list names, log entries) is shown with control characters escaped. A file that does not parse is reported by name, kind of error, line and column only, for example `failed to parse webhooks.json: it does not have the expected fields and values (line 1, column 58); its content is not shown because the data directory is not trusted`, and the command fails. `sd adblock stats` shows only the configured lists and whether blocking was enabled: it loads, downloads and counts no list. `sd status` reads only the PID file and opens neither the signature database nor the vault. `sd quarantine list` and `stats` read the vault only in part, so that a planted vault cannot exhaust memory or time: at most 10 000 names of each of its two directories, at most 1 000 metadata records, and at most 64 KiB of each record. When a bound is reached or a record is skipped, a second note says so: `note: the vault of the untrusted data directory is shown in part: reading stopped at 1000 entries or 10000 names per directory, so more entries exist than are shown; <N> record(s) skipped (unreadable, larger than 64 KiB, or not valid)` (either part alone when only one applies).

`sd daemon` and `sd monitor` read none of the webhook, email, community or adblock files.

#### Signature database check

Before any command opens the signature database (`signatures/data.mdb` and `signatures/lock.mdb`), also in a trusted data directory, it checks the entries without following a link: on Unix `signatures/` must be a directory, not a link, owned by root or by you, not writable by group or others and on a file system that enforces ownership; `data.mdb` and `lock.mdb`, when present, must be regular files, not links, owned by root or by you and not writable by group or others, and as root each must have no other hard link. On Windows none of the three may be a reparse point (a link or junction). When the check fails the database is not opened:

- `sd scan`, `sd scan-usb`, `sd scan-memory` and `sd monitor` run with the built-in hashes and the rule files of the data directory, and automatic actions stay allowed. Before they start they print `note: the signature database of <D> is not opened: signatures/<entry> <problem>. This scan uses the built-in hashes; fix the entry or run sd update as the directory's owner.` The text summary adds `Signature database not used: signatures/<entry> <problem> (built-in hashes only)` and the JSON summary `"hash_db": {"not_used": "database_untrusted"}`. `<problem>` is one of `is a symbolic link`, `is not a directory`, `is not a regular file`, `belongs to uid <N>`, `is writable by group or others`, `is on a file system whose ownership is not trusted`, `has other hard links` and `is a reparse point`; `<entry>` is empty for `signatures/` itself;
- `sd daemon` logs `signature database not opened: signatures/<entry> <problem>; using the built-in hashes` at start and at every reload that fails the check, keeps running with the built-in hashes, and uses the database again at the next reload that passes;
- `sd import`, `sd import-clamav` and `sd update` fail with exit code 2 and `the signature database of <D> is not opened: signatures/<entry> <problem>; sd <command> writes nothing`;
- `sd info` shows `Signature database: not opened (signatures/<entry> <problem>)` and `sd status` shows `Signatures: not opened (signatures/<entry> <problem>)`.

The adblock calls of the SDK that `sd tui` is built on follow the same rules: enabling, disabling (except as root, which removes only the marked hosts lines as above), syncing and checking are refused for an untrusted data directory before the hosts file or the network is touched, and `sd tui` shows `The data directory is not trusted for this user: another user can change it, so nothing in it is used or changed. Run as its owner, or use a data directory only you can change` (in Chinese with `--lang zh-CN`); the status shows only the configured lists and the flag, and the block log is read without following a link and only its last 1 MiB. Its quarantine listing, statistics and ID lookup read the vault of an untrusted data directory within the same bounds as `sd quarantine list`, and the statistics say when a bound was reached or records were skipped.

**First-run setup.** Before the first command, `sd` creates the data directory and its `signatures/`, `yara/`, `yara-local/` and `quarantine/` directories (on Unix with mode `0700`), imports the built-in hash signatures and writes a default `config.json`. It does so only in a data directory that is trusted and owned by the user running `sd`; a missing data directory is created only when every directory above it is one only that user or root can change. On Unix every entry is created inside the data directory without following a link and nothing that exists is replaced: a `config.json` that is a symbolic link, dangling or not, is left as it is and no default configuration is written, and a link where one of the directories belongs is not followed: setup reports it and stops there. As root on a data directory that another user owns, setup is skipped.

Text output lists the details of each threat with the rule's severity, for example `yara rule: EICAR_Test_File (high)`, and the summary adds `Observations (info only): N` when Clean files carry informational matches.

#### Time limits

YARA scans each file in two tiers, each with its own scanner and time limit: first the built-in rules compiled into `sd`, then the rules from `<data-dir>/yara/` and `yara-local/`.

- The built-in tier's limit is 5 seconds, or half a second per MiB of the file when that is more (50 s for a 100 MiB file). It does not shrink when you lower `timeout_per_file_ms`.
- The disk tier's limit is `timeout_per_file_ms` from `config.json`, rounded up to whole seconds and at least 2 s (default 30 000, so 30 s). The key is read at the top level, else as `scan.timeout_per_file_ms`, by every command that scans and by the SDK (see [Settings in `config.json`](#settings-in-configjson)), and only from a [trusted data directory](#untrusted-data-directory). A value outside 100 to 600 000 (milliseconds), or one that is not a whole number, is not applied: the default is used and one warning is logged.
- YARA-X counts the limit in whole seconds, so a limit of N seconds stops the scan after N-1 to N seconds.

A tier that hits its limit loses its matches, and the file is reported as **incomplete**:

- The detail line `YARA scan incomplete (<tier>): time limit of N s reached` (`builtin` or `disk`) is added, plus a detection named `Scan.Incomplete.YaraTimeLimit` (severity `medium`, `level_source: scan_limit`). A tier that fails instead reads `YARA scan incomplete (<tier>): the scan failed` and `Scan.Incomplete.YaraError`.
- An incomplete file is never `Clean`. When nothing else flagged it, it is `Suspicious` with threat name `Scan.Incomplete.YaraTimeLimit` (or `Scan.Incomplete.YaraError`). A verdict from the tier that did complete stands: a built-in `Malicious` match stays `Malicious` when the disk tier times out.
- An incomplete scan is reported, never remediated. A file that is `Suspicious` only because its scan is incomplete (a time limit, the size limit, an engine that failed) triggers no action: not `--auto-quarantine`, the daemon or `sd monitor --block`, and not `sd scan --remediate`, even when `remediation_policy.json` acts on `on_suspicious`. A real detection beside it keeps its weight: a built-in `Malicious` match beside a disk-tier timeout is still acted on, and a `Suspicious` rule match follows `on_suspicious`.
- Besides the YARA tiers, a file is also incomplete when it grows past `max_file_size` while it is read (`Scan.Incomplete.Size`) or when an engine fails on it (`Scan.Incomplete.EngineUnavailable`, for example when the hash database cannot be read).
- The text summary adds one line per reason when not zero, counting each file once under its first reason in this order: `Incomplete (time limit): N`, `Incomplete (size limit): N`, `Incomplete (hash database): N`, `Incomplete (engine unavailable): N`, `Incomplete (YARA error): N`, `Incomplete (other limit): N`.

The self-match check (see [Default exclusions](#default-exclusions)) runs only when every tier completed, and within what is left of the disk tier's limit: its second scan gets the whole seconds left since the disk tier started, and at most the built-in limit for a built-in rule. With less than one second left there is no second scan and the detection keeps its full severity. Each second scan and its time are counted (`self_match_rescans`, `self_match_rescan_ms`).

#### JSON output

`--json` prints an array with one object per file. Each object carries `path`, `threat_level` (`"Clean"`, `"Suspicious"`, `"Malicious"`), `detection_type`, `threat_name`, `details`, `scan_time_ms`, `detections`: every detection of every layer, informational ones included, and `engines`: one record per engine planned for the file (see below). Every engine runs on every file: a hash match names the result, and the YARA rules and the heuristics still run and add their detections after it.

```json
{
  "path": "/usr/lib/python3/site-packages/pip/_vendor/distlib/t64.exe",
  "threat_level": "Clean",
  "detection_type": null,
  "threat_name": null,
  "details": ["yara rule: PECompact_Packed (info)"],
  "scan_time_ms": 4,
  "detections": [
    { "layer": "YaraRule", "severity": "info", "level_source": "rule_severity",
      "name": "PECompact_Packed", "source": "builtin", "namespace": "builtin/packer/common_packers", "capped": false,
      "engine": "yara-x", "origin": "host" }
  ],
  "engines": [
    { "id": "hash", "version": "1.0.0", "content_version": null, "outcome": "findings",
      "status": { "status": "complete" }, "elapsed_ms": 0, "bytes_read": 4096 },
    ...
  ]
}
```

| Detection field | Meaning |
|-----------------|---------|
| `layer` | `Hash`, `YaraRule`, `Heuristic` |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `level_source` | How the severity was decided: `rule_severity`, `rule_score`, `rule_threat_level`, `rule_category`, `rule_tag`, `source_default`, `shipped_override`, `user_override`, `hash_match`, `heuristic_score`, `virus_total`, `scan_limit` (a YARA tier hit its time limit or failed, see [Time limits](#time-limits)) |
| `name` | Rule name, hash signature name, `Heuristic.Score.N` or `VT:<name>` |
| `source` | YARA source directory (`builtin`, `local` for files directly in `yara/`, `mixed`), or `virustotal`; absent for hash and heuristic |
| `namespace` | YARA namespace: the rule file's path without extension (`elastic/x/y`, `local/mine`, `builtin/test/eicar`); absent for other layers |
| `score` | Heuristic score (heuristic layer only) |
| `author` | The `author` metadata of a rule from a downloaded third-party source, control characters replaced; absent for built-in rules, rules without one, and other layers. Some rule licences (the Detection Rule License of `signature-base`) require messages about a match to keep it, so the detail line also ends with `, author: <author>` |
| `capped` | `true` when a cap (low `confidence`, the cap of a third-party source, or a `max` in `yara_levels`) lowered the severity |
| `uncapped_severity` | The severity before the cap; present only when `capped` is `true` |
| `self_match` | `true` when the self-match cap lowered the detection (see [Default exclusions](#default-exclusions)); absent otherwise |
| `engine` | The engine that produced it: `hash`, `yara-x` or `heuristic`; absent on a `virustotal` detection and in results written by older versions |
| `origin` | Where the evidence was computed: `host` |

Each `engines` record has `id` (`hash`, `yara-x`, `heuristic`), `version`, `content_version` (for `yara-x`, the fingerprint of the loaded rules), `outcome` (`findings`, or `skipped` when the engine did not run on the file), `status` (`{"status": "complete"}`, `{"status": "incomplete", "limit": {...}}` or `{"status": "failed", "error": {...}}`), `elapsed_ms` and `bytes_read`. An engine that failed on a file makes the result incomplete, never Clean: its `incomplete` entry reads `{"reason": "engine", "engine": "<id>", "limit": {"reason": "engine_unavailable", "engine": "<id>"}}`.

A file that was not scanned carries `skipped`: `{"reason": "default_exclusion", "area": "rules" | "update_staging" | "audit_log" | "apple_rule_store"}`, `{"reason": "user_exclusion"}` or `{"reason": "too_large", "limit": N}`. Only a file named on the command line appears as such a result; files skipped during a directory walk are counted, not listed. A self-match (see [Default exclusions](#default-exclusions)) carries `"signature_source": true`. An incomplete file (see [Time limits](#time-limits)) carries `incomplete`, for example `[{"reason": "yara_time_limit", "tier": "disk", "limit_ms": 2000}]`; a failed tier is `{"reason": "yara_error", "tier": "builtin" | "disk"}`.

With `--json`, files skipped during a directory walk are not in the array; when there are any, a note with their counts is printed on stderr.

`--json-object` prints `{"results": [...], "summary": {...}}`. The summary has `scanned`, `clean`, `suspicious`, `malicious`, `errors` (`scanned` is their sum; skipped files are not part of it), `skipped_default_exclusion`, `skipped_user_exclusion`, `skipped_too_large`, `incomplete` (scanned files whose scan is incomplete, see [Time limits](#time-limits); each is also counted in `suspicious` or `malicious`), `self_match_rescans` and `self_match_rescan_ms` (second scans run by the self-match check and their time in milliseconds; a result that needed one carries the same fields), `exclusions`: `"active"` or `{"off": "disabled_for_run" | "data_dir_untrusted" | "data_dir_replaced" | "no_data_dir"}`, and `hash_db`: `"used"`, or `{"not_used": "data_dir_untrusted" | "database_untrusted"}` when the scan used only the built-in hashes (see [untrusted data directory](#untrusted-data-directory) and [signature database check](#signature-database-check)).

Results written before these fields existed still parse; `detections` and `incomplete` are then empty. A result of a scan with an [untrusted data directory](#untrusted-data-directory) also carries `"report_only": true`; the field is absent otherwise.

### `sd scan-memory`

Scan running process memory for threats (Linux only, requires root).

```bash
sudo sd scan-memory
sudo sd scan-memory --pid 1234
sudo sd scan-memory --json
```

| Option | Description |
|--------|-------------|
| `--pid <PID>` | Scan a specific process (omit to scan all) |
| `--json` | Output as JSON |

Each memory region gets the [time limits](#time-limits) of a file of its size, and each process a budget of four times the disk tier's limit (120 s by default). A region whose YARA tier stopped, or regions not reached within the budget, make the process incomplete: its JSON carries `incomplete` (`yara_time_limit`, `yara_error`, or `{"reason": "process_budget", "limit_ms": N}`), it is never `Clean`, and the summary adds `Incomplete (time limit): N`.

The scan of all processes skips only its own process and counts it (`Skipped (own process): 1`). Other `sd` processes are scanned at full severity; their results carry the detail `process runs the Sylvode SD executable; loaded rule text in memory can match`.

### `sd scan-usb [DEVICE]`

Scan USB/removable devices.

```bash
sd scan-usb
sd scan-usb /dev/sdb1 --auto-quarantine
```

| Option | Description |
|--------|-------------|
| `--auto-quarantine` | Automatically quarantine files whose verdict is `Malicious`; refused (exit code 2) with an [untrusted data directory](#untrusted-data-directory) |

The [default exclusions](#default-exclusions) apply, and the summary counts skipped files as `sd scan` does.

### `sd check-rootkit`

Check for rootkit indicators (Linux only).

```bash
sudo sd check-rootkit
sudo sd check-rootkit --json
```

Checks: hidden processes, kernel module integrity, LD_PRELOAD hooks, /proc anomalies.

---

## Real-time Protection

### `sd monitor <PATHS...>`

Real-time file system monitoring.

```bash
sd monitor /home /tmp
sd monitor /home --block
sd monitor /home --daemon
```

| Option | Description |
|--------|-------------|
| `--block` | Block malicious programs before they start (requires root + fanotify on Linux). With fanotify, a program start whose file hash is on the blocklist (MD5, SHA-1 or SHA-256, with or without a size) is denied (see [Program starts](#program-starts-with---block)), and a file whose verdict is `Malicious` when it is closed after a write is moved to the quarantine (the same rules as the daemon's auto-quarantine: only the file that was scanned, never larger than the scan size limit, `Suspicious` and lower left in place); nothing is deleted. Without fanotify, files whose verdict is `Malicious` are deleted after the scan, only while the file at the path is still the one that was scanned; a file that was replaced, modified or changed while it was scanned is left in place and the output says why (`NOT BLOCKED:`). When the deleted file has other hard links, the output says how many names remain. Refused (exit code 2) with an [untrusted data directory](#untrusted-data-directory) |
| `--daemon` | Run as background daemon |
| `--ebpf-policy <FILE>` | eBPF policy TOML with runtime response rules (Linux, build with the `ebpf` feature); see [eBPF policy actions](#ebpf-policy-actions) |

With the fanotify back end, a file is scanned once each time a process closes it after writing, and a program is scanned when it starts; reading a file does not scan it. Files that are only read (documents, scripts given to an interpreter, libraries loaded with `dlopen`) are scanned when they are written or by a scheduled scan (`sd schedule`), not when they are opened. This is a planned difference from macOS: the endpoint-security extension, which this version does not ship yet, is to check executables, scripts and documents in user-writable locations when they are opened. The monitor's own reads and writes (its scans, quarantine and logs) raise no scan. If the monitor falls so far behind that written or started files cannot be queued for scanning, it logs how many at most every 10 seconds and prints the total (`post_dropped`) when it stops. The ransomware detector counts writes per process (by PID) on this back end; it reports and does not act.

#### Program starts with `--block`

With fanotify, every program start by another process is held while it is checked, and answered within 250 ms. The check reads the program through the descriptor the kernel gave, never by its path. A program that default protection trusts (or every program, when default protection is off) is looked up in the hash blocklist; a program it does not trust also gets the local scan (YARA rules and heuristics, never VirusTotal). A start is denied when the hash is listed, when the verdict is `Malicious`, or when a YARA rule of High severity or above matches; the file is then moved to the quarantine and an audit record is written for the denial and the quarantine. Being trusted never overrides a listed hash. When the check does not finish in time, or cannot finish, the start is allowed (an untrusted program still runs under default protection); a late `Malicious` verdict still quarantines the file.

With default protection on, with or without `--block`, a program running under it that writes a file the scan finds known-bad (listed hash or `Malicious` verdict) is stopped together with every process started from it, and the file is quarantined.

#### The protection service on Linux

The deb and rpm packages ship the systemd units `prx-sd.service` (`sd monitor --backend fanotify --block /home /tmp /var/tmp --data-dir /etc/prx-sd`) and `prx-sd-dns.socket` (the DNS proxy of programs under default protection). The first install of a version that ships them enables and starts the service, so default protection is on without a further step; from then on your choice stands (`sudo systemctl disable --now prx-sd` turns it off, and later upgrades do not turn it back on). The service tells systemd it is ready only once default protection is attached and the monitor's marks are in place, and it keeps systemd's watchdog fed only while its own checks find it healthy; it restarts at once after any exit and is the last process the kernel kills under memory pressure. An upgrade restarts a running service, so the new version and its fixes take effect at once; the kernel programs stay pinned and keep protecting during the restart. Removing the package stops the service and removes the kernel programs. `install.sh` does the same when it is run as root (`curl -fsSL https://raw.githubusercontent.com/sylvode/sd/main/install.sh | sudo bash`, or with passwordless sudo): it installs both units, the notices agent of each desktop session and the LibreOffice macro lock, gives the service the data directory `/etc/prx-sd`, and turns protection on at the first install (`--no-protection` installs it off); a re-install restarts the running service, and `--uninstall` removes the units and the kernel programs and keeps `/etc/prx-sd`. Run without root, it installs the scanner to `~/.local/bin` only and says how to turn protection on. The service's journal lines carry no personal data: paths in the homes, temporary and removable locations are cut to their location (`/home/…`) and network peers are left out, because every member of the `adm` group reads the journal; the full paths are in the root-only audit records and in each user's own notices. `PRX_SD_LOG_PATHS=1` in the service's environment (`systemctl edit prx-sd`) keeps them, for debugging.

#### File systems the fanotify back end watches

With the fanotify back end, each path given covers every file system mounted at or below it, not only the file system that holds it, and that includes file systems mounted after the monitor started. Under `/` that is every local file system of the host's mount namespace: a separate `/home`, `/var` or `/boot`, a tmpfs `/tmp`, `/dev/shm` and `/run/user/<uid>`, snap squashfs images, and the overlay file system of each container that a rootful runtime (docker, rootful podman, containerd) mounts in the host's namespace.

- The monitor reads the mount table (`/proc/self/mountinfo`) and places one mark per file system. A file system mounted at several places (bind mounts, btrfs subvolumes) is marked once, and that mark covers all of its mount points.
- The marks ask for program starts and for files closed after a write. Opening or reading a file never waits for the monitor.
- A file system that holds no programs, or is not a file system, is not marked: `proc`, `sysfs`, `devtmpfs`, `devpts`, `cgroup`, `cgroup2`, `bpf`, `tracefs`, `debugfs`, `securityfs`, `pstore`, `configfs`, `mqueue`, `hugetlbfs`, `autofs` (the file system mounted on an autofs trigger is marked when it appears), `binfmt_misc`, `efivarfs`, `fusectl` and `nsfs`.
- A FUSE file system (`fuse`, `fuseblk`, and `fuse.*` whatever its subtype) is excluded by rule and not marked, and so is every file system mounted below a FUSE mount (looking up its paths would go through FUSE): below it in the mount tree, or below its mount point by path, such as a disk mounted inside a directory on which a FUSE file system was mounted later. A FUSE daemon could otherwise hold the one thread that answers every program start on the host; FUSE needs its own permission group, which is follow-up work. These file systems are listed as excluded, not as failed: they are not a coverage gap the monitor tries to close.
- A network file system (`nfs`, `nfs4`, `cifs`, `smb3`, `ceph`, `glusterfs`, `9p`, `afs`) is not watched unless `realtime.network_fs` is `true` in `config.json` (see [Configuration](#configuration)). When it is, program starts and writes there go through the same single thread as every other file system, so a network server that stops answering can hold program starts on the whole host, not only those from that file system, until the service is restarted. A restart may not end it: the first marks after the restart can wait on the same server, the 10-second start limit then fails the start, and the service can restart in a loop, without checking program starts, until the server answers or the setting is turned off.
- A mount point hidden by a later mount (one mounted afterwards on the same directory or on a directory above it) is never opened. A file system already marked through it keeps its mark; one that is only reachable through hidden mount points and was not marked before is listed as failed ("the mount point is covered by a later mount"). Mount points are opened without following symbolic links in any part of the path.
- When a file system is mounted or unmounted, the monitor updates its marks at once: every file system in scope is marked again (a new file system can reuse the device number or mount id of one that was unmounted), and an unmounted one is dropped from the list.
- A mark covers the whole file system, so events on it outside the given paths are ignored: they are not scanned and not passed on, and a program start there is allowed at once. Whether an event is inside is decided by the mount it came through and the directory of the file system that mount shows, so a file under a given path that is reached through a bind mount elsewhere (for example `docker run -v /home/u/proj:/app`) is inside and checked. A program start from a mount the monitor's mount table does not know (another mount namespace, a detached tree, a mount newer than the table), or from a mount whose id the table knows but whose file is on another device (a mount id reused by a new mount), is checked by hash; only that check is guaranteed. Such an event is passed on with the path the kernel gives for it, which in another mount namespace may name a different file on the host, or none, so the scan after the start or the write is not reliable. On kernels before Linux 5.8, which cannot name an event's mount, the path decides, and a file reached through a mount point outside the given paths is not checked.
- An event whose path cannot be read (for example a path longer than the system limit) is still handled, and the log says so: a program start is checked by hash and denied when it matches, and program starts and writes are passed on with the open file itself, which is scanned through the monitor's descriptor and counted by the ransomware detector. Such a file is not moved to the quarantine, since there is no path to move it from; a detection is logged. At most 64 such files are held at once; past that, an event is still counted by the ransomware detector but not scanned.
- `sd monitor` fails to start when the file system that holds one of the given paths refuses its mark, when nothing at all is watched (for example a path on a network file system while `realtime.network_fs` is `false`), or when the first marks are not in place within 10 seconds. A file system below a given path that cannot be watched is logged as a coverage gap (at most one line every 10 seconds) and listed as failed; the monitor tries it again on every change of the mount table.
- The thread that keeps the marks is watched like the one that answers events: when it ends, or has not run for 30 seconds, `sd monitor` exits with status 70 so that the service manager restarts it.
- On kernels without filesystem marks (before Linux 4.20) the monitor marks each mount instead, and the record says so.

The service instance, the root monitor that holds the status socket, keeps the lists of watched, skipped (with the rule), excluded (with the rule and reason) and failed file systems in `/run/prx-sd/coverage.json` (owned by root, mode 0644, replaced as a whole on every change and every 10 seconds as a heartbeat, removed when that monitor stops). Another root `sd monitor` started next to it writes and removes nothing there. `sd status --verbose` shows the lists, and calls the record out of date when the process that wrote it is gone or its heartbeat is more than 30 seconds old.

These limits remain:

- Mounts in other mount namespaces that the host's namespace does not see, notably rootless podman and other user-namespace containers, are not watched; their program starts are not checked by fanotify.
- A program started in the moment between a mount and its mark is not checked.
- A mount race with FUSE. An ordinary user can mount a FUSE file system (through the setuid `fusermount`) on a directory they can write that lies above a watched mount point. If that mount is made after the monitor read the mount table and before it opens that mount point, the thread that keeps the marks can wait on the FUSE daemon. The service then stops answering program starts, and its watchdog cannot release them: program starts on the whole host stall until the daemon answers or is killed. A later release closes this by checking each step of the walk to a mount point against a fresh mount table.
- Local file systems below a network file system. While `realtime.network_fs` is `false`, a local file system mounted below an NFS or CIFS mount is still watched, and its mount point is opened through the network file system, so a server that stops answering can stall the thread that keeps the marks. A later release excludes these file systems by rule.
- Loop devices backed by an image file on a FUSE or network file system have the same exposure: the file system mounted from such a loop device is marked like a local one, and reading it waits on the FUSE daemon or the network server. A later release excludes them as well.
- Programs started from a FUSE file system, or from one mounted below a FUSE mount, are not checked before they run. Programs started from a FUSE file system that an ordinary user mounted without `allow_other` (for example AppImages, gvfs, sshfs and the document portal) could not be checked even with a permission group of their own: the kernel lets no other user, root included, watch or read such a file system. Behaviour monitoring (eBPF) sees these starts after the fact.

### `sd daemon [PATHS...]`

Run as a background daemon with real-time monitoring and automatic signature updates: every `--update-hours` hours it runs the same update as [`sd update`](#sd-update) (newest commit of the signature repository, its own archive, the trees replaced whole, the commit recorded last) and reloads the engine when something was installed. A failed check or install is logged and changes nothing that is recorded; with `update_server_url` set, the update is refused and logged as for `sd update`.

```bash
sd daemon
sd daemon /home /tmp --update-hours 2
```

| Option | Description | Default |
|--------|-------------|---------|
| `--update-hours <NUM>` | Signature update check interval in hours | `4` |
| `--ebpf-policy <FILE>` | eBPF policy TOML with runtime response rules (with `--ebpf`); see [eBPF policy actions](#ebpf-policy-actions) | |

Default monitored paths: `/home`, `/tmp`.

With an [untrusted data directory](#untrusted-data-directory) the daemon reports detections but takes no automatic action, does not read `config.json` (so no auto-quarantine) and does not update signatures, and logs that at start.

### eBPF policy actions

A rule of an eBPF policy file runs its `alert`, `trigger_file_scan` and `trigger_memory_scan` actions. Its `kill_process` and `quarantine_path` actions are not executed: a policy match carries no scan verdict, and a process named only by its PID can have been replaced by another one. Each such action is logged as `POLICY ACTION [FAILED] kill_process on <pid>: not executed: ...` (or `quarantine_path on <path>`); no process is signalled and no file is moved.

### Status socket

When `sd monitor` or `sd daemon` runs as root, it opens a status socket once it watches: `/run/prx-sd/status.sock` on Linux, `/var/run/prx-sd/status.sock` on macOS, in a directory owned by root that only root can write (the systemd unit has systemd create it with `RuntimeDirectory=prx-sd`). The socket answers only status: the service's PID, start time, version, data directory (the resolved directory its [trust decision](#untrusted-data-directory) judged, the one it works in), number of watched paths (for the eBPF back end 1 when a policy is loaded, else 0), monitoring back end, the age of its heartbeat (the older of its event loop's and its monitoring source's), and its protection mode: `enforcement` is `blocking` or `detect_only`, and with `detect_only` a `detect_only_reason` says why (`no_auth_source`: the back end cannot authorise program starts; `block_off`: `--block` is not set; `verdict_unavailable`: no scan worker or required engine on the authorisation path; `partial_coverage`: some file systems could not be watched for program starts; `unconfined_workers`: the scan workers are not confined). In this version no back end reports `blocking`: notify, eBPF and `sd daemon` report `detect_only` with `no_auth_source`, and fanotify reports `detect_only` with `block_off`, or with `verdict_unavailable` under `--block`, because its authorisation path checks hashes only. Blocking is reported from the batches that add blocking authorisation (Linux fanotify with scan workers, the macOS endpoint-security extension). It accepts no commands. The SDK reports the service as verified only when the process behind this socket is root, and raises no service warning only when that service uses the same data directory (`--data-dir`). A run that is not root opens no socket, and its PID file alone never counts as verified. The socket is removed when the service stops on Ctrl+C, `SIGINT` or `SIGTERM` (what `systemctl stop` sends); one left behind by a crash refuses connections and counts as no service. When the monitoring source fails (its reader stops, or it has not answered for 30 seconds), or the service loop has not run for 30 seconds outside a scan or signature reload, `sd monitor` and `sd daemon` exit with status 70 so that the service manager restarts them; the status socket disappears first. A watchdog thread enforces this independently of the event loop, so it holds even when the loop itself is blocked. The systemd unit restarts the service without a start limit. A service that watches nothing, or that does not block, never counts as protected: `sd tui` shows MONITORING (DETECT ONLY) with the reason for a verified service that only detects and has nothing else wrong, and PROTECTED only for one that blocks. There is no status socket on Windows in this version.

---

## Quarantine Management

### `sd quarantine <SUBCOMMAND>`

Manage the encrypted quarantine vault (AES-128-GCM of the MLS ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`; entries of earlier versions use AES-256-GCM until they are migrated).

```bash
sd quarantine list
sd quarantine restore <ID>
sd quarantine restore <ID> --to /safe/path
sd quarantine restore <ID> --to /safe/path --overwrite --yes
sd quarantine delete <ID>
sd quarantine delete-all --yes
sd quarantine stats
sd quarantine migrate
```

| Subcommand | Description |
|------------|-------------|
| `list` | List all quarantined files |
| `restore <ID>` | Restore a quarantined file (`--to <PATH>` for alternate location; see below for `--overwrite`, `--yes`, `--allow-root-owned-directory`, `--allow-owner-change`) |
| `delete <ID>` | Permanently delete a quarantined file |
| `delete-all` | Delete all quarantined files and orphaned encrypted files (`--yes` to skip confirmation) |
| `stats` | Show quarantine statistics, including orphaned encrypted files, entries in the vault format of an earlier version (`Legacy:`) and entries whose encrypted file is missing or incomplete (`Damaged:`) |
| `migrate` | Reseal the entries of earlier versions in the current vault format (see below) |

All subcommands work in the data directory that the command's [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, `restore`, `delete`, `delete-all` and `migrate` are refused (exit code 2), and `list` and `stats` show the vault read-only with a note, reading at most 1 000 entries (see [untrusted data directory](#untrusted-data-directory) for the bounds).

#### When a detected file is not quarantined

Automatic quarantine (`sd scan --auto-quarantine`, `sd scan-usb --auto-quarantine`, the daemon, `--remediate`) moves a file into the vault only when it can do so safely. Otherwise the file is left where it is, the refusal is printed next to the finding (the daemon logs it and records the threat in the audit log with a failed `Quarantined` action), and nothing is retried with another method. A file is not quarantined when:

- it is a symbolic link, or a symbolic link on its path is in a directory that someone other than root or you can change (or is on a removable, FUSE or `nosuid` file system), or the link is dangling;
- it is not a regular file (a FIFO, a device, a directory);
- the path contains `..`;
- running as root, the file has other hard links and its directory is not owned by the file's owner or can be written by other users (for example a hard link in `/tmp`);
- it changed or was replaced while it was being quarantined (including a change of size while it was read);
- it is not the file that was scanned: it was replaced or modified after the scan;
- it is too large to quarantine: larger than the vault can restore (4 GiB minus 16 bytes), or, for automatic quarantine, larger than the scan size limit (`max_file_size`);
- running as root, the vault is not root's (for example a root service pointed at a user's data directory), and the file is not owned by the vault's single owner; a vault with mixed owners, or one other users can write, accepts no file from root;
- the vault's file system would fall below 5 % free space (at most 1 GiB is kept free).

When a quarantined file has other hard links, only the detected name is removed; the output and the log say how many other names remain, and its content stays on disk under them.

#### Restoring a file

```bash
sd quarantine restore <ID> [--to PATH] [--overwrite] [--yes] [--allow-root-owned-directory] [--allow-owner-change]
```

| Flag | Effect |
|------|--------|
| `--to PATH` | Restore to `PATH` instead of the recorded original path. A relative path is resolved against the current directory; only leading `..` components are resolved (`../x`, `../../y/z`), and a path with `..` after a directory name (`a/../b`) is refused: give an absolute path without '..'. A path ending in `/` names a directory and is refused. |
| `--overwrite` | Replace an existing regular file at the target. Without it, an existing target is refused with a message naming `--overwrite`. With it, `sd` asks "Replace existing file <path>? [y/N]" first. A symbolic link or a non-regular file at the target is never replaced. |
| `--yes` | Answers yes to the overwrite question only. It never answers the two root questions below. Without a terminal, `--overwrite` needs `--yes`. |
| `--allow-root-owned-directory` | Running as root, restore into a directory owned by root without asking. |
| `--allow-owner-change` | Running as root, give the restored file to the target directory's owner without asking, even when that user could not read it before. |

On success `sd` prints `OK Restored <id> -> <path> (owner <uid>, mode 0644)` with the physical path, owner and mode of the restored file. The entry is then removed from the vault. A symbolic link on the path that sits in a directory only root or you can change (owned by root or by you, not writable by group or others, on a mount whose ownership is trusted: not `nosuid`, not FUSE, not mounted with ownership ignored; this does not depend on the file system being local, so a link on NFS or SMB without `nosuid` is followed and one on a local `nosuid` mount is not) is followed: when the restored file's physical path differs from the path asked for, a second line says that the requested path "leads there through a symbolic link". For example, if the original directory was replaced by your own link to another directory, the file is restored into that directory. Paths in prompts and messages are shown in double quotes, with control and bidirectional characters escaped.

How the file is written:

- The target is resolved once, one directory at a time from `/`, and every write happens relative to the directories found. Missing directories are created with mode `0700`; the file is created with mode `0600`, written, and only then given its owner and final mode.
- The final mode is the recorded mode with setuid, setgid, sticky and other-write removed, and with group-write removed unless the file keeps its recorded group. Entries quarantined before this version have no recorded mode and restore with mode `0600`: executables lose their execute bit.
- The recorded modification time is restored. Extended attributes, ACLs and security labels are not recorded and not restored. On macOS the restored file gets `com.apple.quarantine`, so Gatekeeper checks a restored executable before its first launch; on Linux it gets the directory's default SELinux or AppArmor context.
- Running as a normal user, the file and the created directories belong to you. Running as root, they get the owner and group of the deepest existing directory on the target's path (root for a confirmed root-owned directory and for sticky world-writable directories such as `/tmp`).
- `--overwrite` replaces the file through a new file and a rename: the replaced file's owner, mode and other hard links are not kept, and replacing a file needs write access to its directory, not only to the file.

Questions asked only when running as root (each is answered by its own flag; without a terminal and without the flag the restore fails naming the flag). An answer applies only to the directory the question named: if that directory is replaced before the restore, the question is asked again.

- The directory is owned by root (for example `/opt`, `/srv`, `/var/lib`): "<dir> is owned by root. Restoring a file detected as malicious there can affect the whole system. Continue? [y/N]" (`--allow-root-owned-directory`).
- The file would belong to a user who could not read it before: "The restored file will belong to uid <to>. It was owned by uid <from> with mode <mode>, so uid <to> could not read it before. Give it to uid <to>? [y/N]"; for an entry without a recorded owner: "No owner was recorded for this entry (quarantined before this version). The restored file will belong to uid <to>, who may not have been able to read it. Continue? [y/N]" (`--allow-owner-change`).
- The directory is on a removable, FUSE or `nosuid` file system, whose ownership is not trusted: "<dir> is on a removable, FUSE or nosuid file system whose ownership cannot be trusted; anyone with access to it may read the restored file. Continue? [y/N]" (`--allow-owner-change`). No owner is set on such a file system.
- Running as root, a restore to the recorded original path from a vault that is not root's is refused: "This vault is not owned by root, so its recorded original path cannot be trusted. Restore with an explicit --to PATH you have checked." Its owner could have forged that path; `sd quarantine list` still shows it, as recorded data.

A restore is refused, and nothing is written, when:

- the target is in a protected system location (`/etc`, `/usr`, `/bin`, `/root`, `/System`, `/Library` and others), whatever is confirmed;
- a symbolic link on the path is in a directory owned by someone other than root or you ("which belongs to uid N"), in a directory other users can write to (also your own group-writable directory and links directly in `/tmp`), or on a removable, FUSE, network or `nosuid` file system: it is not followed. The message names the link and where it points. When the link is your own (for root: root's), it also suggests `--to` with the resolved path; check it before using it. Restore with `--to` and the real path;
- a symbolic link on the path is dangling (nothing is created through a symbolic link: create the directory or restore with `--to` the real path), or there are more than 40 links or a loop;
- the target itself is a symbolic link: a restore never writes through a link;
- on macOS, the path passes through a directory you can enter but not list (for example `~/Public/Drop Box`): restore to a directory you can read, then move the file;
- running as root on a network file system that does not apply root's ownership (NFS with `root_squash`, some SMB servers, FAT): "the file system did not apply the owner root asked for". An empty directory may be left. Restore to a local file system and move the file as its owner;
- the target or a directory on its path changed while restoring (another process modified it): nothing was restored, the file is still in quarantine; check the directory and try again.

A umask that removes your own read or search permission makes restore fail (the created directory cannot be verified); use a umask such as 022 or 077.

Platforms: the check of `nosuid`, FUSE and removable file systems exists on Linux and macOS. On other Unix systems every directory is treated as untrusted: no symbolic link is followed on the path, and as root every restore asks the ownership question (`--allow-owner-change`). On 32-bit Linux some file system types (btrfs, CIFS, SMB2) are treated the same way. Restore is not available on Windows in this version; the file stays in the vault.

The vault directory is created with mode `0700` and its key with mode `0600`; a new key is written to a temporary file and linked or renamed into place without replacing an existing key, so a crash never leaves a partial key. On file systems that support neither hard links nor a rename that never replaces (for example exFAT on macOS), the key is created in place instead; there a crash between creating and syncing it can leave a short or all-zero key, which the next open reports with the recovery step below. If the key has the wrong length, `sd` refuses to use it and does not replace it: when `sd quarantine list` is empty, remove the key file and it is created again; otherwise restore it from a backup. A crash between the two writes of a quarantine can leave an encrypted file without metadata; `sd quarantine stats` counts such orphaned files and `sd quarantine delete-all` removes them. `sd daemon` and `sd monitor` open the vault once at start and log an error naming the path when it cannot be opened (for example when the data directory path runs through a symbolic link in a directory other users can write); detection continues. Running as root, they also log an error when the vault is not root's, naming which files will still be quarantined into it. On Windows, quarantine uses path-based file operations that are not hardened against junction or reparse-point swaps.

#### Vault format and `sd quarantine migrate`

Each entry is encrypted in 1 MiB segments with a key derived for that entry from the vault key. The entry's identity and its recorded SHA-256, size, original path, owner, mode, quarantine time and threat name are bound to every segment, so an encrypted file moved to another entry or another vault, or a record whose path, owner, mode, hash or name was edited, is refused on restore and nothing is written. A restore also checks the SHA-256 of the decrypted content before writing anything; this check applies to entries of earlier versions too.

Entries written by earlier versions (AES-256-GCM, metadata format 1 or 2) still restore. `sd quarantine stats` counts them as `Legacy:`, and `sd quarantine migrate` reseals them one at a time: the new encrypted file is written, synced and decrypted again in full before the record is switched, and the old encrypted file is removed only after that. An interrupted run (a crash, a power loss) never loses an entry: every entry stays restorable, and the next `sd quarantine migrate` finishes what was started. Entries the command cannot migrate are listed with the reason and keep restoring with this version. On a file system that refuses a durable directory sync (some FUSE and network mounts), entries are not migrated. Only the vault's owner can migrate it: a vault whose directory, metadata directory and key belong to that user and that nobody else can write; running as root, only a vault that is root's in that sense. Quarantine, restore, delete, `delete-all` and `migrate` take an exclusive lock on the vault for each entry, so a delete never races a migration or a new entry; on a file system without locks they proceed without it. Running as root on a vault that is not root's, `sd` does not wait for that lock: it tries 6 times, 200 ms apart, and then fails with "the vault is busy". `sd daemon` runs the same migration in the background once it has started: one entry at a time under the vault lock, pausing one second after each entry it worked on, never waiting for the lock (an entry whose lock another process holds for more than about a second is left for the next start), not at all on a file system without locks, and only for a vault the service owns (as root, only a vault that is root's). It logs each entry and the result, and stops between two entries when the service stops. The next release removes support for the earlier format: run `sd quarantine migrate`, or restore the entries, before upgrading to it.

---

## Trust Index

### `sd trust <SUBCOMMAND>`

The trust index records, for each program, a trust class and why it has it. Default protection governs programs whose class is `untrusted`; a program the index does not know is `untrusted`. The index lives in `<data-dir>/trust/`.

```bash
sd trust baseline [--json]
sd trust explain <PATH> [--json]
sd trust list [--class <CLASS>] [--limit <N>] [--json]
sudo sd trust allow <PATH> [--reason <TEXT>] [--user <UID> | --all-users] [--fingerprint <HEX>] [--send]
sudo sd trust allow --package <NAME> [--package-version <VERSION>] [--reason <TEXT>] [--user <UID> | --all-users] [--fingerprint <HEX>]
sd trust revoke <PATH>
```

| Subcommand | Description |
|------------|-------------|
| `baseline` | Run the first-run baseline once: index the installed packages, verify the cached package archives, and learn the clean programs in application locations (see below). Refused when a baseline already finished, and before the protection service has calibrated its filesystem table (the service runs the baseline at install) |
| `explain <PATH>` | Show the program's class, reason, origin, first-seen time, SHA-256, identity bits (`INTERP`, `SHELL`, ...) and the object sets its path is in |
| `list` | List identities in the index: root sees every record; another user sees only its own grants. `--class` takes a class name (`package-verified` or `package_verified`), `--limit` defaults to 1 000 |
| `allow <PATH>` | Trust a program you have checked (root). It first scans the file (each program file of a folder) with the malware scanner and grants nothing when the scanner flags it; a file over 256 MiB, or a scanner that cannot start, is noted and the grant goes on. It shows the program's record and SHA-256 and asks you to type the first 8 characters of the SHA-256 back; without a terminal, `--fingerprint` takes 16 or more leading characters instead. The grant is for the user who ran `sudo` unless `--user` or `--all-users` says otherwise, and it is bound to the file as shown: a file changed before the grant is refused, and a change after it ends the trust. The protection service applies it within a minute. `<PATH>` may be the folder of a hand-installed application (a browser or IDE unpacked in your home or under `/opt`): every program file in it is shown as one list with one fingerprint, and each grant is bound to its file as shown. The application's own updates inside its folder in a home stay trusted. A top-level directory, a home itself, a directory of a home that many programs share (`~/.local/share`, `~/Downloads`, ...) and temporary filesystems are refused. With `--send` the program is not trusted: it only may send what it read. A program that is not trusted is refused the network once it has read one of your documents (files in your Documents, Desktop, Pictures, Music, Videos, Downloads and Public folders, office, PDF, image, audio, video, archive, text and CSV files elsewhere in your home outside hidden folders, and `.env` files); `--send` lifts that for this program and this user, and it stays restricted otherwise (secrets, start-up files, backups). A run that is waiting can retry within a few seconds; from the next start of the program the permission is in place before it runs. `--send` is for one user and one program file |
| `allow --package <NAME>` | Trust every program file of one installed package at once (root): a browser, editor or meeting app installed from a downloaded `.deb` or `.rpm`, whose files are never `package-verified` and so run under default protection until allowed. The package's files come from dpkg, rpm, pacman or apk; each program file is scanned and the grant is refused when the scanner flags any of them; the list is shown with one fingerprint over it, typed back (8 characters) or given with `--fingerprint` (16 or more). Without a terminal, `--package-version` with the installed version confirms it instead (the button of a protection notice uses this after the system's password prompt); another installed version is refused. Each grant is bound to its file as read: a new version of the package is trusted once it comes from a signed repository, or after it is allowed again |
| `revoke <PATH>` | Remove your grant and remembered prompt answers for the file's identity; root removes those of every user |

With the protection service installed from the packages, its trust records are in `/etc/prx-sd`, which only root can read: `explain`, `list` and `revoke` run by another user without `--data-dir` say so and name the `sudo` command, instead of answering from that user's own `~/.prx-sd`, which protection does not use.

Trust classes:

| Class | Meaning |
|-------|---------|
| `package-verified` | Owned by an installed package from a signed repository, matching the package database digest, root-owned and not writable by group or others. apt: a `Packages` index covered by an `InRelease` (or a `Release` with its `Release.gpg`); sources marked `[trusted=yes]` or `Trusted: yes`, and an apt configuration that accepts insecure or unauthenticated repositories, never count. rpm: a signature rpm itself verified against sd's private keyring (`<data-dir>/rpm-keyring`, built from the keys of enabled repositories with `gpgcheck=1` kept under `/etc/pki/rpm-gpg`, `/usr/share/distribution-gpg-keys` or `/usr/lib/rpm`); sd runs rpm with an empty home of its own (`<data-dir>/rpm-home`) and does not run it at all while rpm's configuration (`/etc/rpm`, `/usr/lib/rpm`, `/etc/rpmrc`, `/etc/popt*`), the loader configuration or any library rpm loads is not root-owned or was written by a governed program; when rpm does not report verified header signatures for installed packages, the baseline says so and installed rpm packages are not package-verified. pacman: `pgp` validation. A package installed with `dpkg -i` of a local file, `pacman -U` of a local build, or by a governed package manager is not, and neither is a package whose repository metadata a governed program wrote. apk packages are not package-verified in this version |
| `learned` | Present and found clean by the scanner at the baseline, with a change time before the baseline started, in an application location (`/usr/local`, `/opt`, Flatpak and Snap paths, `~/.local/bin`, `~/bin`, `~/Applications`, `~/.pyenv`, `~/.nvm`, `~/.conda`, `~/miniconda3`, `~/anaconda3`, `~/.rbenv`, `~/.cargo/bin`, `~/go/bin`). Never under `~/Downloads`, temporary directories, mail or browser caches, and never a file carrying `user.xdg.origin.url`. An application in a home that updates itself keeps this class for its new code: a program file its own trusted executable writes inside the application's folder (the executable's directory, or its parent for `bin`) is learned too (origin `self_update`), unless the writer is an interpreter, shell, package manager, downloader, browser, mail client, archive tool or compiler, a governed program wrote the file, or anyone but the home's owner can write it |
| `signed-allowlist` | Listed in the signed allowlist of a verified `trust-data` set |
| `user-allowed` | Allowed by a user, for that user's programs only (by root: for everyone) |
| `untrusted` | Anything else, including a file whose content changed after it was verified (`modified`) and a file the baseline scan detected (`baseline_detected`) |

A file written by a governed program never regains trust from its content, even when the bytes match the package again. Nothing on an overlay, FUSE, network, removable or user-backed loop filesystem is trusted, and trust is kept across reboots by the filesystem UUID; a filesystem without a UUID holds no trust. The trust store is refused when its directory or database files belong to another user or are writable by others. Granting trust from your own account without `sudo`, and reviewing prompts (`sd trust prompts`), come with the protection agent.

#### Where a program came from

On Linux with eBPF, the protection service records, for each file a browser, mail client, archive tool, toolchain, governed program or program running network code creates, which program created it; and for each change of `user.xdg.origin.url`, which program made it. At a program's first run this gives its origin in `sd trust explain`: a download (with the host from `user.xdg.origin.url`, kept only when the program that created the file set it, and dropped for good when any other program changes it), code that came through a network pipe, a file extracted by a governed program or by an archive tool, a local build, or removable media. The origin is shown to help you decide; it never makes a program trusted. Records are kept for 30 days. On a kernel that refuses the recording programs, protection runs without it and origins stay `unknown`.

## Recovering Files

### `sd recover`

On Linux with eBPF, default protection keeps versions of the files programs running under it change. Before such a program first writes a file that existed before, in a home directory or on a volume mounted under `/media` or `/run/media`, the open is held until a copy of the file is in the version store; a file over 256 MiB, or a filesystem with less than 5 % free space, refuses the write. Every file created outside governed programs is kept under a second, hidden name, so its content survives when a governed program deletes it; names nobody needs are dropped after an hour. What governed programs create, delete and rename is recorded. Hidden directories (caches, trash), `node_modules` and `target` are not versioned. The store is `.prx-sd-versions/` at the top of each such filesystem, owned by root with mode 0700. A program's versions are kept for seven days after its last recorded change, and so is the trash. The store takes at most a tenth of the filesystem, and one program tree at most a quarter of that; past either limit, after dropping what nobody needs, the program's writes to existing files are refused instead of older versions being dropped.

When a governed program, with everything started from it, encrypts, truncates, deletes or renames to unknown extensions more than 10 user files within 30 seconds, or 30 within five minutes, it is stopped; its changes are then restored and the programs it ran from your files are quarantined, including a script an interpreter was running (the interpreter itself is left alone). The stop notice names that script rather than the interpreter.

```bash
sudo sd recover --list
sudo sd recover --tree 4026531840123 --dry-run
sudo sd recover --tree 4026531840123
```

| Option | Description |
|--------|-------------|
| `--list` | List the process trees with recorded changes, newest first (the default without `--tree`) |
| `--tree <ID>` | Restore that tree's changes: files it changed or deleted get their earlier content back, files it created or the renamed copies are removed |
| `--dry-run` | With `--tree`: show what would be restored and removed, change nothing |
| `--json` | JSON output |

A restore writes a file only when the directory it goes into is still the one recorded (not moved, not replaced by a link), and never into credential stores, backups, persistence locations, security tools or system code. What it replaces or removes is kept in the store's trash. Root only.

On kernels where default protection cannot refuse in the kernel itself (no `bpf` in the kernel's LSM list, the default on Debian and Ubuntu), the same service protects the sensitive locations with fanotify: a governed program cannot open SSH keys and other credential stores, or write to startup locations (shell profiles, autostart entries, cron and systemd units), security tools and package trust data. What a governed program renames, links or symlinks into such a location is moved into the store's trash, the earlier file is put back, and the program is stopped. Network data that a program you run yourself writes into a startup location (for example `curl … >> ~/.bashrc`) is reverted the same way, without stopping anything. A governed program cannot open the fixed disks or their partitions at all (removable media are left alone), nor the devices that reach storage directly (SCSI generic, NVMe controllers and namespaces, tapes, MTD flash), so it cannot wipe a disk or read files past their permissions. The in-kernel path refuses the same opens, reads included. In both tiers a governed program that runs a command destroying snapshots or backups (`btrfs subvolume delete`, `zfs destroy pool@snap`, `lvremove`, `timeshift --delete`, `snapper delete`, `restic forget`, `borg delete|prune|compact`) or a mount helper aimed at anything outside `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, `/media`, `/run/media` and `/mnt` is held at the start, checked, and killed; other uses of the same tools carry on. Snap applications installed from the Snap Store (for example Ubuntu's Firefox) are trusted while their revision is mounted: the service checks that the mounted image is the one snapd verified, so they keep their saved passwords and settings. Snaps installed with `--dangerous` are not. An AppImage you trust (from its notice or with `sd trust allow`) carries its contents with it: while it runs as a program you started yourself, the files of the image it mounts count as trusted for your user, so its bundled programs and libraries run as the AppImage does. An AppImage that a governed program starts mounts nothing trusted. `PRX_SD_B0_NO_FMOD_RET=1` in the service's environment keeps it on this fanotify path on kernels where the alternative in-kernel refusal misbehaves.

## Protection Notices

### `sd agent`

```bash
sd agent          # started with each desktop session
sd agent --list   # print your recent notices
```

When default protection blocks a program, stops it, undoes a change or puts files back, the service writes a notice for the user whose program it was, in `/run/prx-sd/notices/<uid>.jsonl` (owned by root, readable by that user's group; a program cannot write one). `sd agent` runs in your desktop session, started by `/etc/xdg/autostart/prx-sd-agent.desktop`, and shows each new notice as a desktop notification with what to do next: `sudo sd trust allow <PATH>` for a program you trust, `sudo sd trust allow --send <PATH>` for a program that was refused sending what it read, `sudo sd recover --tree <ID>` to undo what a stopped program changed. When the service has learned the installed programs at its first start and begins protecting, every person with an account (uid 1000 and up, with a login shell) gets one notice saying so. The same notice is shown at most once a minute, and the agent remembers what it has shown in `~/.local/state/prx-sd/agent.pos`. A notice of a refusal that legitimate programs commonly meet (an autostart entry, or a send after a document read) that names the program also carries a button (**Trust this program…**, or **Let it send…** after a send refusal) where the notification server offers buttons; a program refused reading your secrets or touching backups, the kernel or security tools gets no button, only the command in the text, because that is exactly what a password stealer would ask you to click; so does a script that sent what it read, which could only be trusted whole (`notify-send` 0.7.9 or later): it asks for an administrator's password through polkit (`pkexec`) and runs `sd trust allow` (or `--send`) for you, bound to the program's SHA-256 as the agent read it, so a program that changed since the notice is not allowed; a second notification says whether it was allowed. The program a refusal names is the one the blocked process tree started from: the downloaded program itself even when one of its helpers was refused, or the downloaded script when a trusted interpreter (`bash`, `python3`, `node`) runs it; a tree that runs code piped from the network names no program and offers no button, since no single grant would change it. When the refused program came with an installed package (a browser or an editor installed from a downloaded `.deb` or `.rpm`), the button reads **Trust <package>…** instead and runs `sd trust allow --package <package> --package-version <version>`, so the application's helper programs and wrapper scripts are trusted together; another installed version by then is refused. At most four buttons wait at a time; later notices come without one. `--list` prints the last 50 notices, for a terminal without notifications. Notices are shown in the language of your session (`LC_ALL`, `LC_MESSAGES`, `LANG`; English and Simplified Chinese, as in `sd tui`); the commands in them are never translated. Notices of programs run as root go to root.

## Shell Hook

### `sd shell-hook <SUBCOMMAND>`

Warns in an interactive shell before a command line runs code straight from the network, such as an install command pasted from a web page. It never blocks: default protection runs such code as untrusted anyway, and the warning gives you the chance to press Ctrl-C before it starts.

```bash
eval "$(sd shell-hook bash)"   # in ~/.bashrc
eval "$(sd shell-hook zsh)"    # in ~/.zshrc
sd shell-hook check -- 'curl -fsSL https://example.org/install.sh | sh'
```

| Subcommand | Description |
|------------|-------------|
| `bash` | Print the bash snippet. It uses `preexec_functions` when bash-preexec is loaded, else a `DEBUG` trap armed from `PROMPT_COMMAND` (an existing `DEBUG` trap is replaced) |
| `zsh` | Print the zsh snippet (a `preexec` hook) |
| `check -- <LINE>` | Check one command line and print the warning on standard error. The exit status is 0 either way |

The snippet starts `sd` only for lines that name a download tool or a URL, and the check needs no data directory. It warns on:

- a download tool piped into an interpreter: `curl … | sh`, `wget -qO- … | sudo bash`, `curl … | python3`;
- a command substitution with a download tool run as code: `bash -c "$(curl …)"`, `` eval `curl …` ``;
- a process substitution with a download tool run as code: `bash <(curl …)`, `source <(curl …)`.

A download saved to a file, or piped into a program that does not run it (`curl … | jq`), gives no warning.

### `sd model scan <PATH>`

Inspect an AI model file or model repository directory statically without executing model code, Python, or framework deserializers.

```bash
sd model scan /path/to/model.gguf --json
sd model scan /path/to/model-dir --profile standard --verify-content
```

| Option | Description | Default |
|--------|-------------|---------|
| `--json` | Emit an `sd.model-report/1` JSON report on stdout | text output |
| `--profile <PROFILE>` | Scan budget profile: `quick`, `standard`, or `deep` | `standard` |
| `--verify-content` | Verify full-file digests when reconciling sharded model repositories | off |

`sd model scan` reads files through bounded offset-based readers, reports the format adapters that actually ran alongside coverage gaps and budget limits, and is strictly observe-only.

---

## Signature Database

### `sd update`

Check for and apply signature database updates.

```bash
sd update
sd update --check-only
sd update --force
```

| Option | Description |
|--------|-------------|
| `--check-only` | Only check if an update is available |
| `--force` | Force re-download even if already up to date |
| `--from-dir <DIR>` | Install a verified signed update bundle from a local offline directory (refused until production signing keys are active) |
| `--server-url <URL>` | A self-hosted update server: refused in this version (see below) |

`sd update` asks GitHub for the newest commit of `main` of [sylvode/sd-signatures](https://github.com/sylvode/sd-signatures), and when it differs from the one recorded in `signatures/commit_sha` (or with `--force`) downloads the archive of exactly that commit (`archive/<commit>.tar.gz`), never the moving head of the branch. A commit id that is not 40 or 64 lowercase hexadecimal digits is refused. The archive is fetched over TLS; it is not signed yet. The new `yara/` and `ioc/` trees replace the installed ones as a whole, so a rule file withdrawn upstream is removed; `hashes/` is imported into the signature database. Any hash file that cannot be read as UTF-8 text, or whose entries the database does not take, fails the update; `signatures/commit_sha` is written last, only when every step succeeded, so the next update tries again after a failure.

A self-hosted update server (`--server-url`, or `update_server_url` in `config.json`, when not empty) is refused after the checks below and before any request, with `update server <URL> is set (--server-url or update_server_url in config.json), but this version cannot update from a self-hosted server; nothing was downloaded. Remove the setting to update from github.com/sylvode/sd-signatures` and exit code 1. Earlier versions asked such a server for `/manifest.json` and stored its payload where nothing read it; signed updates from a self-hosted mirror come with the verified update path.

`sd update` refuses an [untrusted data directory](#untrusted-data-directory) (exit code 2) and writes nothing into it. Otherwise it unpacks the download into a staging directory inside the data directory (`.update-staging-*`, mode `0700`, removed when the update ends) and installs only below the data directory it checked when it started, resolved, so a link at the data directory path cannot redirect its writes. Only regular files and directories are unpacked, with modes `0644` and `0755` whatever the archive says; links, devices, FIFOs and paths that leave the staging directory are rejected and counted, and the trees are moved into place by rename, never copied through a link; a link, or anything other than a directory, at `yara` or `ioc` in the data directory is refused and left in place. Each update holds a lock on a `.lock` file inside its staging directory. Staging directories an interrupted update left behind are removed at the next update, only when they are directories owned by you, more than an hour old, and not locked by a running update; a link with such a name is left in place. The update replaces the `yara/` and `ioc/` trees (the previous trees are moved into the staging directory and removed with it); it never writes `yara-local/`, the place for your own rules. After an update that changed the rule files, it builds the scan engine once and writes the YARA counts that `sd info` shows.

### `sd import <PATH>`

Import hash signatures from a blocklist file.

```bash
sd import /path/to/blocklist.txt
```

File format: one entry per line as `hex_hash malware_name` (the separator may also be a tab or a comma; a bare `hex_hash` is named `malware`). Lines starting with `#` are comments. Each hash goes into the table of its length: 32 hex digits are MD5, 40 are SHA-1, 64 are SHA-256. Any other line (not hex, or another length) is rejected; the command prints how many lines it skipped. `sd update` imports the `hashes/` tree of the signature download with the same rules. A scan computes all three digests of each file and checks SHA-256 first, then SHA-1, then MD5.

```
# Example blocklist
275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f EICAR.Test
ed01ebfbc9eb5bbea545af4d01bf5f1071661840480439c6e5babe8e080e41aa Ransom.WannaCry
```

The hashes go into the signature database of the data directory that the command's [trust decision](#untrusted-data-directory) judged; an untrusted data directory is refused (exit code 2).

### `sd import-clamav <PATHS...>`

Import ClamAV signature database files.

```bash
sd import-clamav main.cvd daily.cvd
sd import-clamav custom.hdb custom.hsb
```

Supported formats: `.cvd`, `.cld`, `.hdb`, `.hsb`. `.hdb` entries are MD5; `.hsb` entries are SHA-1 or SHA-256, by hash length. An MD5 or SHA-1 entry with a numeric size field matches only a file of exactly that size; `*` matches any size. SHA-256 entries match by hash alone. Entries of a hash length the file type does not allow are skipped and counted as parse errors.

As with `sd import`, an [untrusted data directory](#untrusted-data-directory) is refused (exit code 2).

### `sd info`

Display engine version, signature database status, YARA rule counts and system information.

```bash
sd info
sd info --refresh
sd info --json
```

| Option | Description |
|--------|-------------|
| `--refresh` | Build the scan engine once (this compiles every rule and can take tens of seconds) and write the YARA counts before showing them |
| `--json` | Print one JSON object instead of text |

Shows: version, hash signature count, the YARA rule counts, the YARA severity caps (and any cap `config.json` raises or lowers), quarantine stats, platform info. The exit code is 0 in every case.

```
  YARA rules:            38412 rules in 1204 files (5 built-in)
                         counted 2026-12-07 10:00:00 UTC (advisory)
  YARA rule failures:    2 file(s)
                         yara/yara-rules/broken.yar: error[E009]: unknown identifier `$x`
  Superseded:            builtin/eicar.yar (repository copies of built-in files, not compiled)
  Legacy copies:         test/eicar.yar, packer/common_packers.yar (ignored, safe to delete; put your own rules in yara-local/)
  YARA severity caps:    medium for yara-rules, icewater, signature-base, mixed, (unattributed), other sources
                         raised in config.json: yara-rules -> critical
```

**YARA counts.** `sd info` does not compile the rules. It shows the counts of the last engine build, which every scan, `sd scan-usb`, `sd monitor`, `sd daemon`, `sd scan-memory`, `sd update`, `sd info --refresh` and the scan engine of SDK clients (the TUI) write to `<data-dir>/yara-summary.json`: compiled rules and files (and how many are built in), the files that failed with their first error line (the first five; `--json` has the first twenty), superseded and legacy copies, skipped index files, links and untrusted directories. The counts are **advisory**: the file lies in your data directory, so anything running as you could change it, and nothing but this display depends on it. When rule files or the `sd` version changed since, the time line reads `as of <time>; rule files changed since`; before any engine build it reads `not yet counted; run `sd info --refresh` or any scan`. Only a process for which the data directory is trusted and that owns it writes the file. With an [untrusted data directory](#untrusted-data-directory) the counts are those of the built-in rules and the line `Rules from untrusted data directory not loaded` follows.

**Untrusted data directory.** `sd info` opens no signature database, reads no quarantine vault and counts no rule file on disk in it: `Signature database:`, `Rule files on disk:` and `Quarantine:` say `not read (data directory not trusted)`. The signature commit (`signatures/commit_sha`) is read without following a link, only from a regular file and only up to 256 bytes, in every data directory. When the [signature database check](#signature-database-check) fails in a trusted data directory, the line is `Signature database: not opened (signatures/<entry> <problem>)`.

**`--json`** prints one object with `version`, `data_dir`, `signature_db` (`version`, `sha256_count`, `sha1_count`, `md5_count`, `last_update`, or `null`; `null` also when the database is not opened), `hash_db` (as in the [scan summary](#json-output)), `signatures_commit`, `yara_rule_files` (rule files on disk under `yara/`; `0` for an untrusted data directory), `yara` (the counts: `compiled_rules`, `compiled_files`, `embedded_files`, `failed_count`, `failed_files` with `path` and `error`, `superseded_files`, `legacy_files_ignored`, `legacy_files_modified`, `index_files_skipped`, `symlinks_skipped`, `untrusted_dirs_skipped`, `untrusted_data_dir`, `counted_at`, `stale`; `null` when not yet counted), `yara_severity_holds` (the shipped level holds on downloaded copies of built-in files, with `file`, `severity` and `reason`), `quarantine` (`count`, `total_size`, or `null`; `null` for an untrusted data directory) and `platform` (`os`, `arch`). Strings from rule files are shown with control characters replaced.

---

## Configuration

### `sd config <SUBCOMMAND>`

Manage engine configuration.

```bash
sd config show
sd config set scan.max_file_size 104857600
sd config set scan.scan_archives false
sd config reset
```

| Subcommand | Description |
|------------|-------------|
| `show` | Display current configuration |
| `set <KEY> <VALUE>` | Set a configuration key (dot-separated path) |
| `reset` | Reset to default configuration |

Values support JSON types: boolean (`true`/`false`), numbers, `null`, arrays, objects.

The command reads and writes `config.json` of the data directory that its [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, `set` and `reset` are refused (exit code 2), and `show` shows the file read-only with a note; the scan commands do not apply it there.

### Settings in `config.json`

Every command that scans (`sd scan`, `sd scan-usb`, `sd scan-memory`, `sd monitor`, `sd daemon`, `sd trust baseline`) and the SDK, which the terminal UI uses, read the scan settings of `config.json` the same way. A key is read at the top level first, then in the nested `scan` object that `sd config set scan.<key>` writes; `null` counts as absent. A value of the wrong type is skipped with a warning in the log and the default applies. Nothing is read from an [untrusted data directory](#untrusted-data-directory).

| Top-level key | `sd config set` key | Default | Read by | Effect |
|---|---|---|---|---|
| `max_file_size` | `scan.max_file_size` | 104857600 (100 MiB) | every command, SDK | Larger files are skipped and counted (`Skipped (too large)`); also the size limit of automatic quarantine |
| `scan_threads` | `scan.threads` | CPU count | every command, SDK | Threads of a directory scan (at most 1024); `sd scan --threads` wins |
| `timeout_per_file_ms` | `scan.timeout_per_file_ms` | 30000 | every command, SDK | The disk YARA tier's time limit; 100 to 600000, otherwise the default (see [Time limits](#time-limits)) |
| `heuristic_threshold` | `scan.heuristic_threshold` | 60 | every command, SDK | Heuristic score from which a file is `Malicious` |
| `scan_archives` | `scan.scan_archives` | `true` | every command, SDK | Look inside archives |
| `max_archive_depth` | `scan.max_archive_depth` | 3 | every command, SDK | How many archives deep to look |
| `yara_levels` | (edit the file) | none | every command, SDK | [YARA rule severity overrides](#yara-rule-severity-overrides-yara_levels) |
| `exclude_paths` | `scan.exclude_paths` | `[]` | CLI: only root with root's own data directory; SDK: always | Glob patterns that are not scanned; see [Exclusions from `config.json`](#default-exclusions) |
| `vt_api_key` | `scan.vt_api_key` | empty | `sd scan` only | VirusTotal lookup of files no local layer flagged, for a file target and `--no-recursive`; recursive directory scans, `sd scan-usb`, the real-time commands and the SDK never query VirusTotal |

The one deliberate difference is `exclude_paths`: a user's `config.json` can be changed by anything running as that user, so the CLI takes exclusions from it only for root's own configuration and otherwise only from `--exclude`; the terminal UI keeps a user's exclusions in its Settings screen and applies them. Other keys (`update_server_url`, `quarantine.auto_quarantine` for the daemon, `community`) belong to their commands and are described there.

### Real-time settings (`realtime`)

| Key | Default | Description |
|-----|---------|-------------|
| `realtime.network_fs` | `false` | With `true`, the fanotify monitor also watches network file systems (`nfs`, `nfs4`, `cifs`, `smb3`, `ceph`, `glusterfs`, `9p`, `afs`) below its paths. Off by default: program starts and writes there are answered by the same single thread as everywhere else, so a stalled network server could hold program starts on the whole host until the service restarts, and after a restart the first marks can wait on the same server, so the service can restart in a loop until the server answers or the setting is turned off. A value that is not `true` or `false` is ignored with a warning. Read at start, like the rest of `config.json`, and only from a trusted data directory |

```bash
sd config set realtime.network_fs true
```

### YARA rule severity overrides (`yara_levels`)

The top-level `yara_levels` key in `<data-dir>/config.json` changes the severity of individual YARA rules or of whole rule sources. It is read by `sd scan`, `sd scan-usb`, `sd scan-memory`, `sd monitor`, `sd daemon` and the SDK; `sd info` shows the caps it changes. Edit the file by hand:

```json
{
  "yara_levels": {
    "rules": {
      "PECompact_Packed": "info",
      "signature-base:SUSP_Something": "low",
      "eset:Some_Family_Rule": "critical"
    },
    "sources": {
      "icewater": { "max": "medium" },
      "my-rules": { "default": "high" }
    }
  }
}
```

- `rules`: a rule name, or `<source>:<rule>` for one source only (the qualified key wins). Exact names only; no wildcards or patterns. At most 10,000 entries are read.
- `sources.<name>.default`: the severity of that source's rules that carry no usable level metadata.
- `sources.<name>.max`: a cap on the severity that source's rules get from their metadata or the default. It replaces the built-in cap of that source in both directions: it can raise it (up to `critical`, which lifts it) or lower it. There is no `min`. At most 256 source entries are read. `sources.mixed` is skipped with a warning; use a rule override.
- Values are exactly `info`, `low`, `medium`, `high` or `critical`. There is no `off` or `clean`: the lowest level is `info`, so an overridden rule stays visible in `details` and JSON.
- Invalid entries (unknown value, malformed key, unknown field) are skipped one by one with a warning in the log; the rest apply.
- A detection whose severity a user override decided, or that a raised `max` let past a built-in cap, says `"level_source": "user_override"`.
- If `config.json` cannot be read or is not valid JSON (one trailing comma is enough), a warning names the file and the position of the error, and none of its settings apply, `yara_levels` included: every rule is back at its normal level.

Lowering a rule to `info` stops `--auto-quarantine`, the daemon and `--block` from acting on it; raising a rule to `high` or `critical`, or a source's `max` above its built-in cap, lets them act on it. Keep `config.json` writable only by the account whose scans it configures.

---

## Remediation Policy

### `sd policy <ACTION> [KEY] [VALUE]`

Manage threat remediation policies.

```bash
sd policy show
sd policy set on_malicious "kill,quarantine,clean"
sd policy set on_suspicious "report,quarantine"
sd policy set kill_processes true
sd policy reset
```

| Action | Description |
|--------|-------------|
| `show` | Display current policy |
| `set <KEY> <VALUE>` | Set a policy field |
| `reset` | Reset to default policy |

The policy is `remediation_policy.json` in the data directory that the command's [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, `set` and `reset` are refused (exit code 2), and `show` shows the policy read-only with a note.

**Policy keys:**

| Key | Description | Values |
|-----|-------------|--------|
| `on_malicious` | Actions for malicious threats | Comma-separated: `report`, `quarantine`, `block`, `kill`, `clean`, `delete`, `isolate`, `blocklist` |
| `on_suspicious` | Actions for suspicious threats | Same as above |
| `kill_processes` | Kill associated processes | `true` / `false` |
| `clean_persistence` | Report persistence entries that name the detected file (report-only: nothing is changed) | `true` / `false` |
| `network_isolation` | Isolate network connections (the current firewall rules are not saved) | `true` / `false` |
| `audit_logging` | Log all actions to audit trail | `true` / `false` |

#### Persistence entries are reported, not changed

The `clean` action (`clean_persistence`) lists the persistence entries that name the detected file and changes nothing. On Linux it reads `/etc/crontab`, `/etc/cron.d/*`, `/var/spool/cron/crontabs/*`, systemd units and timers in `/etc/systemd/system` and `/usr/lib/systemd/system`, `/etc/rc.local`, `/etc/init.d/*`, `/etc/profile`, `/etc/bash.bashrc`, `/etc/environment`, `/etc/profile.d/*`, `/etc/ld.so.preload`, and every user's `.bashrc`, `.profile`, `.bash_profile` and `.zshrc`; on macOS the launch agent and daemon plists, `/etc/profile`, `/etc/bashrc`, `/etc/zshrc`, the user's shell profiles and the login items. Each entry is printed as a failed `PersistenceCleaned` action whose detail names the exact file and line, for example:

```
[FAIL] PersistenceCleaned { persistence_type: Crontab, detail: "reported, not changed: would remove line 2 of /etc/crontab: * * * * * root /opt/x/dropper" }
      reported, not changed: persistence cleanup is report-only; remove the entry by hand
```

A file is read only when it is a regular file of at most 1 MiB; a symbolic link at a profile, crontab or unit path is not followed. Remove the listed entries by hand. A matching line is any line that contains the detected path.

#### Network isolation

The `isolate` action (with `network_isolation` set to `true`) is a partial measure, not a full network cut-off:

- **Linux** uses `iptables` only, so it covers IPv4. It flushes the filter table, accepts loopback and established or related connections, and sets the INPUT, OUTPUT and FORWARD policies to DROP. IPv6 (`ip6tables`) and nftables-only hosts are not restricted. If any `iptables` command fails (for example `iptables` is not installed), the action is reported as failed and names the commands that failed; if only some failed, the host may be partly isolated.
- **macOS** loads a pf ruleset (`block all`, pass on `lo0`, and `pass out proto tcp from any to any flags S/SA keep state`). That last rule still allows every new outgoing TCP connection, so outbound TCP, including command-and-control and exfiltration traffic, keeps working. New incoming connections, UDP and ICMP are blocked.
- The current firewall rules are replaced, not backed up, and prx-sd offers no restore. Save them yourself before you enable it (`iptables-save > <file>` as root), and restore them as root with `iptables-restore < <file>`, or `pfctl -f /etc/pf.conf` on macOS.

---

## Scheduling

### `sd schedule <SUBCOMMAND>`

Manage scheduled scans. Uses platform-native schedulers: systemd timers (Linux), cron (Linux/macOS), launchd (macOS), Task Scheduler (Windows).

```bash
sd schedule add /home --frequency daily
sd schedule add /tmp --frequency hourly
sd schedule status
sd schedule remove
```

| Subcommand | Description |
|------------|-------------|
| `add <PATH>` | Register a recurring scheduled scan |
| `remove` | Remove the scheduled scan |
| `status` | Show current schedule status |

**Frequencies:** `hourly`, `4h`, `12h`, `daily`, `weekly` (default: `weekly`).

---

## Alerting

### `sd webhook <SUBCOMMAND>`

Manage webhook alert endpoints.

```bash
sd webhook list
sd webhook add my-slack https://hooks.slack.com/services/... --format slack
sd webhook add my-discord https://discord.com/api/webhooks/... --format discord
sd webhook add custom https://example.com/alert --format generic
sd webhook remove my-slack
sd webhook test
```

| Subcommand | Description |
|------------|-------------|
| `list` | List configured webhooks |
| `add <NAME> <URL>` | Add a webhook (`--format`: `slack`, `discord`, `generic`) |
| `remove <NAME>` | Remove a webhook by name |
| `test` | Send a test alert to all webhooks |

The endpoints are kept in `webhooks.json` of the data directory that the command's [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, `add`, `remove` and `test` are refused (exit code 2), and `list` shows the endpoints read-only with a note.

### `sd email-alert <SUBCOMMAND>`

Manage email alert configuration.

```bash
sd email-alert configure
sd email-alert test
sd email-alert send "Trojan.Generic" "high" "/tmp/malware.exe"
```

| Subcommand | Description |
|------------|-------------|
| `configure` | Create or show SMTP email configuration |
| `test` | Send a test alert email |
| `send <NAME> <LEVEL> <PATH>` | Send a custom alert email |

The configuration is `email_config.json` of the data directory that the command's [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, every subcommand is refused (exit code 2): `configure` writes into it, and `test` and `send` would send to the server it names.

---

## DNS & Network Filtering

### `sd adblock <SUBCOMMAND>`

Manage adblock and malware domain filtering.

```bash
sd adblock enable
sd adblock disable
sd adblock sync
sd adblock stats
sd adblock check https://suspicious-site.example.com
sd adblock log --count 100
sd adblock add custom-list https://example.com/blocklist.txt --category malware
sd adblock remove custom-list
```

| Subcommand | Description |
|------------|-------------|
| `enable` | Download blocklists and install DNS blocking (`/etc/hosts`) |
| `disable` | Remove DNS blocking entries |
| `sync` | Force re-download all filter lists |
| `stats` | Show filtering statistics |
| `check <URL>` | Check if a URL/domain is blocked |
| `log` | Show recent blocked entries (`-c, --count <NUM>`, default: 50) |
| `add <NAME> <URL>` | Add a custom filter list (`--category`: `ads`, `tracking`, `malware`, `social`) |
| `remove <NAME>` | Remove a filter list |

The lists, their configuration, the `enabled` flag and the block log are kept in `adblock/` of the data directory that the command's [trust decision](#untrusted-data-directory) judged. With an untrusted data directory, `enable`, `disable`, `sync`, `check`, `add` and `remove` are refused (exit code 2), and `stats` and `log` show it read-only with a note; no list is loaded or downloaded.

### `sd dns-proxy`

Start a local DNS proxy with adblock, IOC, and custom blocklist filtering.

```bash
sudo sd dns-proxy
sudo sd dns-proxy --listen 127.0.0.1:5353 --upstream 1.1.1.1:53
```

| Option | Description | Default |
|--------|-------------|---------|
| `--listen <ADDR>` | Listen address | `127.0.0.1:53` |
| `--upstream <ADDR>` | Upstream DNS server | `8.8.8.8:53` |
| `--log-path <PATH>` | JSONL query log path | `dns-proxy.log` in the data directory |

The filter lists (`adblock/`, `dns_blocklist.txt`, `ioc_domains.txt`) come from the data directory that the command's [trust decision](#untrusted-data-directory) judged. An untrusted data directory is refused (exit code 2) before any list is read.

The query log is opened once, before the proxy starts, and each query appends one JSON line to it. By default it is `dns-proxy.log` in that judged data directory, which as root is a directory only root can change. A link at the log path is never followed (on macOS too), and an existing log is used only when it is a regular file with one name (no hard link) owned by the user running the command; otherwise the command stops with an error before it serves, and nothing is written. A new log is created readable by its owner only. Earlier versions wrote to `/tmp/prx-sd-dns.log` by default; that file is no longer used.

---

## Reporting

### `sd report <OUTPUT>`

Generate a self-contained HTML report from JSON scan results.

```bash
sd scan /path --json | sd report report.html
sd report report.html --input results.json
```

| Option | Description | Default |
|--------|-------------|---------|
| `--input <FILE>` | Input JSON file (`-` for stdin) | `-` (stdin) |

### `sd status`

Show whether default protection is on (Linux), then the daemon status including PID, uptime, signature version, and threats blocked.

```bash
sd status
sd status --verbose
```

| Option | Description |
|--------|-------------|
| `-v`, `--verbose` | Also show which file systems real-time monitoring covers (Linux fanotify) |

The first line comes from the protection service's root-owned status socket, checked the same way as in `sd tui`, and needs no root: `ON` (refusals in the kernel), `ON (reduced)` (a kernel without the BPF LSM: refusals go through fanotify; the next line gives the exact `lsm=` kernel parameter that turns full protection on, built from the modules the kernel runs now, or says that the kernel is built without the BPF LSM), `OFF` (the service is not running, with the command that turns it on, or it runs but default protection could not start), `UNVERIFIED` (something answers on the socket but fails a check) or `UNKNOWN`. Lines under it say when the service is still learning the installed programs at its first start, when threats are only detected, and which protection rows run reduced on this system, each with what it leaves open (for example "a watched program can use ssh-agent, gpg-agent and the kernel keyring" in tier 2, or "the kernel refused some protection programs" when the kernel would not load one of them).

With `--verbose`, the coverage record of the fanotify service follows (see [File systems the fanotify back end watches](#file-systems-the-fanotify-back-end-watches)): a summary such as `Coverage: 5 file system(s) watched, 14 skipped, 2 excluded by rule, 0 failed (updated 2026-12-09 10:00:00 UTC)`, the paths it covers, whether marks are placed per file system or per mount, whether network file systems are watched, then one line per file system: `watched <mount point> <type> <device>` (with `also at <mount points>` for a file system mounted at several places), `skipped ... (skip list: holds no programs or is not a file system)` or `(network file system)`, `excluded ... (excluded by rule: <reason>)` for FUSE and what is mounted below it, and `FAILED ... (not watched: <error>)` for a coverage gap. Four lines under `Not visible:` state the limits: mounts in other mount namespaces, the moment between a mount and its mark, program starts from FUSE and from what is mounted below it, and FUSE mounts that an ordinary user made without `allow_other`, which the kernel lets no other user watch (behaviour monitoring sees those starts after the fact). Text from the record is shown with control characters escaped. A record whose writer is no longer running, or whose heartbeat is more than 30 seconds old (the thread that keeps the marks has stopped or hangs), is marked `out of date`. Without a record the line is `Coverage: not recorded (no fanotify service runs as root)`; a record that is not a regular file owned by root and closed to group and others, or that does not parse, is not shown (`Coverage: not read (...)`). On macOS and Windows the line is `Coverage: not recorded on this platform (Linux fanotify only)`.

The PID file (`prx-sd.pid` in the data directory) is read without following a link, only when it is a regular file, and only its first 64 bytes; anything else is shown as `no PID file`. On an untrusted data directory the read-only note comes first, and the PID file is all that is read: the signature database and the quarantine vault are not opened, and both lines say `not read (data directory not trusted)`. On a trusted data directory the signature database is opened only after the [signature database check](#signature-database-check); when it fails, the line is `Signatures: not opened (signatures/<entry> <problem>)`.

---

## Terminal Interface

### `sd tui`

Open the interactive terminal interface: a full-screen view of the engine for local terminals and SSH sessions. It needs an interactive terminal; with standard input or output redirected, with `TERM=dumb`, or on a terminal whose settings cannot be read, it refuses to start (exit code 2) and names the line-oriented commands that cover the same ground (`sd status`, `sd info`, `sd scan --json`, `sd quarantine list`, `sd update`, `sd adblock stats`). Keys `1` to `8` switch screens, `[` and `]` go to the previous and next screen, `:` or `Ctrl-P` opens the command palette, `?` shows every key of the current screen, `Esc` closes a dialog or dismisses the message in the status line, `q` quits (asking first while a background job runs), `Ctrl-C` quits at once from any input method, `Ctrl-L` redraws and `Ctrl-Z` suspends (Unix, when a shell with job control started it; see below). The full-width keys a Chinese input method produces (`【` `】`, `：`, `？`, full-width digits) work like their ASCII counterparts. The footer shows the keys of the current screen.

The command palette lists every action and screen; type to filter by a subsequence of its title (in English or the active language), its identifier or the matching CLI word (`config`, `adblock`, `update`, `quarantine list`), then press `Enter`. Actions that are not available say why (for example "read-only mode"). Commands only the CLI offers (`sd scan-memory`, `sd check-rootkit`, `sd report` and others) are listed with the command to run in a shell.

This version fills six screens. **Scan** takes a path (or several, separated by `:` on Unix and `;` on Windows; `sd tui PATHS` fills it in, and a paste is accepted) and starts the scan with `Enter`; `t` edits the target, `r` and `c` toggle recursion and the list of clean files, `x` cancels, `i` shows the details of the selected finding, `e` lists the files that could not be scanned, and `Q` quarantines the selected finding after a confirmation (unavailable with `--read-only`). A running scan shows its progress, rates, elapsed time and ETA, and continues when you switch screens. **Quarantine** lists the quarantined files (short ID, date, threat, size, original path) with a filter (`/`) and a details pane (full ID, SHA-256, full path); `r` restores the selected file, `d` deletes it for good, `D` deletes everything (the word `delete` must be typed first), each behind a confirmation that focuses Cancel. A restore dialog shows the threat, the SHA-256 and the target and takes another target; when the target exists, its directory belongs to root, or the restored file would change owner, a second dialog asks, and the quarantine is read again after every change. All three actions are unavailable with `--read-only`, and restore on Windows. **Signatures** shows the engine version, the signature database (version, counts, last update), the local commit, the YARA rule files and what is wrong with them; `c` compares the local commit with the public repository, `u` asks (local and remote commit, source repository) and then downloads and installs with staged progress, `x` cancels a check or download (not from the install step on). With `update_server_url` in the configuration the screen says that the terminal interface updates from the public repository only and that `sd update` is needed. **Settings** is a form for the scan settings and `update_server_url` with inline validation against the SDK's limits: `Enter` edits the selected row (or toggles it), `s` validates and asks with a list of what changes, `Esc` discards edits after a confirmation, and `q` asks while edits are unsaved. The `VirusTotal` key is shown only as set or not set; `Enter` on its row opens a masked input and `X` removes the stored key when saved; the key is never drawn, logged or shown in the confirmation (only as changed or removed). A configuration file with the nested or the mixed layout is noted on the screen. The theme and language group of this screen follows with the write of `tui.json`. **Status** shows the overall verdict (protected, attention needed, at risk), the health warnings with the keys that fix them, the service state, the signature database, the YARA rules, the quarantine, ad blocking and the recent threats; `r` refreshes it. When the TUI runs with `--read-only`, or as a user who does not own the data directory (root on another user's directory included), Status does not read the full state, since reading it can still write the signature database, and says how to see it. **Logs** shows the TUI's own log records (INFO and above, the last 2000, control characters shown as escapes); `l` changes the lowest level shown and `f` follows new records. The other screens name the CLI command that covers them until later releases fill them in. While the TUI ends, it waits (up to ten seconds) for a state-changing operation that is still running, such as a quarantine, so that it is never cut in the middle. The global `--log-level` flag has no effect on `sd tui`: its records go to the Logs screen, never to the terminal.

```bash
sd tui
sd tui --screen quarantine --read-only
sd tui /srv/uploads /home/user/Downloads
sd tui --theme light --lang zh-CN
sudo sd tui --data-dir /etc/prx-sd
```

| Option | Description | Default |
|--------|-------------|---------|
| `--screen <NAME>` | Screen to open first: `status`, `scan`, `quarantine`, `protection`, `signatures`, `network`, `settings`, `logs` | `status` |
| `--theme <NAME>` | Colour theme: `sublime` (the Monokai palette), `light`, `plain` (no colour). An unknown name falls back to `sublime` with a notice. | `sublime` |
| `--lang <TAG>` | Language: `en` or `zh-CN`. Other tags fall back to English with a notice. | from the environment |
| `--no-color` | No colour; same as setting `NO_COLOR` | off |
| `--ascii` | ASCII borders and markers only (also chosen when the locale is not UTF-8) | off |
| `--read-only` | Disable every state-changing action, also as root. Nothing is written anywhere: the data directory is not created or set up, and a missing or uninitialised one is reported in the status line. | off |

Language: `--lang`, then `lang` in `tui.json`, then the first non-empty of `LC_ALL`, `LC_MESSAGES` and `LANG`, then the operating system's locale, then English. `zh`, `zh-CN`, `zh-SG` and `zh-Hans` select Simplified Chinese; Traditional Chinese tags (`zh-TW`, `zh-HK`, `zh-MO`, `zh-Hant`) select English.

Colour: `NO_COLOR` (any non-empty value) or `--no-color` wins over everything and selects `plain`; then `--theme`, then `theme` in `tui.json`, then `sublime`. The colour depth is detected from `COLORTERM` (`truecolor` or `24bit`), `WT_SESSION` and `TERM` (`*256color*`); in true-colour and 256-colour mode the theme paints its own background, in 16-colour mode it keeps the terminal's.

Preferences are read from `<data-dir>/tui.json` (optional; this version does not write it):

```json
{"theme": "sublime", "lang": "zh-CN", "transparent_background": false, "color_depth": "auto"}
```

`color_depth` is `auto`, `truecolor`, `256` or `16` (useful under tmux with RGB support, which cannot be detected). `transparent_background: true` keeps the terminal's background at every depth. A file that cannot be read, is larger than 64 KiB, is a symbolic link (never followed) or is not a regular file is ignored with a notice and left unchanged.

Scan settings come from `<data-dir>/config.json`, which the TUI reads itself, and only as a regular file of at most 1 MiB. A `config.json` that is a symbolic link (never followed, also one a dotfile manager created), that is not a regular file, or that is larger than 1 MiB is refused: scans started from the TUI and saving settings fail, and the error names `config.json` and the reason (symbolic link, not a regular file, or larger than 1 MiB). Replace the link with the file itself, or shrink the file. In this version the CLI commands still read such a link. Saving settings writes `config.json` with mode `0600`; as root it keeps the owner of the existing file, and a new file gets the data directory's owner.

Data directory: the terminal checks come first, so a refusal writes nothing. Without `--read-only`, `sd tui` then creates and sets up the data directory on first use, as the other commands do, except when it runs as root on a data directory (or nearest existing parent) that another user owns: then nothing is set up and the Status screen says so. A permission problem in the data directory suggests running `sd tui` as the directory's owner; `sudo sd tui --data-dir <dir>` is suggested only when root owns the directory, and `sudo sd tui` only for changing the hosts file.

Exit codes: 0 after `q`, 130 after `Ctrl-C`, 128 plus the signal number after `SIGTERM` (143), `SIGHUP` (129), `SIGINT` (130) or `SIGQUIT` (131, without a core dump), 2 when it refuses to start, 1 on an error. The terminal is restored in every case; if restoring fails after a signal (the terminal of a closed SSH session), the exit code is still that of the signal. A `SIGTSTP` sent from outside suspends the TUI like `Ctrl-Z`: the terminal is restored, the process stops, and `SIGCONT` (`fg`) re-enters and redraws. Suspending stops the whole process group (with `SIGSTOP`, so that a wrapper script stops too) and happens only when a shell with job control can resume it, that is when the TUI runs as a job of an interactive shell. When it is the session leader or in the session leader's group (a terminal window started for it, `ssh -t host sd tui`, `script`), `Ctrl-Z` and `SIGTSTP` are ignored and the status line says that suspend is not available. Only `SIGKILL` (`kill -9`) leaves the terminal in raw mode on the alternate screen, since nothing can run after it; type `reset` and press Enter (the characters may not be shown while you type) to get the terminal back.

The data directory must be an absolute path; a relative `--data-dir` is refused before anything is created (exit code 1). The data-directory path in the first-run messages is printed with control characters and escape sequences shown as visible escapes.

---

## Integration

### `sd install-integration`

Install file manager right-click scan integration.

```bash
sd install-integration
```

Supported file managers:
- **Linux:** Nautilus (GNOME Files), Dolphin (KDE), Nemo (Cinnamon)
- **macOS:** Finder Quick Action

When upgrading from legacy `PRX-SD` installations, `sd install-integration` verifies the new Sylvode SD entry before removing product-owned legacy Nautilus/Finder entries; user-modified or foreign files are preserved untouched.

### `sd doctor`

Show a read-only runtime health snapshot separating saved configuration, per-field engine adoption, data-directory trust, service verification, and signature reload confirmation (never writes to disk and never prints secret values).

```bash
sd doctor --json
```

### `sd changes`

Inspect, approve, or revoke Agent and Skill changes recorded by the local Change Center.

```bash
sd changes list --pending --json
sd changes show <CHANGE_ID> --json
sd changes approve <CHANGE_ID> --expected-digest <SHA256>
sd changes revoke <APPROVAL_OR_CHANGE_ID>
```

### `sd model compare`

Compare an SD `sd.model-report/1` static report against a runtime `sd.model-load-plan/1` manifest before loading or hot-swapping weights.

```bash
sd model compare report.json load-plan.json --json
```

### `sd history`

Inspect or export read-only operation timelines (quarantine receipts, Change Center records, and reload ledger events) without executing any state-changing action.

```bash
sd history show <ID> --json
sd history export <ID> --redacted
```

### `sd self-update`

Check GitHub Releases for a newer `sd`.

```bash
sd self-update --check-only
```

| Option | Description |
|--------|-------------|
| `--check-only` | Only check if an update is available, and name the release asset for this platform |

The release asset of a platform is `sd-<os>-<arch>` (`sd-linux-x86_64`, `sd-linux-aarch64`, `sd-macos-x86_64`, `sd-macos-aarch64`, `sd-windows-x86_64.exe`), with `<asset>.sha256` beside it. Installing is refused in this version: the release binaries are not signed yet, and `sd` replaces itself only with a verified binary. Without `--check-only`, when a newer release exists, the command prints where to get it (the release page, or a package manager) and exits with code 2; when the installed version is current it exits 0. The install script (`install.sh`) compares the downloaded binary with the published `.sha256` and refuses a mismatch.

---

## Examples

### First-time Setup

```bash
# Install, with default protection on (Linux; without sudo, the scanner only)
curl -fsSL https://raw.githubusercontent.com/sylvode/sd/main/install.sh | sudo bash

# Import additional signatures
sd import my-custom-hashes.txt
sd import-clamav main.cvd daily.cvd

# Verify setup
sd info
```

### Daily Protection

```bash
# Start daemon (monitors /home and /tmp, updates every 4h)
sd daemon

# Or manual scan
sd scan /home --recursive --auto-quarantine

# Check status
sd status
```

### Incident Response

```bash
# Scan with full remediation
sudo sd scan /tmp --auto-quarantine --remediate

# Check memory for in-memory threats
sudo sd scan-memory

# Check for rootkits
sudo sd check-rootkit

# Review quarantine
sd quarantine list
sd quarantine restore <ID> --to /safe/location
```

### Automation

```bash
# Schedule weekly scan
sd schedule add /home --frequency weekly

# Set up alerts
sd webhook add slack https://hooks.slack.com/services/T.../B.../xxx --format slack
sd email-alert configure

# JSON output for scripts
sd scan /path --json | jq '.threats[] | .name'
```
