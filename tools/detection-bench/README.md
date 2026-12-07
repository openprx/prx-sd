# Detection-quality harness

Design: workspace plan `P010-H-harness-design.md` (revision 4). This directory holds the repository part of the
harness; the VM and host tooling lives in the workspace under `ops/bench/` and is not versioned.

## Packages

| Directory | Package | Binary | Holds | Must not hold |
|---|---|---|---|---|
| `schema/` | `detection-bench-schema` | (library) | serde types of every `prx-*` schema, the canonical writer, the string forms (data only) | zip, aes, tar, HTTP |
| `frame/` | `detection-bench-frame` | (library) | the one `PRXF1` stdin frame reader (key, patterns, hashes) with read deadlines | zip, aes, tar, HTTP |
| `fetch/` | `detection-bench-fetch` | `prx-bench-fetch` | `fetch`, `clean-fetch`, `sigs-fetch`, `probe-egress`, the header-only ZIP walker | inflate, decryption, tar |
| `scan/` | `detection-bench-scan` | `prx-bench-scan` | decryption, clean expansion, the `sd` and `clamscan` drivers | HTTP client, any `prx-sd-*` crate |
| `tool/` | `detection-bench-tool` | `prx-bench-tool` | import, export, validation, baselines, comparison, retention, sweep, leak scan | zip, aes, HTTP client |

`check-deps.sh` enforces the last column in CI (design 4.4). The packages are separate so that features never
unify across them.

## Checks run in CI

- `check-deps.sh`: dependency separation.
- `check-repo-hashes.sh`: no tracked file has a SHA-256 listed in `corpus-hashes.txt` (design 17.1).

## Isolation

Real samples are handled only inside the dedicated `prx-bench` VM, in containers, as the design describes. Unit
tests here use inert data only: ZIP fixtures are built inside the tests from the EICAR string.
