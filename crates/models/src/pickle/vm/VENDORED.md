# Pickle VM: vendored code

Upstream: promptfoo/modelaudit, `packages/modelaudit-picklescan/rust/src/`,
commit `8d394c4`, MIT licence (text and copyright in the repository's
`THIRD_PARTY_NOTICES.md`). Every file below starts with a one-line header
naming its upstream file and the commit.

| File | Upstream file | What it holds |
|---|---|---|
| `opcode.rs` | `opcode.rs` | opcode decoder, protocol 0 literal decoding |
| `stack.rs` | `stack.rs` | symbolic values, bounded containers |
| `state.rs` | `state.rs` | the VM: streams, memo, globals, call sites, frames, joblib arrays |
| `policy.rs` | `policy.rs` | allow and deny matching; the lists are data in `catalogue/pickle-*.toml` |
| `expansion.rs` | `expansion.rs` | memo growth, `DUP` and GET/PUT ratio counters |
| `nested.rs` | `nested.rs` | nested pickles in literals (raw, base64, hex) |
| `post_budget.rs` | `post_budget.rs` | raw global scan after the opcode budget |

`crates/models/catalogue/pickle-deny.toml` and `pickle-allow.toml` carry the
lists of `policy.rs` and of the Python detectors, plus names from the
picklescan list (commit `5e7ab22`).

## Local changes

- Rewritten for the Sylvode SD crate rules: no `unwrap`, `expect`, panics or
  indexing, safe Rust only, checked arithmetic; every cap is charged to the
  crate's `Budget` (opcodes, stack depth, memo entries, nested depth and bytes,
  memory in 1 MiB reservations, deadline every 4096 opcodes).
- The opcode argument layouts come from the crate's single table in
  `crate::detect::pickle_ops`, which identification also uses.
- Severity is not decided here. The VM reports catalogue rule ids
  (`PM-PKL-*`); severities come from `catalogue/rules.toml`.
- The deny and allow lists moved from Rust tables to TOML data with a reason
  per entry. Wildcard modules match every submodule (upstream exempts some,
  such as `os.path`); a name that walks from a parent module into a listed
  submodule (`logging` + `config.listen`) is matched as that submodule.
- Calls are judged at the call site with the use they make (`REDUCE`, `OBJ`,
  `INST` call; `NEWOBJ`, `NEWOBJ_EX`, `BUILD` construct); globals that are only
  referenced are judged as imports at the end of the analysis.
- `builtins.getattr`, `__import__`, `importlib.import_module`, `str.join` and
  `str.format` on constants are evaluated symbolically; a name built this way
  that resolves to a denied or dunder name is PM-PKL-012.
- Results of calls that nothing consumes are PM-PKL-020.
- `FRAME`: an opcode that crosses the frame end, and a frame still open at
  `STOP` or at the next `FRAME`, are PM-PKL-022; a frame longer than the rest
  of the stream is PM-PKL-021.
- Expansion: the catalogue's "GET/PUT ratio above 50" applies only with the
  upstream supporting evidence (at least 128 reads, and 64 `DUP` or 16 growth
  steps); growth chains (64 writes, 32 steps) and more than 100 `DUP` count
  on their own.
- Legacy `PyTorch` files: the five pickles of the layout are scanned without
  PM-PKL-023; the storage bytes after them are not interpreted as pickles.

## Not ported

- `pybridge.rs` (Python bindings), `report.rs` and `options.rs` (upstream
  report and option types; Sylvode SD uses `ModelFinding`, `Analysis` and
  `Budget`), `lib.rs`.
- `strings.rs`, `strings_policy.rs` and `nested_surface.rs`: free-text scanning
  of string literals for shell commands and code, and the regex-based nested
  surface probe. Sylvode SD probes only the start of a literal for a nested pickle.
- Callback and future modelling (`concurrent.futures`, `atexit` and similar
  are matched by the denylist instead).
