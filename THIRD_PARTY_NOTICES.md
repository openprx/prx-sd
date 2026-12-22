# Third-party notices

This file records every third-party project whose code, lists, behaviour or
ideas Sylvode SD uses in its AI model file engine (`crates/models`). Each section
names the upstream, the commit it was taken from, its licence and copyright
line, what was taken, and the files in this repository that carry it.

Kinds of use:

- **code ported**: source translated or adapted into Sylvode SD. Every such file
  starts with a header of the form
  `// Adapted from <upstream> <path> at <commit> (<licence>). See THIRD_PARTY_NOTICES.md.`
  and is listed under "Files" below; the licence text is reproduced here.
- **list**: data such as names of dangerous globals, used as facts.
- **behaviour**: the observable behaviour of a reference implementation,
  matched without taking its code.
- **idea**: a technique credited to the project and reimplemented from first
  principles; no code or list is taken.

Vendored files (protocol definitions, rule files, test data) keep their own
headers and carry a `NOTICE` and `LICENSE` beside them.

## ModelAudit

- Upstream: <https://github.com/promptfoo/modelaudit>
- Commit: `8d394c4`
- Licence: MIT
- Copyright: Copyright (c) 2025 Promptfoo, Inc.
- Taken: code ported (the Rust pickle scanner in
  `packages/modelaudit-picklescan/rust/src/`, its Python bindings dropped) and
  lists ported from the Python detectors.
- Also: the operation lists of `detectors/jit_script.py` (dangerous
  `torch.ops` entries, dynamic compilation) ported as data in
  `crates/models/src/repo/pycode.rs`, the extension and content checks as ideas
  in `crates/models/src/repo/weights.rs`, and the Python operator types and
  standard operator domains of `scanners/onnx_scanner.py` as lists in
  `crates/models/src/onnx/mod.rs`. The TensorFlow dangerous-op families of
  `detectors/suspicious_symbols.py` and the asset magics of
  `scanners/tf_savedmodel_scanner.py` are ported as lists in
  `crates/models/src/keras_tf/mod.rs`, and the Lambda-code name list and
  gadget references of `scanners/keras_utils.py` as lists in
  `crates/models/src/keras_tf/config.rs`.
- Files: `crates/models/src/pickle/vm/*.rs` (the pickle virtual machine;
  `crates/models/src/pickle/vm/VENDORED.md` lists the upstream file of each,
  the commit and the local changes), `crates/models/catalogue/pickle-deny.toml`
  and `crates/models/catalogue/pickle-allow.toml` (the deny and allow lists,
  ported from `policy.rs` and the Python detectors).

```text
MIT License

Copyright (c) 2025 Promptfoo, Inc.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## picklescan

- Upstream: <https://github.com/mmaitre314/picklescan>
- Commit: `5e7ab22`
- Licence: MIT
- Copyright: Copyright (c) 2022 Matthieu Maitre
- Taken: list (names of dangerous globals). No code. picklescan's own
  `NOTICE.txt` concerns CPython code it bundles; Sylvode SD takes none of it.
- Files: `crates/models/catalogue/pickle-deny.toml` (names of dangerous
  globals, merged with the ModelAudit lists).

## gguf-radar

- Upstream: <https://github.com/Root0ne/gguf-radar>
- Commit: `d29fed7`
- Licence: MIT for the code; CC BY 4.0 for the rule files under `rules/`
  (per the upstream `LICENSE-ASSETS`)
- Copyright: Copyright (c) 2026 @Root0ne
- Taken: ideas from the code, reimplemented (credit); the YARA rule file
  `gguf_supply_chain_threats.yar`, shipped unmodified under CC BY 4.0 in
  `signatures-db/yara-third-party/gguf-radar/` with its own `LICENSE` and
  `NOTICE.md`.
- Files: `crates/models/src/gguf/*.rs` (reimplemented ideas: caps, overlay and
  padding checks, syscall stubs, dead quantisation blocks);
  `crates/models/src/template/*.rs` (reimplemented ideas: SSTI names and
  gadget strings, directive categories and combinations, constant folding,
  known-template matching); `crates/models/catalogue/directives.toml`
  (categories after `DIRECTIVE_RULES`, expressions rewritten),
  `crates/models/catalogue/benign-domains.toml` and
  `crates/models/catalogue/known-templates.toml` (hosts and hashes are facts);
  the rule file arrives with a later batch.

## canary

- Upstream: <https://github.com/paraxaQQ/canary> (never the copy published as
  `ushi7445/canary`)
- Commit: `8e41017`
- Licence: MIT
- Copyright: Copyright (c) 2026 Actual Intelligence LLC
- Taken: checks reimplemented (credit), no code; four known chat templates
  copied unmodified as test data, with the MIT notice beside them.
- Files: `crates/models/src/repo/mod.rs` (remote-code notice),
  `crates/models/src/repo/weights.rs` (folder inventory),
  `crates/models/src/gguf/meta.rs` (metadata against tensor shapes);
  `crates/models/src/template/*.rs` (logic-bomb branches, concealing
  codepoints, shell readings); `crates/models/src/tokenizer/*.rs` (tokenizer,
  special-token and generation-config checks);
  `crates/models/tests/data/known-templates/` (the four templates and
  `NOTICE.md`).

## ONNX

- Upstream: <https://github.com/onnx/onnx>
- Version: `v1.17.0`, file `onnx/onnx.proto`
- Licence: Apache-2.0 (`SPDX-License-Identifier` header kept in the file)
- Copyright: Copyright (c) ONNX Project Contributors
- Taken: the file is vendored unmodified as `crates/models/proto/onnx.proto`,
  with the licence text in `crates/models/proto/LICENSE-ONNX`. It is the
  reference for the field numbers of the wire walker in
  `crates/models/src/onnx/wire.rs`; nothing is generated from it at build time.
- Files: `crates/models/proto/onnx.proto`, `crates/models/proto/LICENSE-ONNX`.

## TensorFlow and Keras protobuf definitions

- Upstream: <https://github.com/tensorflow/tensorflow> (`v2.18.0`, files under
  `tensorflow/core/protobuf/` and `tensorflow/core/framework/`) and
  <https://github.com/keras-team/keras> (`v2.15.0`, `keras/protobuf/`)
- Licence: Apache-2.0 (`crates/models/proto/tf/LICENSE`; the Keras files keep
  their own header)
- Copyright: Copyright The TensorFlow Authors
- Taken: the files are vendored unmodified in `crates/models/proto/tf/`
  (`VENDORED.md` lists each). They are the reference for the field numbers of
  the walker in `crates/models/src/keras_tf/tf.rs`; nothing is generated from
  them at build time.
- Files: `crates/models/proto/tf/*`.

## Credits without code

These projects informed the design. Nothing of their code or lists is copied
into Sylvode SD, so no file carries their licence.

- **safetensors** (<https://github.com/huggingface/safetensors>, Apache-2.0):
  behaviour of the reference reader, matched
  (`crates/models/src/safetensors/layout.rs` reimplements its offset, size and
  dtype checks from the specification; no code is copied).
- **gguf-guard** (<https://github.com/SecAI-Hub/gguf-guard>, commit `882ed70`,
  Apache-2.0): ideas (limits, statistics of weights), reimplemented.
- **weightscan** (<https://github.com/burkesquires/weightscan>, MIT): idea of
  looking for executable magic in the low bytes of weights, reimplemented.
- **fickling** (<https://github.com/trailofbits/fickling>, commit `10013b1`,
  LGPL-3.0): ideas only (pickle analysis, polyglot ranking), reimplemented from
  first principles; no code or list is copied.
- **weight-inspect** (<https://github.com/las7/weight-inspect>, commit
  `7e16458`): ideas only (layout and diff of tensor tables); its licence
  statements conflict (Apache-2.0 and MIT), so nothing is copied.
- **model-transparency / OpenSSF Model Signing**
  (<https://github.com/sigstore/model-transparency>, commit `c12cb65`,
  Apache-2.0): specification followed.
- **ModelScan** (<https://github.com/protectai/modelscan>, commit `61fcec9`,
  Apache-2.0): idea (severity of Keras Lambda layers).
