//! Interpreter grammars for the entry-point taint (design 1.5 TR-4, 1.6
//! `interpreters.toml`; batch B0-L2E).
//!
//! The kernel reads an interpreter's argv from the new mm at
//! `sched_process_exec` and applies the grammar of the identity it runs. This
//! module is the userspace half of that contract:
//!
//! - [`GrammarTable::compile`] numbers the grammars and implicit tools of the
//!   effective `interpreters` set and produces the rows of the kernel maps
//!   (`interp_opts`, `interp_grammar`, `interp_names`, `implicit_tool`,
//!   `implicit_sub`);
//! - [`GrammarTable::grammar_for_name`] and
//!   [`GrammarTable::implicit_tool_for_name`] give the ids the indexer puts
//!   into a trusted identity's kernel word ([`kernel_id_word`]), so a
//!   symlinked or learned interpreter keeps the grammar of the identity it
//!   resolves to;
//! - [`GrammarTable::parse`] is the reference of the kernel's argv parser,
//!   byte for byte: the same bounds ([`ARGV_MAX`], [`TOKENS_MAX`],
//!   [`CLUSTER_MAX`]), the same hashes and the same outcomes;
//! - [`operand_key`] is the reference of the kernel's operand normalisation
//!   (component hashes, last first, and the literal hash).
//!
//! Every bound fails safe: an argument area the kernel could not read whole
//! without reaching a decision leaves the process pending, which is governed.

use std::collections::HashMap;

use crate::objsets::{ImplicitEntry, InterpreterEntry, ObjectSets};
use crate::pattern;

/// Bytes of the argument area the kernel reads (`entry.h` `ARGV_MAX`).
pub const ARGV_MAX: usize = 1024;
/// Arguments the kernel records (`entry.h` `TOKENS_MAX`).
pub const TOKENS_MAX: usize = 32;
/// Letters of a short-option cluster the kernel examines (`-xyz`).
pub const CLUSTER_MAX: usize = 8;
/// Bytes of one path component that its hash covers.
pub const NAME_HASH_MAX: usize = 64;
/// Longest operand the kernel binds (literal and component forms).
pub const LIT_MAX: usize = 256;
/// Bytes of argv[0] the fall-back parse reads, its NUL included (`FB_ARG0_MAX`).
pub const FB_ARG0_MAX: usize = 128;
/// Components of a bindable operand (`proc_trust.operand_chain`).
pub const CHAIN_MAX: usize = 8;
/// Files one implicit tool names.
pub const IMPLICIT_NAMES_MAX: usize = 4;

/// Option kinds (`interp_opts` values, `entry.h` `OPT_*`).
pub mod opt {
    /// Takes a value: the next argument, or the rest of a cluster.
    pub const VALUE: u32 = 1;
    /// Ends the options with inline code.
    pub const INLINE: u32 = 2;
    /// Ends the options with code on standard input.
    pub const STDIN: u32 = 3;
    /// Names a module (`python -m`): code is found by the interpreter (H-6).
    pub const MODULE: u32 = 4;
    /// Names the code file: the next argument, or the rest of a cluster.
    pub const OPERAND: u32 = 5;
    /// A non-option word passed over before the operand (`deno run`).
    pub const SKIP: u32 = 6;
    /// Takes a value that is code (`node -r`, `perl -M`): the process is
    /// never released by its operand (audit MF-6c).
    pub const CODEVALUE: u32 = 7;
}

/// Grammar flags (`interp_grammar` values, `entry.h` `GF_*`).
pub mod gf {
    /// Mask of the non-option rule.
    pub const NONOPT_MASK: u32 = 0x3;
    /// The first non-option argument is the operand.
    pub const NONOPT_OPERAND: u32 = 0;
    /// The first non-option argument is inline program text (awk).
    pub const NONOPT_INLINE: u32 = 1;
    /// Non-option arguments are passed over (make targets).
    pub const NONOPT_SKIP: u32 = 2;
    /// The first non-option argument ends parsing without an operand.
    pub const NONOPT_STOP: u32 = 3;
    /// A multi-call binary: the grammar is the applet's (busybox, toybox).
    pub const APPLET: u32 = 1 << 4;
    /// The grammar's class includes `SHELL` (effective for applets).
    pub const SHELL: u32 = 1 << 5;
    /// The grammar's class includes `INTERP` (effective for applets).
    pub const INTERP: u32 = 1 << 6;
    /// An argument starting with `@` names an argument file: undecided.
    pub const ATFILE: u32 = 1 << 7;
    /// A first non-option ending in `.java` is the operand.
    pub const JAVA_SOURCE: u32 = 1 << 8;
}

/// Implicit tool flags (`implicit_tool` values, `entry.h` `IMPL_*`).
pub mod implicit {
    /// The implicit files apply only with a listed subcommand.
    pub const NEEDS_SUB: u32 = 1;
}

/// The `nonopt` values a set file may name.
pub const NONOPT_KINDS: [&str; 4] = ["operand", "inline", "skip", "stop"];

/// Extensions of code files that H-6 checks when an interpreter reads them
/// (design 2.4, audit S-4). The kernel matches the same list on the dentry name.
pub const CODE_EXTENSIONS: [&str; 35] = [
    "py", "pyc", "pth", "js", "mjs", "cjs", "rb", "pl", "pm", "lua", "php", "sh", "bash", "zsh", "tcl", "jar", "class",
    "pyz", "ts", "mts", "cts", "tsx", "jsx", "java", "awk", "ps1", "psm1", "phar", "R", "jl", "el", "groovy", "kts",
    "coffee", "pyw",
];

/// 64-bit FNV-1a; the kernel computes the same (`entry.bpf.h` `fnv_step`).
pub const fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut rest = bytes;
    while let Some((&b, tail)) = rest.split_first() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
        rest = tail;
    }
    h
}

/// Hash of one path component as the kernel computes it from a dentry name:
/// its first [`NAME_HASH_MAX`] bytes.
pub fn component_hash(name: &[u8]) -> u64 {
    fnv1a64(name.get(..NAME_HASH_MAX).unwrap_or(name))
}

/// The 32-bit word a trusted identity carries in `trusted_val.id_bits`:
/// identity bits (design 1.1) in bits 0 to 15, the grammar id in bits 16 to
/// 23 and the implicit tool id in bits 24 to 31 (0: none).
pub const fn kernel_id_word(bits: u16, grammar: u8, tool: u8) -> u32 {
    (bits as u32) | ((grammar as u32) << 16) | ((tool as u32) << 24)
}

/// One compiled grammar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grammar {
    /// 1 to 255; 0 means "no grammar".
    pub id: u8,
    pub names: Vec<String>,
    /// `GF_*`.
    pub flags: u32,
    /// Option or word, and its kind (`opt::*`).
    pub opts: Vec<(String, u32)>,
}

/// One compiled implicit tool (R2-6, S3-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplicitTool {
    /// 1 to 255; 0 means "no implicit operand".
    pub id: u8,
    pub tools: Vec<String>,
    pub subcommands: Vec<String>,
    pub files: Vec<String>,
}

/// The kernel rows of an `implicit_tool` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImplicitRow {
    pub tool: u8,
    /// `implicit::*`.
    pub flags: u32,
    /// Component hashes of the files; unused slots are 0.
    pub names: [u64; IMPLICIT_NAMES_MAX],
    pub count: u32,
}

/// Why a table could not be compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GrammarError {
    #[error("more than 255 interpreter grammars")]
    TooManyGrammars,
    #[error("more than 255 implicit tools")]
    TooManyTools,
    #[error("implicit tool {tool}: more than {IMPLICIT_NAMES_MAX} files")]
    TooManyFiles { tool: String },
    #[error("interpreter {name}: unknown non-option kind `{kind}`")]
    NonOpt { name: String, kind: String },
}

/// The grammars and implicit tools of the effective `interpreters` set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrammarTable {
    pub grammars: Vec<Grammar>,
    pub tools: Vec<ImplicitTool>,
    opts: HashMap<(u8, u64), u32>,
    flags: HashMap<u8, u32>,
    names: HashMap<u64, u8>,
}

/// What the kernel decided from the argument area (`entry.h` `OUT_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// No operand and no inline code: code comes from standard input or a
    /// terminal (TR-4 (e)).
    None,
    /// A named operand (TR-4 (b)).
    Operand,
    /// Inline code (TR-5, TR-5b).
    Inline,
    /// Code on standard input named by an option.
    Stdin,
    /// A module (`python -m`): H-6 covers the code it reads.
    Module,
    /// A non-option argument that is not an operand (a class, a command).
    Stop,
    /// The area ended before a decision: the process stays pending.
    Truncated,
}

impl Outcome {
    /// The kernel's `OUT_*` value.
    pub const fn code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Operand => 1,
            Self::Inline => 2,
            Self::Stdin => 3,
            Self::Module => 4,
            Self::Stop => 5,
            Self::Truncated => 6,
        }
    }
}

/// The result of [`GrammarTable::parse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parse {
    pub outcome: Outcome,
    /// The operand bytes (a whole argument, or the rest of a cluster such as
    /// `-fprog.awk`).
    pub operand: Option<Vec<u8>>,
    /// Hash of the argument after the operand (an implicit tool's
    /// subcommand), when there is one.
    pub sub_hash: Option<u64>,
    /// The grammar that applied (the applet's for a multi-call binary).
    pub grammar: u8,
    /// More code than the operand was named (a second operand, a code
    /// option, inline code after it, a cut-off rest): a trusted binding
    /// does not release the process (audit MF-6c).
    pub norelease: bool,
}

/// The normalised operand (TR-4 (b)).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperandKey {
    /// Anchored at the root (else at the cwd captured at exec).
    pub absolute: bool,
    /// Component hashes, last first; `None` when the dentry form cannot bind
    /// (`..`, no component, more than [`CHAIN_MAX`] components, too long).
    pub chain: Option<Vec<u64>>,
    /// Hash of the literal string; `None` when longer than [`LIT_MAX`].
    pub literal: Option<u64>,
}

/// One argument as the kernel records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Tok {
    start: usize,
    len: usize,
    hash: u64,
    base: u64,
    /// Offset of the basename within the token.
    bstart: usize,
    /// 1 + offset of the first `=`; 0 when none.
    eq: usize,
    /// Hash of the bytes before the first `=`.
    eqhash: u64,
}

/// The kernel's first pass: NUL-terminated arguments of the first
/// [`ARGV_MAX`] bytes, at most [`TOKENS_MAX`]. `truncated` when bytes or
/// arguments were left out.
fn tokenize(area: &[u8]) -> (Vec<Tok>, bool) {
    let n = area.len().min(ARGV_MAX);
    let mut truncated = area.len() > ARGV_MAX;
    let mut toks = Vec::new();
    let mut start = 0;
    let mut h = fnv1a64(b"");
    let mut base = h;
    let (mut bstart, mut eq, mut eqhash) = (0, 0, 0);
    for (i, &b) in area.iter().take(n).enumerate() {
        if b == 0 {
            if toks.len() == TOKENS_MAX {
                truncated = true;
                break;
            }
            toks.push(Tok {
                start,
                len: i - start,
                hash: h,
                base,
                bstart,
                eq,
                eqhash,
            });
            start = i + 1;
            h = fnv1a64(b"");
            base = h;
            (bstart, eq, eqhash) = (0, 0, 0);
            continue;
        }
        if b == b'=' && eq == 0 {
            eq = i - start + 1;
            eqhash = h;
        }
        h = (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        if b == b'/' {
            base = fnv1a64(b"");
            bstart = i - start + 1;
        } else {
            base = (base ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    if start < n {
        // A last argument without its NUL was cut off.
        truncated = true;
    }
    (toks, truncated)
}

fn nonopt_flag(kind: Option<&str>, inline_program: bool) -> Option<u32> {
    match kind {
        None if inline_program => Some(gf::NONOPT_INLINE),
        None | Some("operand") => Some(gf::NONOPT_OPERAND),
        Some("inline") => Some(gf::NONOPT_INLINE),
        Some("skip") => Some(gf::NONOPT_SKIP),
        Some("stop") => Some(gf::NONOPT_STOP),
        Some(_) => None,
    }
}

fn exact_name(name: &str) -> bool {
    !name.contains(['*', '?', '['])
}

impl GrammarTable {
    /// Compiles the grammars of `sets` (compiled floor plus shipped and local
    /// additions, in that order; the first entry naming a name wins).
    pub fn from_sets(sets: &ObjectSets) -> Result<Self, GrammarError> {
        Self::compile(sets.interpreters(), sets.implicit_operands())
    }

    /// Compiles interpreter and implicit entries.
    pub fn compile(entries: &[InterpreterEntry], implicit: &[ImplicitEntry]) -> Result<Self, GrammarError> {
        let mut t = Self::default();
        for (i, e) in entries.iter().enumerate() {
            let id = u8::try_from(i + 1).map_err(|_| GrammarError::TooManyGrammars)?;
            let name = e.names.first().cloned().unwrap_or_default();
            let mut flags = nonopt_flag(e.nonopt.as_deref(), e.inline_program).ok_or_else(|| GrammarError::NonOpt {
                name: name.clone(),
                kind: e.nonopt.clone().unwrap_or_default(),
            })?;
            if e.applet {
                flags |= gf::APPLET;
            }
            if e.class.iter().any(|c| c == "SHELL") {
                flags |= gf::SHELL;
            }
            if e.class.iter().any(|c| c == "INTERP") {
                flags |= gf::INTERP;
            }
            if e.argfile {
                flags |= gf::ATFILE;
            }
            if e.java_source {
                flags |= gf::JAVA_SOURCE;
            }
            let mut opts = Vec::new();
            let kinds: [(&[String], u32); 7] = [
                (&e.takes_value, opt::VALUE),
                (&e.inline, opt::INLINE),
                (&e.stdin, opt::STDIN),
                (&e.module, opt::MODULE),
                (&e.operand, opt::OPERAND),
                (&e.skip, opt::SKIP),
                (&e.code_value, opt::CODEVALUE),
            ];
            for (list, kind) in kinds {
                for o in list {
                    t.opts.entry((id, fnv1a64(o.as_bytes()))).or_insert(kind);
                    opts.push((o.clone(), kind));
                }
            }
            for n in e.names.iter().filter(|n| exact_name(n)) {
                t.names.entry(fnv1a64(n.as_bytes())).or_insert(id);
            }
            t.flags.insert(id, flags);
            t.grammars.push(Grammar {
                id,
                names: e.names.clone(),
                flags,
                opts,
            });
        }
        for (i, e) in implicit.iter().enumerate() {
            let id = u8::try_from(i + 1).map_err(|_| GrammarError::TooManyTools)?;
            if e.files.len() > IMPLICIT_NAMES_MAX {
                return Err(GrammarError::TooManyFiles {
                    tool: e.tool.first().cloned().unwrap_or_default(),
                });
            }
            t.tools.push(ImplicitTool {
                id,
                tools: e.tool.clone(),
                subcommands: e.subcommands.clone(),
                files: e.files.clone(),
            });
        }
        Ok(t)
    }

    /// The grammar id for an identity by its resolved basename (glob match,
    /// first entry wins), as the indexer stores it in the kernel word.
    pub fn grammar_for_name(&self, basename: &str) -> Option<u8> {
        self.grammars
            .iter()
            .find(|g| g.names.iter().any(|p| pattern::name_matches(p, basename)))
            .map(|g| g.id)
    }

    /// The implicit tool id for an identity by its resolved basename.
    pub fn implicit_tool_for_name(&self, basename: &str) -> Option<u8> {
        self.tools
            .iter()
            .find(|t| t.tools.iter().any(|n| n == basename))
            .map(|t| t.id)
    }

    /// The kernel identity word of a trusted identity (`trusted_val.id_bits`):
    /// its identity `bits`, the grammar when it is an interpreter or a shell,
    /// and the implicit tool, both found by the identity's resolved basename
    /// (a symlink or a learned copy under `~/.pyenv` keeps its own name).
    pub fn kernel_word(&self, path: &std::path::Path, bits: u16) -> u32 {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let code = crate::provenance::bits::INTERP | crate::provenance::bits::SHELL;
        let grammar = if bits & code == 0 {
            0
        } else {
            self.grammar_for_name(name).unwrap_or(0)
        };
        let tool = self.implicit_tool_for_name(name).unwrap_or(0);
        kernel_id_word(bits, grammar, tool)
    }

    /// Rows of `interp_opts`: (grammar, option hash, kind).
    pub fn kernel_opts(&self) -> Vec<(u8, u64, u32)> {
        let mut v: Vec<(u8, u64, u32)> = self.opts.iter().map(|(&(g, h), &k)| (g, h, k)).collect();
        v.sort_unstable();
        v
    }

    /// Rows of `interp_grammar`: (grammar, flags).
    pub fn kernel_grammars(&self) -> Vec<(u8, u32)> {
        self.grammars.iter().map(|g| (g.id, g.flags)).collect()
    }

    /// Rows of `interp_names` (applets): (name hash, grammar), exact names only.
    pub fn kernel_names(&self) -> Vec<(u64, u8)> {
        let mut v: Vec<(u64, u8)> = self.names.iter().map(|(&h, &g)| (h, g)).collect();
        v.sort_unstable();
        v
    }

    /// Rows of `implicit_tool`.
    pub fn kernel_implicit(&self) -> Vec<ImplicitRow> {
        self.tools
            .iter()
            .map(|t| {
                let mut names = [0u64; IMPLICIT_NAMES_MAX];
                for (slot, f) in names.iter_mut().zip(&t.files) {
                    *slot = component_hash(f.as_bytes());
                }
                ImplicitRow {
                    tool: t.id,
                    flags: if t.subcommands.is_empty() {
                        0
                    } else {
                        implicit::NEEDS_SUB
                    },
                    names,
                    count: u32::try_from(t.files.len()).unwrap_or(0),
                }
            })
            .collect()
    }

    /// Rows of `implicit_sub`: (tool, subcommand hash).
    pub fn kernel_implicit_subs(&self) -> Vec<(u8, u64)> {
        self.tools
            .iter()
            .flat_map(|t| t.subcommands.iter().map(|s| (t.id, fnv1a64(s.as_bytes()))))
            .collect()
    }

    fn opt(&self, g: u8, h: u64) -> Option<u32> {
        self.opts.get(&(g, h)).copied()
    }

    fn gflags(&self, g: u8) -> u32 {
        self.flags.get(&g).copied().unwrap_or(0)
    }

    /// The kernel's argv parse for an identity of grammar `grammar`, over the
    /// argument area (NUL-terminated arguments, `mm->arg_start` to
    /// `mm->arg_end`). Mirrors `entry.bpf.h` `parse_argv` and `parse_step`.
    pub fn parse(&self, grammar: u8, area: &[u8]) -> Parse {
        let (toks, truncated) = tokenize(area);
        let mut out = Parse {
            outcome: Outcome::Stop,
            operand: None,
            sub_hash: None,
            grammar,
            norelease: false,
        };
        if grammar == 0 {
            return out;
        }
        if !self.flags.contains_key(&grammar) {
            // The row is not loaded: no rule would be fail-open (audit MF-5).
            out.outcome = Outcome::Truncated;
            return out;
        }
        let mut g = grammar;
        let mut flags = self.gflags(g);
        let mut i = 1;
        if flags & gf::APPLET != 0 {
            let Some(t0) = toks.first() else {
                out.outcome = if truncated { Outcome::Truncated } else { Outcome::Stop };
                return out;
            };
            let mut applet = self.names.get(&t0.base).copied();
            if applet == Some(g) || (applet.is_none() && multiplexer_name(area, t0)) {
                let Some(t1) = toks.get(1) else {
                    out.outcome = if truncated { Outcome::Truncated } else { Outcome::Stop };
                    return out;
                };
                applet = self.names.get(&t1.base).copied();
                i = 2;
            }
            match applet {
                Some(a) if self.gflags(a) & gf::APPLET == 0 => {
                    g = a;
                    flags = self.gflags(a);
                    out.grammar = a;
                }
                _ => return out,
            }
        }
        let mut state = ParseState {
            toks: &toks,
            area,
            out,
            have_op: false,
        };
        let mut expect = 0u32;
        let mut opts_done = false;
        while let Some(t) = toks.get(i).copied() {
            i += 1;
            if expect == opt::VALUE || expect == opt::CODEVALUE {
                expect = 0;
                continue;
            }
            if expect == opt::OPERAND {
                expect = 0;
                state.opt_operand(t.start, t.len, i);
                continue;
            }
            let bytes = area.get(t.start..t.start + t.len).unwrap_or(&[]);
            let c0 = bytes.first().copied().unwrap_or(0);
            let c1 = bytes.get(1).copied().unwrap_or(0);
            if !opts_done {
                if bytes == b"--" {
                    opts_done = true;
                    continue;
                }
                if bytes == b"-" {
                    return state.code(Outcome::Stdin);
                }
                if c0 == b'@' && flags & gf::ATFILE != 0 {
                    // Undecided before the operand; after it (`java -jar x @a`) the program's.
                    let o = if state.have_op {
                        Outcome::Operand
                    } else {
                        Outcome::Truncated
                    };
                    return state.end(o);
                }
                if t.len > 1 && (c0 == b'-' || (c0 == b'+' && flags & gf::SHELL != 0)) {
                    match self.option_token(g, &t, bytes, c0, c1) {
                        Step::Next => {}
                        Step::Expect(k) => expect = k,
                        Step::End(o) => return state.code(o),
                        Step::Operand(off) => state.opt_operand(t.start + off, t.len - off, i),
                        Step::CodeValue(e) => {
                            state.out.norelease = true;
                            expect = e;
                        }
                    }
                    continue;
                }
                // Words listed in the grammar (`deno run`, `deno eval`).
                match self.opt(g, t.hash) {
                    Some(opt::SKIP) => continue,
                    Some(opt::INLINE) => return state.code(Outcome::Inline),
                    _ => {}
                }
            }
            if state.have_op {
                return state.end(Outcome::Operand); // data after an option-named operand
            }
            match flags & gf::NONOPT_MASK {
                gf::NONOPT_OPERAND => return state.operand(t.start, t.len, i),
                gf::NONOPT_INLINE => return state.end(Outcome::Inline),
                gf::NONOPT_SKIP => {}
                _ if flags & gf::JAVA_SOURCE != 0 && bytes.len() >= 6 && bytes.ends_with(b".java") => {
                    return state.operand(t.start, t.len, i);
                }
                _ => return state.end(Outcome::Stop),
            }
        }
        if state.have_op {
            state.out.outcome = Outcome::Operand;
            if truncated {
                state.out.norelease = true; // the cut-off rest may name more code
            }
            return state.out;
        }
        state.out.outcome = if truncated { Outcome::Truncated } else { Outcome::None };
        state.out
    }

    /// The kernel's parse without `bpf_loop` (before 5.17; audit MF-4,
    /// D-ARGV): `argv[1]` alone decides. Mirrors `entry.bpf.h`
    /// `parse_fallback`; an operand binds by its literal form only.
    pub fn parse_fallback(&self, grammar: u8, area: &[u8]) -> Parse {
        let mut out = Parse {
            outcome: Outcome::Truncated,
            operand: None,
            sub_hash: None,
            grammar,
            norelease: false,
        };
        if grammar == 0 {
            out.outcome = Outcome::Stop;
            return out;
        }
        if !self.flags.contains_key(&grammar) {
            return out;
        }
        let nargs = area.split(|b| *b == 0).skip(1).count();
        let mut words = area.split(|b| *b == 0);
        let name0 = words.next().unwrap_or(&[]);
        // bpf_probe_read_user_str of FB_ARG0_MAX bytes: at most FB_ARG0_MAX - 1 of them.
        let n0 = name0.len().min(FB_ARG0_MAX - 1) + 1;
        let mut g = grammar;
        let mut flags = self.gflags(g);
        if flags & gf::APPLET != 0 {
            let seen = name0.get(..n0 - 1).unwrap_or(name0);
            if seen.is_empty() {
                return out;
            }
            let bstart = seen.iter().rposition(|b| *b == b'/').map_or(0, |p| p + 1);
            let a = self.names.get(&fnv1a64(seen.get(bstart..).unwrap_or(&[]))).copied();
            let base = seen.get(bstart..).unwrap_or(&[]);
            if a == Some(g) || (a.is_none() && (base.starts_with(b"busybox") || base.starts_with(b"toybox"))) {
                return out;
            }
            match a {
                Some(a) if self.gflags(a) & gf::APPLET == 0 => {
                    g = a;
                    flags = self.gflags(a);
                    out.grammar = a;
                }
                _ => {
                    out.outcome = Outcome::Stop;
                    return out;
                }
            }
        }
        if nargs <= 1 {
            out.outcome = Outcome::None;
            return out;
        }
        if n0 >= FB_ARG0_MAX {
            return out;
        }
        let Some(second) = words.next() else { return out };
        if second.is_empty() || second.len() > LIT_MAX {
            return out;
        }
        let h = fnv1a64(second);
        let c0 = second.first().copied().unwrap_or(0);
        if second == b"-" {
            out.outcome = Outcome::Stdin;
            return out;
        }
        if c0 == b'@' && flags & gf::ATFILE != 0 {
            return out;
        }
        let kind = self.opt(g, h);
        if second.len() > 1 && (c0 == b'-' || (c0 == b'+' && flags & gf::SHELL != 0)) {
            if let Some(k @ (opt::INLINE | opt::STDIN | opt::MODULE)) = kind
                && let Step::End(o) = Step::of_kind(k)
            {
                out.outcome = o;
            }
            return out;
        }
        match kind {
            Some(opt::INLINE) => {
                out.outcome = Outcome::Inline;
                return out;
            }
            Some(opt::SKIP) => return out,
            _ => {}
        }
        match flags & gf::NONOPT_MASK {
            gf::NONOPT_OPERAND => {
                out.outcome = Outcome::Operand;
                out.operand = Some(second.to_vec());
            }
            gf::NONOPT_INLINE => out.outcome = Outcome::Inline,
            gf::NONOPT_STOP if !(flags & gf::JAVA_SOURCE != 0 && second.len() >= 6 && second.ends_with(b".java")) => {
                out.outcome = Outcome::Stop;
            }
            _ => {}
        }
        out
    }

    /// One option token (`c0`, `c1`: its first bytes): the whole token,
    /// then `--opt=value` by the part before `=`, then (a single dash) its
    /// letters 1..=[`CLUSTER_MAX`], as the kernel scans them.
    fn option_token(&self, g: u8, t: &Tok, b: &[u8], c0: u8, c1: u8) -> Step {
        if let Some(k) = self.opt(g, t.hash).filter(|k| *k != opt::SKIP) {
            return Step::of_kind(k);
        }
        if c0 == b'-' && c1 == b'-' && t.eq > 2 && t.eq <= t.len {
            return match self.opt(g, t.eqhash) {
                Some(k @ (opt::INLINE | opt::STDIN | opt::MODULE)) => Step::of_kind(k),
                Some(opt::CODEVALUE) => Step::CodeValue(0),
                Some(opt::OPERAND) => Step::Operand(t.eq),
                _ => Step::Next,
            };
        }
        if c0 != b'-' || c1 == b'-' || t.len <= 2 {
            return Step::Next;
        }
        for j in 1..t.len.min(CLUSTER_MAX + 1) {
            let letter = b.get(j).copied().unwrap_or(0);
            let Some(k) = self.opt(g, fnv1a64(&[b'-', letter])).filter(|k| *k != opt::SKIP) else {
                continue;
            };
            let last = j == t.len - 1;
            return match k {
                opt::VALUE => Step::Expect(if last { opt::VALUE } else { 0 }),
                opt::CODEVALUE => Step::CodeValue(if last { opt::CODEVALUE } else { 0 }),
                opt::INLINE | opt::STDIN | opt::MODULE => Step::of_kind(k),
                _ if last => Step::Expect(opt::OPERAND),
                _ => Step::Operand(j + 1),
            };
        }
        Step::Next
    }

    /// The subcommand of a `#!` start (TR-4 (a), (f)): the argument after
    /// the one equal to the script name the kernel inserted
    /// (`bprm->filename`).
    pub fn shebang_sub_hash(area: &[u8], filename: &[u8]) -> Option<u64> {
        if filename.len() > LIT_MAX {
            return None;
        }
        let want = fnv1a64(filename);
        let (toks, _) = tokenize(area);
        let k = toks.iter().skip(1).position(|t| t.hash == want)? + 1;
        toks.get(k + 1).map(|t| t.hash)
    }
}

/// What one option token does to the parse.
enum Step {
    /// Nothing; go on with the next token.
    Next,
    /// The next token is a value (`opt::VALUE`, `opt::CODEVALUE`) or the
    /// operand (`opt::OPERAND`); 0: nothing.
    Expect(u32),
    /// Code other than the operand ends the parse with this outcome.
    End(Outcome),
    /// The operand is attached to the option, from this offset in the token.
    Operand(usize),
    /// A code-loading option: the process is never released; then as `Expect`.
    CodeValue(u32),
}

impl Step {
    /// An option of kind `k` that takes the next token when it takes anything.
    const fn of_kind(k: u32) -> Self {
        match k {
            opt::INLINE => Self::End(Outcome::Inline),
            opt::STDIN => Self::End(Outcome::Stdin),
            opt::MODULE => Self::End(Outcome::Module),
            opt::VALUE => Self::Expect(opt::VALUE),
            opt::CODEVALUE => Self::CodeValue(opt::CODEVALUE),
            _ => Self::Expect(opt::OPERAND),
        }
    }
}

/// The running parse: the outcome so far and whether an operand was taken.
struct ParseState<'a> {
    toks: &'a [Tok],
    area: &'a [u8],
    out: Parse,
    have_op: bool,
}

impl ParseState<'_> {
    fn end(mut self, o: Outcome) -> Parse {
        self.out.outcome = o;
        self.out
    }

    /// Code other than the operand: with an operand the process is never released.
    fn code(mut self, o: Outcome) -> Parse {
        if self.have_op {
            self.out.norelease = true;
            return self.end(Outcome::Operand);
        }
        self.end(o)
    }

    /// `next`: index of the token after the operand's (its subcommand).
    fn record(&mut self, start: usize, len: usize, next: usize) {
        self.out.operand = Some(self.area.get(start..start + len).unwrap_or(&[]).to_vec());
        self.out.sub_hash = self.toks.get(next).map(|t| t.hash);
        self.have_op = true;
    }

    /// An operand named by an option: the options go on; a second one is more code.
    fn opt_operand(&mut self, start: usize, len: usize, next: usize) {
        if self.have_op {
            self.out.norelease = true;
        } else {
            self.record(start, len, next);
        }
    }

    /// The first non-option as the operand; it ends the parse.
    fn operand(mut self, start: usize, len: usize, next: usize) -> Parse {
        if !self.have_op {
            self.record(start, len, next);
        }
        self.end(Outcome::Operand)
    }
}

/// A basename starting with `busybox` or `toybox`: the multiplexer under
/// another name (audit MF-6d).
fn multiplexer_name(area: &[u8], t: &Tok) -> bool {
    let name = area.get(t.start + t.bstart..t.start + t.len).unwrap_or(&[]);
    name.starts_with(b"busybox") || name.starts_with(b"toybox")
}

/// The kernel's operand normalisation (TR-4 (b)).
pub fn operand_key(op: &[u8]) -> OperandKey {
    if op.is_empty() || op.len() > LIT_MAX {
        return OperandKey {
            absolute: op.first() == Some(&b'/'),
            chain: None,
            literal: None,
        };
    }
    let absolute = op.first() == Some(&b'/');
    let mut comps: Vec<u64> = Vec::new();
    let mut usable = true;
    for c in op.split(|b| *b == b'/') {
        match c {
            b"" | b"." => {}
            b".." => usable = false,
            _ => comps.push(component_hash(c)),
        }
    }
    let chain = (usable && !comps.is_empty() && comps.len() <= CHAIN_MAX).then(|| {
        comps.reverse();
        comps
    });
    OperandKey {
        absolute,
        chain,
        literal: Some(fnv1a64(op)),
    }
}

#[cfg(test)]
mod tests;
