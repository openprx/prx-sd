// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/policy.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Allowlist and denylist of the pickle VM (design P011 MF0 5.2, P011 6.2).
//!
//! The lists are data (`catalogue/pickle-allow.toml`, `catalogue/pickle-deny.toml`);
//! this module holds the matching rules ported from `ModelAudit`: wrapper suffix
//! stripping, dotted-prefix and dotted-tail retry with their caps, dunder
//! components, and wildcard modules, extended to every parent module.

use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use crate::budget::Limit;

/// Compiled allowlist data.
pub const COMPILED_ALLOW: &str = include_str!("../../../catalogue/pickle-allow.toml");
/// Compiled denylist data.
pub const COMPILED_DENY: &str = include_str!("../../../catalogue/pickle-deny.toml");

const ALLOW_SCHEMA: &str = "prx-pickle-allow/1";
const DENY_SCHEMA: &str = "prx-pickle-deny/1";

/// Longest dotted name the retries look at (`ModelAudit` `MAX_DOTTED_GLOBAL_BYTES`).
const MAX_DOTTED_BYTES: usize = 4096;
/// Most dotted segments the retries look at (`ModelAudit` `MAX_DOTTED_GLOBAL_SEGMENTS`).
const MAX_DOTTED_SEGMENTS: usize = 64;

/// Wrapper attributes stripped before matching (`ModelAudit` `strip_wrapper_global_suffix`).
const WRAPPER_SUFFIXES: [&str; 3] = [".__call__", ".__get__", ".__self__"];

/// Attribute tails that read metadata only and never make a prefix match.
const INERT_TAILS: [&str; 4] = ["__doc__", "__name__", "__module__", "__qualname__"];

/// How a global is used by the pickle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Use {
    /// Referenced: pushed, passed as an argument, stored.
    Import,
    /// Instantiated without its own constructor: `NEWOBJ`, `NEWOBJ_EX`, `BUILD`.
    Construct,
    /// Called: `REDUCE`, `OBJ`, `INST`, or `BUILD` on the global itself.
    Call,
}

/// What an allowlist entry permits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    Import,
    Call,
}

impl Mode {
    const fn permits(self, use_: Use) -> bool {
        match self {
            Self::Call => true,
            Self::Import => !matches!(use_, Use::Call),
        }
    }
}

/// A callable that calls some of its arguments (denylist `arg_invoker`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invoker {
    pub args: Vec<usize>,
    pub use_: Use,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeny {
    schema: String,
    dunder: RawDunder,
    #[serde(default)]
    scanner: Vec<RawScanner>,
    #[serde(default)]
    builtin: Vec<RawNamed>,
    #[serde(default)]
    module: Vec<RawNamed>,
    #[serde(default)]
    global: Vec<RawGlobal>,
    #[serde(default)]
    class_methods: Vec<RawClassMethods>,
    #[serde(default)]
    arg_invoker: Vec<RawInvoker>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDunder {
    names: Vec<String>,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawScanner {
    module: String,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNamed {
    name: String,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGlobal {
    module: String,
    name: String,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClassMethods {
    modules: Vec<String>,
    classes: Vec<String>,
    methods: Vec<String>,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInvoker {
    module: String,
    name: String,
    args: Vec<usize>,
    #[serde(rename = "use")]
    use_: String,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllow {
    schema: String,
    #[serde(default)]
    global: Vec<RawAllowGlobal>,
    #[serde(default)]
    pattern: Vec<RawAllowPattern>,
    #[serde(default)]
    module: Vec<RawNamed>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowGlobal {
    module: String,
    name: String,
    mode: String,
    reason: String,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAllowPattern {
    module: String,
    #[serde(default)]
    name_prefix: Option<String>,
    #[serde(default)]
    name_suffix: Option<String>,
    mode: String,
    reason: String,
}

/// A name pattern of the allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NamePattern {
    Prefix(String),
    Suffix(String),
}

/// The loaded allowlist and denylist.
#[derive(Debug, Default)]
pub struct Policy {
    dunder: HashSet<String>,
    scanners: HashSet<String>,
    builtins: HashSet<String>,
    wildcard: HashSet<String>,
    pairs: HashMap<String, HashSet<String>>,
    invokers: HashMap<String, HashMap<String, Invoker>>,
    allow_exact: HashMap<String, HashMap<String, Mode>>,
    allow_patterns: HashMap<String, Vec<(NamePattern, Mode)>>,
    allow_modules: HashSet<String>,
}

/// A refused policy file, with a short reason.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("pickle policy data refused: {0}")]
pub struct PolicyError(String);

fn refuse(what: &str) -> PolicyError {
    PolicyError(crate::finding::sanitise(what, crate::finding::LengthCap::Bytes(128)))
}

fn non_empty(text: &str, what: &str) -> Result<(), PolicyError> {
    if text.trim().is_empty() {
        Err(refuse(what))
    } else {
        Ok(())
    }
}

fn parse_mode(text: &str) -> Result<Mode, PolicyError> {
    match text {
        "import" => Ok(Mode::Import),
        "call" => Ok(Mode::Call),
        _ => Err(refuse("unknown allowlist mode")),
    }
}

fn parse_use(text: &str) -> Result<Use, PolicyError> {
    match text {
        "construct" => Ok(Use::Construct),
        "call" => Ok(Use::Call),
        _ => Err(refuse("unknown arg_invoker use")),
    }
}

/// Builtin modules under their Python 2 and 3 names.
fn canonical_module(module: &str) -> &str {
    match module {
        "__builtin__" | "__builtins__" => "builtins",
        other => other,
    }
}

/// `name` without its wrapper suffix, if it has one.
fn strip_wrapper(name: &str) -> Option<&str> {
    WRAPPER_SUFFIXES.iter().find_map(|suffix| name.strip_suffix(suffix))
}

/// The module and each of its parents, shortest first, within the segment cap.
fn module_and_parents(module: &str) -> impl Iterator<Item = &str> {
    module
        .match_indices('.')
        .map(|(at, _)| at)
        .chain(std::iter::once(module.len()))
        .take(MAX_DOTTED_SEGMENTS)
        .filter_map(move |end| module.get(..end))
}

/// The first segments of a dotted name, within the byte and segment caps.
fn bounded_parts(name: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut bytes = 0usize;
    for part in name.split('.') {
        let separator = usize::from(!parts.is_empty());
        let Some(next) = bytes.checked_add(separator).and_then(|b| b.checked_add(part.len())) else {
            break;
        };
        if parts.len() >= MAX_DOTTED_SEGMENTS || next > MAX_DOTTED_BYTES {
            break;
        }
        parts.push(part);
        bytes = next;
    }
    parts
}

impl Policy {
    /// The compiled lists, parsed once per process.
    pub fn compiled() -> Result<&'static Self, Limit> {
        static POLICY: OnceLock<Result<Policy, PolicyError>> = OnceLock::new();
        POLICY
            .get_or_init(|| Self::from_toml(COMPILED_ALLOW, COMPILED_DENY))
            .as_ref()
            .map_err(|e| Limit::unsupported(&e.to_string()))
    }

    /// Parses and validates both files; any problem refuses them whole.
    pub fn from_toml(allow: &str, deny: &str) -> Result<Self, PolicyError> {
        let deny: RawDeny = toml::from_str(deny).map_err(|e| refuse(e.message()))?;
        let allow: RawAllow = toml::from_str(allow).map_err(|e| refuse(e.message()))?;
        if deny.schema != DENY_SCHEMA || allow.schema != ALLOW_SCHEMA {
            return Err(refuse("schema"));
        }
        let mut policy = Self::default();
        policy.load_deny(deny)?;
        policy.load_allow(allow)?;
        Ok(policy)
    }

    fn load_deny(&mut self, deny: RawDeny) -> Result<(), PolicyError> {
        non_empty(&deny.dunder.reason, "dunder reason")?;
        for name in deny.dunder.names {
            non_empty(&name, "dunder name")?;
            self.dunder.insert(name);
        }
        for s in deny.scanner {
            non_empty(&s.reason, "scanner reason")?;
            non_empty(&s.module, "scanner module")?;
            self.scanners.insert(s.module);
        }
        for b in deny.builtin {
            non_empty(&b.reason, "builtin reason")?;
            non_empty(&b.name, "builtin name")?;
            self.builtins.insert(b.name);
        }
        for m in deny.module {
            non_empty(&m.reason, "module reason")?;
            non_empty(&m.name, "module name")?;
            self.wildcard.insert(m.name);
        }
        for g in deny.global {
            non_empty(&g.reason, "global reason")?;
            non_empty(&g.module, "global module")?;
            non_empty(&g.name, "global name")?;
            self.pairs.entry(g.module).or_default().insert(g.name);
        }
        for cm in deny.class_methods {
            non_empty(&cm.reason, "class_methods reason")?;
            for module in &cm.modules {
                for class in &cm.classes {
                    for method in &cm.methods {
                        self.pairs
                            .entry(module.clone())
                            .or_default()
                            .insert(format!("{class}.{method}"));
                    }
                }
            }
        }
        for inv in deny.arg_invoker {
            non_empty(&inv.reason, "arg_invoker reason")?;
            let use_ = parse_use(&inv.use_)?;
            self.invokers
                .entry(inv.module)
                .or_default()
                .insert(inv.name, Invoker { args: inv.args, use_ });
        }
        Ok(())
    }

    fn load_allow(&mut self, allow: RawAllow) -> Result<(), PolicyError> {
        for g in allow.global {
            non_empty(&g.reason, "allow reason")?;
            let mode = parse_mode(&g.mode)?;
            self.allow_exact.entry(g.module).or_default().insert(g.name, mode);
        }
        for p in allow.pattern {
            non_empty(&p.reason, "allow pattern reason")?;
            let mode = parse_mode(&p.mode)?;
            let pattern = match (p.name_prefix, p.name_suffix) {
                (Some(prefix), None) if !prefix.is_empty() => NamePattern::Prefix(prefix),
                (None, Some(suffix)) if !suffix.is_empty() => NamePattern::Suffix(suffix),
                _ => return Err(refuse("allow pattern needs exactly one of name_prefix and name_suffix")),
            };
            self.allow_patterns.entry(p.module).or_default().push((pattern, mode));
        }
        for m in allow.module {
            non_empty(&m.reason, "allow module reason")?;
            self.allow_modules.insert(m.name);
        }
        Ok(())
    }

    /// Whether `module.name` is denylisted: process, code execution, import
    /// machinery, file writes, network, FFI.
    pub fn denied(&self, module: &str, name: &str) -> bool {
        let module = canonical_module(module);
        let mut candidate = name;
        loop {
            if self.direct(module, candidate) {
                return true;
            }
            match strip_wrapper(candidate) {
                Some(stripped) => candidate = stripped,
                None => break,
            }
        }
        self.submodule(module, name) || self.dotted_tail(name)
    }

    /// Attribute access that walks into a submodule: `logging` with name
    /// `config.listen` is `logging.config.listen`. The module path stays
    /// anchored at the referenced module, so a wildcard such as `test` never
    /// matches a component in the middle of a benign path.
    fn submodule(&self, module: &str, name: &str) -> bool {
        name.match_indices('.')
            .take(MAX_DOTTED_SEGMENTS)
            .take_while(|(at, _)| *at <= MAX_DOTTED_BYTES)
            .any(|(at, _)| {
                let (Some(head), Some(rest)) = (name.get(..at), name.get(at.saturating_add(1)..)) else {
                    return false;
                };
                self.direct(&format!("{module}.{head}"), rest)
            })
    }

    /// The direct check: builtins, listed pairs and their dotted prefixes,
    /// wildcard modules and their submodules.
    fn direct(&self, module: &str, name: &str) -> bool {
        if module_and_parents(module).any(|m| self.wildcard.contains(m)) {
            return true;
        }
        let listed = |n: &str| {
            if module == "builtins" {
                self.builtins.contains(n)
            } else {
                self.pairs.get(module).is_some_and(|names| names.contains(n))
            }
        };
        if listed(name) {
            return true;
        }
        // Dotted prefixes of the name (`FileIO.write.x` is covered by `FileIO.write`).
        name.match_indices('.')
            .take(MAX_DOTTED_SEGMENTS)
            .take_while(|(at, _)| *at <= MAX_DOTTED_BYTES)
            .any(|(at, _)| {
                let tail = name.get(at.saturating_add(1)..).unwrap_or_default();
                !INERT_TAILS.contains(&tail) && name.get(..at).is_some_and(|prefix| listed(prefix))
            })
    }

    /// Every split of a dotted name into module and name (`ModelAudit`
    /// `dotted_global_tail_severity`): `torch.serialization.os.system` reaches `os.system`.
    fn dotted_tail(&self, name: &str) -> bool {
        if !name.contains('.') {
            return false;
        }
        let parts = bounded_parts(name);
        for start in 0..parts.len() {
            for split in start.saturating_add(1)..parts.len() {
                let (Some(module), Some(rest)) = (parts.get(start..split), parts.get(split..)) else {
                    continue;
                };
                let module = module.join(".");
                let rest = rest.join(".");
                if self.direct(canonical_module(&module), &rest) {
                    return true;
                }
            }
        }
        false
    }

    /// Whether a dunder component occurs in the module path or the dotted name.
    pub fn dunder(&self, module: &str, name: &str) -> bool {
        module
            .split('.')
            .chain(name.split('.'))
            .take(MAX_DOTTED_SEGMENTS.saturating_mul(2))
            .any(|part| self.dunder.contains(part))
    }

    /// Whether the module, or a parent of it, belongs to a known pickle scanner.
    pub fn scanner(&self, module: &str) -> bool {
        module_and_parents(module).any(|m| self.scanners.contains(m))
    }

    /// Whether the allowlist permits `use_` of `module.name`. Says nothing
    /// about the denylist, which always wins.
    pub fn allowed(&self, module: &str, name: &str, use_: Use) -> bool {
        let module = canonical_module(module);
        if self
            .allow_exact
            .get(module)
            .and_then(|names| names.get(name))
            .is_some_and(|mode| mode.permits(use_))
        {
            return true;
        }
        let by_pattern = self.allow_patterns.get(module).is_some_and(|patterns| {
            patterns.iter().any(|(pattern, mode)| {
                let matches = match pattern {
                    NamePattern::Prefix(p) => name.starts_with(p.as_str()),
                    NamePattern::Suffix(s) => name.ends_with(s.as_str()),
                };
                matches && mode.permits(use_)
            })
        });
        by_pattern || (use_ != Use::Call && self.allow_modules.contains(module))
    }

    /// Argument positions `module.name` calls, if it is an `arg_invoker`.
    pub fn invoker(&self, module: &str, name: &str) -> Option<&Invoker> {
        self.invokers
            .get(canonical_module(module))
            .and_then(|names| names.get(name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> &'static Policy {
        Policy::compiled().unwrap()
    }

    #[test]
    fn compiled_lists_parse_and_are_not_empty() {
        let p = policy();
        assert!(p.wildcard.len() > 70);
        assert!(p.pairs.values().map(HashSet::len).sum::<usize>() > 200);
        assert!(p.builtins.contains("eval"));
        assert!(p.scanners.contains("prx_sd"));
        assert!(p.allow_modules.contains("torch"));
    }

    #[test]
    fn denylist_matches_wildcards_parents_pairs_and_builtins() {
        let p = policy();
        // Wildcard module and its submodules at any depth (CVE-2025-10157).
        assert!(p.denied("os", "system"));
        assert!(p.denied("os.path", "realpath"));
        assert!(p.denied("asyncio.unix_events", "_UnixSubprocessTransport._start"));
        assert!(p.denied("multiprocessing.popen_fork", "Popen"));
        assert!(p.denied("lib2to3.pgen2.driver", "load_grammar"));
        // Listed pairs, their dotted attributes, and pip (CVE-2025-1716).
        assert!(p.denied("pip", "main"));
        assert!(p.denied("pip._internal.cli.main", "main"));
        assert!(p.denied("io", "FileIO.write"));
        assert!(p.denied("io", "FileIO.write.extra"));
        assert!(p.denied("pathlib", "Path.write_text"));
        // Builtins under every name, and wrapper suffixes.
        assert!(p.denied("builtins", "eval"));
        assert!(p.denied("__builtin__", "getattr"));
        assert!(p.denied("builtins", "exec.__call__"));
        // Dotted tails reach a dangerous module through an attribute chain.
        assert!(p.denied("torch", "serialization.os.system"));
        // An attribute chain from a parent into a listed submodule.
        assert!(p.denied("logging", "config.listen"));
        assert!(!p.denied("collections", "abc.Mapping"));
        // Not denylisted.
        assert!(!p.denied("collections", "OrderedDict"));
        assert!(!p.denied("torch._utils", "_rebuild_tensor_v2"));
        assert!(!p.denied("builtins", "set"));
        // A metadata tail reads no callable.
        assert!(!p.denied("builtins", "eval.__name__"));
    }

    #[test]
    fn dunder_and_scanner_components() {
        let p = policy();
        assert!(p.dunder("builtins", "object.__subclasses__"));
        assert!(p.dunder("x.__globals__", "y"));
        assert!(!p.dunder("torch._utils", "_rebuild_tensor_v2"));
        assert!(p.scanner("prx_sd"));
        assert!(p.scanner("picklescan.scanner"));
        assert!(!p.scanner("torch"));
    }

    #[test]
    fn allowlist_modes_and_patterns() {
        let p = policy();
        assert!(p.allowed("collections", "OrderedDict", Use::Call));
        assert!(p.allowed("torch._utils", "_rebuild_tensor_v2", Use::Call));
        assert!(p.allowed("torch", "FloatStorage", Use::Import));
        assert!(!p.allowed("torch", "FloatStorage", Use::Call));
        assert!(p.allowed("torch.nn.modules.linear", "Linear", Use::Construct));
        assert!(!p.allowed("torch.nn.modules.linear", "Linear", Use::Call));
        assert!(p.allowed("__builtin__", "set", Use::Call));
        // Import-only modules: any name, never called; submodules are not covered.
        assert!(p.allowed("functools", "partial", Use::Import));
        assert!(!p.allowed("functools", "partial", Use::Call));
        assert!(!p.allowed("torch.hub", "load", Use::Import));
        assert!(!p.allowed("__main__", "Model", Use::Import));
    }

    #[test]
    fn invokers_are_loaded() {
        let p = policy();
        assert_eq!(
            p.invoker("copyreg", "_reconstructor"),
            Some(&Invoker {
                args: vec![0, 1],
                use_: Use::Construct
            })
        );
        assert_eq!(p.invoker("functools", "partial").map(|i| i.use_), Some(Use::Call));
        assert_eq!(p.invoker("collections", "OrderedDict"), None);
    }

    #[test]
    fn invalid_policy_files_are_refused() {
        let deny_ok = "schema = \"prx-pickle-deny/1\"\n[dunder]\nnames = []\nreason = \"r\"\n";
        let allow_ok = "schema = \"prx-pickle-allow/1\"\n";
        assert!(Policy::from_toml(allow_ok, deny_ok).is_ok());
        assert!(Policy::from_toml(allow_ok, "schema = \"x\"\n[dunder]\nnames = []\nreason = \"r\"\n").is_err());
        let no_reason = format!("{deny_ok}[[module]]\nname = \"os\"\nreason = \"\"\n");
        assert!(Policy::from_toml(allow_ok, &no_reason).is_err());
        let bad_mode = format!("{allow_ok}[[global]]\nmodule = \"a\"\nname = \"b\"\nmode = \"run\"\nreason = \"r\"\n");
        assert!(Policy::from_toml(&bad_mode, deny_ok).is_err());
        let both = format!(
            "{allow_ok}[[pattern]]\nmodule = \"a\"\nname_prefix = \"b\"\nname_suffix = \"c\"\nmode = \"call\"\nreason = \"r\"\n"
        );
        assert!(Policy::from_toml(&both, deny_ok).is_err());
    }
}
