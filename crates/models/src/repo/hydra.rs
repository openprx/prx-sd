//! Classification of the callables a Hydra or `NeMo` configuration instantiates
//! (PM-REPO-004, PM-REPO-005): the denylist of callables that run processes,
//! import by name, load pickles or reach the network (`NeMo` CVE-2025-23249,
//! `Uni2TS` CVE-2026-22584, `FlexTok`), and the allowlist of libraries whose
//! classes a training configuration names every day.

/// What a `_target_` refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetClass {
    /// Denylisted: a callable that runs code, loads pickles or reaches out.
    Dangerous,
    /// Neither listed: repository or third-party code.
    Unknown,
    /// A class or function of a well-known machine-learning library.
    Known,
}

/// Modules whose every member is on the denylist.
const DANGEROUS_MODULES: [&str; 33] = [
    "os",
    "posix",
    "nt",
    "sys",
    "subprocess",
    "runpy",
    "importlib",
    "builtins",
    "__builtin__",
    "__builtins__",
    "socket",
    "ctypes",
    "pickle",
    "cpickle",
    "_pickle",
    "dill",
    "cloudpickle",
    "marshal",
    "shelve",
    "pty",
    "commands",
    "popen2",
    "code",
    "codeop",
    "webbrowser",
    "shutil",
    "multiprocessing",
    "pip",
    "imp",
    "pkgutil",
    "pydoc",
    "timeit",
    "platform",
];

/// Single callables (a path prefix) that load or execute foreign data.
const DANGEROUS_CALLABLES: [&str; 19] = [
    "torch.load",
    "torch.jit.load",
    "torch.hub",
    "torch.utils.cpp_extension",
    "torch.ops.load_library",
    "torch.classes.load_library",
    "joblib.load",
    "pandas.read_pickle",
    "numpy.load",
    "yaml.load",
    "yaml.unsafe_load",
    "yaml.full_load",
    "asyncio.create_subprocess_exec",
    "asyncio.create_subprocess_shell",
    "urllib.request",
    "http.client",
    "requests",
    "distutils",
    "setuptools",
];

/// Bare builtins that run, import or reflect.
const DANGEROUS_BUILTINS: [&str; 12] = [
    "eval",
    "exec",
    "compile",
    "open",
    "input",
    "__import__",
    "getattr",
    "setattr",
    "globals",
    "locals",
    "vars",
    "breakpoint",
];

/// Libraries whose classes a training configuration instantiates.
const KNOWN_ROOTS: [&str; 30] = [
    "torch",
    "torchvision",
    "torchaudio",
    "torchmetrics",
    "torchtext",
    "torchdata",
    "pytorch_lightning",
    "lightning",
    "nemo",
    "transformers",
    "diffusers",
    "peft",
    "accelerate",
    "timm",
    "omegaconf",
    "numpy",
    "scipy",
    "sklearn",
    "tokenizers",
    "datasets",
    "monai",
    "einops",
    "jax",
    "flax",
    "optax",
    "tensorflow",
    "keras",
    "collections",
    "math",
    "itertools",
];

/// Classifies a callable written as `a.b.c` (or `a.b:c`).
pub fn classify(target: &str) -> TargetClass {
    let path = target.trim().replace(':', ".");
    let path = path.trim_start_matches('.');
    if path.is_empty() || !path.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '.') {
        return TargetClass::Unknown;
    }
    let lower = path.to_ascii_lowercase();
    let root = lower.split('.').next().unwrap_or_default();
    let bare = !lower.contains('.');
    let dangerous = DANGEROUS_MODULES.contains(&root)
        || (bare && DANGEROUS_BUILTINS.contains(&root))
        || DANGEROUS_CALLABLES.iter().any(|p| prefix_of(p, &lower));
    if dangerous {
        return TargetClass::Dangerous;
    }
    if KNOWN_ROOTS.contains(&root) && path.split('.').next() == Some(root) {
        TargetClass::Known
    } else {
        TargetClass::Unknown
    }
}

/// Whether `prefix` is `path` or a dotted prefix of it.
fn prefix_of(prefix: &str, path: &str) -> bool {
    path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('.'))
}
