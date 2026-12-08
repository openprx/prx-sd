//! Keras and TensorFlow analysis (plan P011 MF8, design 5.2 and 6.7): the
//! parser behind the `model-keras-tf` engine.
//!
//! One entry point reads what the file is:
//!
//! - an HDF5 file (`.h5`): root attributes and the link structure through an
//!   own bounded walker ([`h5`]); `model_config` and `training_config` then go
//!   through the config analysis;
//! - a JSON object (the `config.json` of a `.keras` archive): the config
//!   analysis ([`config`]);
//! - a protobuf (`saved_model.pb`, a `.meta` `MetaGraph`, a `GraphDef`,
//!   `keras_metadata.pb`): the op walk ([`tf`]) over the shared wire reader.
//!
//! Nothing is run, unmarshalled or loaded. Lambda code is decoded and its
//! names compared; ops are counted. [`analyse_tf_asset`] judges one
//! `assets/` file of a `SavedModel` by its first bytes.

mod config;
mod h5;
mod tf;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use crate::budget::{Budget, Limit};
use crate::detect::head::{HEAD_LEN, HeadClass, HeadMagic};
use crate::facts::{CoverageFacts, CoverageGap, FormatFacts, MagicKind, ModelFacts, ModelFormat, Profile, TfFacts};
pub use crate::facts::{H5Link, H5LinkKind, KerasFacts, KerasLayer};
use crate::finding::{Analysis, Evidence, LengthCap, sanitise};
use crate::proto::{Reader, Stop};
use crate::repo::{Sink, head_magic, magic_label};
use crate::source::{ModelSource, ReadDeclaredError, SourceError, read_declared};
use tf::Root;

const MIB: u64 = 1024 * 1024;
/// Largest JSON config read.
const CONFIG_MAX: u64 = 64 * MIB;
/// A parsed JSON document is charged this many times its text.
const JSON_FACTOR: u64 = 3;
const HDF5_SIGNATURE: [u8; 8] = *b"\x89HDF\r\n\x1a\n";

/// TensorFlow ops that run Python, shell commands or native libraries.
const PYTHON_FAMILY: [&str; 8] = [
    "PyFunc",
    "PyFuncStateless",
    "EagerPyFunc",
    "PyCall",
    "ShellExecute",
    "ExecuteOp",
    "LoadLibrary",
    "LoadLibraryV2",
];
/// TensorFlow ops that read or write files or the system's configuration.
const FILE_FAMILY: [&str; 4] = ["ReadFile", "WriteFile", "MatchingFiles", "SystemConfig"];

/// Analyses a file, deciding by content what it is.
pub fn analyse_keras_tf(src: &dyn ModelSource, b: &Budget, p: Profile) -> Result<Analysis<ModelFacts>, SourceError> {
    analyse_keras_tf_named(src, "", b, p)
}

/// [`analyse_keras_tf`] with the file's name, which decides between the
/// protobuf messages that look alike (`saved_model.pb`, `*.meta`,
/// `keras_metadata.pb`, any other `.pb` as a `GraphDef`) and names an `.h5`.
pub fn analyse_keras_tf_named(
    src: &dyn ModelSource,
    name: &str,
    b: &Budget,
    p: Profile,
) -> Result<Analysis<ModelFacts>, SourceError> {
    let mut run = Run {
        src,
        b,
        sink: Sink::default(),
        incomplete: None,
        truncated: false,
    };
    let route = route(src, name)?;
    let (format, detail) = match run.go(route) {
        Ok(x) => x,
        Err(Stop::Limit(l)) => {
            run.incomplete.get_or_insert(l);
            (format_of(route), None)
        }
        Err(Stop::Malformed(why)) => {
            run.incomplete.get_or_insert_with(|| Limit::unsupported(why));
            (format_of(route), None)
        }
        Err(Stop::Source(e)) => return Err(e),
    };
    let mut facts = ModelFacts::new(
        format,
        src.len(),
        p,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    facts.truncated = run.truncated;
    facts.detail = detail.unwrap_or(FormatFacts::None);
    Ok(Analysis {
        facts,
        findings: run.sink.findings,
        incomplete: run.incomplete,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Route {
    Hdf5,
    Json,
    Proto(Root),
}

const fn format_of(route: Route) -> ModelFormat {
    match route {
        Route::Hdf5 => ModelFormat::KerasH5,
        Route::Json => ModelFormat::Keras3,
        Route::Proto(_) => ModelFormat::TfSavedModel,
    }
}

/// Decides what the file is from its first bytes and its name.
// `base` is already ASCII-lower-cased; `Path::extension` would treat a bare `.h5` as having no extension.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn route(src: &dyn ModelSource, name: &str) -> Result<Route, SourceError> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name).to_ascii_lowercase();
    let mut head = [0u8; 8];
    let n = usize::try_from(src.len().min(8)).unwrap_or(0);
    let buf = head.get_mut(..n).unwrap_or_default();
    src.read_exact_at(0, buf)?;
    if buf == HDF5_SIGNATURE || base.ends_with(".h5") || base.ends_with(".hdf5") {
        return Ok(Route::Hdf5);
    }
    if buf.iter().find(|c| !c.is_ascii_whitespace()) == Some(&b'{') {
        return Ok(Route::Json);
    }
    Ok(Route::Proto(match base.as_str() {
        "saved_model.pb" => Root::SavedModel,
        "keras_metadata.pb" => Root::KerasMetadata,
        n if n.ends_with(".meta") => Root::MetaGraph,
        "" if buf.first() == Some(&0x08) => Root::SavedModel,
        _ => Root::GraphDef,
    }))
}

struct Run<'a> {
    src: &'a dyn ModelSource,
    b: &'a Budget,
    sink: Sink,
    incomplete: Option<Limit>,
    truncated: bool,
}

fn shown(s: &str) -> String {
    sanitise(s, LengthCap::Bytes(256))
}

fn evidence(key: &str, text: &str) -> Evidence {
    Evidence::default().with_key(&shown(key)).with_excerpt(text.as_bytes())
}

impl Run<'_> {
    fn go(&mut self, route: Route) -> Result<(ModelFormat, Option<FormatFacts>), Stop> {
        match route {
            Route::Hdf5 => self.hdf5().map(|f| (ModelFormat::KerasH5, Some(f))),
            Route::Json => self.json().map(|f| (ModelFormat::Keras3, Some(f))),
            Route::Proto(root) => self.proto(root).map(|f| (ModelFormat::TfSavedModel, Some(f))),
        }
    }

    /// Parses JSON text and runs the config analysis.
    fn config_text(&mut self, text: &[u8], facts: &mut KerasFacts) -> Result<(), Stop> {
        let _dom = self.b.alloc(
            u64::try_from(text.len())
                .unwrap_or(u64::MAX)
                .saturating_mul(JSON_FACTOR),
        )?;
        let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
        let Ok(value) = serde_json::from_slice::<serde_json::Value>(text) else {
            return Err(Stop::Malformed("config is not valid JSON"));
        };
        config::analyse(&value, self.b, &mut self.sink, facts)?;
        Ok(())
    }

    // ---- JSON ----

    fn json(&mut self) -> Result<FormatFacts, Stop> {
        let bytes = read_declared(self.src, self.b, 0, self.src.len(), CONFIG_MAX).map_err(|e| match e {
            ReadDeclaredError::Source(e) => Stop::from(e),
            ReadDeclaredError::Declared(_) => Stop::Limit(Limit::InputBytes {
                limit_bytes: CONFIG_MAX,
            }),
        })?;
        let mut facts = KerasFacts::default();
        let result = self.config_text(bytes.as_slice(), &mut facts);
        result.map(|()| FormatFacts::Keras(facts))
    }

    // ---- HDF5 ----

    fn hdf5(&mut self) -> Result<FormatFacts, Stop> {
        let mut reader = Reader::new(self.src, self.b)?;
        let found = h5::walk(&mut reader)?;
        let mut facts = KerasFacts::default();
        for (name, value) in &found.attrs {
            let text = String::from_utf8_lossy(value);
            match name.as_str() {
                "keras_version" => facts.keras_version = Some(shown(&text)),
                "backend" => facts.backend = Some(shown(&text)),
                _ => {}
            }
        }
        for (name, value) in &found.attrs {
            if name == "model_config" || name == "training_config" {
                // A config that does not parse is incomplete; the links are still judged.
                if let Err(Stop::Malformed(why)) = self.config_text(value, &mut facts) {
                    self.incomplete.get_or_insert_with(|| Limit::unsupported(why));
                }
            }
        }
        self.links(&found.links);
        facts.h5_links = found.links;
        if let Some(what) = found.unsupported.iter().next() {
            self.incomplete.get_or_insert_with(|| Limit::unsupported(what));
        }
        Ok(FormatFacts::Keras(facts))
    }

    /// PM-KTF-005.
    fn links(&mut self, links: &[H5Link]) {
        for l in links {
            let what = match l.kind {
                H5LinkKind::External => format!("external link to {}", shown(&l.target)),
                H5LinkKind::Virtual => "virtual dataset".to_owned(),
                H5LinkKind::ExternalStorage => "dataset with raw data in an external file".to_owned(),
                H5LinkKind::Soft if suspicious_soft(&l.target) => {
                    format!("soft link to {}", shown(&l.target))
                }
                H5LinkKind::Soft => continue,
            };
            self.sink.push("PM-KTF-005", evidence(&l.path, &what));
        }
    }

    // ---- protobuf ----

    fn proto(&mut self, root: Root) -> Result<FormatFacts, Stop> {
        let mut w = tf::Walker::new(self.src, self.b)?;
        let result = w.run(root);
        let found = std::mem::take(&mut w.f);
        self.truncated = found.truncated;
        // Findings so far are kept when the walk stops early.
        let mut facts = KerasFacts::default();
        let mut meta_result = Ok(());
        for text in &found.metadata {
            if let Err(e) = self.config_text(text.as_bytes(), &mut facts) {
                meta_result = Err(e);
                break;
            }
        }
        let mut ops: BTreeMap<&str, u64> = BTreeMap::new();
        for (op, n) in found.ops.iter().chain(found.saver_ops.iter()) {
            *ops.entry(op).or_insert(0) += n;
        }
        for (op, n) in &found.ops {
            let rule = if PYTHON_FAMILY.contains(&op.as_str()) {
                "PM-KTF-006"
            } else if FILE_FAMILY.contains(&op.as_str()) || tf::SAVE_FAMILY.contains(&op.as_str()) {
                "PM-KTF-007"
            } else {
                continue;
            };
            self.sink.push(rule, evidence(op, &format!("{n} node(s)")));
        }
        let tf_facts = TfFacts {
            ops: ops.into_iter().map(|(o, n)| (shown(o), n)).collect(),
            assets: Vec::new(),
        };
        result?;
        match meta_result {
            Ok(()) | Err(Stop::Malformed(_)) => {}
            Err(e) => return Err(e),
        }
        Ok(FormatFacts::Tf(tf_facts))
    }
}

/// A soft link whose value cannot be a path inside the file.
fn suspicious_soft(target: &str) -> bool {
    let t = target.replace('\\', "/");
    t.is_empty() || t.contains('\0') || t.contains("://") || t.split('/').any(|c| c == "..") || target.contains('\\')
}

/// Judges one file of a `SavedModel`'s `assets/` directory: an executable or an
/// archive in it is PM-KTF-008.
pub fn analyse_tf_asset(src: &dyn ModelSource, name: &str, b: &Budget) -> Result<Analysis<ModelFacts>, SourceError> {
    let len = src.len();
    let want = len.min(u64::try_from(HEAD_LEN).unwrap_or(64));
    let mut head = vec![0u8; usize::try_from(want).unwrap_or(0)];
    b.alloc(want).map_err(SourceError::from)?;
    src.read_exact_at(0, &mut head)?;
    let magic = head_magic(&head, len, |at| {
        if at.checked_add(4).is_none_or(|end| end > len) {
            return Ok(None);
        }
        let mut sig = [0u8; 4];
        src.read_exact_at(at, &mut sig)?;
        Ok::<_, SourceError>(Some(sig))
    })?;
    let mut sink = Sink::default();
    if let Some(m) = magic
        && matches!(m.class(), HeadClass::Executable | HeadClass::Archive)
    {
        sink.push("PM-KTF-008", evidence(name, magic_label(m)));
    }
    let mut facts = ModelFacts::new(
        ModelFormat::TfSavedModel,
        len,
        Profile::Standard,
        CoverageFacts::NotValidated {
            reason: CoverageGap::FormatHasNoView,
        },
    );
    facts.detail = FormatFacts::Tf(TfFacts {
        ops: Vec::new(),
        assets: vec![(shown(name), magic.map(magic_kind))],
    });
    Ok(Analysis {
        facts,
        findings: sink.findings,
        incomplete: None,
    })
}

const fn magic_kind(m: HeadMagic) -> MagicKind {
    match m {
        HeadMagic::Elf => MagicKind::Elf,
        HeadMagic::MachO | HeadMagic::MachOFat => MagicKind::MachO,
        HeadMagic::Pe => MagicKind::Pe,
        HeadMagic::ZipLocal | HeadMagic::ZipCentral | HeadMagic::ZipEnd => MagicKind::Zip,
        HeadMagic::SevenZip => MagicKind::SevenZip,
        HeadMagic::Gzip => MagicKind::Gzip,
        HeadMagic::Shebang => MagicKind::Shebang,
        HeadMagic::Pickle => MagicKind::Pickle,
        _ => MagicKind::Script,
    }
}
