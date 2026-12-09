//! OCI image layouts holding a model (`KitOps` `ModelKit`, CNCF `ModelPack`),
//! in their tar form (P011 5.2 table).
//!
//! `index.json` names manifests by digest; each manifest lists layers with
//! a media type. Layers of a model media type are handed out as children,
//! labelled by digest. Blobs are found by digest under `blobs/sha256/`; a
//! digest that is not 64 lower-case hex digits names nothing, so no member
//! name is ever built from untrusted text.

use serde::Deserialize;

use super::read::{ChildSpec, DataRef, Method, emit, read_bytes};
use super::tar::TarEntry;
use super::zip::unsafe_name;
use super::{ChildHint, ChildSink, Out, Rule, container, label, note};
use crate::budget::{Budget, Limit, StepKind};
use crate::facts::{ContainerKind, FormatFacts, MemberFacts, MemberRole, ModelFacts, ModelFormat};
use crate::finding::Analysis;
use crate::source::ModelSource;

/// Largest `index.json` or manifest read (P011 5.2 table).
pub const JSON_CAP: u64 = 16 * 1024 * 1024;
/// Media type prefixes of model layers and configs.
const MODEL_MEDIA_TYPES: [&str; 2] = ["application/vnd.kitops.modelkit.", "application/vnd.cncf.model."];

#[derive(Deserialize)]
struct Index {
    #[serde(default)]
    manifests: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Manifest {
    #[serde(default)]
    config: Option<Descriptor>,
    #[serde(default)]
    layers: Vec<Descriptor>,
}

#[derive(Deserialize)]
struct Descriptor {
    #[serde(rename = "mediaType", default)]
    media_type: String,
    #[serde(default)]
    digest: String,
}

/// A model layer and the tar entry holding its blob.
struct Layer {
    digest: String,
    media_type: String,
    entry: usize,
}

/// Whether tar members form an OCI image layout.
pub fn is_layout(entries: &[TarEntry]) -> bool {
    let has = |n: &[u8]| entries.iter().any(|e| e.clean_name() == n);
    has(b"oci-layout") && has(b"index.json")
}

fn is_model_type(media_type: &str) -> bool {
    MODEL_MEDIA_TYPES.iter().any(|p| media_type.starts_with(p))
}

/// The blob path of a `sha256:` digest, when it is well formed.
fn blob_path(digest: &str) -> Option<String> {
    let hex = digest.strip_prefix("sha256:")?;
    let ok = hex.len() == 64 && hex.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
    ok.then(|| format!("blobs/sha256/{hex}"))
}

fn find(entries: &[TarEntry], path: &[u8]) -> Option<usize> {
    entries.iter().position(|e| e.is_file() && e.clean_name() == path)
}

fn read_json<T: for<'de> Deserialize<'de>>(src: &dyn ModelSource, b: &Budget, e: &TarEntry) -> Result<T, Limit> {
    if e.len > JSON_CAP {
        return Err(Limit::InputBytes { limit_bytes: JSON_CAP });
    }
    let bytes = read_bytes(src, b, e.offset, e.len, JSON_CAP)?;
    serde_json::from_slice(&bytes).map_err(|_| Limit::unsupported("OCI index or manifest is not valid JSON"))
}

/// The model layers of every manifest `index.json` names.
fn model_layers(src: &dyn ModelSource, b: &Budget, entries: &[TarEntry]) -> Result<Vec<Layer>, Limit> {
    let index_entry = find(entries, b"index.json")
        .and_then(|i| entries.get(i))
        .ok_or_else(|| Limit::unsupported("OCI layout without index.json"))?;
    let index: Index = read_json(src, b, index_entry)?;
    let mut layers = Vec::new();
    for m in &index.manifests {
        b.step(StepKind::ZipEntries, 1)?;
        let Some(entry) = blob_path(&m.digest)
            .and_then(|p| find(entries, p.as_bytes()))
            .and_then(|i| entries.get(i))
        else {
            continue;
        };
        let manifest: Manifest = read_json(src, b, entry)?;
        let model_config = manifest.config.as_ref().is_some_and(|c| is_model_type(&c.media_type));
        for l in manifest.layers {
            b.step(StepKind::ZipEntries, 1)?;
            let wanted = model_config || is_model_type(&l.media_type);
            if wanted && let Some(entry) = blob_path(&l.digest).and_then(|p| find(entries, p.as_bytes())) {
                layers.push(Layer {
                    digest: l.digest,
                    media_type: l.media_type,
                    entry,
                });
            }
        }
    }
    Ok(layers)
}

fn layer_role(media_type: &str) -> MemberRole {
    if media_type.contains("weight") || media_type.contains(".model.") {
        MemberRole::Weights
    } else if media_type.contains("config") {
        MemberRole::Config
    } else if media_type.contains("code") {
        MemberRole::Code
    } else {
        MemberRole::Other
    }
}

/// Analyses an OCI layout tar: members, unsafe names, and its model layers.
pub fn analyse(src: &dyn ModelSource, b: &Budget, mut facts: ModelFacts, entries: &[TarEntry]) -> Analysis<ModelFacts> {
    let mut out = Out::default();
    let mut ctr = container(ContainerKind::OciLayout);
    for e in entries {
        if unsafe_name(&e.name) || e.is_link() {
            out.add(Rule::UnsafeMemberName, e.header, None, &e.name);
        }
        ctr.members.push(MemberFacts {
            name: label(&e.name),
            role: MemberRole::Other,
            method: 0,
            local_header: e.header,
            data: (e.offset, e.len),
            compressed: e.len,
            uncompressed: e.len,
            crc_ok: None,
            local_central_mismatch: false,
            first_bytes_magic: None,
        });
    }
    match model_layers(src, b, entries) {
        Ok(layers) if !layers.is_empty() => {
            for layer in &layers {
                if let Some(m) = ctr.members.get_mut(layer.entry) {
                    m.role = layer_role(&layer.media_type);
                }
            }
            facts.format = ModelFormat::OciLayout;
            facts.detail = FormatFacts::Container(ctr);
        }
        Ok(_) => {}
        Err(limit) => out.limit(limit),
    }
    out.into_analysis(facts)
}

/// Hands every model layer of an OCI layout tar to `sink`, labelled by digest.
pub fn unpack(src: &dyn ModelSource, b: &Budget, entries: &[TarEntry], sink: &mut dyn ChildSink) -> Result<(), Limit> {
    let mut first = None;
    for l in model_layers(src, b, entries)? {
        let Some(e) = entries.get(l.entry) else {
            continue;
        };
        let name = label(l.digest.as_bytes());
        let spec = ChildSpec {
            name: &name,
            hint: Some(ChildHint::OciLayer),
            declared: Some(e.len),
            cap: u64::MAX,
        };
        let data = DataRef {
            offset: e.offset,
            compressed: e.len,
            method: Method::Stored,
        };
        if let Err(err) = emit(sink, b, src, &spec, data) {
            note(&mut first, err.limit())?;
        }
    }
    first.map_or(Ok(()), Err)
}
