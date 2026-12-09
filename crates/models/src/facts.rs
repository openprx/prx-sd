//! The shared parsed result of one model object (design P011 MF0 4.1).
//!
//! Immutable after construction; `Send + Sync`. The R-2 shared cache of the
//! engine contract holds one `Arc<ModelFacts>` per object, so the view
//! provider, the `prx_model` module output and every model engine read the
//! same parse.
//!
//! Format facts whose helper types belong to a later batch are added by that
//! batch: `FormatFacts::Keras(KerasFacts)` with `KerasLayer` and `H5Link` in
//! MF8 (design 4.1: "fixed in MF3 and MF8"). `FormatFacts` is
//! `#[non_exhaustive]`, so adding the variant is not a breaking change.

/// Model file formats the library knows. Serde names are the `format` strings
/// of `ModelSummary`, the `prx_model` module and the fingerprint records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ModelFormat {
    Gguf,
    GgmlLegacy,
    Safetensors,
    SafetensorsIndex,
    Pickle,
    PytorchZip,
    PytorchLegacy,
    Torchscript,
    SevenZipTorch,
    Npy,
    Npz,
    Keras3,
    KerasH5,
    TfSavedModel,
    Onnx,
    Llamafile,
    OciLayout,
    ChatTemplate,
    TokenizerConfig,
    HfConfig,
    HydraYaml,
    NotAnalysed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    Quick,
    Standard,
    Deep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ModelFacts {
    pub format: ModelFormat,
    pub file_size: u64,
    pub profile: Profile,
    pub summary: SummaryFacts,
    /// Every byte range that is not tensor data, classified (header, padding, gaps, overlay,
    /// zip skeleton). Sorted by offset, non-overlapping.
    pub regions: Vec<Region>,
    /// Basis for the R-1 view provider.
    pub coverage: CoverageFacts,
    pub detail: FormatFacts,
    /// Chat templates found (GGUF key-value entries, tokenizer files), text kept only as `TemplateRef`.
    pub templates: Vec<TemplateRef>,
    /// The facts are cut (caps of design 4.4 reached); rules that need the cut part did not run.
    pub truncated: bool,
}

impl ModelFacts {
    /// Facts with no regions, templates or format detail yet.
    pub const fn new(format: ModelFormat, file_size: u64, profile: Profile, coverage: CoverageFacts) -> Self {
        Self {
            format,
            file_size,
            profile,
            summary: SummaryFacts {
                architecture: None,
                parameter_count: None,
                quant_types: Vec::new(),
                tensor_count: None,
            },
            regions: Vec::new(),
            coverage,
            detail: FormatFacts::None,
            templates: Vec::new(),
            truncated: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SummaryFacts {
    /// Sanitised, at most 64 bytes.
    pub architecture: Option<String>,
    pub parameter_count: Option<u64>,
    /// At most 16 names from the ggml type table or dtypes.
    pub quant_types: Vec<String>,
    pub tensor_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub kind: RegionKind,
    pub offset: u64,
    pub len: u64,
    /// Filled when the region was inspected (quick reads padding and gaps in full up to
    /// the 5.2 caps, overlays head 4 MiB and tail 64 KiB).
    pub inspected: Option<RegionInspection>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegionKind {
    Header,
    HeaderPadding,
    Gap { after_tensor: u32 },
    Overlay,
    ZipSkeleton,
    ZipMember { index: u32 },
    NpyHeader,
    Unclassified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionInspection {
    pub all_zero: bool,
    /// Bits per byte × 1000 over the inspected part.
    pub entropy_milli: u32,
    /// First recognised magic and its offset.
    pub magic: Option<MagicKind>,
    pub magic_offset: Option<u64>,
    /// Whole region, streamed (overlays).
    pub sha256: Option<[u8; 32]>,
    pub inspected_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MagicKind {
    Pe,
    Elf,
    MachO,
    Shebang,
    Zip,
    SevenZip,
    Gzip,
    Pickle,
    Gguf,
    Script,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageFacts {
    /// Tensor extents validated: known types, in bounds, non-overlapping.
    Validated {
        tensor_bytes: u64,
        view: Vec<(u64, u64)>,
        delegated: Vec<(u64, u64)>,
    },
    NotValidated {
        reason: CoverageGap,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CoverageGap {
    HeaderOverViewCap,
    UnknownTensorType,
    TensorOutOfBounds,
    TensorOverlap,
    StructureInvalid,
    AnalysisLimit,
    FormatHasNoView,
    /// The excluded-region check of design 6.2.1 found an excluded extent that
    /// is not inert (coverage `Partial { reason: "excluded region not inert" }`).
    ExcludedNotInert,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum FormatFacts {
    Gguf(GgufFacts),
    Safetensors(SafetensorsFacts),
    Pickle(PickleFacts),
    Container(ContainerFacts),
    Npy(NpyFacts),
    Onnx(OnnxFacts),
    Tf(TfFacts),
    Keras(KerasFacts),
    Template(TemplateFacts),
    Repo(RepoFacts),
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgufFacts {
    pub version: u32,
    pub byte_swapped: bool,
    pub n_kv: u64,
    pub n_tensors: u64,
    pub alignment: u64,
    pub data_offset: u64,
    /// File order, duplicates kept, at most 100,000.
    pub kv: Vec<KvEntry>,
    pub duplicate_keys: Vec<String>,
    /// File order, at most 500,000.
    pub tensors: Vec<TensorEntry>,
    pub duplicate_tensor_names: Vec<String>,
    /// The name of each ggml type the tensors use, from the type table that
    /// did the analysis (the compiled table or a signed set's), sorted by
    /// id; types that table does not know are absent.
    pub type_names: Vec<(u32, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KvEntry {
    pub key: String,
    /// The GGUF value type as read (integers of every width share [`KvValue::Int`]).
    pub value_type: u32,
    pub value: KvValue,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KvValue {
    Int(i128),
    /// f64 bits.
    Float(u64),
    Bool(bool),
    /// `prefix`: at most 4096 bytes, lossy UTF-8.
    Str {
        len: u64,
        prefix: String,
        sha256: [u8; 32],
    },
    /// Contents read on demand.
    Array {
        elem_type: u32,
        len: u64,
        nested: bool,
        offset: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorEntry {
    pub name: String,
    pub ggml_type: u32,
    pub dims: Vec<u64>,
    pub offset: u64,
    /// `None`: unknown type.
    pub byte_len: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetensorsFacts {
    pub header_len: u64,
    /// Name, dtype, shape, start, end (relative to the data area).
    pub tensors: Vec<StTensor>,
    /// `__metadata__`, values at most 4096 bytes kept, longer hashed.
    pub metadata: Vec<(String, String)>,
    pub duplicate_keys: Vec<String>,
    pub data_area: (u64, u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StTensor {
    pub name: String,
    pub dtype: String,
    pub shape: Vec<u64>,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickleFacts {
    pub protocol: Option<u8>,
    pub streams: u32,
    pub globals: Vec<GlobalRef>,
    /// Storage keys referenced (`PyTorch` layout), at most 1,000,000.
    pub persistent_ids: Vec<String>,
    pub opcodes: u64,
    pub broken_tail: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalRef {
    pub module: String,
    pub name: String,
    pub called: bool,
    pub allowlisted: bool,
    pub denylisted: bool,
    pub offset: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainerFacts {
    pub kind: ContainerKind,
    /// Archive root name ("archive").
    pub prefix: Option<String>,
    /// At most 65,536.
    pub members: Vec<MemberFacts>,
    pub central_dir: (u64, u64),
}

/// Container layouts (design 4.1, `ContainerFacts.kind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ContainerKind {
    PytorchZip,
    Torchscript,
    Keras3,
    Npz,
    PytorchLegacy,
    SevenZipTorch,
    Llamafile,
    OciLayout,
    PlainZip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberFacts {
    /// Raw name, escaped; never used as a path.
    pub name: String,
    pub role: MemberRole,
    pub method: u16,
    pub local_header: u64,
    pub data: (u64, u64),
    pub compressed: u64,
    pub uncompressed: u64,
    pub crc_ok: Option<bool>,
    pub local_central_mismatch: bool,
    /// Storages: first 16 bytes.
    pub first_bytes_magic: Option<MagicKind>,
}

/// Role of a container member (design 4.1, `MemberFacts.role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemberRole {
    Pickle,
    Storage,
    Code,
    Config,
    Weights,
    Npy,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpyFacts {
    pub version: (u8, u8),
    pub descr: String,
    pub object_dtype: bool,
    pub fortran_order: bool,
    pub shape: Vec<u64>,
    pub header_end: u64,
    pub data_len: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OnnxFacts {
    pub ir_version: u64,
    pub opsets: Vec<(String, u64)>,
    /// Domain, op, count.
    pub op_types: Vec<(String, String, u64)>,
    /// Raw locations, escaped.
    pub external_data: Vec<String>,
    pub metadata_props: Vec<(String, String)>,
    pub raw_data_ranges: u64,
    pub max_depth: u32,
    /// File offset and length of every `raw_data` payload, in file order (the
    /// extents the view provider excludes); at most one million, then
    /// `raw_data_ranges` still counts and the coverage is not validated.
    pub raw_data: Vec<(u64, u64)>,
    /// Checks that needed the model directory and did not get it (design 4.3).
    pub context_checks_skipped: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TfFacts {
    pub ops: Vec<(String, u64)>,
    pub assets: Vec<(String, Option<MagicKind>)>,
}

/// What a Keras model file declares (`.h5` attributes, a `.keras` config, or
/// the metadata of `keras_metadata.pb`); names and flags only.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KerasFacts {
    pub keras_version: Option<String>,
    pub backend: Option<String>,
    pub layers: Vec<KerasLayer>,
    /// Distinct `module` values of the config.
    pub modules: Vec<String>,
    pub h5_links: Vec<H5Link>,
}

/// An object of the config that names a class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerasLayer {
    pub class_name: String,
    pub module: Option<String>,
    /// A Lambda layer or a serialized lambda.
    pub lambda: bool,
}

/// What a link of an HDF5 file points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum H5LinkKind {
    /// An external link: another file.
    External,
    /// A soft link: a path inside the file.
    Soft,
    /// A virtual dataset: data from other files.
    Virtual,
    /// A dataset whose raw data is in an external file (old external storage).
    ExternalStorage,
}

/// A link of an HDF5 file that is not a hard link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct H5Link {
    pub kind: H5LinkKind,
    /// Path of the link in the file.
    pub path: String,
    /// `file:object` for an external link, the path of a soft link, empty otherwise.
    pub target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateFacts {
    pub source: TemplateSource,
    pub sha256: [u8; 32],
    pub len: u64,
    pub known_good: bool,
    pub parse_ok: bool,
    pub ast_nodes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRef {
    pub source: TemplateSource,
    pub sha256: [u8; 32],
    pub len: u64,
    pub known_good: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TemplateSource {
    GgufKv { key: String },
    ChatTemplateJinja,
    ChatTemplateJson,
    TokenizerConfig { name: Option<String> },
    AdditionalTemplate { file: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepoFacts {
    pub auto_map: Vec<(String, String)>,
    pub remote_code: bool,
    pub hydra_targets: Vec<String>,
    pub kernel_keys: Vec<(String, String)>,
    pub base_model: Option<String>,
    /// Checks that needed context (sibling configs, directory entries, adapter
    /// tensors) the caller did not supply; skipped, never reported as findings
    /// (design 4.3).
    pub context_checks_skipped: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn facts_are_send_and_sync() {
        assert_send_sync::<ModelFacts>();
    }

    #[test]
    fn format_and_profile_serde_names_are_snake_case() {
        let names = [
            (ModelFormat::Gguf, "\"gguf\""),
            (ModelFormat::GgmlLegacy, "\"ggml_legacy\""),
            (ModelFormat::SafetensorsIndex, "\"safetensors_index\""),
            (ModelFormat::PytorchZip, "\"pytorch_zip\""),
            (ModelFormat::SevenZipTorch, "\"seven_zip_torch\""),
            (ModelFormat::Keras3, "\"keras3\""),
            (ModelFormat::KerasH5, "\"keras_h5\""),
            (ModelFormat::TfSavedModel, "\"tf_saved_model\""),
            (ModelFormat::NotAnalysed, "\"not_analysed\""),
        ];
        for (format, want) in names {
            assert_eq!(serde_plain(format), want);
        }
        assert!(Profile::Quick < Profile::Standard && Profile::Standard < Profile::Deep);
    }

    /// Serialises through the TOML value model, which needs no JSON crate.
    fn serde_plain<T: serde::Serialize>(value: T) -> String {
        #[derive(serde::Serialize)]
        struct Wrap<T> {
            v: T,
        }
        let s = toml::to_string(&Wrap { v: value }).unwrap();
        s.trim().trim_start_matches("v = ").to_string()
    }

    #[test]
    fn new_facts_start_empty() {
        let f = ModelFacts::new(
            ModelFormat::Gguf,
            10,
            Profile::Quick,
            CoverageFacts::NotValidated {
                reason: CoverageGap::StructureInvalid,
            },
        );
        assert!(f.regions.is_empty() && f.templates.is_empty() && !f.truncated);
        assert_eq!(f.detail, FormatFacts::None);
        assert_eq!(f.summary, SummaryFacts::default());
    }
}
