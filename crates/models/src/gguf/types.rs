//! The ggml tensor type table (design P011 5.2 "type table as data", MF0 5.2).
//!
//! The table maps a type id to its name, block geometry and a dead-bit layout
//! id. It is data (`catalogue/ggml-types.toml`), so a signed set can add a
//! type that reuses a compiled layout without a code change. The layouts are
//! code: each says where a block keeps its scales and which bytes no weight
//! depends on when those scales are zero.
//!
//! Layout offsets follow the block structs of ggml (`ggml-common.h`) and the
//! dequantisers of `ggml-quants.c`; the selection of tested bytes follows the
//! gguf-radar `ZeroScaleLayout` table (MIT, reimplemented, see
//! `THIRD_PARTY_NOTICES.md`).

use std::collections::{BTreeMap, BTreeSet};

/// The compiled type table text.
pub const COMPILED_TYPES: &str = include_str!("../../catalogue/ggml-types.toml");

/// Schema tag of a type table file.
pub const TYPES_SCHEMA: &str = "prx-ggml-types/1";

/// Longest type name accepted.
const NAME_MAX: usize = 32;
/// Largest block geometry accepted (elements and bytes).
const BLOCK_MAX: u32 = 1 << 16;

/// Where a block keeps one scale.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// A little-endian IEEE half at this offset.
    F16(u32),
    /// A little-endian IEEE single at this offset.
    F32(u32),
}

/// A byte range `[start, end)` inside a block.
pub type Span = (u32, u32);

/// Dead-bit layout of one block type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    /// Layout id named by the type table.
    pub id: &'static str,
    /// Bytes per block; must equal the table's `block_bytes`.
    pub block_bytes: u32,
    /// The scale every weight is multiplied by.
    pub d: Scale,
    /// A second scale (`dmin`) for types that have one.
    pub dmin: Option<Scale>,
    /// Bytes no weight depends on when every stored scale is zero.
    pub unused_all: Span,
    /// Bytes no weight depends on when `d` is zero but `dmin` is not.
    pub unused_values: Span,
    /// Bytes whose 4-bit values are tested for a flat distribution, when the
    /// quantiser's output is clearly apart from random bytes.
    pub flat: Option<Span>,
    /// What the quantiser writes into `unused_all` for a block of zero weights,
    /// when that is not all zero bytes, as runs of (byte, count).
    pub fill: Option<&'static [(u8, u32)]>,
    /// Block rules this layout takes part in.
    pub rules: LayoutRules,
}

/// Block rules that apply to a layout.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LayoutRules {
    /// A negative-zero `d` is a finding (PM-GGUF-022); other quantisers write it themselves.
    pub negative_zero: bool,
    /// The reference quantiser always writes 127 or -127 and never -128 (PM-GGUF-021).
    pub peak: bool,
    /// One byte holds one weight (`Q8_0`, `Q8_1`, `Q8_K`), so a byte left in a
    /// zero-scale block is never quantiser output.
    pub byte_per_weight: bool,
}

const fn f16(at: u32) -> Scale {
    Scale::F16(at)
}

/// A layout with one half scale and no `dmin`.
const fn simple(id: &'static str, block_bytes: u32, d: u32, unused: Span) -> Layout {
    Layout {
        id,
        block_bytes,
        d: f16(d),
        dmin: None,
        unused_all: unused,
        unused_values: unused,
        flat: None,
        fill: None,
        rules: LayoutRules {
            negative_zero: false,
            peak: false,
            byte_per_weight: false,
        },
    }
}

const fn with_flat(mut l: Layout, flat: Span) -> Layout {
    l.flat = Some(flat);
    l
}

const fn with_fill(mut l: Layout, fill: &'static [(u8, u32)]) -> Layout {
    l.fill = Some(fill);
    l
}

const fn q8(id: &'static str, block_bytes: u32, unused: Span) -> Layout {
    let mut l = with_flat(simple(id, block_bytes, 0, unused), unused);
    l.rules = LayoutRules {
        negative_zero: true,
        peak: true,
        byte_per_weight: true,
    };
    l
}

/// A K-quant with `d` at 0 and `dmin` at 2.
const fn k_with_min(id: &'static str, block_bytes: u32, flat: Option<Span>, negative_zero: bool) -> Layout {
    Layout {
        id,
        block_bytes,
        d: f16(0),
        dmin: Some(f16(2)),
        unused_all: (4, block_bytes),
        unused_values: (16, block_bytes),
        flat,
        fill: None,
        rules: LayoutRules {
            negative_zero,
            peak: false,
            byte_per_weight: false,
        },
    }
}

const FILL_FF_16: &[(u8, u32)] = &[(0xFF, 16)];
const FILL_55_16: &[(u8, u32)] = &[(0x55, 16)];
const FILL_55_64: &[(u8, u32)] = &[(0x55, 64)];
const FILL_88_16: &[(u8, u32)] = &[(0x88, 16)];
const FILL_TQ1: &[(u8, u32)] = &[(0x80, 48), (0x7F, 4)];
const FILL_IQ4_XS: &[(u8, u32)] = &[(0xAA, 2), (0x00, 4), (0x88, 128)];

/// Every compiled layout. A type table entry may only name one of these.
pub const LAYOUTS: [Layout; 24] = [
    with_flat(simple("q4_0", 18, 0, (2, 18)), (2, 18)),
    simple("q4_1", 20, 0, (4, 20)),
    simple("q5_0", 22, 0, (2, 22)),
    simple("q5_1", 24, 0, (4, 24)),
    q8("q8_0", 34, (2, 34)),
    q8("q8_1", 36, (4, 36)),
    Layout {
        id: "q2_k",
        block_bytes: 84,
        d: f16(80),
        dmin: Some(f16(82)),
        unused_all: (0, 80),
        unused_values: (16, 80),
        flat: Some((16, 80)),
        fill: None,
        rules: LayoutRules {
            negative_zero: false,
            peak: false,
            byte_per_weight: false,
        },
    },
    with_flat(simple("q3_k", 110, 108, (0, 108)), (0, 32)),
    k_with_min("q4_k", 144, Some((16, 144)), true),
    k_with_min("q5_k", 176, None, false),
    with_flat(simple("q6_k", 210, 208, (0, 208)), (128, 192)),
    Layout {
        id: "q8_k",
        block_bytes: 292,
        d: Scale::F32(0),
        dmin: None,
        unused_all: (4, 260),
        unused_values: (4, 260),
        flat: None,
        fill: None,
        rules: LayoutRules {
            negative_zero: false,
            peak: false,
            byte_per_weight: true,
        },
    },
    simple("iq2_xxs", 66, 0, (2, 66)),
    simple("iq2_xs", 74, 0, (2, 74)),
    simple("iq2_s", 82, 0, (2, 82)),
    simple("iq3_xxs", 98, 0, (2, 98)),
    simple("iq3_s", 110, 0, (2, 110)),
    simple("iq1_s", 50, 0, (2, 50)),
    with_fill(simple("iq4_nl", 18, 0, (2, 18)), FILL_88_16),
    with_fill(simple("iq4_xs", 136, 0, (2, 136)), FILL_IQ4_XS),
    with_fill(simple("tq1_0", 54, 52, (0, 52)), FILL_TQ1),
    with_fill(simple("tq2_0", 66, 64, (0, 64)), FILL_55_64),
    with_fill(simple("q1_0", 18, 0, (2, 18)), FILL_FF_16),
    with_fill(simple("q2_0", 18, 0, (2, 18)), FILL_55_16),
];

/// The layout id that means "no block checks".
pub const NO_LAYOUT: &str = "none";

/// The compiled layout with id `id`.
pub fn layout(id: &str) -> Option<&'static Layout> {
    LAYOUTS.iter().find(|l| l.id == id)
}

/// One entry of the type table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgmlType {
    pub id: u32,
    pub name: String,
    pub block_elements: u32,
    pub block_bytes: u32,
    /// `None` for types without block checks.
    pub layout: Option<&'static Layout>,
}

/// Why a type table was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TypeTableError {
    #[error("type table is not valid TOML for prx-ggml-types/1: {0}")]
    Parse(String),
    #[error("type table schema is not prx-ggml-types/1")]
    Schema,
    #[error("type table has no types")]
    Empty,
    #[error("type table entry {id}: {problem}")]
    Entry { id: u32, problem: &'static str },
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTable {
    schema: String,
    #[serde(default, rename = "type")]
    types: Vec<RawType>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawType {
    id: u32,
    name: String,
    block_elements: u32,
    block_bytes: u32,
    layout: String,
}

fn validate(raw: RawType) -> Result<GgmlType, TypeTableError> {
    let id = raw.id;
    let bad = |problem| TypeTableError::Entry { id, problem };
    if raw.name.is_empty()
        || raw.name.len() > NAME_MAX
        || !raw.name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(bad("name must be 1 to 32 ASCII letters, digits or underscores"));
    }
    if raw.block_elements == 0 || raw.block_bytes == 0 {
        return Err(bad("block size is zero"));
    }
    if raw.block_elements > BLOCK_MAX || raw.block_bytes > BLOCK_MAX {
        return Err(bad("block size above 65536"));
    }
    let layout = if raw.layout == NO_LAYOUT {
        None
    } else {
        let l = layout(&raw.layout).ok_or_else(|| bad("unknown layout id"))?;
        if l.block_bytes != raw.block_bytes {
            return Err(bad("layout block size differs from block_bytes"));
        }
        Some(l)
    };
    Ok(GgmlType {
        id,
        name: raw.name,
        block_elements: raw.block_elements,
        block_bytes: raw.block_bytes,
        layout,
    })
}

/// A validated ggml type table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypeTable {
    by_id: BTreeMap<u32, GgmlType>,
}

impl TypeTable {
    /// The table compiled into the binary.
    pub fn compiled() -> Result<Self, TypeTableError> {
        Self::from_toml_str(COMPILED_TYPES)
    }

    /// Parses and validates a `prx-ggml-types/1` file; any violation refuses it whole.
    pub fn from_toml_str(text: &str) -> Result<Self, TypeTableError> {
        let raw: RawTable = toml::from_str(text).map_err(|e| {
            TypeTableError::Parse(crate::finding::sanitise(
                e.message(),
                crate::finding::LengthCap::Bytes(256),
            ))
        })?;
        if raw.schema != TYPES_SCHEMA {
            return Err(TypeTableError::Schema);
        }
        if raw.types.is_empty() {
            return Err(TypeTableError::Empty);
        }
        let mut by_id = BTreeMap::new();
        let mut names = BTreeSet::new();
        for entry in raw.types {
            let t = validate(entry)?;
            if by_id.contains_key(&t.id) {
                return Err(TypeTableError::Entry {
                    id: t.id,
                    problem: "duplicate id",
                });
            }
            if !names.insert(t.name.clone()) {
                return Err(TypeTableError::Entry {
                    id: t.id,
                    problem: "duplicate name",
                });
            }
            by_id.insert(t.id, t);
        }
        Ok(Self { by_id })
    }

    /// The entry for type `id`.
    pub fn get(&self, id: u32) -> Option<&GgmlType> {
        self.by_id.get(&id)
    }

    /// Number of types.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether the table is empty (never true for a validated table).
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }
}
