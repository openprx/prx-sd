// Adapted from promptfoo/modelaudit packages/modelaudit-picklescan/rust/src/stack.rs at 8d394c4 (MIT). See THIRD_PARTY_NOTICES.md.
//! Typed symbolic values of the pickle VM.
//!
//! Values stand for what an unpickler would hold without building it:
//! constants, references to globals, the results of calls, and containers
//! whose items are kept only up to [`MAX_ITEMS`] and [`MAX_NESTING`]. Items
//! are shared (`Rc`), so a memo read or `DUP` never copies a container and a
//! billion-laughs pickle stays linear in memory.

use std::rc::Rc;

/// Items kept per tuple, list or dict (`ModelAudit` keeps 16 per tuple).
pub const MAX_ITEMS: usize = 16;
/// Container nesting kept (`ModelAudit` `MAX_TRACKED_TUPLE_DEPTH`).
pub const MAX_NESTING: u8 = 4;
/// Longest text a constructed string (`str.join`, `str.format`) may reach.
pub const MAX_BUILT_TEXT: usize = 4096;

/// Bytes borrowed from the payload or owned after decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blob<'p> {
    Borrowed(&'p [u8]),
    Owned(Rc<[u8]>),
}

impl Blob<'_> {
    pub fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(b) => b,
        }
    }

    /// Lossy UTF-8 text of the bytes.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(self.as_bytes()).into_owned()
    }
}

/// Items of a tuple, list, set or dict as far as they are kept.
#[derive(Debug, Clone)]
pub struct Seq<'p> {
    /// `None` once more than [`MAX_ITEMS`] items or more than [`MAX_NESTING`]
    /// levels would be needed.
    pub items: Option<Rc<Vec<Value<'p>>>>,
    pub nesting: u8,
}

impl<'p> Seq<'p> {
    /// A sequence of `items`, dropped when it is too long or too deep.
    pub fn new(items: Vec<Value<'p>>) -> Self {
        let nesting = items.iter().map(Value::nesting).max().unwrap_or(0).saturating_add(1);
        if items.len() > MAX_ITEMS || nesting > MAX_NESTING {
            Self { items: None, nesting }
        } else {
            Self {
                items: Some(Rc::new(items)),
                nesting,
            }
        }
    }

    /// An empty sequence.
    #[cfg(test)]
    pub fn empty() -> Self {
        Self::new(Vec::new())
    }

    /// The kept items, if any are kept.
    pub fn items(&self) -> Option<&[Value<'p>]> {
        self.items.as_deref().map(Vec::as_slice)
    }

    /// Appends `values`, dropping the items once the caps are passed.
    pub fn extend(&mut self, values: Vec<Value<'p>>) {
        let Some(items) = self.items.as_mut() else {
            return;
        };
        let deeper = values.iter().map(Value::nesting).max().unwrap_or(0).saturating_add(1);
        let total = items.len().saturating_add(values.len());
        if total > MAX_ITEMS || deeper > MAX_NESTING {
            self.items = None;
            self.nesting = self.nesting.max(deeper);
            return;
        }
        Rc::make_mut(items).extend(values);
        self.nesting = self.nesting.max(deeper);
    }
}

/// Methods of `str` the VM evaluates on constant text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrMethod {
    Join,
    Format,
}

/// A reference to an entry of the global table of the current analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GlobalRef {
    pub id: usize,
}

/// The result of a call.
#[derive(Debug, Clone)]
pub struct Object<'p> {
    /// Index of the call in the stream's call list.
    pub call: usize,
    /// The global that was called, when the callable was one.
    pub class: Option<GlobalRef>,
    /// Positional arguments of the call, when kept.
    pub args: Option<Rc<Vec<Value<'p>>>>,
}

/// A symbolic value on the stack or in the memo.
#[derive(Debug, Clone)]
pub enum Value<'p> {
    /// The marker pushed by `MARK`.
    Mark,
    None,
    Bool,
    /// An integer; `None` when it does not fit 64 bits.
    Int(Option<i64>),
    /// A `LONG1`, `LONG4` or `LONG` integer too large for 64 bits, as written.
    BigInt(Blob<'p>),
    Float,
    /// A string; `built` when the VM computed it (`str.join`, `str.format`).
    Text {
        blob: Blob<'p>,
        built: bool,
    },
    Bytes(Blob<'p>),
    Tuple(Seq<'p>),
    List(Seq<'p>),
    /// A dict, as alternating keys and values.
    Dict(Seq<'p>),
    Set,
    Global(GlobalRef),
    Object(Object<'p>),
    /// A bound `str` method on constant text.
    StrMethod {
        recv: Blob<'p>,
        method: StrMethod,
    },
    /// An object loaded through a persistent id.
    Persistent,
    /// An out-of-band buffer.
    Buffer,
    /// A copyreg extension code.
    Extension(i64),
    /// Anything the VM does not model.
    Opaque,
}

impl<'p> Value<'p> {
    /// Container nesting of the value.
    pub const fn nesting(&self) -> u8 {
        match self {
            Self::Tuple(s) | Self::List(s) | Self::Dict(s) => s.nesting,
            _ => 0,
        }
    }

    /// Constant text of the value: a string, or bytes read as text.
    pub const fn text_blob(&self) -> Option<&Blob<'p>> {
        match self {
            Self::Text { blob, .. } => Some(blob),
            _ => None,
        }
    }

    /// Whether the value is text the VM constructed.
    pub const fn is_built_text(&self) -> bool {
        matches!(self, Self::Text { built: true, .. })
    }

    /// A constant integer.
    pub const fn int(&self) -> Option<i64> {
        match self {
            Self::Int(v) => *v,
            _ => None,
        }
    }

    /// Kept items of a tuple or list.
    pub fn seq_items(&self) -> Option<&[Self]> {
        match self {
            Self::Tuple(s) | Self::List(s) => s.items(),
            _ => None,
        }
    }

    /// The value stored under the text key `key` of a kept dict.
    pub fn dict_get(&self, key: &str) -> Option<&Self> {
        let Self::Dict(seq) = self else {
            return None;
        };
        let items = seq.items()?;
        items.as_chunks::<2>().0.iter().find_map(|pair| match pair {
            [k, v] if k.text_blob().is_some_and(|b| b.as_bytes() == key.as_bytes()) => Some(v),
            _ => None,
        })
    }

    /// Approximate heap bytes the value adds when created.
    pub fn heap_cost(&self) -> u64 {
        const SLOT: u64 = 48;
        match self {
            Self::Tuple(s) | Self::List(s) | Self::Dict(s) => {
                let n = s.items().map_or(0, <[Self]>::len);
                SLOT.saturating_add(SLOT.saturating_mul(u64::try_from(n).unwrap_or(u64::MAX)))
            }
            Self::Text {
                blob: Blob::Owned(b), ..
            }
            | Self::Bytes(Blob::Owned(b))
            | Self::BigInt(Blob::Owned(b)) => SLOT.saturating_add(u64::try_from(b.len()).unwrap_or(u64::MAX)),
            _ => 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &'static str) -> Value<'static> {
        Value::Text {
            blob: Blob::Borrowed(s.as_bytes()),
            built: false,
        }
    }

    #[test]
    fn sequences_drop_items_past_the_caps() {
        let short = Seq::new(vec![Value::None; MAX_ITEMS]);
        assert_eq!(short.items().map(<[Value<'_>]>::len), Some(MAX_ITEMS));
        let long = Seq::new(vec![Value::None; MAX_ITEMS + 1]);
        assert!(long.items().is_none());
        let mut deep = Value::Tuple(Seq::empty());
        for _ in 0..MAX_NESTING {
            deep = Value::Tuple(Seq::new(vec![deep]));
        }
        assert_eq!(deep.nesting(), MAX_NESTING + 1);
        assert!(deep.seq_items().is_none());
        let mut grow = Seq::empty();
        grow.extend(vec![Value::None; MAX_ITEMS]);
        assert!(grow.items().is_some());
        grow.extend(vec![Value::None]);
        assert!(grow.items().is_none());
    }

    #[test]
    fn dict_lookup_by_text_key() {
        let d = Value::Dict(Seq::new(vec![
            text("shape"),
            Value::Int(Some(3)),
            text("order"),
            text("C"),
        ]));
        assert_eq!(d.dict_get("shape").and_then(Value::int), Some(3));
        assert!(d.dict_get("dtype").is_none());
        assert!(text("x").dict_get("x").is_none());
    }
}
