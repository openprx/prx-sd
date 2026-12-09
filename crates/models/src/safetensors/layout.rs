//! Offsets, sizes and the central directory behind the data area (PM-ST-004,
//! PM-ST-005, PM-ST-007, PM-ST-008).

use super::Stop;
use crate::budget::Budget;
use crate::detect::zip_tail::{
    CANDIDATE_CAP, CANDIDATE_RESERVE_BYTES, HEADER_CAP, RangeReader, ScanStop, TAIL_LEN, WalkStop, counts_agree,
    end_records, readings, walk_by_signature,
};
use crate::facts::StTensor;
use crate::source::{ModelSource, SourceError};

/// Bits per element of every dtype safetensors 0.8 defines.
pub fn dtype_bits(dtype: &str) -> Option<u64> {
    Some(match dtype {
        "F4" => 4,
        "F6_E2M3" | "F6_E3M2" => 6,
        "BOOL" | "U8" | "I8" | "F8_E5M2" | "F8_E4M3" | "F8_E8M0" => 8,
        "I16" | "U16" | "F16" | "BF16" => 16,
        "I32" | "U32" | "F32" => 32,
        "C64" | "F64" | "I64" | "U64" => 64,
        _ => return None,
    })
}

/// A finding of the layout check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Problem {
    pub rule: &'static str,
    pub tensor: Option<String>,
    pub text: String,
}

/// The result of [`check`].
// One flag per problem class the check can raise; a state machine would not model them.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Default)]
pub struct Report {
    pub problems: Vec<Problem>,
    /// The first dtype this version does not know.
    pub unknown_dtype: Option<String>,
    pub out_of_bounds: bool,
    pub overlap: bool,
    pub gap: bool,
    pub size_mismatch: bool,
    /// Sum of the element counts; `None` on overflow.
    pub parameters: Option<u64>,
    pub dtypes: Vec<String>,
    /// Largest `end`: where the covered part of the data area stops.
    pub covered_end: u64,
}

impl Report {
    fn add(&mut self, rule: &'static str, tensor: Option<&str>, text: String) {
        self.problems.push(Problem {
            rule,
            tensor: tensor.map(str::to_owned),
            text,
        });
    }
}

/// Element count of a shape, `None` on overflow.
fn elements(shape: &[u64]) -> Option<u64> {
    shape.iter().try_fold(1u64, |acc, d| acc.checked_mul(*d))
}

/// The reference loader's checks, as findings: each tensor's bounds and size,
/// then sorted order, contiguity and coverage.
pub fn check(tensors: &[StTensor], data_len: u64) -> Report {
    let mut r = Report {
        parameters: Some(0),
        ..Report::default()
    };
    for t in tensors {
        check_tensor(&mut r, t, data_len);
    }
    let mut order: Vec<&StTensor> = tensors.iter().collect();
    order.sort_by_key(|t| (t.start, t.end));
    let mut cursor = 0u64;
    for t in order {
        if t.start < cursor && !r.overlap {
            r.overlap = true;
            r.add(
                "PM-ST-004",
                Some(&t.name),
                format!("offsets overlap: starts at {}, previous ends at {cursor}", t.start),
            );
        } else if t.start > cursor && !r.gap {
            r.gap = true;
            r.add(
                "PM-ST-004",
                Some(&t.name),
                format!("gap in the data area: starts at {}, previous ends at {cursor}", t.start),
            );
        }
        cursor = cursor.max(t.end);
    }
    r.covered_end = cursor;
    r
}

fn check_tensor(r: &mut Report, t: &StTensor, data_len: u64) {
    if t.start > t.end {
        r.out_of_bounds = true;
        r.add(
            "PM-ST-004",
            Some(&t.name),
            format!("start {} is after end {}", t.start, t.end),
        );
    } else if t.end > data_len {
        r.out_of_bounds = true;
        r.add(
            "PM-ST-004",
            Some(&t.name),
            format!("ends at {} past the data area of {data_len} bytes", t.end),
        );
    }
    let numel = elements(&t.shape);
    r.parameters = r.parameters.and_then(|p| numel.and_then(|n| p.checked_add(n)));
    let Some(bits) = dtype_bits(&t.dtype) else {
        r.unknown_dtype.get_or_insert_with(|| t.dtype.clone());
        return;
    };
    r.dtypes.push(t.dtype.clone());
    let Some(total) = numel.and_then(|n| n.checked_mul(bits)) else {
        r.size_mismatch = true;
        r.add(
            "PM-ST-007",
            Some(&t.name),
            "element count times element size overflows".to_owned(),
        );
        return;
    };
    if total % 8 != 0 {
        r.size_mismatch = true;
        r.add(
            "PM-ST-007",
            Some(&t.name),
            format!("{total} bits is not a whole number of bytes"),
        );
        return;
    }
    let expected = total / 8;
    if t.start <= t.end && t.end - t.start != expected {
        r.size_mismatch = true;
        r.add(
            "PM-ST-007",
            Some(&t.name),
            format!("extent is {} bytes, dtype and shape need {expected}", t.end - t.start),
        );
    }
}

struct SourceReader<'a> {
    src: &'a dyn ModelSource,
}

impl RangeReader for SourceReader<'_> {
    fn total_len(&self) -> u64 {
        self.src.len()
    }

    fn fill(&mut self, offset: u64, buf: &mut [u8]) -> Result<bool, SourceError> {
        self.src.read_exact_at(offset, buf).map(|()| true)
    }
}

/// Whether a consistent end record in the file's tail points at a central
/// directory that starts at or after `min_start` (count, size and position
/// agree, MF1-A): the archive a reader that works from the end would open.
pub fn directory_from(src: &dyn ModelSource, budget: &Budget, min_start: u64) -> Result<bool, Stop> {
    let size = src.len();
    let tail_len = size.min(TAIL_LEN);
    let tail_start = size.saturating_sub(tail_len);
    let reserve = CANDIDATE_RESERVE_BYTES.saturating_mul(u64::try_from(CANDIDATE_CAP).unwrap_or(u64::MAX));
    let _set = budget.alloc(reserve)?;
    let _buf = budget.alloc(tail_len)?;
    let mut tail = vec![0u8; usize::try_from(tail_len).unwrap_or(0)];
    src.read_exact_at(tail_start, &mut tail)?;
    let mut reader = SourceReader { src };
    let records = match end_records(&mut reader, &tail, tail_start, Some(budget)) {
        Ok(r) => r,
        Err(ScanStop::CandidateCap) => return Ok(false),
        Err(ScanStop::Source(e)) => return Err(e.into()),
    };
    let mut headers_left = HEADER_CAP;
    for rec in records {
        for reading in readings(&mut reader, &rec)? {
            if reading.start < min_start {
                continue;
            }
            match walk_by_signature(
                &mut reader,
                reading.start,
                &mut headers_left,
                Some(budget),
                false,
                |_, _| Ok(()),
            ) {
                Ok(end) if counts_agree(&rec, reading.start, &end) => return Ok(true),
                Ok(_) | Err(WalkStop::Cap | WalkStop::Malformed | WalkStop::Unavailable | WalkStop::Halt) => {}
                Err(WalkStop::Source(e)) => return Err(e.into()),
            }
        }
    }
    Ok(false)
}
