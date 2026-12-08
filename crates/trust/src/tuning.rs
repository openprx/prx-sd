//! Rule M values (design 3.7, P000-D12 (a)) and their bounds.
//!
//! The values live in `trust-data` `b0-tuning/rule-m.toml`, a relaxing file
//! (S3). Until P007 adds that directory (X-14) the binary carries them
//! compiled; when a verified set carries the file, its counts and entropy
//! threshold apply only inside the compiled bounds, and every other value
//! must equal the compiled one. After the lapse of relaxing data, or without
//! a verified set, the compiled values apply.

use serde::Deserialize;

/// The rule M thresholds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RuleM {
    pub window_short_s: u32,
    pub count_short: u32,
    pub window_long_s: u32,
    pub count_long: u32,
    pub entropy_bits: f64,
    pub entropy_span: u32,
    pub truncate_ratio: f64,
}

/// The compiled values (design 3.7).
pub const COMPILED_RULE_M: RuleM = RuleM {
    window_short_s: 30,
    count_short: 10,
    window_long_s: 300,
    count_long: 30,
    entropy_bits: 7.5,
    entropy_span: 65_536,
    truncate_ratio: 0.10,
};

/// Bounds a set may move the counts within.
pub const COUNT_BOUNDS: (u32, u32) = (5, 50);
/// Bounds a set may move the entropy threshold within.
pub const ENTROPY_BOUNDS: (f64, f64) = (7.0, 7.9);

/// `b0-tuning/rule-m.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMFile {
    pub schema: SchemaRuleM,
    pub rule_m: RuleMValues,
}

/// The file's schema tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum SchemaRuleM {
    #[serde(rename = "prx-sd-b0-tuning/1")]
    V1,
}

/// The values of `rule-m.toml`; absent values keep the compiled ones.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleMValues {
    pub window_short_s: Option<u32>,
    pub count_short: Option<u32>,
    pub window_long_s: Option<u32>,
    pub count_long: Option<u32>,
    pub entropy_bits: Option<f64>,
    pub entropy_span: Option<u32>,
    pub truncate_ratio: Option<f64>,
}

/// A rule M file outside its bounds.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TuningError {
    #[error("b0-tuning/rule-m.toml: {0}")]
    Parse(String),
    #[error("b0-tuning/rule-m.toml: `{0}` outside the bounds compiled into the binary")]
    OutOfBounds(&'static str),
    #[error("b0-tuning/rule-m.toml: `{0}` cannot be changed by data")]
    Fixed(&'static str),
}

impl RuleMFile {
    /// Parses and bounds-checks the file; the set that carries a file
    /// outside its bounds is refused.
    pub fn parse(text: &str) -> Result<RuleM, TuningError> {
        let file: Self = toml::from_str(text).map_err(|e| TuningError::Parse(e.message().to_owned()))?;
        file.rule_m.bounded()
    }
}

impl RuleMValues {
    /// The values over the compiled ones, or the first value out of bounds.
    pub fn bounded(&self) -> Result<RuleM, TuningError> {
        let c = COMPILED_RULE_M;
        let count = |name: &'static str, v: Option<u32>, default: u32| match v {
            None => Ok(default),
            Some(v) if (COUNT_BOUNDS.0..=COUNT_BOUNDS.1).contains(&v) => Ok(v),
            Some(_) => Err(TuningError::OutOfBounds(name)),
        };
        let fixed_u32 = |name: &'static str, v: Option<u32>, default: u32| match v {
            Some(v) if v != default => Err(TuningError::Fixed(name)),
            _ => Ok(default),
        };
        let entropy_bits = match self.entropy_bits {
            None => c.entropy_bits,
            Some(v) if v.is_finite() && (ENTROPY_BOUNDS.0..=ENTROPY_BOUNDS.1).contains(&v) => v,
            Some(_) => return Err(TuningError::OutOfBounds("entropy_bits")),
        };
        #[allow(clippy::float_cmp)]
        let truncate_ratio = match self.truncate_ratio {
            Some(v) if v != c.truncate_ratio => return Err(TuningError::Fixed("truncate_ratio")),
            _ => c.truncate_ratio,
        };
        Ok(RuleM {
            window_short_s: fixed_u32("window_short_s", self.window_short_s, c.window_short_s)?,
            count_short: count("count_short", self.count_short, c.count_short)?,
            window_long_s: fixed_u32("window_long_s", self.window_long_s, c.window_long_s)?,
            count_long: count("count_long", self.count_long, c.count_long)?,
            entropy_bits,
            entropy_span: fixed_u32("entropy_span", self.entropy_span, c.entropy_span)?,
            truncate_ratio,
        })
    }
}

/// The values in force: the shipped ones while the relaxing data is in
/// force, else the compiled ones.
pub const fn effective_rule_m(shipped: Option<RuleM>, relaxing_in_force: bool) -> RuleM {
    match shipped {
        Some(values) if relaxing_in_force => values,
        _ => COMPILED_RULE_M,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(body: &str) -> String {
        format!("schema = \"prx-sd-b0-tuning/1\"\n[rule_m]\n{body}")
    }

    #[test]
    fn rule_m_values_bounded() {
        assert_eq!(RuleMFile::parse(&file("")), Ok(COMPILED_RULE_M));
        let moved = RuleMFile::parse(&file("count_short = 5\ncount_long = 50\nentropy_bits = 7.9")).unwrap();
        assert_eq!((moved.count_short, moved.count_long), (5, 50));
        assert!((moved.entropy_bits - 7.9).abs() < f64::EPSILON);
        for (body, name) in [
            ("count_short = 4", "count_short"),
            ("count_short = 51", "count_short"),
            ("count_long = 0", "count_long"),
            ("count_long = 1000000", "count_long"),
            ("entropy_bits = 6.9", "entropy_bits"),
            ("entropy_bits = 8.0", "entropy_bits"),
            ("entropy_bits = nan", "entropy_bits"),
        ] {
            assert_eq!(
                RuleMFile::parse(&file(body)),
                Err(TuningError::OutOfBounds(name)),
                "{body}"
            );
        }
        for (body, name) in [
            ("window_short_s = 3600", "window_short_s"),
            ("window_long_s = 1", "window_long_s"),
            ("entropy_span = 1", "entropy_span"),
            ("truncate_ratio = 0.9", "truncate_ratio"),
        ] {
            assert_eq!(RuleMFile::parse(&file(body)), Err(TuningError::Fixed(name)), "{body}");
        }
        assert!(matches!(
            RuleMFile::parse(&file("other = 1")),
            Err(TuningError::Parse(_))
        ));
        assert!(matches!(
            RuleMFile::parse("schema = \"x\"\n[rule_m]\n"),
            Err(TuningError::Parse(_))
        ));
    }

    #[test]
    fn b0_tuning_values_lapse_to_compiled() {
        let shipped = RuleMFile::parse(&file("count_short = 20")).unwrap();
        assert_eq!(effective_rule_m(Some(shipped), true).count_short, 20);
        assert_eq!(effective_rule_m(Some(shipped), false), COMPILED_RULE_M);
        assert_eq!(effective_rule_m(None, true), COMPILED_RULE_M);
    }
}
