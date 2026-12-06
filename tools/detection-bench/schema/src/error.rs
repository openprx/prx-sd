//! Errors of the schema layer. No variant carries the rejected value, so an error message can never copy
//! source-supplied or secret bytes into a log (11.1, 15.3).

/// A schema, form or canonical-writer failure.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SchemaError {
    /// A string is outside its form; the form name is given, never the value.
    #[error("string outside form `{0}`")]
    Form(&'static str),
    /// A document names a schema other than the one expected.
    #[error("schema mismatch: expected `{expected}`")]
    SchemaMismatch { expected: &'static str },
    /// A floating-point number was found; the harness schemas carry integers only.
    #[error("floating-point value in a canonical document")]
    Float,
    /// A structural rule of a document failed; the rule name is given.
    #[error("invalid document: {0}")]
    Invalid(&'static str),
    /// JSON or TOML (de)serialisation failed. Only the category and position are kept.
    #[error("parse error: {0}")]
    Parse(String),
}

impl SchemaError {
    /// Builds a parse error from a `serde_json` error without its message text, which could quote input.
    pub fn from_json(e: &serde_json::Error) -> Self {
        Self::Parse(format!(
            "json {:?} at line {} column {}",
            e.classify(),
            e.line(),
            e.column()
        ))
    }

    /// Builds a parse error from a `toml` error, keeping only its byte span.
    pub fn from_toml(e: &toml::de::Error) -> Self {
        e.span().map_or_else(
            || Self::Parse("toml".to_owned()),
            |s| Self::Parse(format!("toml at bytes {}..{}", s.start, s.end)),
        )
    }
}
