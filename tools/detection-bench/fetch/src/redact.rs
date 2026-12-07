//! URL and text redaction of design 15.3 (M7).
//!
//! Every logged URL passes [`Redactor::url`], which drops the query string and fragment and replaces any path
//! segment that contains the key, raw or URL-encoded. Every logged text (errors, body excerpts) passes
//! [`Redactor::text`]. Body excerpts are at most 200 bytes, taken after redaction.

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

const MARK: &str = "[redacted]";

/// The redactor holds the forms of the key to remove; with no key it still strips queries.
#[derive(Default)]
pub struct Redactor {
    forms: Vec<String>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Redactor({} forms)", self.forms.len())
    }
}

impl Redactor {
    /// A redactor for `key`: its raw form and its URL-encoded forms.
    pub fn new(key: Option<&[u8]>) -> Self {
        let mut forms = Vec::new();
        if let Some(k) = key.filter(|k| !k.is_empty()) {
            let raw = String::from_utf8_lossy(k).into_owned();
            let enc = utf8_percent_encode(&raw, NON_ALPHANUMERIC).to_string();
            let form = percent_encoding::percent_encode(k, NON_ALPHANUMERIC)
                .to_string()
                .replace("%20", "+");
            for f in [raw, enc, form] {
                if !forms.contains(&f) {
                    forms.push(f);
                }
            }
        }
        Self { forms }
    }

    /// Removes every key form from `s`.
    pub fn text(&self, s: &str) -> String {
        let mut out = s.to_owned();
        for f in &self.forms {
            out = out.replace(f.as_str(), MARK);
        }
        out
    }

    /// Drops the query and fragment, and redacts path segments that carry the key.
    pub fn url(&self, url: &str) -> String {
        let cut = url.find(['?', '#']).unwrap_or(url.len());
        let base = url.get(..cut).unwrap_or("");
        let redacted: Vec<String> = base
            .split('/')
            .map(|seg| {
                if self.forms.iter().any(|f| seg.contains(f.as_str())) {
                    MARK.to_owned()
                } else {
                    seg.to_owned()
                }
            })
            .collect();
        self.text(&redacted.join("/"))
    }

    /// The first 200 bytes of a body, as text with control characters replaced, after redaction.
    pub fn body_excerpt(&self, body: &[u8]) -> String {
        let window = body.get(..body.len().min(64 * 1024)).unwrap_or(&[]);
        let text: String = String::from_utf8_lossy(window)
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        let red = self.text(&text);
        let mut end = red.len().min(200);
        while !red.is_char_boundary(end) {
            end -= 1;
        }
        red.get(..end).unwrap_or("").to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_query_path_and_text() {
        let r = Redactor::new(Some(b"s3cr3tKEYvalue+/="));
        let u = r.url("https://h.example/api/s3cr3tKEYvalue%2B%2F%3D/x?k=s3cr3tKEYvalue#f");
        assert_eq!(u, "https://h.example/api/[redacted]/x");
        assert_eq!(r.text("echo s3cr3tKEYvalue+/= back"), "echo [redacted] back");
        let long = format!("{}s3cr3tKEYvalue+/={}", "a".repeat(190), "b".repeat(100));
        let ex = r.body_excerpt(long.as_bytes());
        assert!(!ex.contains("s3cr3t"));
        assert!(ex.len() <= 200);
        assert_eq!(Redactor::new(None).url("https://h/p?q=1"), "https://h/p");
    }
}
