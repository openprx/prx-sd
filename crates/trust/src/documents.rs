//! Documents for P1 (design 4.3, X-7 as decided, extended by S9) and the
//! sync roots of S9 (4.5): pure path rules, no I/O.
//!
//! A **document** is a file in the versioning scope of `user-files` that is
//! not in `own-files` of the reading tree (the caller applies that part,
//! it depends on the tree), and either
//!
//! - inside an XDG user directory (`DOCUMENTS`, `DESKTOP`, `PICTURES`,
//!   `MUSIC`, `VIDEOS`, `DOWNLOAD`, `PUBLICSHARE`) with no hidden component
//!   below it, or
//! - of a document type anywhere in the home outside hidden directories:
//!   office, PDF, image, audio, video, archive, plain text, Markdown, CSV;
//!
//! and every `**/.env*` file anywhere in the home, hidden directories
//! included (project `.env` files are what infostealers take).
//!
//! The kernel keeps documents by object (`doc_inode`, 4.3); this module is
//! the path test that fills it at the baseline walk and for new and renamed
//! files, and the path test of the group B answering thread, which may only
//! add membership.
//!
//! `~/.config/user-dirs.dirs` is read at the baseline and afterwards only
//! from changes made by non-governed writers ([`UserDirs::apply_change`]); a
//! governed rewrite is ignored (and versioned by the caller) (M4).

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use crate::decide::DocClass;

/// The XDG user directories that hold documents (4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum XdgDir {
    Documents,
    Desktop,
    Pictures,
    Music,
    Videos,
    Download,
    PublicShare,
}

impl XdgDir {
    pub const ALL: [Self; 7] = [
        Self::Documents,
        Self::Desktop,
        Self::Pictures,
        Self::Music,
        Self::Videos,
        Self::Download,
        Self::PublicShare,
    ];

    /// The variable name in `user-dirs.dirs`.
    pub const fn var(self) -> &'static str {
        match self {
            Self::Documents => "XDG_DOCUMENTS_DIR",
            Self::Desktop => "XDG_DESKTOP_DIR",
            Self::Pictures => "XDG_PICTURES_DIR",
            Self::Music => "XDG_MUSIC_DIR",
            Self::Videos => "XDG_VIDEOS_DIR",
            Self::Download => "XDG_DOWNLOAD_DIR",
            Self::PublicShare => "XDG_PUBLICSHARE_DIR",
        }
    }

    /// The `xdg-user-dirs` default below the home.
    pub const fn default_name(self) -> &'static str {
        match self {
            Self::Documents => "Documents",
            Self::Desktop => "Desktop",
            Self::Pictures => "Pictures",
            Self::Music => "Music",
            Self::Videos => "Videos",
            Self::Download => "Downloads",
            Self::PublicShare => "Public",
        }
    }

    fn from_var(var: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|d| d.var() == var)
    }
}

/// Who wrote a new `user-dirs.dirs` (the FID event's pid, classified by the
/// service).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Writer {
    /// A process that is not governed: the change is applied.
    NotGoverned,
    /// A governed process: the change is ignored (M4).
    Governed,
}

/// What [`UserDirs::apply_change`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserDirsChange {
    /// The directories now in force differ from before.
    Applied,
    /// Same directories as before.
    Unchanged,
    /// A governed rewrite: ignored; the caller versions the file.
    IgnoredGoverned,
}

/// The XDG user directories of one home.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserDirs {
    home: PathBuf,
    dirs: BTreeMap<XdgDir, PathBuf>,
}

impl UserDirs {
    /// The `xdg-user-dirs` defaults (`~/Documents`, `~/Desktop`, ...), used
    /// when the file is absent.
    pub fn defaults(home: &Path) -> Self {
        let dirs = XdgDir::ALL
            .into_iter()
            .map(|d| (d, home.join(d.default_name())))
            .collect();
        Self {
            home: home.to_path_buf(),
            dirs,
        }
    }

    /// Parses `user-dirs.dirs` (baseline read). Lines are
    /// `XDG_<NAME>_DIR="$HOME/<path>"` or an absolute path; anything else is
    /// ignored, and a directory the file does not name keeps its default. A
    /// value equal to the home itself (`"$HOME/"`, which `xdg-user-dirs`
    /// writes to disable a directory) disables it: the whole home is never a
    /// user directory (the type rule covers it).
    pub fn parse(home: &Path, text: &str) -> Self {
        let mut out = Self::defaults(home);
        for line in text.lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let Some((var, value)) = line.split_once('=') else {
                continue;
            };
            let Some(dir) = XdgDir::from_var(var.trim()) else {
                continue;
            };
            let Some(value) = value.trim().strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
                continue;
            };
            let path = if let Some(rest) = value.strip_prefix("$HOME") {
                let rest = rest.trim_start_matches('/');
                if rest.is_empty() {
                    out.dirs.remove(&dir);
                    continue;
                }
                home.join(rest)
            } else if value.starts_with('/') {
                PathBuf::from(value)
            } else {
                continue;
            };
            if !normal(&path) || path == home {
                out.dirs.remove(&dir);
                continue;
            }
            out.dirs.insert(dir, path);
        }
        out
    }

    /// A later change of the file (FID event): applied only when the writer
    /// was not governed (M4).
    pub fn apply_change(&mut self, text: &str, writer: Writer) -> UserDirsChange {
        if writer == Writer::Governed {
            return UserDirsChange::IgnoredGoverned;
        }
        let next = Self::parse(&self.home, text);
        if next == *self {
            return UserDirsChange::Unchanged;
        }
        *self = next;
        UserDirsChange::Applied
    }

    /// The directory in force for `dir`, if any.
    pub fn get(&self, dir: XdgDir) -> Option<&Path> {
        self.dirs.get(&dir).map(PathBuf::as_path)
    }

    /// The home these directories belong to.
    pub fn home(&self) -> &Path {
        &self.home
    }

    /// The directories in force.
    pub fn iter(&self) -> impl Iterator<Item = (XdgDir, &Path)> {
        self.dirs.iter().map(|(d, p)| (*d, p.as_path()))
    }

    /// The same directories with each one `resolve` maps (a link followed
    /// to a folder on another disk) replaced by its target; `None` when no
    /// directory changes.
    pub fn resolved(&self, resolve: impl Fn(&Path) -> Option<PathBuf>) -> Option<Self> {
        let mut changed = false;
        let dirs = self
            .dirs
            .iter()
            .map(|(d, p)| {
                let r = resolve(p).filter(|r| r != p && normal(r) && r != &self.home);
                changed |= r.is_some();
                (*d, r.unwrap_or_else(|| p.clone()))
            })
            .collect();
        changed.then(|| Self {
            home: self.home.clone(),
            dirs,
        })
    }

    /// Whether `path` is below the home or one of the directories (which
    /// may lie outside the home).
    pub fn covers(&self, path: &Path) -> bool {
        path.starts_with(&self.home) || self.dirs.values().any(|d| path.starts_with(d))
    }

    /// The directories of `self` that none of `known` has, whatever their
    /// role there: the ones a later change of the file adds, when the
    /// earlier sets are kept (paths only add, M4).
    pub fn dirs_not_in(&self, known: &[&Self]) -> Vec<PathBuf> {
        self.dirs
            .values()
            .filter(|p| !known.iter().any(|k| k.dirs.values().any(|q| q == *p)))
            .cloned()
            .collect()
    }
}

/// An absolute path without `.` or `..` components.
fn normal(p: &Path) -> bool {
    p.is_absolute()
        && p.components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}

/// Document types (4.3; widened by S9 to plain text, Markdown and CSV).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocType {
    Office,
    Pdf,
    Image,
    Audio,
    Video,
    Archive,
    Text,
    Markdown,
    Csv,
}

/// The document type of a file name by its extension (case-insensitive).
pub fn doc_type(name: &str) -> Option<DocType> {
    let (_, ext) = name.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 8 {
        return None;
    }
    let ext = ext.to_ascii_lowercase();
    let t = match ext.as_str() {
        "doc" | "docx" | "docm" | "dot" | "dotx" | "odt" | "ott" | "ods" | "ots" | "odp" | "otp" | "odg" | "xls"
        | "xlsx" | "xlsm" | "xlt" | "xltx" | "ppt" | "pptx" | "pptm" | "pps" | "ppsx" | "rtf" | "pages" | "numbers"
        | "key" | "wpd" | "wps" | "abw" | "gnumeric" | "epub" | "eml" | "msg" => DocType::Office,
        "pdf" => DocType::Pdf,
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "tif" | "tiff" | "webp" | "heic" | "heif" | "avif" | "cr2" | "cr3"
        | "nef" | "arw" | "dng" | "orf" | "rw2" | "raf" | "svg" | "psd" | "xcf" | "kra" => DocType::Image,
        "mp3" | "flac" | "ogg" | "oga" | "opus" | "wav" | "m4a" | "aac" | "wma" | "aiff" | "aif" | "alac" => {
            DocType::Audio
        }
        "mp4" | "mkv" | "avi" | "mov" | "webm" | "wmv" | "m4v" | "mpg" | "mpeg" | "flv" | "3gp" | "ogv" => {
            DocType::Video
        }
        "zip" | "7z" | "rar" | "tar" | "gz" | "tgz" | "bz2" | "tbz" | "tbz2" | "xz" | "txz" | "zst" | "tzst" | "lz"
        | "lzma" | "cab" | "iso" | "cpio" => DocType::Archive,
        "txt" | "text" => DocType::Text,
        "md" | "markdown" => DocType::Markdown,
        "csv" | "tsv" => DocType::Csv,
        _ => return None,
    };
    Some(t)
}

/// Directories below the home outside the versioning scope (the shipped
/// `b0-tuning/mirror-exclusions.toml` defaults, 1.6): `node_modules` and
/// `target` trees at any depth. Hidden trees (`.cache`, `.local/share/Trash`,
/// `.var/app/*/cache`, `snap/*/*/.cache`) are outside the type rule already.
fn outside_scope(components: &[&str]) -> bool {
    let Some((_, dirs)) = components.split_last() else {
        return false;
    };
    dirs.iter().any(|c| *c == "node_modules" || *c == "target")
}

/// A `.env*` file name (`**/.env*`).
fn dotenv(name: &str) -> bool {
    name.starts_with(".env")
}

/// The components of `path` below `base` as strings; `None` when `path` is
/// not below `base` or a component is not UTF-8 or not normal.
fn below<'a>(path: &'a Path, base: &Path) -> Option<Vec<&'a str>> {
    let rel = path.strip_prefix(base).ok()?;
    rel.components()
        .map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect()
}

/// Whether `path` is a document of the home `dirs` belong to (4.3), by path.
///
/// `own_file` is true when the object is in `own-files` of the reading
/// tree. Returns [`DocClass::Doc`] or [`DocClass::None`]; `DocClass::Derived`
/// is a kernel mark, never a path result.
pub fn classify(path: &Path, dirs: &UserDirs, own_file: bool) -> DocClass {
    if own_file || !normal(path) {
        return DocClass::None;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return DocClass::None;
    };
    let in_home = below(path, dirs.home());
    if let Some(c) = &in_home
        && !c.is_empty()
        && dotenv(name)
    {
        return DocClass::Doc;
    }
    // Inside an XDG user directory, no hidden component below it.
    for (_, dir) in dirs.iter() {
        if let Some(c) = below(path, dir)
            && !c.is_empty()
            && !c.iter().any(|s| s.starts_with('.'))
            && !outside_scope(&c)
        {
            return DocClass::Doc;
        }
    }
    // A document type anywhere in the home outside hidden directories.
    if let Some(c) = in_home
        && !c.is_empty()
        && !c.iter().any(|s| s.starts_with('.'))
        && !outside_scope(&c)
        && doc_type(name).is_some()
    {
        return DocClass::Doc;
    }
    DocClass::None
}

// ── Sync roots (S9, 4.5) ────────────────────────────────────────────────────

/// The `syncthing-folders` dynamic extractor of `sync-roots` (1.6).
///
/// The folder roots of Syncthing's `config.xml` (`<folder ... path="...">`),
/// with `~` expanded to `home`. Relative, non-normal and home-equal paths are
/// dropped (a root equal to the home would make every write a send; the
/// home is covered by the document rules instead).
pub fn syncthing_folders(config_xml: &str, home: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut rest = config_xml;
    while let Some(at) = rest.find("<folder") {
        let Some(tail) = rest.get(at + "<folder".len()..) else {
            break;
        };
        let end = tail.find('>').unwrap_or(tail.len());
        let tag = tail.get(..end).unwrap_or_default();
        rest = tail.get(end..).unwrap_or_default();
        // `<folder` must be the whole element name (not `<folders>`).
        if !tag.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(raw) = attr(tag, "path") else {
            continue;
        };
        let value = xml_unescape(&raw);
        let path = if value == "~" {
            home.to_path_buf()
        } else {
            value
                .strip_prefix("~/")
                .map_or_else(|| PathBuf::from(&value), |r| home.join(r))
        };
        let path = PathBuf::from(path.to_string_lossy().trim_end_matches('/'));
        if normal(&path) && path != home && path != Path::new("/") && !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// The value of attribute `name` in the attribute text of one start tag.
fn attr(tag: &str, name: &str) -> Option<String> {
    let mut rest = tag;
    loop {
        let at = rest.find(name)?;
        let before_ok = at == 0 || rest.get(..at).is_some_and(|b| b.ends_with(char::is_whitespace));
        let after = rest.get(at + name.len()..)?.trim_start();
        if before_ok && let Some(v) = after.strip_prefix('=') {
            let v = v.trim_start();
            let quote = v.chars().next()?;
            if quote != '"' && quote != '\'' {
                return None;
            }
            let body = v.get(1..)?;
            let close = body.find(quote)?;
            return body.get(..close).map(str::to_owned);
        }
        rest = rest.get(at + name.len()..)?;
    }
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// The `sync-roots` patterns for dynamic roots (`<root>/**`), for
/// [`crate::objsets::ObjectSets::add_dynamic`].
pub fn root_patterns(roots: &[PathBuf]) -> Vec<String> {
    roots
        .iter()
        .filter_map(|r| r.to_str())
        .map(|r| format!("{}/**", r.trim_end_matches('/')))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    fn home() -> PathBuf {
        PathBuf::from("/home/alice")
    }

    fn doc(p: &str) -> DocClass {
        classify(Path::new(p), &UserDirs::defaults(&home()), false)
    }

    /// Design 10.2 `p1_config_file_read_is_not_document`.
    #[test]
    fn p1_config_file_read_is_not_document() {
        assert_eq!(doc("/home/alice/.config/app/settings.json"), DocClass::None);
        assert_eq!(doc("/home/alice/.bashrc"), DocClass::None);
        assert_eq!(
            doc("/home/alice/.config/app/notes.txt"),
            DocClass::None,
            "hidden directory"
        );
        assert_eq!(doc("/home/alice/project/Cargo.toml"), DocClass::None);
        assert_eq!(doc("/home/alice/project/src/main.rs"), DocClass::None);
        assert_eq!(doc("/etc/passwd"), DocClass::None);
    }

    /// Design 10.2 `p1_dotenv_and_text_are_documents` (S9).
    #[test]
    fn p1_dotenv_and_text_are_documents() {
        assert_eq!(doc("/home/alice/project/.env"), DocClass::Doc);
        assert_eq!(doc("/home/alice/project/.env.local"), DocClass::Doc);
        assert_eq!(
            doc("/home/alice/.config/tool/.env"),
            DocClass::Doc,
            "hidden directories included"
        );
        assert_eq!(doc("/home/alice/notes/todo.txt"), DocClass::Doc);
        assert_eq!(doc("/home/alice/README.md"), DocClass::Doc);
        assert_eq!(doc("/home/alice/data/export.CSV"), DocClass::Doc);
        assert_eq!(doc("/home/alice/scans/a.PDF"), DocClass::Doc);
        assert_eq!(doc("/tmp/.env"), DocClass::None, "outside the home");
    }

    /// A Documents folder that is a link to a second disk is a document
    /// location at its target too.
    #[test]
    fn a_linked_user_directory_is_resolved_to_its_target() {
        let d = UserDirs::defaults(&home());
        assert!(d.resolved(|_| None).is_none());
        let r = d
            .resolved(|p| (p == home().join("Documents")).then(|| PathBuf::from("/data/alice/Documents")))
            .unwrap();
        assert_eq!(r.get(XdgDir::Documents), Some(Path::new("/data/alice/Documents")));
        assert_eq!(r.get(XdgDir::Music), Some(home().join("Music").as_path()));
        assert_eq!(
            classify(Path::new("/data/alice/Documents/tax/2026.bin"), &r, false),
            DocClass::Doc
        );
        assert!(r.covers(Path::new("/data/alice/Documents/x")) && r.covers(&home().join("y")));
        assert!(!d.covers(Path::new("/data/alice/Documents/x")));
        assert!(
            d.resolved(|_| Some(home())).is_none(),
            "the home itself is never a user directory"
        );
    }

    /// A later change adds only the folders no earlier set has; a folder
    /// that moved back, or to another role, is not new.
    #[test]
    fn a_change_of_the_user_directories_adds_only_new_folders() {
        let start = UserDirs::parse(&home(), "XDG_DOCUMENTS_DIR=\"$HOME/Docs\"\n");
        let moved = UserDirs::parse(
            &home(),
            "XDG_DOCUMENTS_DIR=\"$HOME/Papers\"\nXDG_MUSIC_DIR=\"$HOME/Docs\"\n",
        );
        assert_eq!(moved.dirs_not_in(&[&start]), vec![home().join("Papers")]);
        assert_eq!(start.dirs_not_in(&[&start, &moved]), Vec::<PathBuf>::new());
        assert_eq!(UserDirs::defaults(&home()).dirs_not_in(&[]).len(), XdgDir::ALL.len());
    }

    #[test]
    fn xdg_directories_hold_documents_of_any_type() {
        assert_eq!(doc("/home/alice/Documents/tax/2026.bin"), DocClass::Doc);
        assert_eq!(doc("/home/alice/Desktop/whatever"), DocClass::Doc);
        assert_eq!(doc("/home/alice/Downloads/setup.sh"), DocClass::Doc);
        assert_eq!(doc("/home/alice/Public/x"), DocClass::Doc);
        assert_eq!(
            doc("/home/alice/Documents/.hidden/x"),
            DocClass::None,
            "hidden component below"
        );
        assert_eq!(doc("/home/alice/Documents"), DocClass::None, "the directory itself");
    }

    #[test]
    fn hidden_and_out_of_scope_trees_are_not_documents() {
        assert_eq!(doc("/home/alice/.cache/thumb.png"), DocClass::None);
        assert_eq!(doc("/home/alice/web/node_modules/pkg/README.md"), DocClass::None);
        assert_eq!(doc("/home/alice/rust/target/doc/index.md"), DocClass::None);
        assert_eq!(doc("/home/alice/.local/share/Trash/files/a.pdf"), DocClass::None);
    }

    #[test]
    fn own_files_are_not_documents_of_their_tree() {
        let dirs = UserDirs::defaults(&home());
        assert_eq!(
            classify(Path::new("/home/alice/Documents/a.pdf"), &dirs, true),
            DocClass::None
        );
    }

    #[test]
    fn paths_with_dot_components_are_refused() {
        assert_eq!(doc("/home/alice/../alice/Documents/a.pdf"), DocClass::None);
        assert_eq!(doc("relative/a.pdf"), DocClass::None);
    }

    #[test]
    fn user_dirs_file_is_parsed() {
        let text = "# written by xdg-user-dirs-update\n\
                    XDG_DESKTOP_DIR=\"$HOME/Schreibtisch\"\n\
                    XDG_DOCUMENTS_DIR=\"/data/alice/docs\"\n\
                    XDG_MUSIC_DIR=\"$HOME/\"\n\
                    XDG_VIDEOS_DIR=\"$HOME/../bob\"\n\
                    XDG_TEMPLATES_DIR=\"$HOME/Templates\"\n\
                    garbage line\n";
        let dirs = UserDirs::parse(&home(), text);
        assert_eq!(dirs.get(XdgDir::Desktop), Some(Path::new("/home/alice/Schreibtisch")));
        assert_eq!(dirs.get(XdgDir::Documents), Some(Path::new("/data/alice/docs")));
        assert_eq!(dirs.get(XdgDir::Music), None, "$HOME/ disables the directory");
        assert_eq!(dirs.get(XdgDir::Videos), None, "a `..` path is refused");
        assert_eq!(
            dirs.get(XdgDir::Pictures),
            Some(Path::new("/home/alice/Pictures")),
            "default kept"
        );
        assert_eq!(
            classify(Path::new("/data/alice/docs/x.bin"), &dirs, false),
            DocClass::Doc
        );
        assert_eq!(
            classify(Path::new("/home/alice/Schreibtisch/y"), &dirs, false),
            DocClass::Doc
        );
    }

    /// Design 10.2 `p1_user_dirs_rewrite_by_governed_ignored` (M4).
    #[test]
    fn p1_user_dirs_rewrite_by_governed_ignored() {
        let mut dirs = UserDirs::defaults(&home());
        let evil = "XDG_DOCUMENTS_DIR=\"$HOME/nothing-here\"\n";
        assert_eq!(
            dirs.apply_change(evil, Writer::Governed),
            UserDirsChange::IgnoredGoverned
        );
        assert_eq!(dirs.get(XdgDir::Documents), Some(Path::new("/home/alice/Documents")));
        assert_eq!(doc("/home/alice/Documents/secret.bin"), DocClass::Doc);
        let moved = "XDG_DOCUMENTS_DIR=\"$HOME/Dokumente\"\n";
        assert_eq!(dirs.apply_change(moved, Writer::NotGoverned), UserDirsChange::Applied);
        assert_eq!(dirs.get(XdgDir::Documents), Some(Path::new("/home/alice/Dokumente")));
        assert_eq!(dirs.apply_change(moved, Writer::NotGoverned), UserDirsChange::Unchanged);
    }

    #[test]
    fn doc_types_by_extension() {
        assert_eq!(doc_type("a.DOCX"), Some(DocType::Office));
        assert_eq!(doc_type("a.tar.gz"), Some(DocType::Archive));
        assert_eq!(doc_type("a.md"), Some(DocType::Markdown));
        assert_eq!(doc_type("Makefile"), None);
        assert_eq!(doc_type("a."), None);
        assert_eq!(doc_type("a.rs"), None);
    }

    #[test]
    fn syncthing_folders_are_extracted() {
        let xml = r#"<configuration version="37">
            <folders/>
            <folder id="abcd-1234" label="Photos" path="~/Sync/Photos" type="sendreceive">
                <device id="X"></device>
            </folder>
            <folder id="b" path='/srv/share/&amp;team/' type="sendonly"></folder>
            <folder id="c" path="relative/dir"></folder>
            <folder id="d" path="~"></folder>
            <folder id="e" path="/home/alice/../x"></folder>
            <device id="X" name="laptop"></device>
        </configuration>"#;
        let roots = syncthing_folders(xml, &home());
        assert_eq!(
            roots,
            vec![
                PathBuf::from("/home/alice/Sync/Photos"),
                PathBuf::from("/srv/share/&team")
            ]
        );
        assert_eq!(
            root_patterns(&roots),
            vec![
                "/home/alice/Sync/Photos/**".to_owned(),
                "/srv/share/&team/**".to_owned()
            ]
        );
    }
}
