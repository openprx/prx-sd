//! Text of the protection notices that `sd agent` shows on the desktop,
//! from the same catalogues as the TUI (`locales/<locale>/notices.ftl`).
//! The agent passes the facts of one notice; the locale comes from the
//! environment of the user's session.

use std::path::Path;

use crate::i18n::locale::{LocaleInputs, negotiate};
use crate::i18n::{Catalog, Locale, Msg, msg};
use crate::sanitize::SafeText;
use crate::setup::Env;

/// What default protection did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeKind {
    /// An open or another operation was refused.
    Refused,
    /// A process tree was stopped.
    Stopped,
    /// A change to one file was undone.
    Reverted,
    /// The files a stopped tree changed were put back.
    Restored,
    /// Default protection began protecting (once, after its first start).
    Active,
}

/// The facts of one notice, as the service recorded them.
#[derive(Debug, Clone, Copy)]
pub struct NoticeFacts<'a> {
    /// What happened.
    pub kind: NoticeKind,
    /// The program's path, or empty.
    pub program: &'a str,
    /// The file concerned, or empty.
    pub path: &'a str,
    /// The rule (`A1`..`A6`, `SVC`) or the stop cause (`rule_m`, ...).
    pub rule: &'a str,
    /// Files put back (`Restored`).
    pub count: u64,
    /// The process tree.
    pub tree: u64,
    /// The tree runs code piped straight from the network (`curl … | sh`):
    /// no one program to trust, so the text says what to do instead.
    pub piped: bool,
}

/// Formats notices in one locale.
pub struct NoticeText {
    catalog: Catalog,
    locale: Locale,
}

impl std::fmt::Debug for NoticeText {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoticeText")
            .field("locale", &self.locale.tag())
            .finish_non_exhaustive()
    }
}

impl NoticeText {
    /// The locale of this process's environment (`LC_ALL`, `LC_MESSAGES`,
    /// `LANG`, then the OS locale).
    pub fn from_environment() -> Self {
        let env = Env::from_process();
        let os = sys_locale::get_locale();
        let (locale, _) = negotiate(&LocaleInputs {
            flag: None,
            prefs: None,
            lc_all: env.lc_all.as_deref(),
            lc_messages: env.lc_messages.as_deref(),
            lang: env.lang.as_deref(),
            os: os.as_deref(),
        });
        Self::in_locale(locale)
    }

    /// The locale named by a tag such as `zh-CN` or `en_US.UTF-8`; English
    /// when it has no catalogue.
    pub fn for_tag(tag: &str) -> Self {
        Self::in_locale(crate::i18n::locale::match_locale(tag).unwrap_or(Locale::En))
    }

    /// The tag of the locale in use.
    pub const fn locale_tag(&self) -> &'static str {
        self.locale.tag()
    }

    fn in_locale(locale: Locale) -> Self {
        Self {
            catalog: Catalog::new(),
            locale,
        }
    }

    fn plain(&self, m: &Msg) -> String {
        self.catalog.plain(self.locale, m)
    }

    /// Title and body lines of a notice.
    pub fn text(&self, f: &NoticeFacts<'_>) -> (String, Vec<String>) {
        let program = if f.program.is_empty() {
            SafeText::new(&self.plain(&msg::notices_unknown_program()))
        } else {
            SafeText::from_path(Path::new(f.program))
        };
        let path = SafeText::from_path(Path::new(f.path));
        match f.kind {
            NoticeKind::Refused => {
                let what = match f.rule {
                    "A1" => msg::notices_refused_secrets(&program),
                    "A2" => msg::notices_refused_backups(&program),
                    "A3" => msg::notices_refused_startup(&program),
                    "A5" => msg::notices_refused_kernel(&program),
                    "A6" => msg::notices_refused_security(&program),
                    "SVC" => msg::notices_refused_service(&program),
                    "P1" | "P1S" => msg::notices_refused_send(&program),
                    "UPDATE" => msg::notices_refused_update(&program),
                    _ => msg::notices_refused_other(&program),
                };
                let mut body = vec![self.plain(&what)];
                if !f.path.is_empty() {
                    body.push(self.plain(&msg::notices_refused_object(&path)));
                }
                if f.piped && f.program.is_empty() {
                    body.push(self.plain(&msg::notices_refused_piped()));
                }
                // A flagged update is never offered for trust.
                if !f.program.is_empty() && f.rule != "UPDATE" {
                    let send = f.rule == "P1";
                    let mut command = SafeText::new(if send {
                        "sudo sd trust allow --send "
                    } else {
                        "sudo sd trust allow "
                    });
                    command.append(&SafeText::shell_quoted_path(Path::new(f.program)));
                    body.push(self.plain(&if send {
                        msg::notices_refused_allow_send(&command)
                    } else {
                        msg::notices_refused_allow(&command)
                    }));
                }
                (self.plain(&msg::notices_refused_title()), body)
            }
            NoticeKind::Stopped => {
                let why = match f.rule {
                    "rule_m" => msg::notices_stopped_destroying(&program),
                    "persistence" => msg::notices_stopped_persistence(&program),
                    "rule_k" => msg::notices_stopped_takeover(&program),
                    _ => msg::notices_stopped_other(&program),
                };
                let command = SafeText::new(&format!("sudo sd recover --tree {}", f.tree));
                let body = vec![self.plain(&why), self.plain(&msg::notices_stopped_undo(&command))];
                (self.plain(&msg::notices_stopped_title()), body)
            }
            NoticeKind::Reverted => (
                self.plain(&msg::notices_reverted_title()),
                vec![self.plain(&msg::notices_reverted_body(&program, &path))],
            ),
            NoticeKind::Restored => (
                self.plain(&msg::notices_restored_title()),
                vec![self.plain(&msg::notices_restored_body(f.count, &program))],
            ),
            NoticeKind::Active => (
                self.plain(&msg::notices_active_title()),
                vec![self.plain(&msg::notices_active_body())],
            ),
        }
    }

    /// The button of a notice that offers a grant: its label and whether the
    /// grant is send-only. Only refusals that legitimate programs commonly
    /// meet (an autostart entry, a send after a document read) offer one: a
    /// program refused reading secrets or touching backups, the kernel or
    /// security tools is one click from a stealer's goal, so those keep the
    /// command in the text for whoever knows the program. A script that
    /// sent (`P1S`) could only be trusted whole, not for sending alone, so
    /// it keeps the command too. `None` for every other notice (a flagged
    /// update is never offered for trust).
    pub fn allow_action(&self, f: &NoticeFacts<'_>) -> Option<(String, bool)> {
        if f.kind != NoticeKind::Refused || f.program.is_empty() || !matches!(f.rule, "A3" | "P1") {
            return None;
        }
        let send = f.rule == "P1";
        let label = if send {
            msg::notices_action_allow_send()
        } else {
            msg::notices_action_allow()
        };
        Some((self.plain(&label), send))
    }

    /// The label of the button that trusts every program of `package`, the
    /// installed package the refused program came with.
    pub fn allow_package_action(&self, package: &str) -> String {
        self.plain(&msg::notices_action_allow_package(&SafeText::new(package)))
    }

    /// The line shown after a grant from the button: done, or not.
    pub fn allow_result(&self, program: &str, done: bool) -> String {
        let program = SafeText::new(program);
        self.plain(&if done {
            msg::notices_allow_done(&program)
        } else {
            msg::notices_allow_failed(&program)
        })
    }

    /// Title and body of the notification that sums up `count` notices not
    /// shown one by one.
    pub fn more(&self, count: u64) -> (String, String) {
        (
            self.plain(&msg::notices_more_title()),
            self.plain(&msg::notices_more_body(count)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(kind: NoticeKind, rule: &'static str) -> NoticeFacts<'static> {
        NoticeFacts {
            kind,
            program: "/home/a/Downloads/tool",
            path: "/home/a/.ssh/id_ed25519",
            rule,
            count: 3,
            tree: 7,
            piped: false,
        }
    }

    #[test]
    fn english_notices_name_the_program_and_the_next_step() {
        let t = NoticeText::in_locale(Locale::En);
        let (title, body) = t.text(&facts(NoticeKind::Refused, "A1"));
        assert_eq!(title, "Sylvode SD blocked a program");
        assert_eq!(
            body,
            vec![
                "/home/a/Downloads/tool tried to read your passwords, keys or other secrets.".to_owned(),
                "File: /home/a/.ssh/id_ed25519".to_owned(),
                "If you trust this program: sudo sd trust allow /home/a/Downloads/tool".to_owned(),
            ]
        );
        let (_, body) = t.text(&facts(NoticeKind::Stopped, "rule_m"));
        assert_eq!(
            body.last().map(String::as_str),
            Some("Its changes are being put back. If anything is still missing: sudo sd recover --tree 7")
        );
        let (_, body) = t.text(&facts(NoticeKind::Restored, ""));
        assert_eq!(
            body,
            vec!["3 files changed by /home/a/Downloads/tool were put back.".to_owned()]
        );
        assert_eq!(t.more(1).1, "One more protection notice: sd agent --list");
    }

    #[test]
    fn a_send_refusal_offers_the_send_only_grant() {
        let t = NoticeText::in_locale(Locale::En);
        let send = NoticeFacts {
            path: "",
            ..facts(NoticeKind::Refused, "P1")
        };
        assert_eq!(
            t.text(&send).1,
            vec![
                "/home/a/Downloads/tool read your documents and then tried to send data out.".to_owned(),
                "To let it send what it read: sudo sd trust allow --send /home/a/Downloads/tool".to_owned(),
            ]
        );
        let zh = NoticeText::in_locale(Locale::ZhCn).text(&send).1;
        assert!(
            zh.iter()
                .any(|l| l.ends_with("sudo sd trust allow --send /home/a/Downloads/tool"))
        );
    }

    #[test]
    fn only_refusals_of_a_named_program_offer_the_button() {
        let t = NoticeText::in_locale(Locale::En);
        let named = NoticeFacts {
            program: "/home/a/Downloads/tool",
            ..facts(NoticeKind::Refused, "A3")
        };
        assert_eq!(t.allow_action(&named), Some(("Trust this program…".to_owned(), false)));
        // Secrets, backups, kernel, security tools: no button, the command
        // stays in the text.
        for rule in ["A1", "A2", "A5", "A6", "SVC", "X"] {
            assert_eq!(t.allow_action(&NoticeFacts { rule, ..named }), None, "{rule}");
            assert!(
                t.text(&NoticeFacts { rule, ..named })
                    .1
                    .iter()
                    .any(|l| l.contains("sudo sd trust allow"))
            );
        }
        let send = NoticeFacts { rule: "P1", ..named };
        assert_eq!(t.allow_action(&send), Some(("Let it send…".to_owned(), true)));
        // A script an interpreter ran: the send refusal's text, full trust
        // offered only as a command.
        let script = NoticeFacts {
            rule: "P1S",
            path: "",
            ..named
        };
        assert_eq!(t.allow_action(&script), None);
        assert_eq!(
            t.text(&script).1,
            vec![
                "/home/a/Downloads/tool read your documents and then tried to send data out.".to_owned(),
                "If you trust this program: sudo sd trust allow /home/a/Downloads/tool".to_owned(),
            ]
        );
        assert_eq!(
            t.allow_action(&NoticeFacts {
                rule: "UPDATE",
                ..named
            }),
            None
        );
        assert_eq!(t.allow_action(&NoticeFacts { program: "", ..named }), None);
        assert_eq!(
            t.allow_action(&NoticeFacts {
                kind: NoticeKind::Stopped,
                ..named
            }),
            None
        );
        assert_eq!(
            t.allow_result("/home/a/Downloads/tool", true),
            "/home/a/Downloads/tool is allowed now."
        );
    }

    #[test]
    fn a_flagged_update_names_the_file_and_offers_no_trust() {
        let t = NoticeText::in_locale(Locale::En);
        let update = NoticeFacts {
            program: "/home/a/Applications/app",
            path: "/home/a/Applications/app/lib/new.so",
            ..facts(NoticeKind::Refused, "UPDATE")
        };
        assert_eq!(
            t.text(&update).1,
            vec![
                "An update of /home/a/Applications/app was flagged by the malware scanner; the new file is not trusted."
                    .to_owned(),
                "File: /home/a/Applications/app/lib/new.so".to_owned(),
            ]
        );
    }

    #[test]
    fn a_refusal_without_a_program_or_file_is_one_sentence() {
        let t = NoticeText::in_locale(Locale::En);
        let bare = NoticeFacts {
            program: "",
            path: "",
            ..facts(NoticeKind::Refused, "A6")
        };
        assert_eq!(
            t.text(&bare).1,
            vec!["A program tried to change a security tool.".to_owned()]
        );
    }

    #[test]
    fn chinese_notices_keep_the_commands_untranslated() {
        let t = NoticeText::in_locale(Locale::ZhCn);
        let (title, body) = t.text(&facts(NoticeKind::Refused, "A2"));
        assert_eq!(title, "Sylvode SD 拦截了一个程序");
        assert!(
            body.iter()
                .any(|l| l.ends_with("sudo sd trust allow /home/a/Downloads/tool"))
        );
        let (_, body) = t.text(&facts(NoticeKind::Stopped, "persistence"));
        assert!(body.iter().any(|l| l.ends_with("sudo sd recover --tree 7")));
    }

    /// Code piped from the network has no program to trust: the text says
    /// to save and run the installer as a file instead.
    #[test]
    fn a_piped_refusal_says_what_to_do_instead() {
        let t = NoticeText::in_locale(Locale::En);
        let piped = NoticeFacts {
            program: "",
            path: "",
            piped: true,
            ..facts(NoticeKind::Refused, "A3")
        };
        let body = t.text(&piped).1;
        assert_eq!(body.len(), 2);
        assert!(body.last().is_some_and(|l| l.contains("save it to a file")), "{body:?}");
        assert_eq!(t.allow_action(&piped), None);
        let zh = NoticeText::in_locale(Locale::ZhCn);
        assert_eq!(zh.text(&piped).1.len(), 2);
    }

    #[test]
    fn a_program_name_cannot_inject_shell_text_into_the_allow_line() {
        let t = NoticeText::in_locale(Locale::En);
        let odd = NoticeFacts {
            program: "/tmp/a b;rm -rf ~",
            ..facts(NoticeKind::Refused, "A1")
        };
        let body = t.text(&odd).1;
        assert_eq!(
            body.last().map(String::as_str),
            Some("If you trust this program: sudo sd trust allow '/tmp/a b;rm -rf ~'")
        );
    }

    #[test]
    fn a_tag_selects_its_catalogue() {
        assert_eq!(NoticeText::for_tag("zh_CN.UTF-8").locale_tag(), "zh-CN");
        assert_eq!(NoticeText::for_tag("de_DE").locale_tag(), "en");
    }

    #[test]
    fn every_locale_has_every_notice_message() {
        for locale in [Locale::En, Locale::ZhCn] {
            let t = NoticeText::in_locale(locale);
            for kind in [
                NoticeKind::Refused,
                NoticeKind::Stopped,
                NoticeKind::Reverted,
                NoticeKind::Restored,
                NoticeKind::Active,
            ] {
                let (title, body) = t.text(&facts(kind, "A3"));
                assert!(!title.starts_with("notices-"), "{title}");
                assert!(body.iter().all(|l| !l.starts_with("notices-")), "{body:?}");
            }
        }
    }
}
