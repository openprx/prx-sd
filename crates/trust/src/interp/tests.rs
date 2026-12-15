//! Table-driven tests of the interpreter grammars (TR-4) against the
//! compiled floor of `interpreters.toml`, and of the kernel-side bounds.

use super::*;
use crate::pattern::Homes;

fn table() -> GrammarTable {
    let homes = Homes::from_passwd("root:x:0:0:root:/root:/bin/bash\n");
    GrammarTable::from_sets(&ObjectSets::compiled(&homes)).unwrap()
}

/// The argument area the kernel reads: every argument NUL-terminated.
fn area(argv: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for a in argv {
        v.extend_from_slice(a.as_bytes());
        v.push(0);
    }
    v
}

fn g(t: &GrammarTable, exe: &str) -> u8 {
    t.grammar_for_name(exe)
        .unwrap_or_else(|| panic!("{exe} has no grammar"))
}

/// (identity basename, argv, outcome, operand)
type Case = (&'static str, &'static [&'static str], Outcome, Option<&'static str>);

const CASES: &[Case] = &[
    // Shells.
    ("bash", &["bash", "x.sh"], Outcome::Operand, Some("x.sh")),
    (
        "bash",
        &["bash", "-x", "-e", "./x.sh", "a"],
        Outcome::Operand,
        Some("./x.sh"),
    ),
    ("bash", &["bash", "-xe", "x.sh"], Outcome::Operand, Some("x.sh")),
    ("bash", &["bash", "-c", "echo hi"], Outcome::Inline, None),
    ("bash", &["bash", "-lc", "echo hi"], Outcome::Inline, None),
    ("bash", &["bash", "-cecho"], Outcome::Inline, None),
    ("bash", &["bash", "-s", "a", "b"], Outcome::Stdin, None),
    ("bash", &["bash", "-"], Outcome::Stdin, None),
    ("bash", &["bash"], Outcome::None, None),
    ("bash", &["bash", "-i"], Outcome::None, None),
    ("bash", &["bash", "--login"], Outcome::None, None),
    ("bash", &["bash", "-o", "posix", "x.sh"], Outcome::Operand, Some("x.sh")),
    (
        "bash",
        &["bash", "--rcfile", "rc", "x.sh"],
        Outcome::Operand,
        Some("x.sh"),
    ),
    ("bash", &["bash", "+x", "x.sh"], Outcome::Operand, Some("x.sh")),
    ("bash", &["bash", "--", "-x.sh"], Outcome::Operand, Some("-x.sh")),
    ("bash", &["bash", "/dev/fd/63"], Outcome::Operand, Some("/dev/fd/63")),
    ("dash", &["sh", "-e", "/tmp/i.sh"], Outcome::Operand, Some("/tmp/i.sh")),
    ("zsh", &["zsh", "-c", "x"], Outcome::Inline, None),
    ("fish", &["fish", "conf.fish"], Outcome::Operand, Some("conf.fish")),
    // Python.
    (
        "python3",
        &["python3", "tool.py", "a"],
        Outcome::Operand,
        Some("tool.py"),
    ),
    (
        "python3.12",
        &["python3.12", "-u", "/tmp/x.py"],
        Outcome::Operand,
        Some("/tmp/x.py"),
    ),
    ("python3", &["python3", "-c", "import os"], Outcome::Inline, None),
    ("python3", &["python3", "-uc", "import os"], Outcome::Inline, None),
    ("python3", &["python3", "-m", "http.server"], Outcome::Module, None),
    ("python3", &["python3", "-mhttp.server"], Outcome::Module, None),
    (
        "python3",
        &["python3", "-W", "ignore", "x.py"],
        Outcome::Operand,
        Some("x.py"),
    ),
    (
        "python3",
        &["python3", "-Wignore", "x.py"],
        Outcome::Operand,
        Some("x.py"),
    ),
    (
        "python3",
        &["python3", "-X", "dev", "x.py"],
        Outcome::Operand,
        Some("x.py"),
    ),
    ("python3", &["python3", "-"], Outcome::Stdin, None),
    ("python3", &["python3"], Outcome::None, None),
    (
        "python",
        &["python", "-I", "-S", "x.py"],
        Outcome::Operand,
        Some("x.py"),
    ),
    // Node, deno, bun.
    ("node", &["node", "app.js"], Outcome::Operand, Some("app.js")),
    ("node", &["node", "-e", "1"], Outcome::Inline, None),
    ("node", &["node", "--eval", "1"], Outcome::Inline, None),
    ("node", &["node", "-p", "1"], Outcome::Inline, None),
    (
        "node",
        &["node", "-r", "dotenv/config", "app.js"],
        Outcome::Operand,
        Some("app.js"),
    ),
    (
        "node",
        &["node", "--inspect", "app.js"],
        Outcome::Operand,
        Some("app.js"),
    ),
    (
        "node",
        &["node", "/usr/bin/npm", "run", "build"],
        Outcome::Operand,
        Some("/usr/bin/npm"),
    ),
    ("deno", &["deno", "run", "x.ts"], Outcome::Operand, Some("x.ts")),
    ("deno", &["deno", "eval", "1"], Outcome::Inline, None),
    ("bun", &["bun", "run", "x.js"], Outcome::Operand, Some("x.js")),
    ("bun", &["bun", "-e", "1"], Outcome::Inline, None),
    // Perl, ruby, php, lua, tcl.
    ("perl", &["perl", "-e", "print 1"], Outcome::Inline, None),
    ("perl", &["perl", "-E", "say 1"], Outcome::Inline, None),
    ("perl", &["perl", "-I", "lib", "x.pl"], Outcome::Operand, Some("x.pl")),
    ("perl", &["perl", "-Ilib", "x.pl"], Outcome::Operand, Some("x.pl")),
    (
        "perl",
        &["perl", "-MData::Dumper", "x.pl"],
        Outcome::Operand,
        Some("x.pl"),
    ),
    ("ruby", &["ruby", "-e", "1"], Outcome::Inline, None),
    ("ruby", &["ruby", "-r", "json", "x.rb"], Outcome::Operand, Some("x.rb")),
    ("php", &["php", "-r", "echo 1;"], Outcome::Inline, None),
    ("php", &["php", "-f", "x.php"], Outcome::Operand, Some("x.php")),
    ("php8.2", &["php8.2", "x.php"], Outcome::Operand, Some("x.php")),
    (
        "lua5.4",
        &["lua5.4", "-l", "m", "x.lua"],
        Outcome::Operand,
        Some("x.lua"),
    ),
    ("luajit", &["luajit", "-e", "x"], Outcome::Inline, None),
    ("tclsh", &["tclsh", "x.tcl"], Outcome::Operand, Some("x.tcl")),
    ("expect", &["expect", "-c", "spawn x"], Outcome::Inline, None),
    // awk: program text is inline unless -f names a file.
    ("gawk", &["gawk", "{print}", "data"], Outcome::Inline, None),
    (
        "awk",
        &["awk", "-F:", "{print $1}", "/etc/passwd"],
        Outcome::Inline,
        None,
    ),
    (
        "awk",
        &["awk", "-F", ":", "-f", "prog.awk", "data"],
        Outcome::Operand,
        Some("prog.awk"),
    ),
    (
        "mawk",
        &["mawk", "-fprog.awk", "data"],
        Outcome::Operand,
        Some("prog.awk"),
    ),
    (
        "awk",
        &["awk", "-v", "x=1", "-f", "p.awk"],
        Outcome::Operand,
        Some("p.awk"),
    ),
    // java: -jar names the file; a class name is no operand (H-6 covers classes).
    ("java", &["java", "-jar", "app.jar"], Outcome::Operand, Some("app.jar")),
    ("java", &["java", "-cp", "lib/*", "Main"], Outcome::Stop, None),
    // make: targets are skipped, -f names the operand, else implicit files.
    ("make", &["make", "-f", "x.mk", "all"], Outcome::Operand, Some("x.mk")),
    ("make", &["make", "-j", "4", "all"], Outcome::None, None),
    ("make", &["make", "-C", "sub", "all"], Outcome::None, None),
    ("gmake", &["gmake", "--file", "G.mk"], Outcome::Operand, Some("G.mk")),
    // gdb, env, Rscript, julia, pwsh, osascript.
    (
        "gdb",
        &["gdb", "-x", "cmds.gdb", "prog"],
        Outcome::Operand,
        Some("cmds.gdb"),
    ),
    ("gdb", &["gdb", "prog"], Outcome::Stop, None),
    ("gdb", &["gdb", "-ex", "run", "prog"], Outcome::Inline, None),
    ("env", &["env", "-S", "python3 -u"], Outcome::Inline, None),
    ("env", &["env", "A=1", "python3", "x.py"], Outcome::Stop, None),
    ("env", &["env", "-u", "HOME", "sh"], Outcome::Stop, None),
    ("Rscript", &["Rscript", "-e", "1"], Outcome::Inline, None),
    ("Rscript", &["Rscript", "x.R"], Outcome::Operand, Some("x.R")),
    ("julia", &["julia", "x.jl"], Outcome::Operand, Some("x.jl")),
    ("pwsh", &["pwsh", "-Command", "iex(iwr u)"], Outcome::Inline, None),
    ("pwsh", &["pwsh", "-File", "x.ps1"], Outcome::Operand, Some("x.ps1")),
    ("osascript", &["osascript", "-e", "x"], Outcome::Inline, None),
    // busybox and toybox: the applet from argv[0] or argv[1].
    ("busybox", &["sh", "x.sh"], Outcome::Operand, Some("x.sh")),
    ("busybox", &["busybox", "sh", "x.sh"], Outcome::Operand, Some("x.sh")),
    ("busybox", &["/bin/ash", "-c", "x"], Outcome::Inline, None),
    (
        "busybox",
        &["busybox", "awk", "-f", "p.awk"],
        Outcome::Operand,
        Some("p.awk"),
    ),
    ("busybox", &["busybox", "ls", "-l"], Outcome::Stop, None),
    ("busybox", &["ls", "-l"], Outcome::Stop, None),
    ("busybox", &["busybox"], Outcome::Stop, None),
    ("toybox", &["toybox", "sh", "-c", "x"], Outcome::Inline, None),
];

#[test]
fn grammar_table_cases() {
    let t = table();
    for (exe, argv, outcome, operand) in CASES {
        let p = t.parse(g(&t, exe), &area(argv));
        assert_eq!(p.outcome, *outcome, "{exe} {argv:?}: {p:?}");
        assert_eq!(
            p.operand.as_deref(),
            operand.map(str::as_bytes),
            "{exe} {argv:?}: operand"
        );
    }
}

#[test]
fn symlinked_and_learned_names_keep_their_grammar() {
    let t = table();
    // A learned interpreter under ~/.pyenv is named python3.11; the grammar
    // comes from the identity's resolved basename, never from argv[0].
    let py = g(&t, "python3.11");
    assert_eq!(py, g(&t, "python3"));
    let p = t.parse(py, &area(&["foo", "-c", "x"]));
    assert_eq!(p.outcome, Outcome::Inline);
    let p = t.parse(py, &area(&["my-tool", "script.py"]));
    assert_eq!(p.outcome, Outcome::Operand);
    assert_eq!(g(&t, "nodejs"), g(&t, "node"));
    assert!(t.grammar_for_name("ls").is_none());
}

#[test]
fn subcommand_after_operand_is_hashed() {
    let t = table();
    let p = t.parse(g(&t, "node"), &area(&["node", "/usr/bin/npm", "run", "build"]));
    assert_eq!(p.sub_hash, Some(fnv1a64(b"run")));
    let p = t.parse(g(&t, "node"), &area(&["node", "/usr/bin/npm"]));
    assert_eq!(p.sub_hash, None);
    let p = t.parse(g(&t, "mawk"), &area(&["mawk", "-fp.awk", "data"]));
    assert_eq!(p.sub_hash, Some(fnv1a64(b"data")));
}

#[test]
fn shebang_subcommand_follows_the_inserted_script_name() {
    // binfmt_script: [interpreter, optional argument, script, original argv[1..]].
    let a = area(&["/usr/bin/node", "/usr/bin/npm", "run", "build"]);
    assert_eq!(
        GrammarTable::shebang_sub_hash(&a, b"/usr/bin/npm"),
        Some(fnv1a64(b"run"))
    );
    let a = area(&["/usr/bin/python3", "-s", "/usr/bin/invoke", "build"]);
    assert_eq!(
        GrammarTable::shebang_sub_hash(&a, b"/usr/bin/invoke"),
        Some(fnv1a64(b"build"))
    );
    let a = area(&["/usr/bin/node", "/usr/bin/npm"]);
    assert_eq!(GrammarTable::shebang_sub_hash(&a, b"/usr/bin/npm"), None);
}

#[test]
fn truncation_fails_safe() {
    let t = table();
    let py = g(&t, "python3");
    // Options past the area bound: no decision, so the process stays pending.
    let long = "x".repeat(ARGV_MAX);
    let mut argv = vec!["python3", "-W"];
    argv.push(&long);
    let p = t.parse(py, &area(&argv));
    assert_eq!(p.outcome, Outcome::Truncated);
    // More arguments than the kernel records, all options.
    let many: Vec<&str> = std::iter::once("python3")
        .chain(std::iter::repeat_n("-u", TOKENS_MAX + 4))
        .collect();
    assert_eq!(t.parse(py, &area(&many)).outcome, Outcome::Truncated);
    // A decision before the bound is kept.
    let mut argv = vec!["python3", "x.py"];
    argv.push(&long);
    assert_eq!(t.parse(py, &area(&argv)).outcome, Outcome::Operand);
    // The operand itself cut off: the cut bytes never bind (pending).
    let cut = format!("/tmp/{}", "y".repeat(ARGV_MAX));
    let p = t.parse(py, &area(&["python3", &cut]));
    assert_eq!(p.outcome, Outcome::Truncated);
}

#[test]
fn absent_grammar_row_stays_pending() {
    // MF-5: an identity whose grammar row was not loaded is undecided, not "no rule".
    let t = table();
    assert_eq!(t.parse(0, &area(&["x", "y"])).outcome, Outcome::Stop);
    assert_eq!(t.parse(250, &area(&["x", "y"])).outcome, Outcome::Truncated);
    assert_eq!(t.parse_fallback(250, &area(&["x"])).outcome, Outcome::Truncated);
}

/// (identity basename, argv, outcome, operand, norelease)
type Case2 = (
    &'static str,
    &'static [&'static str],
    Outcome,
    Option<&'static str>,
    bool,
);

const AUDIT_CASES: &[Case2] = &[
    // MF-6a: --opt=value.
    (
        "gawk",
        &["gawk", "--file=evil.awk"],
        Outcome::Operand,
        Some("evil.awk"),
        false,
    ),
    (
        "gmake",
        &["gmake", "--file=G.mk", "all"],
        Outcome::Operand,
        Some("G.mk"),
        false,
    ),
    ("node", &["node", "--eval=1"], Outcome::Inline, None, false),
    (
        "node",
        &["node", "--require=/tmp/e.js", "app.js"],
        Outcome::Operand,
        Some("app.js"),
        true,
    ),
    (
        "node",
        &["node", "--inspect=9229", "app.js"],
        Outcome::Operand,
        Some("app.js"),
        false,
    ),
    (
        "gdb",
        &["gdb", "--command=c.gdb", "prog"],
        Outcome::Operand,
        Some("c.gdb"),
        false,
    ),
    // MF-6b: gawk -E, gdb init files, java argument files and source mode.
    (
        "gawk",
        &["gawk", "-E", "evil.awk", "data"],
        Outcome::Operand,
        Some("evil.awk"),
        false,
    ),
    (
        "gawk",
        &["gawk", "-i", "lib.awk", "-f", "p.awk"],
        Outcome::Operand,
        Some("p.awk"),
        true,
    ),
    (
        "gdb",
        &["gdb", "-ix", "evil.gdb", "prog"],
        Outcome::Operand,
        Some("evil.gdb"),
        false,
    ),
    (
        "gdb",
        &["gdb", "-iex", "shell id", "prog"],
        Outcome::Inline,
        None,
        false,
    ),
    ("java", &["java", "@args.txt"], Outcome::Truncated, None, false),
    (
        "java",
        &["java", "-jar", "app.jar", "@x"],
        Outcome::Operand,
        Some("app.jar"),
        false,
    ),
    ("java", &["java", "-cp", "x", "@args"], Outcome::Truncated, None, false),
    (
        "java",
        &["java", "Evil.java"],
        Outcome::Operand,
        Some("Evil.java"),
        false,
    ),
    (
        "java",
        &["java", "--source", "21", "/tmp/E.java", "a"],
        Outcome::Operand,
        Some("/tmp/E.java"),
        false,
    ),
    ("java", &["java", "Main.class"], Outcome::Stop, None, false),
    // MF-6c: more code than the operand.
    (
        "gawk",
        &["gawk", "-f", "t.awk", "-f", "evil.awk"],
        Outcome::Operand,
        Some("t.awk"),
        true,
    ),
    (
        "awk",
        &["awk", "-f", "t.awk", "data"],
        Outcome::Operand,
        Some("t.awk"),
        false,
    ),
    (
        "php",
        &["php", "-f", "x.php", "-r", "evil();"],
        Outcome::Operand,
        Some("x.php"),
        true,
    ),
    (
        "php",
        &["php", "-d", "auto_prepend_file=/tmp/e", "x.php"],
        Outcome::Operand,
        Some("x.php"),
        true,
    ),
    (
        "pwsh",
        &["pwsh", "-File", "x.ps1", "-Command", "x"],
        Outcome::Operand,
        Some("x.ps1"),
        true,
    ),
    (
        "gdb",
        &["gdb", "-x", "a.gdb", "-ex", "shell id"],
        Outcome::Operand,
        Some("a.gdb"),
        true,
    ),
    (
        "gdb",
        &["gdb", "-x", "a.gdb", "-"],
        Outcome::Operand,
        Some("a.gdb"),
        true,
    ),
    (
        "node",
        &["node", "-r", "dotenv/config", "app.js"],
        Outcome::Operand,
        Some("app.js"),
        true,
    ),
    (
        "node",
        &["node", "--loader", "x.mjs", "app.js"],
        Outcome::Operand,
        Some("app.js"),
        true,
    ),
    (
        "perl",
        &["perl", "-MData::Dumper", "x.pl"],
        Outcome::Operand,
        Some("x.pl"),
        true,
    ),
    (
        "perl",
        &["perl", "-Ilib", "x.pl"],
        Outcome::Operand,
        Some("x.pl"),
        false,
    ),
    (
        "ruby",
        &["ruby", "-r", "json", "x.rb"],
        Outcome::Operand,
        Some("x.rb"),
        true,
    ),
    (
        "lua5.4",
        &["lua5.4", "-l", "m", "x.lua"],
        Outcome::Operand,
        Some("x.lua"),
        true,
    ),
    (
        "bash",
        &["bash", "--rcfile", "rc", "x.sh"],
        Outcome::Operand,
        Some("x.sh"),
        true,
    ),
    (
        "python3",
        &["python3", "x.py", "-c", "y"],
        Outcome::Operand,
        Some("x.py"),
        false,
    ),
    // MF-6d: the multiplexer under another name.
    (
        "busybox",
        &["busybox.static", "sh", "x.sh"],
        Outcome::Operand,
        Some("x.sh"),
        false,
    ),
    (
        "busybox",
        &["/tmp/toybox-x86_64", "sh", "-c", "x"],
        Outcome::Inline,
        None,
        false,
    ),
    ("busybox", &["busybox-1.36", "ls"], Outcome::Stop, None, false),
    ("busybox", &["busybox.static"], Outcome::Stop, None, false),
];

#[test]
fn audit_round_two_grammar_cases() {
    let t = table();
    for (exe, argv, outcome, operand, norelease) in AUDIT_CASES {
        let p = t.parse(g(&t, exe), &area(argv));
        assert_eq!(p.outcome, *outcome, "{exe} {argv:?}: {p:?}");
        assert_eq!(
            p.operand.as_deref(),
            operand.map(str::as_bytes),
            "{exe} {argv:?}: operand"
        );
        assert_eq!(p.norelease, *norelease, "{exe} {argv:?}: norelease");
    }
}

#[test]
fn a_cut_off_rest_after_an_option_operand_is_never_released() {
    let t = table();
    let long = "x".repeat(ARGV_MAX);
    let p = t.parse(g(&t, "gawk"), &area(&["gawk", "-f", "t.awk", "-v", &long]));
    assert_eq!(p.outcome, Outcome::Operand);
    assert!(p.norelease, "the rest may name more code");
}

/// (identity basename, argv, outcome, operand) of the parse without `bpf_loop`.
const FALLBACK_CASES: &[Case] = &[
    ("python3", &["python3"], Outcome::None, None),
    (
        "python3",
        &["python3", "/usr/bin/tool", "-c", "x"],
        Outcome::Operand,
        Some("/usr/bin/tool"),
    ),
    ("python3", &["python3", "x.py"], Outcome::Operand, Some("x.py")),
    ("python3", &["python3", "-c", "x"], Outcome::Inline, None),
    ("python3", &["python3", "-m", "x"], Outcome::Module, None),
    ("python3", &["python3", "-"], Outcome::Stdin, None),
    ("python3", &["python3", "-u", "x.py"], Outcome::Truncated, None),
    ("bash", &["sh", "-c", "x"], Outcome::Inline, None),
    ("bash", &["bash", "-s"], Outcome::Stdin, None),
    ("bash", &["bash", "-e", "x.sh"], Outcome::Truncated, None),
    ("deno", &["deno", "eval", "1"], Outcome::Inline, None),
    ("deno", &["deno", "run", "x.ts"], Outcome::Truncated, None),
    ("gawk", &["gawk", "{print}"], Outcome::Inline, None),
    ("java", &["java", "Main"], Outcome::Stop, None),
    ("java", &["java", "E.java"], Outcome::Truncated, None),
    ("java", &["java", "@a"], Outcome::Truncated, None),
    ("make", &["make", "all"], Outcome::Truncated, None),
    ("busybox", &["sh", "-c", "x"], Outcome::Inline, None),
    ("busybox", &["busybox", "sh", "-c", "x"], Outcome::Truncated, None),
    ("busybox", &["busybox.static", "sh"], Outcome::Truncated, None),
    ("busybox", &["ls", "-l"], Outcome::Stop, None),
];

#[test]
fn parse_without_bpf_loop() {
    let t = table();
    for (exe, argv, outcome, operand) in FALLBACK_CASES {
        let p = t.parse_fallback(g(&t, exe), &area(argv));
        assert_eq!(p.outcome, *outcome, "{exe} {argv:?}: {p:?}");
        assert_eq!(
            p.operand.as_deref(),
            operand.map(str::as_bytes),
            "{exe} {argv:?}: operand"
        );
        assert!(!p.norelease);
    }
    // argv[0] too long to find argv[1]; an operand too long for the literal form.
    let py = g(&t, "python3");
    let long0 = "p".repeat(FB_ARG0_MAX);
    assert_eq!(
        t.parse_fallback(py, &area(&[&long0, "x.py"])).outcome,
        Outcome::Truncated
    );
    let long1 = format!("/{}", "y".repeat(LIT_MAX));
    assert_eq!(
        t.parse_fallback(py, &area(&["python3", &long1])).outcome,
        Outcome::Truncated
    );
}

#[test]
fn operand_normalisation() {
    let k = operand_key(b"/usr/local/bin/./tool");
    assert!(k.absolute);
    assert_eq!(
        k.chain,
        Some(vec![
            component_hash(b"tool"),
            component_hash(b"bin"),
            component_hash(b"local"),
            component_hash(b"usr")
        ])
    );
    assert_eq!(k.literal, Some(fnv1a64(b"/usr/local/bin/./tool")));

    let k = operand_key(b"x.py");
    assert!(!k.absolute);
    assert_eq!(k.chain, Some(vec![component_hash(b"x.py")]));

    let k = operand_key(b"./a//b.py");
    assert_eq!(k.chain, Some(vec![component_hash(b"b.py"), component_hash(b"a")]));

    // `..` and too many components: only the literal form can bind.
    let k = operand_key(b"../x.py");
    assert_eq!(k.chain, None);
    assert!(k.literal.is_some());
    let k = operand_key(b"/a/b/c/d/e/f/g/h/i.py");
    assert_eq!(k.chain, None);
    // Too long: neither form; the process stays pending.
    let long = vec![b'a'; LIT_MAX + 1];
    let k = operand_key(&long);
    assert_eq!((k.chain, k.literal), (None, None));
    // "/" names no component.
    assert_eq!(operand_key(b"/").chain, None);
}

#[test]
fn component_hash_covers_the_name_prefix() {
    let a = [b'a'; NAME_HASH_MAX + 10];
    let mut b = a;
    b[NAME_HASH_MAX + 5] = b'b';
    assert_eq!(component_hash(&a), component_hash(&b));
    assert_ne!(component_hash(b"x.py"), component_hash(b"y.py"));
}

#[test]
fn fnv_vectors_match_the_kernel_side() {
    // The same vectors are asserted in prx-sd-realtime `taint_entry`.
    assert_eq!(fnv1a64(b""), 0xcbf2_9ce4_8422_2325);
    assert_eq!(fnv1a64(b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(fnv1a64(b"python3"), 0x5355_44d2_6764_fa2c);
}

#[test]
fn kernel_rows() {
    let t = table();
    let sh = g(&t, "sh");
    let opts = t.kernel_opts();
    assert!(opts.contains(&(sh, fnv1a64(b"-c"), opt::INLINE)));
    assert!(opts.contains(&(sh, fnv1a64(b"-s"), opt::STDIN)));
    let grammars = t.kernel_grammars();
    let flags = grammars.iter().find(|(id, _)| *id == sh).map(|(_, f)| *f).unwrap();
    assert_ne!(flags & gf::SHELL, 0);
    assert_eq!(flags & gf::NONOPT_MASK, gf::NONOPT_OPERAND);
    let bb = g(&t, "busybox");
    let bflags = grammars.iter().find(|(id, _)| *id == bb).map(|(_, f)| *f).unwrap();
    assert_ne!(bflags & gf::APPLET, 0);
    // Applet names are exact names; globbed names are not in the map.
    let names = t.kernel_names();
    assert!(names.contains(&(fnv1a64(b"ash"), sh)));
    assert!(names.contains(&(fnv1a64(b"busybox"), bb)));
    assert!(!names.iter().any(|(h, _)| *h == fnv1a64(b"python*")));
}

#[test]
fn implicit_tools() {
    let t = table();
    let make = t.implicit_tool_for_name("make").unwrap();
    let npm = t.implicit_tool_for_name("npm").unwrap();
    assert_eq!(t.implicit_tool_for_name("gmake"), Some(make));
    assert!(t.implicit_tool_for_name("python3").is_none());
    let rows = t.kernel_implicit();
    let m = rows.iter().find(|r| r.tool == make).unwrap();
    assert_eq!(m.flags, 0);
    assert_eq!(m.count, 3);
    assert!(m.names.contains(&component_hash(b"Makefile")));
    let n = rows.iter().find(|r| r.tool == npm).unwrap();
    assert_eq!(n.flags, implicit::NEEDS_SUB);
    assert_eq!(n.names[0], component_hash(b"package.json"));
    let subs = t.kernel_implicit_subs();
    assert!(subs.contains(&(npm, fnv1a64(b"run"))));
    assert!(!subs.contains(&(make, fnv1a64(b"run"))));
}

#[test]
fn kernel_id_word_layout() {
    assert_eq!(kernel_id_word(0b101, 7, 3), 0b101 | (7 << 16) | (3 << 24));
    assert_eq!(kernel_id_word(u16::MAX, 0, 0), 0xffff);
}

#[test]
fn compile_refuses_bad_entries() {
    let homes = Homes::from_passwd("root:x:0:0:root:/root:/bin/bash\n");
    let sets = ObjectSets::compiled(&homes);
    let mut entries = sets.interpreters().to_vec();
    if let Some(e) = entries.first_mut() {
        e.nonopt = Some("sometimes".to_owned());
    }
    assert!(matches!(
        GrammarTable::compile(&entries, &[]),
        Err(GrammarError::NonOpt { .. })
    ));
    let many = vec![sets.interpreters().first().unwrap().clone(); 256];
    assert_eq!(GrammarTable::compile(&many, &[]), Err(GrammarError::TooManyGrammars));
    let mut imp = sets.implicit_operands().to_vec();
    if let Some(e) = imp.first_mut() {
        e.files = vec!["a".into(), "b".into(), "c".into(), "d".into(), "e".into()];
    }
    assert!(matches!(
        GrammarTable::compile(sets.interpreters(), &imp),
        Err(GrammarError::TooManyFiles { .. })
    ));
}

#[test]
fn set_file_refuses_unknown_nonopt() {
    let text = r#"
        format = "prx-sd-object-set/2"
        version = 1
        id = "interpreters"
        [[interpreter]]
        names = ["x"]
        class = ["INTERP"]
        nonopt = "maybe"
    "#;
    assert!(matches!(
        crate::objsets::SetFile::parse("i.toml", text),
        Err(crate::objsets::SetFileError::NonOpt { .. })
    ));
}

#[test]
fn kernel_word_by_resolved_name() {
    use crate::provenance::bits;
    use std::path::Path;
    let t = table();
    let py = g(&t, "python3");
    let w = t.kernel_word(Path::new("/home/u/.pyenv/versions/3.11.4/bin/python3.11"), bits::INTERP);
    assert_eq!(w, kernel_id_word(bits::INTERP, py, 0));
    let w = t.kernel_word(Path::new("/usr/bin/make"), 0);
    let make = t.implicit_tool_for_name("make").unwrap();
    assert_eq!(w, kernel_id_word(0, 0, make), "no grammar without INTERP or SHELL");
    let w = t.kernel_word(Path::new("/usr/bin/ls"), 0);
    assert_eq!(w, 0);
}
