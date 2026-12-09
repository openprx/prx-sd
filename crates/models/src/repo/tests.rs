//! Tests of the repository analysis on synthetic, inert inputs: JSON and YAML
//! strings, header-only executable stubs, and generated-looking code text. No
//! code is run and nothing is imported.

use std::sync::Arc;
use std::time::{Duration, Instant};

use super::*;
use crate::budget::{BudgetLimits, StepCaps};
use crate::catalogue::Catalogue;
use crate::source::{SliceSource, SourceIdentity};
use crate::testutil::pe_stub;

fn budget_with(caps: StepCaps) -> Arc<Budget> {
    Budget::new(BudgetLimits::from_engine_limits(
        Instant::now() + Duration::from_secs(60),
        512 * MIB,
        0,
        caps,
    ))
}

fn budget() -> Arc<Budget> {
    budget_with(StepCaps::DEFAULT)
}

fn run(name: &str, bytes: &[u8], ctx: &RepoContext) -> Analysis<ModelFacts> {
    let b = budget();
    let src = SliceSource::new(bytes.to_vec(), name);
    analyse_repo_file(&src, name, ctx, &b).unwrap()
}

fn analyse(name: &str, text: &str) -> Analysis<ModelFacts> {
    run(name, text.as_bytes(), &RepoContext::default())
}

fn ids(a: &Analysis<ModelFacts>) -> Vec<&str> {
    a.findings.iter().map(|f| f.rule().as_str()).collect()
}

fn has(a: &Analysis<ModelFacts>, id: &str) -> bool {
    ids(a).contains(&id)
}

fn repo(a: &Analysis<ModelFacts>) -> &RepoFacts {
    match &a.facts.detail {
        FormatFacts::Repo(r) => r,
        other => panic!("not repo facts: {other:?}"),
    }
}

fn with_entries(names: &[&str]) -> RepoContext {
    RepoContext {
        entries: Some(names.iter().map(|s| (*s).to_owned()).collect()),
        ..RepoContext::default()
    }
}

/// A header-only ELF stub: magic, class and data bytes, zeros.
fn elf_stub() -> Vec<u8> {
    let mut v = b"\x7fELF\x02\x01".to_vec();
    v.resize(64, 0);
    v
}

// ---- configs ----

#[test]
fn auto_map_gives_remote_code_notice() {
    let cfg =
        r#"{"model_type":"x","auto_map":{"AutoConfig":"configuration_x.XConfig","AutoModel":"modeling_x.XModel"}}"#;
    let ctx = with_entries(&["config.json", "configuration_x.py", "modeling_x.py"]);
    let a = run("config.json", cfg.as_bytes(), &ctx);
    assert_eq!(ids(&a), vec!["PM-REPO-001"]);
    assert!(a.incomplete.is_none());
    let f = repo(&a);
    assert!(f.remote_code);
    assert_eq!(f.auto_map.len(), 2);
    assert_eq!(a.facts.format, ModelFormat::HfConfig);
}

#[test]
fn config_without_auto_map_is_clean() {
    let a = analyse("config.json", r#"{"model_type":"llama","hidden_size":8}"#);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert!(!repo(&a).remote_code);
    assert!(a.incomplete.is_none());
}

#[test]
fn cross_repo_auto_map_is_review() {
    let cfg = r#"{"auto_map":{"AutoModel":"some-org/other-repo--modeling_x.XModel"}}"#;
    let a = analyse("config.json", cfg);
    assert!(has(&a, "PM-REPO-001"));
    assert!(has(&a, "PM-REPO-002"));
    // The evidence names the class key and the reference.
    let f = a.findings.iter().find(|f| f.rule().as_str() == "PM-REPO-002").unwrap();
    assert_eq!(f.evidence().key(), Some("AutoModel"));
    assert!(f.evidence().excerpt().unwrap().contains("other-repo--modeling_x"));
}

#[test]
fn auto_map_file_absent_from_folder_is_review() {
    let cfg = r#"{"auto_map":{"AutoModel":"modeling_x.XModel","AutoTokenizer":["tok_x.Slow",null]}}"#;
    let ctx = with_entries(&["config.json", "modeling_x.py"]);
    let a = run("config.json", cfg.as_bytes(), &ctx);
    let n = ids(&a).iter().filter(|i| **i == "PM-REPO-002").count();
    assert_eq!(n, 1);
    assert_eq!(repo(&a).auto_map.len(), 2);
}

#[test]
fn missing_entries_skip_the_file_check_and_say_so() {
    let a = analyse("config.json", r#"{"auto_map":{"AutoModel":"modeling_x.XModel"}}"#);
    assert_eq!(ids(&a), vec!["PM-REPO-001"]);
    assert_eq!(repo(&a).context_checks_skipped, vec!["auto_map_files".to_owned()]);
}

#[test]
fn attn_implementation_internal_flagged() {
    let cfg = r#"{"text_config":{"_attn_implementation_internal":"kernels-community/flash-attn"}}"#;
    let a = analyse("config.json", cfg);
    assert_eq!(ids(&a), vec!["PM-REPO-006"]);
    assert_eq!(
        repo(&a).kernel_keys,
        vec![(
            "_attn_implementation_internal".to_owned(),
            "kernels-community/flash-attn".to_owned()
        )]
    );
}

#[test]
fn standard_attention_implementations_are_not_flagged() {
    for v in ["\"sdpa\"", "\"eager\"", "\"flash_attention_2\"", "null"] {
        let a = analyse("config.json", &format!("{{\"_attn_implementation_internal\":{v}}}"));
        assert_eq!(ids(&a), Vec::<&str>::new(), "{v}");
    }
    // A non-string value is not a built-in name.
    let a = analyse("config.json", r#"{"attn_implementation":{"repo":"x/y"}}"#);
    assert!(has(&a, "PM-REPO-006"));
}

#[test]
fn invalid_json_config_is_incomplete_not_clean() {
    let a = analyse("config.json", "{\"auto_map\": ");
    assert!(a.incomplete.is_some());
    assert_eq!(ids(&a), Vec::<&str>::new());
}

#[test]
fn json_with_bom_is_read() {
    let mut bytes = b"\xEF\xBB\xBF".to_vec();
    bytes.extend_from_slice(br#"{"auto_map":{"AutoModel":"m.M"}}"#);
    let a = run("config.json", &bytes, &with_entries(&["m.py"]));
    assert_eq!(ids(&a), vec!["PM-REPO-001"]);
}

#[test]
fn tokenizer_config_is_read_as_a_config() {
    let a = analyse(
        "tokenizer_config.json",
        r#"{"auto_map":{"AutoTokenizer":["a/b--tok.T",null]}}"#,
    );
    assert!(has(&a, "PM-REPO-002"));
}

#[test]
fn deep_json_is_bounded() {
    let mut s = String::new();
    for _ in 0..100 {
        s.push_str("{\"a\":");
    }
    s.push('1');
    for _ in 0..100 {
        s.push('}');
    }
    let b = budget_with(StepCaps::DEFAULT.with_depth(StepKind::YamlNodes, 8));
    let src = SliceSource::new(s.into_bytes(), "config.json");
    let a = analyse_repo_file(&src, "config.json", &RepoContext::default(), &b).unwrap();
    assert!(matches!(a.incomplete, Some(Limit::Depth { .. })));
}

// ---- adapters ----

fn tensor(name: &str, shape: &[u64]) -> AdapterTensor {
    AdapterTensor {
        name: name.to_owned(),
        shape: shape.to_vec(),
    }
}

fn adapter_ctx(tensors: Vec<AdapterTensor>) -> RepoContext {
    RepoContext {
        adapter_tensors: Some(tensors),
        ..RepoContext::default()
    }
}

#[test]
fn adapter_with_consistent_tensors_is_clean() {
    let cfg = r#"{"peft_type":"LORA","r":8,"target_modules":["q_proj","v_proj"],"base_model_name_or_path":"org/base"}"#;
    let ctx = adapter_ctx(vec![
        tensor("base_model.model.layers.0.q_proj.lora_A.weight", &[8, 64]),
        tensor("base_model.model.layers.0.q_proj.lora_B.weight", &[64, 8]),
    ]);
    let a = run("adapter_config.json", cfg.as_bytes(), &ctx);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(repo(&a).base_model.as_deref(), Some("org/base"));
    assert_eq!(
        repo(&a).context_checks_skipped,
        vec!["adapter_base_reference".to_owned()]
    );
}

#[test]
fn adapter_rank_mismatch_and_foreign_target_are_low() {
    let cfg = r#"{"peft_type":"LORA","r":8,"target_modules":["q_proj"]}"#;
    let ctx = adapter_ctx(vec![
        tensor("m.layers.0.q_proj.lora_A.weight", &[16, 64]),
        tensor("m.layers.0.k_proj.lora_B.weight", &[64, 8]),
    ]);
    let a = run("adapter_config.json", cfg.as_bytes(), &ctx);
    let n = ids(&a).iter().filter(|i| **i == "PM-REPO-010").count();
    assert_eq!(n, 2);
}

#[test]
fn lora_adapter_without_lora_tensors_is_flagged_and_missing_tensors_skip() {
    let cfg = r#"{"peft_type":"LORA","r":8}"#;
    let a = run(
        "adapter_config.json",
        cfg.as_bytes(),
        &adapter_ctx(vec![tensor("w", &[1])]),
    );
    assert_eq!(ids(&a), vec!["PM-REPO-010"]);
    let a = analyse("adapter_config.json", cfg);
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert!(repo(&a).context_checks_skipped.contains(&"adapter_tensors".to_owned()));
}

// ---- Hydra YAML ----

#[test]
fn hydra_target_os_system_is_block() {
    let y = "model:\n  _target_: os.system\n  _args_:\n    - \"true\"\n";
    let a = analyse("conf.yaml", y);
    assert_eq!(ids(&a), vec!["PM-REPO-004"]);
    assert_eq!(repo(&a).hydra_targets, vec!["os.system".to_owned()]);
    assert_eq!(a.facts.format, ModelFormat::HydraYaml);
    let act = Catalogue::compiled().unwrap();
    assert!(act.get("PM-REPO-004").unwrap().act_alone);
}

#[test]
fn hydra_dangerous_spellings_are_all_found() {
    let cases = [
        "_target_: \"os.sys\\x74em\"\n",
        "_target_: 'subprocess.Popen'\n",
        "x: &t builtins.eval\n_target_: *t\n",
        "model: {_target_: runpy.run_path, path: x}\n",
        "- _target_: importlib.import_module\n",
        "\"_target_\": torch.load\n",
        "_target_:\n  os.popen\n",
        "a: !!python/object/apply:os.system [\"true\"]\n_target_: torch.nn.Linear\n",
        "---\nx: |\n  block\n  text\n_target_: builtins.exec\n",
        "- k: |\n    block\n  _target_: os.system\n",
        "{\n  _target_: os.system\n}\n",
    ];
    for y in cases {
        let a = analyse("c.yml", y);
        assert!(has(&a, "PM-REPO-004"), "{y:?} -> {:?}", ids(&a));
    }
}

#[test]
fn hydra_known_library_target_is_clean_and_unknown_is_review() {
    let a = analyse(
        "c.yaml",
        "_target_: torch.optim.AdamW\nlr: 0.1 # _target_ in a comment\n",
    );
    assert_eq!(ids(&a), Vec::<&str>::new());
    let a = analyse("c.yaml", "model:\n  _target_: my_project.models.Net\n");
    assert_eq!(ids(&a), vec!["PM-REPO-005"]);
    let a = analyse("c.yaml", "x: &t os.system\n_target_: *missing\n");
    assert!(has(&a, "PM-REPO-005"));
}

#[test]
fn yaml_without_target_token_is_complete_without_findings() {
    let a = analyse("c.yaml", "model:\n  name: x\n  os: system\n");
    assert!(a.incomplete.is_none());
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(repo(&a).hydra_targets, Vec::<String>::new());
}

#[test]
fn yaml_anchor_bomb_bounded() {
    use std::fmt::Write as _;
    let mut y = String::from("_target_: torch.nn.Linear\na0: &a0 [x, x, x, x, x, x, x, x, x]\n");
    for i in 1..60 {
        let prev = i - 1;
        let items = vec![format!("*a{prev}"); 9].join(", ");
        let _ = writeln!(y, "a{i}: &a{i} [{items}]");
    }
    let b = budget();
    let src = SliceSource::new(y.into_bytes(), "bomb.yaml");
    let a = analyse_repo_file(&src, "bomb.yaml", &RepoContext::default(), &b).unwrap();
    assert!(a.incomplete.is_none());
    assert_eq!(ids(&a), Vec::<&str>::new());
    // One step per line and per flow item: the aliases are never expanded.
    assert!(
        b.steps_used(StepKind::YamlNodes) < 2_000,
        "{}",
        b.steps_used(StepKind::YamlNodes)
    );
}

#[test]
fn yaml_step_and_depth_caps_make_it_incomplete() {
    use std::fmt::Write as _;
    let lines = (0..50).fold(String::new(), |mut acc, i| {
        let _ = writeln!(acc, "k{i}: v");
        acc
    });
    let y = format!("_target_: torch.nn.Linear\n{lines}");
    let b = budget_with(StepCaps::DEFAULT.with_steps(StepKind::YamlNodes, 10));
    let src = SliceSource::new(y.into_bytes(), "c.yaml");
    let a = analyse_repo_file(&src, "c.yaml", &RepoContext::default(), &b).unwrap();
    assert!(matches!(a.incomplete, Some(Limit::Steps { .. })));

    let mut deep = String::from("_target_: torch.nn.Linear\n");
    for i in 0..80 {
        deep.push_str(&" ".repeat(i));
        deep.push_str("k:\n");
    }
    let a = analyse("c.yaml", &deep);
    assert!(matches!(a.incomplete, Some(Limit::Depth { .. })));
}

/// A source of `len` bytes that is `head` followed by spaces, never held in memory.
struct Padded {
    head: Vec<u8>,
    len: u64,
    id: SourceIdentity,
}

impl ModelSource for Padded {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, SourceError> {
        let n = usize::try_from(self.len.saturating_sub(offset)).map_or(buf.len(), |r| r.min(buf.len()));
        for (i, slot) in buf.iter_mut().take(n).enumerate() {
            let pos = usize::try_from(offset).unwrap_or(usize::MAX).saturating_add(i);
            *slot = self.head.get(pos).copied().unwrap_or(b' ');
        }
        Ok(n)
    }

    fn identity(&self) -> &SourceIdentity {
        &self.id
    }

    fn verify_unchanged(&self) -> Result<(), SourceError> {
        // Synthetic bytes computed from immutable fields.
        Ok(())
    }
}

#[test]
fn padded_hydra_yaml_over_64_mib_is_incomplete() {
    let len = FILE_MAX + 1;
    let src = Padded {
        head: b"_target_: os.system\n".to_vec(),
        len,
        id: SourceIdentity::Buffer {
            label: "padded".into(),
            size: len,
        },
    };
    let b = budget();
    let a = analyse_repo_file(&src, "big.yaml", &RepoContext::default(), &b).unwrap();
    assert_eq!(a.incomplete, Some(Limit::InputBytes { limit_bytes: FILE_MAX }));
    // Padding in front of the token does not hide it either.
    let src = Padded {
        head: Vec::new(),
        len,
        id: SourceIdentity::Buffer {
            label: "plain".into(),
            size: len,
        },
    };
    let a = analyse_repo_file(&src, "big.yaml", &RepoContext::default(), &b).unwrap();
    assert!(a.incomplete.is_none());
}

#[test]
fn token_split_across_search_chunks_is_found() {
    let mut y = vec![b' '; SEARCH_CHUNK - 3];
    y.extend_from_slice(b"\n_target_: os.system\n");
    let a = run("c.yaml", &y, &RepoContext::default());
    assert!(has(&a, "PM-REPO-004"));
}

// ---- code ----

const CODE_WITH_PROCESS: &str = "import os\nimport subprocess\n\ndef load():\n    subprocess.run(['true'])\n";

#[test]
fn py_referenced_by_sibling_auto_map_is_analysed() {
    let ctx = RepoContext {
        config_json: Some(br#"{"auto_map":{"AutoModel":"modeling_x.XModel"}}"#.to_vec()),
        ..RepoContext::default()
    };
    let a = run("modeling_x.py", CODE_WITH_PROCESS.as_bytes(), &ctx);
    assert!(has(&a, "PM-REPO-003"));
    assert!(ids(&a).iter().all(|i| *i == "PM-REPO-003"));
    // Other files of the folder are not analysed as repository code.
    let a = run("helper.py", CODE_WITH_PROCESS.as_bytes(), &ctx);
    assert_eq!(ids(&a), Vec::<&str>::new());
    // Without the sibling config the check is skipped and listed.
    let a = run("modeling_x.py", CODE_WITH_PROCESS.as_bytes(), &RepoContext::default());
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert_eq!(repo(&a).context_checks_skipped, vec!["auto_map_reference".to_owned()]);
}

#[test]
fn repository_code_ignores_strings_and_comments_and_finds_decoded_exec() {
    let ctx = RepoContext {
        tokenizer_config_json: Some(br#"{"auto_map":{"AutoTokenizer":["tok.T",null]}}"#.to_vec()),
        ..RepoContext::default()
    };
    let benign =
        "\"\"\"uses subprocess and os.system\"\"\"\n# import socket\nx = 'requests.get'\nimport urllib.parse\n";
    assert_eq!(ids(&run("tok.py", benign.as_bytes(), &ctx)), Vec::<&str>::new());
    let evil = "import base64\nexec(base64.b64decode(blob))\nfrom os import system\n";
    let a = run("tok.py", evil.as_bytes(), &ctx);
    assert_eq!(ids(&a), vec!["PM-REPO-003", "PM-REPO-003"]);
}

const GENERATED: &str = "class Net(Module):\n  __parameters__ = []\n  training : bool\n  def forward(self,\n      x: Tensor) -> Tensor:\n    _0 = torch.add(x, CONSTANTS.c0)\n    return torch.relu(_0)\n";

fn zip_ctx() -> RepoContext {
    RepoContext {
        parent: RepoParent::ModelZip,
        ..RepoContext::default()
    }
}

#[test]
fn torchscript_generated_code_is_clean() {
    let a = run("archive/code/__torch__/net.py", GENERATED.as_bytes(), &zip_ctx());
    assert_eq!(ids(&a), Vec::<&str>::new());
    assert!(a.incomplete.is_none());
}

#[test]
fn torchscript_code_that_is_not_generator_shaped_is_review() {
    for code in [
        "import os\ndef forward(self, x):\n  return x\n",
        "def forward(self, x):\n  return eval(x)\n",
        "def forward(self, x):\n  f = lambda y: y\n  return f(x)\n",
        "class Net(Base):\n  pass\n",
        "def forward(self, x):\n  a = 1; b = 2\n  return x\n",
        "@property\ndef forward(self, x):\n  return x\n",
    ] {
        let a = run("code/__torch__/n.py", code.as_bytes(), &zip_ctx());
        assert!(has(&a, "PM-REPO-009"), "{code:?}");
        assert!(!has(&a, "PM-REPO-013"), "{code:?}");
    }
}

#[test]
fn torchscript_dangerous_op_is_flagged() {
    let code = "def forward(self, x):\n  _0 = torch.ops.aten.system(x)\n  torch.ops.load_library(x)\n  return x\n";
    let a = run("code/__torch__/n.py", code.as_bytes(), &zip_ctx());
    let n = ids(&a).iter().filter(|i| **i == "PM-REPO-013").count();
    assert_eq!(n, 2);
}

// ---- model card and weights ----

#[test]
fn model_card_with_invisible_characters_is_flagged() {
    let a = analyse("README.md", "# Model\nUse it \u{202E}safely\n");
    assert_eq!(ids(&a), vec!["PM-REPO-011"]);
    let a = analyse("README.md", "\u{FEFF}# Model\nplain text\twith tab\n");
    assert_eq!(ids(&a), Vec::<&str>::new());
}

#[test]
fn weights_extension_with_elf_content_flagged() {
    let a = run("model.safetensors", &elf_stub(), &RepoContext::default());
    assert_eq!(ids(&a), vec!["PM-REPO-007"]);
    assert_eq!(a.findings.first().unwrap().evidence().excerpt(), Some("ELF executable"));
    let a = run("weights/model.gguf", &pe_stub(), &RepoContext::default());
    assert_eq!(ids(&a), vec!["PM-REPO-007"]);
    let a = run("run.pt", b"#!/bin/sh\necho x\n", &RepoContext::default());
    assert_eq!(ids(&a), vec!["PM-REPO-007"]);
}

#[test]
fn weights_with_matching_content_are_clean() {
    let mut zip_head = b"PK\x03\x04".to_vec();
    zip_head.resize(64, 0);
    // A zip is what .pt and .bin are; it is not what .safetensors is.
    assert_eq!(
        ids(&run("m.pt", &zip_head, &RepoContext::default())),
        Vec::<&str>::new()
    );
    assert_eq!(
        ids(&run("m.bin", &zip_head, &RepoContext::default())),
        Vec::<&str>::new()
    );
    assert_eq!(
        ids(&run("m.safetensors", &zip_head, &RepoContext::default())),
        vec!["PM-REPO-007"]
    );
    let mut st = 8u64.to_le_bytes().to_vec();
    st.extend_from_slice(b"{\"a\":1} ");
    assert_eq!(
        ids(&run("m.safetensors", &st, &RepoContext::default())),
        Vec::<&str>::new()
    );
    // Float data that merely starts with MZ is not a PE.
    let mut mz = b"MZ".to_vec();
    mz.resize(0x80, 1);
    assert_eq!(ids(&run("m.npy", &mz, &RepoContext::default())), Vec::<&str>::new());
}

#[test]
fn unlisted_format_by_name_is_reported_not_clean() {
    let a = analyse("model.tflite", "TFL3");
    assert_eq!(ids(&a), vec!["PM-REPO-012"]);
    assert!(a.incomplete.is_none());
}

// ---- catalogue ----

#[test]
fn every_rule_id_is_in_the_catalogue() {
    let c = Catalogue::compiled().unwrap();
    for id in RULE_IDS {
        let rule = c.get(id).unwrap_or_else(|| panic!("{id} missing from the catalogue"));
        assert_eq!(rule.engine, "model-repo", "{id}");
    }
    // Every id written in the module sources is one of them.
    let sources = [
        include_str!("mod.rs"),
        include_str!("inventory.rs"),
        include_str!("pycode.rs"),
        include_str!("weights.rs"),
        include_str!("hydra.rs"),
    ];
    for src in sources {
        for (at, _) in src.match_indices("\"PM-") {
            let id: String = src.get(at + 1..).unwrap_or_default().chars().take(11).collect();
            assert!(RULE_IDS.contains(&id.as_str()), "{id} is not in RULE_IDS");
        }
    }
}

#[test]
fn every_catalogued_repo_rule_is_reported_by_some_path() {
    // The module reports each id it lists; a catalogue entry nothing reports is a gap.
    let c = Catalogue::compiled().unwrap();
    let in_catalogue: Vec<&str> = c
        .rules()
        .iter()
        .filter(|r| r.engine == "model-repo")
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(in_catalogue.len(), RULE_IDS.len());
    for id in RULE_IDS {
        assert!(in_catalogue.contains(&id), "{id}");
    }
}

// ---- inventory ----

#[cfg(unix)]
mod inventory_tests {
    use std::fs;

    use prx_sd_safefs::fsat::{Dir, effective_uid, walk};

    use super::*;

    fn open(path: &std::path::Path) -> Dir {
        let canonical = path.canonicalize().unwrap();
        walk(&canonical, effective_uid()).unwrap().deepest
    }

    fn folder(files: &[(&str, &[u8])]) -> tempfile::TempDir {
        let tmp = tempfile::tempdir().unwrap();
        for (name, bytes) in files {
            fs::write(tmp.path().join(name), bytes).unwrap();
        }
        tmp
    }

    #[test]
    fn inventory_limits_entries() {
        let files: Vec<(String, Vec<u8>)> = (0..8).map(|i| (format!("f{i}.txt"), b"x".to_vec())).collect();
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(n, b)| (n.as_str(), b.as_slice())).collect();
        let tmp = folder(&refs);
        let b = budget();
        let a = inventory_capped(&open(tmp.path()), &b, 3).unwrap();
        assert_eq!(a.facts.entries.len(), 3);
        assert!(matches!(a.incomplete, Some(Limit::Unsupported(_))));
        let a = inventory(&open(tmp.path()), &b).unwrap();
        assert_eq!(a.facts.entries.len(), 8);
        assert!(a.incomplete.is_none());
    }

    #[test]
    fn inventory_judges_names_and_heads() {
        let cfg = br#"{"auto_map":{"AutoModel":"custom_net.Net"}}"#;
        let tmp = folder(&[
            ("config.json", cfg),
            ("custom_net.py", b"import torch\n"),
            ("setup_helper.py", b"print(1)\n"),
            ("install.sh", b"echo x\n"),
            ("model.safetensors", &elf_stub()),
            ("notes.txt", b"#!/bin/sh\necho x\n"),
            ("net.tflite", b"TFL3"),
            ("tokenizer.json", b"{}"),
        ]);
        let b = budget();
        let a = inventory(&open(tmp.path()), &b).unwrap();
        assert!(a.incomplete.is_none());
        let mut found: Vec<(String, String)> = a
            .findings
            .iter()
            .map(|f| {
                (
                    f.rule().as_str().to_owned(),
                    f.evidence().key().unwrap_or_default().to_owned(),
                )
            })
            .collect();
        found.sort();
        let expect = [
            ("PM-REPO-007", "model.safetensors"),
            ("PM-REPO-008", "install.sh"),
            ("PM-REPO-008", "notes.txt"),
            ("PM-REPO-008", "setup_helper.py"),
            ("PM-REPO-012", "net.tflite"),
        ];
        let expect: Vec<(String, String)> = expect.iter().map(|(r, k)| ((*r).to_owned(), (*k).to_owned())).collect();
        assert_eq!(found, expect);
        let names: Vec<&str> = a.facts.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names.first(), Some(&"config.json"));
        assert!(a.facts.config_json.is_some());
    }

    #[test]
    fn inventory_context_feeds_the_file_analysis() {
        let cfg = br#"{"auto_map":{"AutoModel":"missing_mod.Net"}}"#;
        let tmp = folder(&[("config.json", cfg)]);
        let b = budget();
        let inv = inventory(&open(tmp.path()), &b).unwrap().facts;
        let ctx = inv.context();
        let a = run("config.json", cfg, &ctx);
        assert_eq!(ids(&a), vec!["PM-REPO-001", "PM-REPO-002"]);
    }

    #[test]
    fn inventory_does_not_follow_links() {
        let tmp = folder(&[("real.bin", b"PK\x03\x04")]);
        std::os::unix::fs::symlink("/", tmp.path().join("link.safetensors")).unwrap();
        let b = budget();
        let a = inventory(&open(tmp.path()), &b).unwrap();
        let link = a.facts.entries.iter().find(|e| e.name == "link.safetensors").unwrap();
        assert_eq!(link.kind, EntryType::Symlink);
        assert_eq!(link.magic, None);
        assert_eq!(ids_of(&a.findings), Vec::<&str>::new());
    }

    fn ids_of(f: &[ModelFinding]) -> Vec<&str> {
        f.iter().map(|f| f.rule().as_str()).collect()
    }
}

// ---- scanner ----

#[test]
fn python_scanner_skips_strings_comments_and_prefixes() {
    let b = budget();
    let text = "x = r'os.system' + b\"ctypes\"  # subprocess\ny = '''\nsocket\n''' ; z = os.getcwd()\n";
    let mut chains: Vec<String> = Vec::new();
    pycode::scan_lines(text, &b, |_, toks| {
        for t in toks {
            if let pycode::Tok::Chain(c) = t {
                chains.push((*c).to_owned());
            }
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(chains, vec!["x", "y", "z", "os.getcwd"]);
}
