//! Loads a minimal plugin written in inline WAT and runs `scan`, proving the
//! wasmtime upgrade compiles, links the host functions and executes guest code.

#![cfg(feature = "wasm-runtime")]

use prx_sd_plugins::PluginHost;
use std::path::PathBuf;

const PLUGIN_WAT: &str = r#"
(module
  (import "env" "report_finding"
    (func $report (param i32 i32 i32 i32 i32)))
  (memory (export "memory") 1)
  (data (i32.const 0) "Test.Marker")
  (data (i32.const 16) "found marker")
  ;; scan(ptr, len) -> score: the first input byte, reported as a finding.
  (func (export "scan") (param $ptr i32) (param $len i32) (result i32)
    (call $report (i32.const 0) (i32.const 11)
      (i32.load8_u (local.get $ptr))
      (i32.const 16) (i32.const 12))
    (i32.load8_u (local.get $ptr))))
"#;

const MANIFEST: &str = r#"{
  "name": "wat-test",
  "version": "0.0.1",
  "author": "test",
  "description": "inline WAT test plugin",
  "wasm_file": "plugin.wasm",
  "platforms": ["all"],
  "file_types": ["all"],
  "min_engine_version": "0.0.0"
}"#;

fn plugin_dir(tag: &str) -> Result<PathBuf, std::io::Error> {
    let dir = std::env::temp_dir().join(format!("prx-sd-plugins-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    std::fs::write(dir.join("plugin.json"), MANIFEST)?;
    std::fs::write(dir.join("plugin.wasm"), PLUGIN_WAT)?;
    Ok(dir)
}

#[test]
fn wat_plugin_loads_and_scans() -> Result<(), Box<dyn std::error::Error>> {
    let dir = plugin_dir("scan")?;
    let host = PluginHost::load(&dir)?;
    assert_eq!(host.info().name, "wat-test");

    let findings = host.scan(&[42, 0, 0], "sample.bin", "all")?;
    std::fs::remove_dir_all(&dir)?;

    assert_eq!(findings.len(), 1);
    let finding = findings.first().ok_or("missing finding")?;
    assert_eq!(finding.threat_name, "Test.Marker");
    assert_eq!(finding.detail, "found marker");
    assert_eq!(finding.score, 42);
    Ok(())
}
