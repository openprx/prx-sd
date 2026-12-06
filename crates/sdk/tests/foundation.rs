//! `SdkPath`, `Sdk::open`, privilege and capabilities.

use std::path::PathBuf;

use prx_sd_sdk::{ErrorCode, Sdk, SdkError, SdkOptions, SdkPath};

mod common;

#[cfg(unix)]
#[test]
fn sdk_path_roundtrips_non_utf8() {
    use std::ffi::OsString;
    use std::os::unix::ffi::{OsStrExt, OsStringExt};

    let raw = b"/tmp/bad\xffname".to_vec();
    let path = SdkPath::from(PathBuf::from(OsString::from_vec(raw.clone())));
    let json = serde_json::to_string(&path).unwrap();
    assert_eq!(json, r#"{"unix_bytes_hex":"2f746d702f626164ff6e616d65"}"#);
    let back: SdkPath = serde_json::from_str(&json).unwrap();
    assert_eq!(back, path);
    assert_eq!(back.as_path().as_os_str().as_bytes(), raw.as_slice());
}

#[test]
fn sdk_path_roundtrips_escape_sequence() {
    let path = SdkPath::from(PathBuf::from("/tmp/\u{1b}[31mred\u{202e}txt"));
    let json = serde_json::to_string(&path).unwrap();
    // Valid Unicode: a plain JSON string, escapes preserved as data.
    assert!(json.starts_with('"'), "{json}");
    let back: SdkPath = serde_json::from_str(&json).unwrap();
    assert_eq!(back, path);
    assert_eq!(back.to_string_lossy(), "/tmp/\u{1b}[31mred\u{202e}txt");
}

#[test]
fn sdk_path_rejects_malformed_hex() {
    assert!(serde_json::from_str::<SdkPath>(r#"{"unix_bytes_hex":"abc"}"#).is_err());
    assert!(serde_json::from_str::<SdkPath>(r#"{"unix_bytes_hex":"zz"}"#).is_err());
}

#[test]
fn open_requires_an_absolute_data_dir_and_creates_nothing() {
    assert!(matches!(
        Sdk::open(SdkOptions::default()),
        Err(SdkError::InvalidInput { field: "data_dir", .. })
    ));
    assert!(matches!(
        Sdk::open(SdkOptions::new("relative/dir")),
        Err(SdkError::InvalidInput { field: "data_dir", .. })
    ));

    let tmp = tempfile::tempdir().unwrap();
    let missing = tmp.path().join("not-yet");
    let sdk = Sdk::open(SdkOptions::new(&missing)).unwrap();
    assert!(!missing.exists());
    assert_eq!(sdk.data_paths().config_file.as_path(), missing.join("config.json"));
    assert_eq!(sdk.data_paths().pid_file.as_path(), missing.join("prx-sd.pid"));
}

#[tokio::test]
async fn capabilities_probe_without_writing() {
    let (_tmp, sdk) = common::sdk();
    let dir = common::data_dir(&sdk);
    let before: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    let caps = sdk.capabilities().await;
    assert!(caps.data_dir_writable);
    assert!(caps.quarantine_readable);
    assert_eq!(caps.privilege, sdk.privilege());
    #[cfg(unix)]
    assert!(matches!(
        caps.privilege,
        prx_sd_sdk::Privilege::Root | prx_sd_sdk::Privilege::User { .. }
    ));
    let after: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
    assert_eq!(before.len(), after.len());
}

#[test]
fn errors_convert_to_dto() {
    let err = SdkError::Busy {
        job: prx_sd_sdk::JobKind::Scan,
    };
    let dto = err.to_dto();
    assert_eq!(dto.code, ErrorCode::Busy);
    assert_eq!(dto.message, "a scan job is already running");
    let json = serde_json::to_value(&dto).unwrap();
    assert_eq!(json.get("code"), Some(&serde_json::json!("busy")));
}
