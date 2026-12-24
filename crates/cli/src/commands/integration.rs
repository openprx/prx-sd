use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use anyhow::Context;
use anyhow::Result;

/// File manager integration asset files, embedded at compile time.
#[cfg(target_os = "linux")]
mod assets {
    pub const NAUTILUS_SCRIPT: &str = include_str!("../../../../packaging/filemanager/nautilus/prx-sd-scan");
    pub const DOLPHIN_DESKTOP: &str = include_str!("../../../../packaging/filemanager/dolphin/prx-sd-scan.desktop");
    pub const NEMO_ACTION: &str = include_str!("../../../../packaging/filemanager/nemo/prx-sd-scan.nemo_action");
}

/// Install file manager right-click scan integration for the current platform.
pub fn run(_data_dir: &Path) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        install_linux()?;
    }

    #[cfg(target_os = "macos")]
    {
        install_macos()?;
    }

    #[cfg(target_os = "windows")]
    {
        eprintln!("Windows file manager integration is not yet supported.");
        eprintln!("Please check future releases for Windows Explorer context menu integration.");
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        eprintln!("File manager integration is not supported on this platform.");
    }

    Ok(())
}

/// Install integrations for Linux file managers (Nautilus, Dolphin, Nemo).
#[cfg(target_os = "linux")]
fn install_linux() -> Result<()> {
    let home = std::env::var("HOME").context("HOME environment variable not set")?;
    let home = Path::new(&home);
    let mut installed_any = false;

    // Nautilus (GNOME Files)
    let nautilus_dir = home.join(".local/share/nautilus/scripts");
    if let Err(e) = install_file(&nautilus_dir, "Scan with Sylvode SD", assets::NAUTILUS_SCRIPT, true) {
        tracing::debug!("Skipping Nautilus integration: {e:#}");
    } else {
        eprintln!("  Installed Nautilus (GNOME Files) integration");
        installed_any = true;
        // R4-07: read back new script before removing product-owned legacy entry.
        if nautilus_dir.join("Scan with Sylvode SD").is_file() {
            cleanup_owned_legacy_file(&nautilus_dir.join("Scan with PRX-SD"), &["sd scan", "prx-sd"]);
        }
    }

    // Dolphin (KDE)
    let dolphin_dir = home.join(".local/share/kservices5/ServiceMenus");
    if let Err(e) = install_file(&dolphin_dir, "prx-sd-scan.desktop", assets::DOLPHIN_DESKTOP, false) {
        tracing::debug!("Skipping Dolphin integration: {e:#}");
    } else {
        eprintln!("  Installed Dolphin (KDE) integration");
        installed_any = true;
    }

    // Nemo (Cinnamon)
    let nemo_dir = home.join(".local/share/nemo/actions");
    if let Err(e) = install_file(&nemo_dir, "prx-sd-scan.nemo_action", assets::NEMO_ACTION, false) {
        tracing::debug!("Skipping Nemo integration: {e:#}");
    } else {
        eprintln!("  Installed Nemo (Cinnamon) integration");
        installed_any = true;
    }

    if installed_any {
        eprintln!();
        eprintln!("File manager integration installed successfully.");
        eprintln!("You may need to restart your file manager for changes to take effect.");
    } else {
        eprintln!("No file manager integration directories could be created.");
        eprintln!("Please ensure your HOME directory is writable.");
    }

    // Thunar hint
    eprintln!();
    eprintln!("Note: Thunar (XFCE) requires manual setup via Edit > Configure custom actions.");
    eprintln!("  Name: Scan with Sylvode SD");
    eprintln!("  Command: sd scan %F");

    Ok(())
}

/// Install the macOS Finder Quick Action workflow.
#[cfg(target_os = "macos")]
fn install_macos() -> Result<()> {
    let home = std::env::var("HOME").context("HOME environment variable not set")?;
    let services_dir = Path::new(&home).join("Library/Services");
    let workflow_dir = services_dir.join("Scan with Sylvode SD.workflow/Contents");

    std::fs::create_dir_all(&workflow_dir).context("failed to create workflow directory in ~/Library/Services")?;

    // Write Info.plist
    let info_plist =
        include_str!("../../../../packaging/filemanager/macos/Scan with Sylvode SD.workflow/Contents/Info.plist");
    std::fs::write(workflow_dir.join("Info.plist"), info_plist).context("failed to write Info.plist")?;

    // Write document.wflow
    let document_wflow =
        include_str!("../../../../packaging/filemanager/macos/Scan with Sylvode SD.workflow/Contents/document.wflow");
    std::fs::write(workflow_dir.join("document.wflow"), document_wflow).context("failed to write document.wflow")?;

    // R4-07: verify the new Quick Action exists before removing a product-owned legacy bundle.
    if workflow_dir.join("Info.plist").is_file() && workflow_dir.join("document.wflow").is_file() {
        let legacy_bundle = services_dir.join("Scan with PRX-SD.workflow");
        cleanup_owned_legacy_workflow(&legacy_bundle);
    }

    eprintln!("  Installed Finder Quick Action: \"Scan with Sylvode SD\"");
    eprintln!();
    eprintln!("The action is now available in Finder's right-click menu under Quick Actions.");
    eprintln!("You can also find it in System Settings > Extensions > Finder.");

    Ok(())
}

/// Write a file into the given directory, creating the directory if needed.
#[cfg(target_os = "linux")]
fn install_file(dir: &Path, filename: &str, content: &str, executable: bool) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("failed to create directory {}", dir.display()))?;

    let dest = dir.join(filename);
    std::fs::write(&dest, content).with_context(|| format!("failed to write {}", dest.display()))?;

    if executable {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&dest, perms)
                .with_context(|| format!("failed to set permissions on {}", dest.display()))?;
        }
    }

    Ok(())
}

/// Remove a legacy integration file only if it exists and carries a known product marker (R4-07).
#[allow(dead_code)]
fn cleanup_owned_legacy_file(legacy_path: &Path, markers: &[&str]) -> bool {
    let Ok(content) = std::fs::read_to_string(legacy_path) else {
        return false;
    };
    if markers.iter().any(|m| content.contains(m)) {
        if std::fs::remove_file(legacy_path).is_ok() {
            eprintln!("  Migrated and removed legacy menu entry: {}", legacy_path.display());
            return true;
        }
    } else {
        eprintln!(
            "  warning: legacy file '{}' appears user-modified or foreign; preserved untouched",
            legacy_path.display()
        );
    }
    false
}

/// Remove a legacy macOS Quick Action bundle only if its `document.wflow` belongs to this product (R4-07).
#[allow(dead_code)]
fn cleanup_owned_legacy_workflow(legacy_bundle: &Path) -> bool {
    let wflow = legacy_bundle.join("Contents/document.wflow");
    let Ok(content) = std::fs::read_to_string(&wflow) else {
        return false;
    };
    if content.contains("sd scan") || content.contains("prx-sd") {
        if std::fs::remove_dir_all(legacy_bundle).is_ok() {
            eprintln!(
                "  Migrated and removed legacy Finder Quick Action: {}",
                legacy_bundle.display()
            );
            return true;
        }
    } else {
        eprintln!(
            "  warning: legacy workflow '{}' appears user-modified or foreign; preserved untouched",
            legacy_bundle.display()
        );
    }
    false
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn r4_07_legacy_menu_cleanup_removes_owned_and_preserves_foreign() {
        let dir = tempfile::tempdir().unwrap();
        let owned = dir.path().join("Scan with PRX-SD");
        std::fs::write(&owned, "#!/bin/sh\nsd scan \"$@\"\n").unwrap();
        assert!(cleanup_owned_legacy_file(&owned, &["sd scan", "prx-sd"]));
        assert!(!owned.exists());

        let foreign = dir.path().join("Scan with PRX-SD");
        std::fs::write(&foreign, "#!/bin/sh\necho custom user script\n").unwrap();
        assert!(!cleanup_owned_legacy_file(&foreign, &["sd scan", "prx-sd"]));
        assert!(foreign.exists());
    }
}
