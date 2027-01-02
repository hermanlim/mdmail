//! Local settings for encrypted Files (per computer, not synced): whether new files uploaded
//! from mdmail are encrypted on this device. Kept in a small JSON file in the profile's config
//! folder instead of the synced settings so another client can never silently turn it off or
//! share the flag without the key.
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

const FILE: &str = "encrypted-files.json";

fn path() -> PathBuf { crate::config_dir().join(FILE) }

fn parse(text: &str) -> Option<bool> {
    let v: Value = serde_json::from_str(text).ok()?;
    if v["version"].as_u64() != Some(1) { return None; }
    v["enabled"].as_bool()
}

fn read_at(path: &Path) -> bool {
    std::fs::read_to_string(path).ok().and_then(|t| parse(&t)).unwrap_or(false)
}

/// Whether files uploaded from mdmail on this computer are encrypted before upload.
pub fn enabled() -> bool { read_at(&path()) }

/// Turn client-side file encryption on or off for new uploads. Enabling needs an identity key
/// (S/MIME or OpenPGP, or a generated file key later); existing encrypted files stay encrypted
/// either way. Writes atomically with mode 0600 in the profile's config folder.
pub fn set_enabled(on: bool) -> Result<(), String> {
    if on && crate::smime::load().is_none() && crate::pgp::load_keys().is_empty() {
        return Err("Import your S/MIME key or OpenPGP key before turning on encrypted files; it is the key that unlocks them.".into());
    }
    let path = path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Could not save encrypted-files settings: {e}"))?;
    }
    let text = serde_json::to_string_pretty(&json!({ "version": 1, "enabled": on }))
        .map_err(|e| e.to_string())?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("Could not save encrypted-files settings: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, &path).map_err(|e| format!("Could not save encrypted-files settings: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_versioned_and_fails_safe_off() {
        assert_eq!(parse(r#"{"version":1,"enabled":true}"#), Some(true));
        assert_eq!(parse(r#"{"version":1,"enabled":false}"#), Some(false));
        assert_eq!(parse(r#"{"version":2,"enabled":true}"#), None);
        assert_eq!(parse("not json"), None);
        assert_eq!(parse(r#"{"enabled":true}"#), None);
    }

    #[test]
    fn a_missing_or_bad_file_reads_as_off() {
        let dir = std::env::temp_dir().join(format!("mdmail-ef-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("encrypted-files.json");
        let _ = std::fs::remove_file(&p);
        assert!(!read_at(&p));
        std::fs::write(&p, r#"{"version":1,"enabled":true}"#).unwrap();
        assert!(read_at(&p));
        std::fs::write(&p, "garbage").unwrap();
        assert!(!read_at(&p), "a damaged flag must never turn encryption on");
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_dir(&dir);
    }
}
