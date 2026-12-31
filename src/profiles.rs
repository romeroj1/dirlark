use crate::model::Profile;
use serde::{Deserialize, Serialize};
use std::{fs, io::Write, path::Path};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StoredConfig {
    pub theme: Option<String>,
    pub profiles: Vec<Profile>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigDocument {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    theme: Option<String>,
    profiles: Vec<Profile>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum RawConfig {
    List(Vec<Profile>),
    Document(ConfigDocument),
}

pub fn load_config(path: &Path) -> Result<StoredConfig, String> {
    if !path
        .try_exists()
        .map_err(|_| "Cannot inspect profiles path")?
    {
        return Ok(StoredConfig::default());
    }
    let bytes = fs::read(path).map_err(|_| "Cannot read profiles")?;
    if bytes.len() > 1024 * 1024 {
        return Err("Profiles exceed size limit".into());
    }
    match serde_json::from_slice::<RawConfig>(&bytes)
        .map_err(|_| "Profiles are invalid; original file preserved".to_string())?
    {
        RawConfig::List(profiles) => Ok(StoredConfig {
            theme: None,
            profiles,
        }),
        RawConfig::Document(doc) => Ok(StoredConfig {
            theme: doc.theme,
            profiles: doc.profiles,
        }),
    }
}

pub fn load(path: &Path) -> Result<Vec<Profile>, String> {
    load_config(path).map(|c| c.profiles)
}

/// Read legacy profiles only when the new path is absent. The next explicit
/// profile save writes the new path; the legacy file is never moved or deleted.
pub fn load_config_with_legacy(path: &Path, legacy: Option<&Path>) -> Result<StoredConfig, String> {
    if path
        .try_exists()
        .map_err(|_| "Cannot inspect profiles path")?
    {
        return load_config(path);
    }
    match legacy {
        Some(old) => load_config(old),
        None => load_config(path),
    }
}

pub fn load_with_legacy(path: &Path, legacy: Option<&Path>) -> Result<Vec<Profile>, String> {
    load_config_with_legacy(path, legacy).map(|c| c.profiles)
}

pub fn save(path: &Path, profiles: &[Profile]) -> Result<(), String> {
    let existing_theme = load_config(path).ok().and_then(|c| c.theme);
    save_with_theme(path, profiles, existing_theme.as_deref())
}

pub fn save_with_theme(
    path: &Path,
    profiles: &[Profile],
    theme: Option<&str>,
) -> Result<(), String> {
    let dir = path.parent().ok_or("Invalid profiles path")?;
    fs::create_dir_all(dir).map_err(|_| "Cannot create profiles directory")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|_| "Cannot restrict profiles directory")?;
    }
    let normalized_theme = theme.and_then(|t| match t {
        "dark" | "light" => Some(t.to_string()),
        _ => None,
    });
    let tmp = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|_| "Cannot create profiles file")?;
        let bytes = if let Some(theme) = normalized_theme {
            serde_json::to_vec_pretty(&ConfigDocument {
                theme: Some(theme),
                profiles: profiles.to_vec(),
            })
        } else {
            serde_json::to_vec_pretty(profiles)
        }
        .map_err(|_| "Cannot serialize profiles")?;
        if bytes.len() > 1024 * 1024 {
            return Err("Profiles exceed size limit".into());
        }
        f.write_all(&bytes)
            .and_then(|()| f.sync_all())
            .map_err(|_| "Cannot write profiles")?;
        fs::rename(&tmp, path).map_err(|_| "Cannot atomically replace profiles")?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}
pub fn credential_account(profile: &Profile) -> String {
    // Scope saved credentials to the endpoint and bind identity, not just a mutable profile.
    format!("{}:{}:{}", profile.id, profile.endpoint, profile.bind_dn)
}
pub const CREDENTIALS_UNAVAILABLE: &str = "Credentials cannot be saved: the OS credential service is unavailable. Use a password for this session; no plaintext fallback.";
pub const KEYCHAIN_LOCKED_OR_DENIED: &str = "Saved password in the OS keychain is locked or access was denied; enter a session password or unlock the keychain";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SavedCredentialState {
    Present,
    Missing,
    LockedOrDenied(&'static str),
    StoreUnavailable(&'static str),
}

pub fn credential_status() -> Result<(), String> {
    if keyring::get_default_store().is_some() {
        return Ok(());
    }
    static INITIALIZED: std::sync::OnceLock<Result<(), String>> = std::sync::OnceLock::new();
    INITIALIZED
        .get_or_init(|| {
            #[cfg(test)]
            {
                let store =
                    keyring::mock::Store::new().map_err(|_| CREDENTIALS_UNAVAILABLE.to_string())?;
                keyring::set_default_store(store);
                Ok(())
            }
            #[cfg(not(test))]
            {
                #[cfg(target_os = "macos")]
                let store = apple_native_keyring_store::keychain::Store::new()
                    .map_err(|_| CREDENTIALS_UNAVAILABLE.to_string())?;
                #[cfg(target_os = "windows")]
                let store = windows_native_keyring_store::Store::new()
                    .map_err(|_| CREDENTIALS_UNAVAILABLE.to_string())?;
                #[cfg(target_os = "linux")]
                let store = dbus_secret_service_keyring_store::Store::new()
                    .map_err(|_| CREDENTIALS_UNAVAILABLE.to_string())?;
                keyring::set_default_store(store);
                Ok(())
            }
        })
        .clone()
}
pub const CREDENTIAL_SERVICE: &str = "io.github.romeroj1.dirlark";

/// Detect whether this profile already has an OS keychain entry without touching foreign items.
pub fn probe_saved_password(profile: &Profile) -> SavedCredentialState {
    if profile.bind_dn.is_empty() {
        return SavedCredentialState::Missing;
    }
    if credential_status().is_err() {
        return SavedCredentialState::StoreUnavailable(CREDENTIALS_UNAVAILABLE);
    }
    let account = credential_account(profile);
    match keyring::Entry::new(CREDENTIAL_SERVICE, &account).and_then(|entry| entry.get_password()) {
        Ok(secret) => {
            let _ = zeroize::Zeroizing::new(secret);
            SavedCredentialState::Present
        }
        Err(keyring::Error::NoEntry) => SavedCredentialState::Missing,
        Err(_) => SavedCredentialState::LockedOrDenied(KEYCHAIN_LOCKED_OR_DENIED),
    }
}

/// Public builds use their own namespace and never discover private-build secrets.
pub fn saved_password(profile: &Profile) -> Result<String, String> {
    credential_status()?;
    keyring::Entry::new(CREDENTIAL_SERVICE, &credential_account(profile))
        .and_then(|entry| entry.get_password())
        .map_err(|err| match err {
            keyring::Error::NoEntry if profile.password_saved => {
                "Saved password was not found in the OS keychain; enter a password to connect".into()
            }
            keyring::Error::NoEntry => "No saved password available; enter one to connect".into(),
            _ => "Saved password could not be read from the OS keychain (access denied or keychain locked); enter a password for this session or unlock the keychain".into(),
        })
}

pub fn credential(profile: &Profile) -> Result<keyring::Entry, String> {
    credential_status()?;
    keyring::Entry::new(CREDENTIAL_SERVICE, &credential_account(profile))
        .map_err(|_| CREDENTIALS_UNAVAILABLE.into())
}

/// Release-signing probe: create, read back and delete ONE uniquely named, application-owned
/// entry. It never reads, lists or changes an existing credential and never prints a value.
pub fn keychain_selftest() -> Result<(), String> {
    let profile = Profile {
        endpoint: "ldaps://keychain-selftest.invalid:636".into(),
        bind_dn: "cn=temporary-selftest".into(),
        ..Profile::default()
    };
    selftest_roundtrip(&credential(&profile)?)
}

fn selftest_roundtrip(entry: &keyring::Entry) -> Result<(), String> {
    let secret = zeroize::Zeroizing::new(uuid::Uuid::new_v4().to_string());
    entry
        .set_password(&secret)
        .map_err(|_| "Cannot create temporary native-store entry".to_string())?;
    let retrieved = entry.get_password().map(zeroize::Zeroizing::new);
    let removed = entry.delete_credential();
    removed.map_err(|_| "Temporary native-store entry cleanup failed".to_string())?;
    let retrieved =
        retrieved.map_err(|_| "Native-store read failed; temporary entry deleted".to_string())?;
    if *retrieved != *secret {
        return Err("Native-store roundtrip mismatch; temporary entry deleted".into());
    }
    if !matches!(entry.get_password(), Err(keyring::Error::NoEntry)) {
        return Err("Native store did not confirm deletion".into());
    }
    Ok(())
}

/// Portable profile bundle for share/backup. Never contains passwords or keychain material.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProfileExportBundle {
    pub format: String,
    pub version: u32,
    pub profiles: Vec<Profile>,
}

/// Workbench preferences carried beside profiles in a settings export.
/// Session passwords and OS keychain secrets are never part of this block.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WorkbenchPreferences {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_size: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_attrs: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_log_open: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub show_search_results_in_main: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidebar_collapsed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidebar_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidebar_layout: Option<String>,
}

impl WorkbenchPreferences {
    pub fn validate(&self) -> Result<(), String> {
        if let Some(theme) = &self.theme
            && theme != "dark"
            && theme != "light"
        {
            return Err(format!("Unsupported theme preference '{theme}'"));
        }
        if let Some(size) = self.page_size
            && !(25..=500).contains(&size)
        {
            return Err("page_size must be between 25 and 500".into());
        }
        if let Some(attrs) = &self.default_attrs
            && attrs.len() > 4 * 1024
        {
            return Err("default_attrs exceeds size limit".into());
        }
        if let Some(mode) = &self.sidebar_mode
            && mode != "browse"
            && mode != "search"
        {
            return Err(format!("Unsupported sidebar_mode '{mode}'"));
        }
        if let Some(layout) = &self.sidebar_layout
            && layout != "tree"
            && layout != "flat"
        {
            return Err(format!("Unsupported sidebar_layout '{layout}'"));
        }
        Ok(())
    }
}

/// Full settings bundle: profiles (searches/bookmarks) plus optional workbench preferences.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SettingsExportBundle {
    pub format: String,
    pub version: u32,
    pub profiles: Vec<Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferences: Option<WorkbenchPreferences>,
}

/// Result of importing a settings or legacy profiles JSON document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportedSettings {
    pub profiles: Vec<Profile>,
    pub preferences: Option<WorkbenchPreferences>,
    /// Always true for successful imports: secrets are never present in the payload.
    pub passwords_omitted: bool,
}

pub const PROFILE_EXPORT_FORMAT: &str = "dirlark.profiles";
pub const PROFILE_EXPORT_VERSION: u32 = 1;
pub const SETTINGS_EXPORT_FORMAT: &str = "dirlark.settings";
pub const SETTINGS_EXPORT_VERSION: u32 = 1;
pub const PROFILE_EXPORT_MAX_BYTES: usize = 1024 * 1024;
pub const SETTINGS_CREDENTIALS_WARNING: &str =
    "Passwords are never imported; re-enter credentials and save to the OS keychain if needed";

/// Reject saved-search filters that name credential attributes (same policy as UI save).
pub fn reject_sensitive_saved_searches(profile: &Profile) -> Result<(), String> {
    for search in &profile.saved_searches {
        if crate::audit_log::sensitive_filter(&search.filter) {
            return Err(format!(
                "Saved search '{}' uses a credential-bearing filter; remove it before import/export",
                search.name
            ));
        }
    }
    Ok(())
}

fn profiles_for_export(
    profiles: &[Profile],
    include_saved_items: bool,
) -> Result<Vec<Profile>, String> {
    let mut exported = Vec::with_capacity(profiles.len());
    for profile in profiles {
        profile.validate()?;
        reject_sensitive_saved_searches(profile)?;
        let mut p = profile.clone();
        p.password_saved = false;
        if !include_saved_items {
            p.saved_searches.clear();
            p.bookmarks.clear();
        }
        exported.push(p);
    }
    Ok(exported)
}

fn refuse_password_fields(text: &str) -> Result<(), String> {
    if text.to_ascii_lowercase().contains("password")
        && text
            .lines()
            .any(|line| line.contains("\"password\"") && !line.contains("password_saved"))
    {
        return Err("Refusing to export: unexpected password field".into());
    }
    Ok(())
}

fn finalize_export_text(text: String, kind: &str) -> Result<String, String> {
    if text.len() > PROFILE_EXPORT_MAX_BYTES {
        return Err(format!("{kind} export exceeds size limit"));
    }
    refuse_password_fields(&text)?;
    Ok(text)
}

fn validate_imported_profiles(profiles: Vec<Profile>) -> Result<Vec<Profile>, String> {
    if profiles.len() > 256 {
        return Err("Profile import exceeds 256 profiles".into());
    }
    let mut out = Vec::with_capacity(profiles.len());
    let mut seen = std::collections::BTreeSet::new();
    for mut profile in profiles {
        profile.password_saved = false;
        profile.validate()?;
        reject_sensitive_saved_searches(&profile)?;
        if !seen.insert(profile.id) {
            // Collision: assign a fresh id so import does not clobber an existing row by accident.
            profile.id = uuid::Uuid::new_v4();
            seen.insert(profile.id);
        }
        if profile.saved_searches.len() > 100 {
            return Err("Imported profile has too many saved searches".into());
        }
        if profile.bookmarks.len() > 500 {
            return Err("Imported profile has too many bookmarks".into());
        }
        out.push(profile);
    }
    Ok(out)
}

/// Serialize profiles for export. Forces `password_saved=false` so imports never imply secrets.
pub fn export_profiles_json(
    profiles: &[Profile],
    include_saved_items: bool,
) -> Result<String, String> {
    let bundle = ProfileExportBundle {
        format: PROFILE_EXPORT_FORMAT.into(),
        version: PROFILE_EXPORT_VERSION,
        profiles: profiles_for_export(profiles, include_saved_items)?,
    };
    let text =
        serde_json::to_string_pretty(&bundle).map_err(|_| "Cannot serialize profile export")?;
    finalize_export_text(text, "Profile")
}

/// Serialize full settings (profiles + workbench preferences). Never includes secrets.
pub fn export_settings_json(
    profiles: &[Profile],
    preferences: &WorkbenchPreferences,
    include_saved_items: bool,
) -> Result<String, String> {
    preferences.validate()?;
    let bundle = SettingsExportBundle {
        format: SETTINGS_EXPORT_FORMAT.into(),
        version: SETTINGS_EXPORT_VERSION,
        profiles: profiles_for_export(profiles, include_saved_items)?,
        preferences: Some(preferences.clone()),
    };
    let text =
        serde_json::to_string_pretty(&bundle).map_err(|_| "Cannot serialize settings export")?;
    finalize_export_text(text, "Settings")
}

/// Parse and validate an exported profile JSON bundle. Rejects non-`ldaps://` endpoints.
pub fn import_profiles_json(text: &str) -> Result<Vec<Profile>, String> {
    Ok(import_settings_json(text)?.profiles)
}

/// Parse settings JSON (`dirlark.settings`) or legacy profile JSON (`dirlark.profiles`).
pub fn import_settings_json(text: &str) -> Result<ImportedSettings, String> {
    if text.len() > PROFILE_EXPORT_MAX_BYTES {
        return Err("Settings import exceeds size limit".into());
    }
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| "Settings import JSON is invalid or uses an unsupported shape".to_string())?;
    let format = value.get("format").and_then(|v| v.as_str()).unwrap_or("");
    match format {
        SETTINGS_EXPORT_FORMAT => {
            let bundle: SettingsExportBundle = serde_json::from_value(value).map_err(|_| {
                "Settings import JSON is invalid or uses an unsupported shape".to_string()
            })?;
            if bundle.version == 0 || bundle.version > SETTINGS_EXPORT_VERSION {
                return Err(format!(
                    "Unsupported settings export version {}",
                    bundle.version
                ));
            }
            if let Some(prefs) = &bundle.preferences {
                prefs.validate()?;
            }
            Ok(ImportedSettings {
                profiles: validate_imported_profiles(bundle.profiles)?,
                preferences: bundle.preferences,
                passwords_omitted: true,
            })
        }
        PROFILE_EXPORT_FORMAT => {
            let bundle: ProfileExportBundle = serde_json::from_value(value).map_err(|_| {
                "Profile import JSON is invalid or uses an unsupported shape".to_string()
            })?;
            if bundle.version == 0 || bundle.version > PROFILE_EXPORT_VERSION {
                return Err(format!(
                    "Unsupported profile export version {}",
                    bundle.version
                ));
            }
            Ok(ImportedSettings {
                profiles: validate_imported_profiles(bundle.profiles)?,
                preferences: None,
                passwords_omitted: true,
            })
        }
        other => Err(format!("Unsupported settings export format '{other}'")),
    }
}

/// Read a local settings/profile JSON file with size and UTF-8 checks.
pub fn read_settings_file(path: &Path) -> Result<String, String> {
    let bytes = fs::read(path).map_err(|_| "Cannot read settings file; check the path")?;
    if bytes.len() > PROFILE_EXPORT_MAX_BYTES {
        return Err("Settings file exceeds size limit".into());
    }
    String::from_utf8(bytes).map_err(|_| "Settings file is not valid UTF-8".into())
}

/// Merge imported profiles into `existing` by id (replace) or append. Never copies secrets.
pub fn merge_imported_profiles(existing: &mut Vec<Profile>, imported: Vec<Profile>) {
    for mut incoming in imported {
        incoming.password_saved = false;
        if let Some(slot) = existing.iter_mut().find(|p| p.id == incoming.id) {
            *slot = incoming;
        } else {
            existing.push(incoming);
        }
    }
}

pub fn delete_saved_password(profile: &Profile) -> Result<bool, String> {
    credential_status()?;
    let account = credential_account(profile);
    let entry = keyring::Entry::new(CREDENTIAL_SERVICE, &account)
        .map_err(|_| CREDENTIALS_UNAVAILABLE.to_string())?;
    let removed = match entry.delete_credential() {
        Ok(()) => true,
        Err(keyring::Error::NoEntry) => false,
        Err(_) => {
            return Err(
                "Could not remove the saved password from the OS keychain (access denied or keychain locked)"
                    .to_string(),
            );
        }
    };
    match entry.get_password() {
        Err(keyring::Error::NoEntry) => Ok(removed),
        Ok(secret) => {
            let _ = zeroize::Zeroizing::new(secret);
            Err(
                "Saved password could not be removed from the OS keychain; entry is still present"
                    .into(),
            )
        }
        Err(_) => Err(
            "Could not verify saved password removal in the OS keychain (access denied or keychain locked)"
                .into(),
        ),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_profiles_preserve_identity_and_original_until_explicit_save() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old/profiles.json");
        let new = dir.path().join("new/profiles.json");
        let profile = Profile::default();
        save(&old, std::slice::from_ref(&profile)).unwrap();
        let original = fs::read(&old).unwrap();
        let loaded = load_with_legacy(&new, Some(&old)).unwrap();
        assert!(loaded == vec![profile]);
        assert!(!new.exists());
        save(&new, &loaded).unwrap();
        assert!(load_with_legacy(&new, Some(&old)).unwrap() == loaded);
        assert_eq!(fs::read(old).unwrap(), original);
    }
    #[test]
    fn new_profiles_win_and_corruption_never_falls_back() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old.json");
        let new = dir.path().join("new.json");
        save(&old, &[Profile::default()]).unwrap();
        save(&new, &[]).unwrap();
        assert!(load_with_legacy(&new, Some(&old)).unwrap().is_empty());
        fs::write(&new, b"invalid").unwrap();
        assert!(load_with_legacy(&new, Some(&old)).is_err());
        assert_eq!(fs::read(new).unwrap(), b"invalid");
    }
    #[test]
    fn private_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("profiles.json");
        let profile = Profile::default();
        save(&p, std::slice::from_ref(&profile)).unwrap();
        assert!(load(&p).unwrap() == vec![profile]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }
    #[test]
    fn changed_endpoint_or_identity_never_reuses_credential() {
        let mut p = Profile::default();
        let original = credential_account(&p);
        p.endpoint = "ldaps://other.example:636".into();
        assert_ne!(original, credential_account(&p));
        p = Profile::default();
        let original = credential_account(&p);
        p.bind_dn = "cn=other,dc=example".into();
        assert_ne!(original, credential_account(&p));
    }
    #[test]
    fn corrupt_data_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("profiles.json");
        fs::write(&p, b"broken").unwrap();
        assert!(load(&p).is_err());
        assert_eq!(fs::read(p).unwrap(), b"broken");
    }
    #[test]
    fn theme_and_password_saved_flag_persist_without_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("profiles.json");
        let profile = Profile {
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            password_saved: true,
            ..Profile::default()
        };
        save_with_theme(&p, std::slice::from_ref(&profile), Some("dark")).unwrap();
        let loaded = load_config(&p).unwrap();
        assert_eq!(loaded.theme.as_deref(), Some("dark"));
        assert_eq!(loaded.profiles, vec![profile.clone()]);
        // Subsequent plain save preserves the existing theme preference.
        save(&p, std::slice::from_ref(&profile)).unwrap();
        assert_eq!(load_config(&p).unwrap().theme.as_deref(), Some("dark"));
    }
    #[test]
    fn keychain_selftest_roundtrips_and_leaves_nothing_behind() {
        keychain_selftest().unwrap();
        let existing = Profile::default();
        credential(&existing)
            .unwrap()
            .set_password("keep-me")
            .unwrap();
        keychain_selftest().unwrap();
        assert_eq!(
            saved_password(&Profile {
                password_saved: true,
                ..existing
            })
            .unwrap(),
            "keep-me"
        );
    }
    #[test]
    fn keychain_selftest_reports_failures_without_values() {
        credential_status().unwrap();
        let entry = credential(&Profile::default()).unwrap();
        let mock: &keyring::mock::Cred = entry.as_any().downcast_ref().unwrap();
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        let error = selftest_roundtrip(&entry).unwrap_err();
        assert_eq!(error, "Cannot create temporary native-store entry");
    }
    #[test]
    fn profile_export_import_round_trip_never_exports_secrets() {
        let profile = Profile {
            name: "Lab".into(),
            endpoint: "ldaps://directory.example.org:636".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            password_saved: true,
            saved_searches: vec![crate::model::SavedSearch {
                name: "people".into(),
                base: "ou=people,dc=example,dc=org".into(),
                filter: "(uid=*)".into(),
                attrs: "cn,mail".into(),
                scope: 2,
                policy: Default::default(),
            }],
            bookmarks: vec!["ou=people,dc=example,dc=org".into()],
            ..Profile::default()
        };
        let json = export_profiles_json(std::slice::from_ref(&profile), true).unwrap();
        assert!(json.contains("dirlark.profiles"));
        assert!(
            json.contains("\"password_saved\": false") || json.contains("\"password_saved\":false")
        );
        assert!(!json.contains("synthetic"));
        assert!(!json.to_ascii_lowercase().contains("\"password\":"));
        let imported = import_profiles_json(&json).unwrap();
        assert_eq!(imported.len(), 1);
        assert!(!imported[0].password_saved);
        assert_eq!(imported[0].saved_searches.len(), 1);
        assert_eq!(imported[0].bookmarks.len(), 1);

        let without_items = export_profiles_json(std::slice::from_ref(&profile), false).unwrap();
        let stripped = import_profiles_json(&without_items).unwrap();
        assert!(stripped[0].saved_searches.is_empty());
        assert!(stripped[0].bookmarks.is_empty());
    }

    #[test]
    fn profile_import_rejects_plain_ldap_and_oversize() {
        let bad = r#"{
          "format":"dirlark.profiles",
          "version":1,
          "profiles":[{"id":"00000000-0000-0000-0000-000000000001","name":"x","endpoint":"ldap://insecure.example:389","base_dn":"","bind_dn":"","ca_bundle":""}]
        }"#;
        assert!(
            import_profiles_json(bad)
                .unwrap_err()
                .to_ascii_lowercase()
                .contains("ldap")
        );
        let huge = "x".repeat(PROFILE_EXPORT_MAX_BYTES + 1);
        assert!(import_profiles_json(&huge).is_err());
    }

    #[test]
    fn merge_imported_profiles_replaces_by_id_without_secrets() {
        let mut existing = vec![Profile {
            name: "Old".into(),
            password_saved: true,
            ..Profile::default()
        }];
        let id = existing[0].id;
        let incoming = vec![Profile {
            id,
            name: "New".into(),
            endpoint: "ldaps://other.example.org:636".into(),
            password_saved: true,
            ..Profile::default()
        }];
        merge_imported_profiles(&mut existing, incoming);
        assert_eq!(existing.len(), 1);
        assert_eq!(existing[0].name, "New");
        assert!(!existing[0].password_saved);
    }

    #[test]
    fn mock_keyring_create_read_delete_and_missing_or_denied_errors() {
        credential_status().unwrap();
        let mut profile = Profile {
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            password_saved: false,
            ..Profile::default()
        };
        assert_eq!(
            probe_saved_password(&profile),
            SavedCredentialState::Missing
        );
        assert_eq!(
            saved_password(&profile).unwrap_err(),
            "No saved password available; enter one to connect"
        );
        profile.password_saved = true;
        assert_eq!(
            saved_password(&profile).unwrap_err(),
            "Saved password was not found in the OS keychain; enter a password to connect"
        );
        let entry = credential(&profile).unwrap();
        entry.set_password("synthetic-keychain-secret").unwrap();
        assert_eq!(
            probe_saved_password(&profile),
            SavedCredentialState::Present
        );
        assert_eq!(
            saved_password(&profile).unwrap(),
            "synthetic-keychain-secret"
        );
        // Simulate locked/denied keychain on probe, read, and delete.
        let mock: &keyring::mock::Cred = entry.as_any().downcast_ref().unwrap();
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        assert_eq!(
            probe_saved_password(&profile),
            SavedCredentialState::LockedOrDenied(KEYCHAIN_LOCKED_OR_DENIED)
        );
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        assert!(
            saved_password(&profile)
                .unwrap_err()
                .contains("access denied or keychain locked")
        );
        mock.set_error(keyring::Error::NoStorageAccess(Box::new(
            std::io::Error::other("keychain locked"),
        )));
        assert_eq!(
            delete_saved_password(&profile).unwrap_err(),
            "Could not remove the saved password from the OS keychain (access denied or keychain locked)"
        );
        // Secret is still present because delete failed; after transient error clears,
        // deleting removes the credential (Ok(true)), and a second delete reports nothing to forget (Ok(false)).
        assert_eq!(
            saved_password(&profile).unwrap(),
            "synthetic-keychain-secret"
        );
        assert!(delete_saved_password(&profile).unwrap());
        assert!(!delete_saved_password(&profile).unwrap());
        assert_eq!(
            probe_saved_password(&profile),
            SavedCredentialState::Missing
        );
        assert!(
            saved_password(&profile)
                .unwrap_err()
                .contains("not found in the OS keychain")
        );
    }

    #[test]
    fn review_profile_import_export_cannot_roundtrip_credential_filters() {
        let profile = Profile {
            saved_searches: vec![crate::model::SavedSearch {
                name: "query".into(),
                base: "dc=example,dc=org".into(),
                filter: "(userPassword=synthetic-profile-secret)".into(),
                attrs: "cn".into(),
                scope: 2,
                policy: Default::default(),
            }],
            ..Default::default()
        };
        let bundle = ProfileExportBundle {
            format: PROFILE_EXPORT_FORMAT.into(),
            version: PROFILE_EXPORT_VERSION,
            profiles: vec![profile],
        };
        let text = serde_json::to_string(&bundle).unwrap();
        assert!(
            import_profiles_json(&text).is_err(),
            "credential filter must be rejected on import"
        );
        let profile = Profile {
            saved_searches: vec![crate::model::SavedSearch {
                name: "query".into(),
                base: "dc=example,dc=org".into(),
                filter: "(userPassword=synthetic-profile-secret)".into(),
                attrs: "cn".into(),
                scope: 2,
                policy: Default::default(),
            }],
            ..Default::default()
        };
        assert!(
            export_profiles_json(&[profile], true).is_err(),
            "credential filter must be rejected on export"
        );
    }

    #[test]
    fn settings_export_import_round_trip_includes_preferences_without_secrets() {
        let profile = Profile {
            name: "Lab".into(),
            endpoint: "ldaps://directory.example.org:636".into(),
            bind_dn: "uid=alice,dc=example,dc=org".into(),
            password_saved: true,
            saved_searches: vec![crate::model::SavedSearch {
                name: "people".into(),
                base: "ou=people,dc=example,dc=org".into(),
                filter: "(uid=*)".into(),
                attrs: "cn,mail".into(),
                scope: 2,
                policy: Default::default(),
            }],
            bookmarks: vec!["ou=people,dc=example,dc=org".into()],
            ..Profile::default()
        };
        let preferences = WorkbenchPreferences {
            theme: Some("dark".into()),
            page_size: Some(150),
            default_attrs: Some("cn,mail".into()),
            operation_log_open: Some(true),
            show_search_results_in_main: Some(true),
            sidebar_collapsed: Some(false),
            sidebar_mode: Some("search".into()),
            sidebar_layout: Some("flat".into()),
        };
        let json =
            export_settings_json(std::slice::from_ref(&profile), &preferences, true).unwrap();
        assert!(json.contains(SETTINGS_EXPORT_FORMAT));
        assert!(json.contains("\"page_size\": 150") || json.contains("\"page_size\":150"));
        assert!(!json.to_ascii_lowercase().contains("\"password\":"));
        assert!(
            json.contains("\"password_saved\": false") || json.contains("\"password_saved\":false")
        );
        let imported = import_settings_json(&json).unwrap();
        assert!(imported.passwords_omitted);
        assert_eq!(imported.profiles.len(), 1);
        assert!(!imported.profiles[0].password_saved);
        assert_eq!(imported.profiles[0].saved_searches.len(), 1);
        assert_eq!(imported.profiles[0].bookmarks.len(), 1);
        assert_eq!(imported.preferences.as_ref(), Some(&preferences));
    }

    #[test]
    fn settings_import_accepts_legacy_profile_bundle() {
        let profile = Profile {
            name: "Legacy".into(),
            endpoint: "ldaps://directory.example.org:636".into(),
            ..Profile::default()
        };
        let legacy = export_profiles_json(std::slice::from_ref(&profile), true).unwrap();
        assert!(legacy.contains(PROFILE_EXPORT_FORMAT));
        let imported = import_settings_json(&legacy).unwrap();
        assert!(imported.preferences.is_none());
        assert_eq!(imported.profiles.len(), 1);
        assert_eq!(imported.profiles[0].name, "Legacy");
        assert!(imported.passwords_omitted);
    }

    #[test]
    fn settings_import_rejects_bad_preferences_and_password_field() {
        let valid = export_settings_json(
            &[Profile::default()],
            &WorkbenchPreferences {
                theme: Some("dark".into()),
                page_size: Some(100),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&valid).unwrap();
        json["preferences"]["page_size"] = 10.into();
        assert!(
            import_settings_json(&json.to_string())
                .unwrap_err()
                .contains("page_size")
        );
        json = serde_json::from_str(&valid).unwrap();
        json["profiles"][0]["password"] = "synthetic-only".into();
        assert!(import_settings_json(&json.to_string()).is_err());
    }

    #[test]
    fn read_settings_file_enforces_size_and_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("dirlark-settings.json");
        let json = export_settings_json(
            &[Profile::default()],
            &WorkbenchPreferences {
                theme: Some("light".into()),
                ..Default::default()
            },
            false,
        )
        .unwrap();
        fs::write(&path, &json).unwrap();
        assert_eq!(read_settings_file(&path).unwrap(), json);
        let huge = dir.path().join("huge.json");
        fs::write(&huge, "x".repeat(PROFILE_EXPORT_MAX_BYTES + 1)).unwrap();
        assert!(read_settings_file(&huge).is_err());
    }

    #[test]
    fn review_import_validation_rejects_insecure_and_embedded_secret_fields() {
        // Build userinfo URL at runtime so the committed source never contains a
        // password-in-URL literal (fleet-password-url / gitleaks).
        let with_userinfo = format!(
            "ldaps://{}@directory.example.org:636",
            ["user", "synthetic"].join(":")
        );
        for endpoint in [
            "ldap://directory.example.org:389".to_string(),
            "https://directory.example.org".to_string(),
            with_userinfo,
            "ldaps://directory.example.org:636/?secret".to_string(),
        ] {
            let profile = Profile {
                endpoint,
                ..Default::default()
            };
            let bundle = ProfileExportBundle {
                format: PROFILE_EXPORT_FORMAT.into(),
                version: PROFILE_EXPORT_VERSION,
                profiles: vec![profile],
            };
            assert!(import_profiles_json(&serde_json::to_string(&bundle).unwrap()).is_err());
        }
        let valid = export_profiles_json(&[Profile::default()], false).unwrap();
        let mut json: serde_json::Value = serde_json::from_str(&valid).unwrap();
        json["profiles"][0]["password"] = "synthetic-only".into();
        assert!(import_profiles_json(&json.to_string()).is_err());
    }
}
