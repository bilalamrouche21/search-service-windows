//! Reversible suppression of the Windows Search UI (`SearchApp.exe`).
//!
//! # Why rename instead of a policy?
//!
//! The supported Explorer/Windows Search policies (`DisableSearchBoxSuggestions`,
//! `AllowCortana`, `DisableWebSearch`, `ConnectedSearchUseWeb`, taskbar
//! `SearchBoxTaskbarMode`) only restrict web/Bing suggestions or hide the
//! taskbar box; none redirects Win+S or prevents `SearchApp.exe` (the Start
//! search UI) from launching. Disabling the `WSearch` service stops
//! `SearchIndexer.exe` but leaves `SearchApp.exe` as the Win+S UI. The least
//! invasive mechanism that actually stops `SearchApp.exe` from competing is:
//!
//! 1. record the exact original owner SID, DACL SDDL, and DACL-protection flag;
//! 2. terminate any running `SearchApp.exe`;
//! 3. take ownership (Administrators) and grant Administrators full control;
//! 4. rename `...\Microsoft.Windows.Search_*\SearchApp.exe` to `SearchApp.exe.bak`;
//! 5. write [`SearchAppState`] to
//!    `%PROGRAMDATA%\RustSearchEngine\searchapp_state.toml`.
//!
//! `enable-searchapp` reverses the steps exactly: rename `.bak` back, restore
//! the recorded owner and DACL, and remove the state file. Every mutating call
//! is behind [`SearchAppBackend`] so tests can verify exact restoration with a
//! mock; dry-run only reads and never mutates.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_SUCCESS, HANDLE, HLOCAL};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetSecurityDescriptorControl, GetSecurityDescriptorDacl,
    GetTokenInformation, LookupPrivilegeValueW, TokenElevation, ACL, DACL_SECURITY_INFORMATION,
    LUID_AND_ATTRIBUTES, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::config;

/// State file name inside `%PROGRAMDATA%\RustSearchEngine`.
pub const STATE_FILE_NAME: &str = "searchapp_state.toml";
/// File name of the shell search UI executable.
pub const SEARCHAPP_EXE_NAME: &str = "SearchApp.exe";
/// Backup name used while suppression is active.
pub const SEARCHAPP_BACKUP_NAME: &str = "SearchApp.exe.bak";
/// Subdirectory of `%PROGRAMDATA%\RustSearchEngine` holding state backups.
pub const BACKUPS_DIR_NAME: &str = "backups";
/// Number of most recent `searchapp_state.<timestamp>.toml` backups to keep.
pub const MAX_STATE_BACKUPS: usize = 5;
const BACKUP_FILE_PREFIX: &str = "searchapp_state.";
const BACKUP_FILE_SUFFIX: &str = ".toml";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Errors from SearchApp suppression/restoration.
#[derive(Debug, Error)]
pub enum SearchAppError {
    #[error("SearchApp.exe was not found under '{0}'")]
    NotFound(PathBuf),

    #[error("{0} requires Administrator privileges; run it from an elevated prompt")]
    NotElevated(&'static str),

    #[error("failed to access SearchApp state file '{path}': {source}")]
    StateIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed to parse SearchApp state file '{path}': {source}")]
    StateParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize SearchApp state: {0}")]
    StateSerialize(#[from] toml::ser::Error),

    #[error("Windows security API '{operation}' failed: {source}")]
    Windows {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("Windows security API '{operation}' returned Win32 error {code}")]
    WindowsStatus { operation: &'static str, code: u32 },

    #[error("failed to {action} '{path}': {source}")]
    File {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("system tool '{tool}' failed with exit code {code:?}: {stderr}")]
    Tool {
        tool: &'static str,
        code: Option<i32>,
        stderr: String,
    },

    #[error("SearchApp suppression state is inconsistent: {0}")]
    StateInconsistent(String),

    #[error("state backup file '{0}' was not found")]
    BackupNotFound(PathBuf),

    #[error("no valid SearchApp state backup found in '{0}'")]
    NoValidBackup(PathBuf),
}

impl SearchAppError {
    pub fn is_access_denied(&self) -> bool {
        match self {
            Self::Windows { source, .. } => crate::mft::win32_error_code(source) == Some(5),
            Self::WindowsStatus { code, .. } => *code == 5,
            Self::File { source, .. } => source.kind() == io::ErrorKind::PermissionDenied,
            Self::Tool { .. } => false,
            _ => false,
        }
    }
}

/// Exact original state recorded before renaming `SearchApp.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchAppState {
    /// Full path of `SearchApp.exe` before suppression.
    pub original_path: String,
    /// Full path of `SearchApp.exe.bak` while suppressed.
    pub backup_path: String,
    /// Original owner SID in string form (for example `S-1-5-80-...`).
    pub original_owner: String,
    /// Original DACL in SDDL form.
    pub original_dacl_sddl: String,
    /// Whether the original DACL was protected from inheritance.
    #[serde(default)]
    pub original_dacl_protected: bool,
}

impl SearchAppState {
    /// Load state from `path`, returning `None` when the file does not exist.
    pub fn load(path: &Path) -> Result<Option<Self>, SearchAppError> {
        match fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str(&text)
                    .map(Some)
                    .map_err(|source| SearchAppError::StateParse {
                        path: path.to_path_buf(),
                        source,
                    })
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(SearchAppError::StateIo {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Save state atomically via a sibling temporary file.
    pub fn save(&self, path: &Path) -> Result<(), SearchAppError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|source| SearchAppError::StateIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let text = toml::to_string_pretty(self)?;
        let temp = path.with_extension("toml.tmp");
        fs::write(&temp, text).map_err(|source| SearchAppError::StateIo {
            path: temp.clone(),
            source,
        })?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&temp, path).map_err(|source| SearchAppError::StateIo {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Remove the state file after a successful restore.
    pub fn remove(path: &Path) -> Result<(), SearchAppError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(SearchAppError::StateIo {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// True when every required field is present and the paths differ.
    pub fn is_valid(&self) -> bool {
        !self.original_path.is_empty()
            && !self.backup_path.is_empty()
            && self.original_path != self.backup_path
            && !self.original_owner.is_empty()
            && !self.original_dacl_sddl.is_empty()
    }

    /// Write a timestamped copy of this state into `backups_dir`, then rotate
    /// so only the newest [`MAX_STATE_BACKUPS`] backup files remain.
    pub fn write_backup(
        &self,
        backups_dir: &Path,
        timestamp: u64,
    ) -> Result<PathBuf, SearchAppError> {
        fs::create_dir_all(backups_dir).map_err(|source| SearchAppError::StateIo {
            path: backups_dir.to_path_buf(),
            source,
        })?;
        let backup_path = backups_dir.join(state_backup_file_name(timestamp));
        let text = toml::to_string_pretty(self)?;
        let temp = backup_path.with_extension("toml.tmp");
        fs::write(&temp, text).map_err(|source| SearchAppError::StateIo {
            path: temp.clone(),
            source,
        })?;
        if backup_path.exists() {
            let _ = fs::remove_file(&backup_path);
        }
        fs::rename(&temp, &backup_path).map_err(|source| SearchAppError::StateIo {
            path: backup_path.clone(),
            source,
        })?;
        rotate_state_backups(backups_dir, MAX_STATE_BACKUPS)?;
        Ok(backup_path)
    }
}

/// Current Unix time in seconds, used for timestamped backup names.
pub fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// `%PROGRAMDATA%\RustSearchEngine\backups`.
pub fn backups_dir_path() -> PathBuf {
    config::app_data_dir().join(BACKUPS_DIR_NAME)
}

/// File name for a state backup: `searchapp_state.<timestamp>.toml` with a
/// zero-padded timestamp so lexical order matches chronological order.
pub fn state_backup_file_name(timestamp: u64) -> String {
    format!("{BACKUP_FILE_PREFIX}{timestamp:012}{BACKUP_FILE_SUFFIX}")
}

fn parse_state_backup_timestamp(name: &str) -> Option<u64> {
    name.strip_prefix(BACKUP_FILE_PREFIX)?
        .strip_suffix(BACKUP_FILE_SUFFIX)?
        .parse::<u64>()
        .ok()
}

/// List `searchapp_state.<timestamp>.toml` files in `dir`, oldest first.
/// A missing directory yields an empty list.
pub fn list_state_backups(dir: &Path) -> Result<Vec<(u64, PathBuf)>, SearchAppError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(source) if source.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => {
            return Err(SearchAppError::StateIo {
                path: dir.to_path_buf(),
                source,
            })
        }
    };
    let mut backups = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| SearchAppError::StateIo {
            path: dir.to_path_buf(),
            source,
        })?;
        if !entry.file_type().is_ok_and(|file_type| file_type.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let Some(timestamp) = parse_state_backup_timestamp(&name.to_string_lossy()) else {
            continue;
        };
        backups.push((timestamp, entry.path()));
    }
    backups.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    Ok(backups)
}

/// Delete the oldest state backups until at most `keep` remain. Returns the
/// number of files removed.
pub fn rotate_state_backups(dir: &Path, keep: usize) -> Result<usize, SearchAppError> {
    let backups = list_state_backups(dir)?;
    let remove_count = backups.len().saturating_sub(keep);
    for (_, path) in backups.into_iter().take(remove_count) {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => return Err(SearchAppError::StateIo { path, source }),
        }
    }
    Ok(remove_count)
}

/// Scan `dir` for the newest parseable, valid state backup.
pub fn newest_valid_state_backup(
    dir: &Path,
) -> Result<(u64, PathBuf, SearchAppState), SearchAppError> {
    let backups = list_state_backups(dir)?;
    for (timestamp, path) in backups.into_iter().rev() {
        match SearchAppState::load(&path) {
            Ok(Some(state)) if state.is_valid() => return Ok((timestamp, path, state)),
            Ok(_) => continue,
            // Corrupt or unreadable backups are skipped in favour of older
            // valid ones; only a completely empty/invalid set is an error.
            Err(_) => continue,
        }
    }
    Err(SearchAppError::NoValidBackup(dir.to_path_buf()))
}

/// Original owner/DACL snapshot used by the backend abstraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginalSecurity {
    pub owner: String,
    pub dacl_sddl: String,
    pub dacl_protected: bool,
}

/// Original and backup paths for one SearchApp installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchAppPaths {
    pub original: PathBuf,
    pub backup: PathBuf,
}

impl SearchAppPaths {
    pub fn from_original(original: PathBuf) -> Self {
        let backup = original.with_file_name(SEARCHAPP_BACKUP_NAME);
        Self { original, backup }
    }
}

/// Result of disable/enable (or dry-run) operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchAppReport {
    pub operation: &'static str,
    pub dry_run: bool,
    pub changed: bool,
    pub already_in_desired_state: bool,
    pub actions: Vec<String>,
    pub state_path: PathBuf,
    pub original_path: PathBuf,
    pub backup_path: PathBuf,
}

/// File/security/process operations abstracted for tests and dry-run.
pub trait SearchAppBackend {
    fn path_exists(&self, path: &Path) -> bool;
    fn read_security(&self, path: &Path) -> Result<OriginalSecurity, SearchAppError>;
    fn terminate_searchapp(&self) -> Result<(), SearchAppError>;
    fn make_writable(&self, path: &Path) -> Result<(), SearchAppError>;
    fn rename(&self, from: &Path, to: &Path) -> Result<(), SearchAppError>;
    fn restore_security(
        &self,
        path: &Path,
        security: &OriginalSecurity,
    ) -> Result<(), SearchAppError>;
}

/// Suppress SearchApp by recording its exact security state and renaming the
/// executable to `.bak`, writing timestamped backups under
/// `<state_dir>/backups` next to `state_path`. `dry_run` prints the plan
/// without any mutation.
pub fn disable_searchapp_with(
    backend: &dyn SearchAppBackend,
    paths: &SearchAppPaths,
    state_path: &Path,
    dry_run: bool,
) -> Result<SearchAppReport, SearchAppError> {
    let backups_dir = state_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| parent.join(BACKUPS_DIR_NAME))
        .unwrap_or_else(|| PathBuf::from(BACKUPS_DIR_NAME));
    disable_searchapp_with_backups(
        backend,
        paths,
        state_path,
        &backups_dir,
        now_unix_seconds(),
        dry_run,
    )
}

/// Like [`disable_searchapp_with`] with an explicit backup directory and
/// timestamp (injected by tests for deterministic backup rotation).
pub fn disable_searchapp_with_backups(
    backend: &dyn SearchAppBackend,
    paths: &SearchAppPaths,
    state_path: &Path,
    backups_dir: &Path,
    timestamp: u64,
    dry_run: bool,
) -> Result<SearchAppReport, SearchAppError> {
    let prefix = if dry_run { "Would " } else { "" };
    if state_path.is_file() {
        let state = SearchAppState::load(state_path)?;
        let backup = state
            .as_ref()
            .map(|record| PathBuf::from(&record.backup_path))
            .unwrap_or_else(|| paths.backup.clone());
        return Ok(SearchAppReport {
            operation: "disable-searchapp",
            dry_run,
            changed: false,
            already_in_desired_state: true,
            actions: vec![format!(
                "SearchApp suppression is already active (state file '{}' exists; backup '{}')",
                state_path.display(),
                backup.display()
            )],
            state_path: state_path.to_path_buf(),
            original_path: paths.original.clone(),
            backup_path: backup,
        });
    }
    if !backend.path_exists(&paths.original) {
        return Err(SearchAppError::NotFound(paths.original.clone()));
    }

    let mut actions = Vec::new();
    let security = match backend.read_security(&paths.original) {
        Ok(security) => Some(security),
        Err(err) if dry_run => {
            actions.push(format!(
                "Owner/DACL would be recorded from '{}' (read failed now: {err})",
                paths.original.display()
            ));
            None
        }
        Err(err) => return Err(err),
    };

    if let Some(security) = &security {
        actions.push(format!(
            "{prefix}record owner {} and DACL {} (protected={}) from '{}'",
            security.owner,
            security.dacl_sddl,
            security.dacl_protected,
            paths.original.display()
        ));
    }
    actions.push(format!(
        "{prefix}terminate any running SearchApp.exe process"
    ));
    actions.push(format!(
        "{prefix}take ownership (Administrators) and grant Administrators full control on '{}'",
        paths.original.display()
    ));
    actions.push(format!(
        "{prefix}rename '{}' -> '{}'",
        paths.original.display(),
        paths.backup.display()
    ));
    actions.push(format!(
        "{prefix}write state file '{}'",
        state_path.display()
    ));
    actions.push(format!(
        "{prefix}write state backup '{}' (keep newest {MAX_STATE_BACKUPS})",
        backups_dir
            .join(state_backup_file_name(timestamp))
            .display()
    ));

    if dry_run {
        actions.push("Dry run: no files, ACLs, processes, or state were changed.".to_owned());
        return Ok(SearchAppReport {
            operation: "disable-searchapp",
            dry_run: true,
            changed: false,
            already_in_desired_state: false,
            actions,
            state_path: state_path.to_path_buf(),
            original_path: paths.original.clone(),
            backup_path: paths.backup.clone(),
        });
    }

    let Some(security) = security else {
        return Err(SearchAppError::WindowsStatus {
            operation: "read original security",
            code: 0,
        });
    };

    backend.terminate_searchapp()?;
    backend.make_writable(&paths.original)?;
    if let Err(err) = backend.rename(&paths.original, &paths.backup) {
        // Roll back the ACL change; the file was never renamed.
        let _ = backend.restore_security(&paths.original, &security);
        return Err(err);
    }

    let state = SearchAppState {
        original_path: paths.original.to_string_lossy().into_owned(),
        backup_path: paths.backup.to_string_lossy().into_owned(),
        original_owner: security.owner.clone(),
        original_dacl_sddl: security.dacl_sddl.clone(),
        original_dacl_protected: security.dacl_protected,
    };
    if let Err(err) = state.save(state_path) {
        // Roll back the rename and the ACL so the system is left untouched.
        let _ = backend.rename(&paths.backup, &paths.original);
        let _ = backend.restore_security(&paths.original, &security);
        return Err(err);
    }
    if let Err(err) = state.write_backup(backups_dir, timestamp) {
        // Roll back state, rename, and ACL so recovery evidence is never
        // missing while SearchApp is suppressed.
        let _ = SearchAppState::remove(state_path);
        let _ = backend.rename(&paths.backup, &paths.original);
        let _ = backend.restore_security(&paths.original, &security);
        return Err(err);
    }

    info!(
        original = %paths.original.display(),
        backup = %paths.backup.display(),
        owner = %security.owner,
        state = %state_path.display(),
        "SearchApp.exe suppressed (rename + exact security state recorded)"
    );
    Ok(SearchAppReport {
        operation: "disable-searchapp",
        dry_run: false,
        changed: true,
        already_in_desired_state: false,
        actions,
        state_path: state_path.to_path_buf(),
        original_path: paths.original.clone(),
        backup_path: paths.backup.clone(),
    })
}

/// Restore SearchApp from the recorded state: rename `.bak` back, restore the
/// exact original owner/DACL, and remove the state file. `enable-searchapp` is
/// idempotent when no state file exists.
pub fn enable_searchapp_with(
    backend: &dyn SearchAppBackend,
    state_path: &Path,
    fallback_original: &Path,
    dry_run: bool,
) -> Result<SearchAppReport, SearchAppError> {
    let Some(state) = SearchAppState::load(state_path)? else {
        let backup = fallback_original.with_file_name(SEARCHAPP_BACKUP_NAME);
        return Ok(SearchAppReport {
            operation: "enable-searchapp",
            dry_run,
            changed: false,
            already_in_desired_state: true,
            actions: vec![format!(
                "SearchApp is not suppressed (no state file at '{}'); nothing to restore",
                state_path.display()
            )],
            state_path: state_path.to_path_buf(),
            original_path: fallback_original.to_path_buf(),
            backup_path: backup,
        });
    };

    let original = PathBuf::from(&state.original_path);
    let backup = PathBuf::from(&state.backup_path);
    let security = OriginalSecurity {
        owner: state.original_owner.clone(),
        dacl_sddl: state.original_dacl_sddl.clone(),
        dacl_protected: state.original_dacl_protected,
    };
    let backup_exists = backend.path_exists(&backup);
    let original_exists = backend.path_exists(&original);
    if !backup_exists && !original_exists {
        return Err(SearchAppError::StateInconsistent(format!(
            "neither '{}' nor '{}' exists; cannot restore",
            original.display(),
            backup.display()
        )));
    }
    if backup_exists && original_exists {
        return Err(SearchAppError::StateInconsistent(format!(
            "both '{}' and '{}' exist; refusing to overwrite",
            original.display(),
            backup.display()
        )));
    }

    let prefix = if dry_run { "Would " } else { "" };
    let mut actions = Vec::new();
    if backup_exists {
        actions.push(format!(
            "{prefix}rename '{}' -> '{}'",
            backup.display(),
            original.display()
        ));
    } else {
        actions.push(format!(
            "'{}' is already restored; {}re-apply the recorded security state",
            original.display(),
            if dry_run { "would " } else { "" }
        ));
    }
    actions.push(format!(
        "{prefix}restore original owner {} and DACL {} (protected={}) on '{}'",
        security.owner,
        security.dacl_sddl,
        security.dacl_protected,
        original.display()
    ));
    actions.push(format!(
        "{prefix}remove state file '{}'",
        state_path.display()
    ));

    if dry_run {
        actions.push("Dry run: no files, ACLs, or state were changed.".to_owned());
        return Ok(SearchAppReport {
            operation: "enable-searchapp",
            dry_run: true,
            changed: false,
            already_in_desired_state: false,
            actions,
            state_path: state_path.to_path_buf(),
            original_path: original,
            backup_path: backup,
        });
    }

    if backup_exists {
        backend.rename(&backup, &original)?;
    }
    // If security restoration fails the state file is kept so a retry can
    // re-apply it (the executable is already back at its original path).
    backend.restore_security(&original, &security)?;
    SearchAppState::remove(state_path)?;

    info!(
        original = %original.display(),
        owner = %security.owner,
        state = %state_path.display(),
        "SearchApp.exe restored (rename + exact original owner/DACL)"
    );
    Ok(SearchAppReport {
        operation: "enable-searchapp",
        dry_run: false,
        changed: true,
        already_in_desired_state: false,
        actions,
        state_path: state_path.to_path_buf(),
        original_path: original,
        backup_path: backup,
    })
}

/// Recover SearchApp suppression when the primary state file was lost or
/// corrupted. The state is read from `from` when supplied, otherwise from the
/// newest parseable backup in `backups_dir`. The recovered state is written to
/// `state_path` (if needed) and the normal exact restore is performed.
///
/// Idempotent: if SearchApp is already restored and no primary state remains,
/// the call reports "already restored" and changes nothing.
pub fn recover_searchapp_with(
    backend: &dyn SearchAppBackend,
    state_path: &Path,
    backups_dir: &Path,
    from: Option<&Path>,
    fallback_original: &Path,
    dry_run: bool,
) -> Result<SearchAppReport, SearchAppError> {
    let (source_path, state) = match from {
        Some(path) => {
            let state = SearchAppState::load(path)?
                .ok_or_else(|| SearchAppError::BackupNotFound(path.to_path_buf()))?;
            if !state.is_valid() {
                return Err(SearchAppError::StateInconsistent(format!(
                    "state file '{}' is missing required fields",
                    path.display()
                )));
            }
            (path.to_path_buf(), state)
        }
        None => {
            let (_, path, state) = newest_valid_state_backup(backups_dir)?;
            (path, state)
        }
    };

    let original = PathBuf::from(&state.original_path);
    let backup = PathBuf::from(&state.backup_path);
    let primary_present = state_path.is_file();
    let primary_matches = primary_present
        && matches!(SearchAppState::load(state_path), Ok(Some(primary)) if primary == state);
    let backup_exists = backend.path_exists(&backup);
    let original_exists = backend.path_exists(&original);

    if original_exists && !backup_exists && !primary_present {
        return Ok(SearchAppReport {
            operation: "recover-searchapp",
            dry_run,
            changed: false,
            already_in_desired_state: true,
            actions: vec![format!(
                "SearchApp is already restored ('{}' exists, backup '{}' absent); nothing to recover",
                original.display(),
                backup.display()
            )],
            state_path: state_path.to_path_buf(),
            original_path: original,
            backup_path: backup,
        });
    }
    if !backup_exists && !original_exists {
        return Err(SearchAppError::StateInconsistent(format!(
            "neither '{}' nor '{}' exists; backup '{}' cannot restore",
            original.display(),
            backup.display(),
            source_path.display()
        )));
    }
    if backup_exists && original_exists {
        return Err(SearchAppError::StateInconsistent(format!(
            "both '{}' and '{}' exist; refusing to overwrite",
            original.display(),
            backup.display()
        )));
    }

    let security = OriginalSecurity {
        owner: state.original_owner.clone(),
        dacl_sddl: state.original_dacl_sddl.clone(),
        dacl_protected: state.original_dacl_protected,
    };
    let prefix = if dry_run { "Would " } else { "" };
    let mut actions = vec![format!(
        "{prefix}recover state from '{}'",
        source_path.display()
    )];
    if !primary_matches {
        actions.push(format!(
            "{prefix}write recovered state file '{}'",
            state_path.display()
        ));
    }
    if backup_exists {
        actions.push(format!(
            "{prefix}rename '{}' -> '{}'",
            backup.display(),
            original.display()
        ));
    } else {
        actions.push(format!(
            "'{}' is already restored; {}re-apply the recorded security state",
            original.display(),
            if dry_run { "would " } else { "" }
        ));
    }
    actions.push(format!(
        "{prefix}restore original owner {} and DACL {} (protected={}) on '{}'",
        security.owner,
        security.dacl_sddl,
        security.dacl_protected,
        original.display()
    ));
    actions.push(format!(
        "{prefix}remove state file '{}'",
        state_path.display()
    ));

    if dry_run {
        actions.push("Dry run: no files, ACLs, or state were changed.".to_owned());
        return Ok(SearchAppReport {
            operation: "recover-searchapp",
            dry_run: true,
            changed: false,
            already_in_desired_state: false,
            actions,
            state_path: state_path.to_path_buf(),
            original_path: original,
            backup_path: backup,
        });
    }

    if !primary_matches {
        state.save(state_path)?;
    }
    let mut report = enable_searchapp_with(backend, state_path, fallback_original, false)?;
    let mut combined = vec![format!("Recovered state from '{}'", source_path.display())];
    if !primary_matches {
        combined.push(format!(
            "Wrote recovered state file '{}'",
            state_path.display()
        ));
    }
    combined.append(&mut report.actions);
    report.operation = "recover-searchapp";
    report.actions = combined;
    Ok(report)
}

/// `%PROGRAMDATA%\RustSearchEngine\searchapp_state.toml`.
pub fn state_file_path() -> PathBuf {
    config::app_data_dir().join(STATE_FILE_NAME)
}

/// Find `SearchApp.exe` inside a `SystemApps` directory by its package prefix.
pub fn locate_searchapp_in(system_apps_dir: &Path) -> Option<PathBuf> {
    let entries = fs::read_dir(system_apps_dir).ok()?;
    let mut matches: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|file_type| file_type.is_dir()))
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("microsoft.windows.search_")
        })
        .map(|entry| entry.path().join(SEARCHAPP_EXE_NAME))
        .filter(|candidate| candidate.is_file())
        .collect();
    matches.sort();
    matches.into_iter().next()
}

/// Locate the installed `SearchApp.exe` under `%WINDIR%\SystemApps`.
pub fn locate_searchapp() -> Result<PathBuf, SearchAppError> {
    let windows_dir = std::env::var_os("WINDIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let system_apps = windows_dir.join("SystemApps");
    locate_searchapp_in(&system_apps).ok_or_else(|| {
        SearchAppError::NotFound(
            system_apps
                .join("Microsoft.Windows.Search_*")
                .join(SEARCHAPP_EXE_NAME),
        )
    })
}

/// True when the current process token is elevated (Administrator or LocalSystem).
pub fn is_process_elevated() -> bool {
    let mut token = HANDLE::default();
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    result.is_ok() && elevation.TokenIsElevated != 0
}

// ---------------------------------------------------------------------------
// Production Win32 backend
// ---------------------------------------------------------------------------

/// Production backend using Win32 security APIs, `takeown`/`icacls` for the
/// temporary ownership/ACL grant, and `taskkill` to stop a running SearchApp.
pub struct WindowsSearchAppBackend;

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn status_error(
    operation: &'static str,
    status: windows::Win32::Foundation::WIN32_ERROR,
) -> SearchAppError {
    SearchAppError::WindowsStatus {
        operation,
        code: status.0,
    }
}

fn free_pwstr(pointer: PWSTR) {
    if !pointer.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(pointer.0 as *mut c_void)));
        }
    }
}

fn free_descriptor(descriptor: PSECURITY_DESCRIPTOR) {
    if !descriptor.0.is_null() {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(descriptor.0)));
        }
    }
}

fn enable_restore_privileges() {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(
            GetCurrentProcess(),
            windows::Win32::Security::TOKEN_ACCESS_MASK(TOKEN_ADJUST_PRIVILEGES.0 | TOKEN_QUERY.0),
            &mut token,
        )
        .is_err()
        {
            return;
        }
        for name in [
            "SeRestorePrivilege",
            "SeTakeOwnershipPrivilege",
            "SeBackupPrivilege",
        ] {
            let wide = wide_null(name);
            let mut luid = windows::Win32::Foundation::LUID::default();
            if LookupPrivilegeValueW(PCWSTR::null(), PCWSTR(wide.as_ptr()), &mut luid).is_ok() {
                let privileges = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                let _ = AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None);
            }
        }
        let _ = CloseHandle(token);
    }
}

fn read_security_windows(path: &Path) -> Result<OriginalSecurity, SearchAppError> {
    let wide = wide_null(&path.to_string_lossy());
    let mut owner_sid = PSID::default();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner_sid),
            None,
            None,
            None,
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return Err(status_error("GetNamedSecurityInfoW", status));
    }

    let result = (|| -> Result<OriginalSecurity, SearchAppError> {
        let mut sid_text = PWSTR::null();
        unsafe { ConvertSidToStringSidW(owner_sid, &mut sid_text) }.map_err(|source| {
            SearchAppError::Windows {
                operation: "ConvertSidToStringSidW",
                source,
            }
        })?;
        let owner = unsafe { sid_text.to_string() }.map_err(|_| SearchAppError::WindowsStatus {
            operation: "ConvertSidToStringSidW(decode)",
            code: 0,
        });
        free_pwstr(sid_text);
        let owner = owner?;

        let mut dacl_text = PWSTR::null();
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut dacl_text,
                None,
            )
        }
        .map_err(|source| SearchAppError::Windows {
            operation: "ConvertSecurityDescriptorToStringSecurityDescriptorW",
            source,
        })?;
        let dacl_sddl =
            unsafe { dacl_text.to_string() }.map_err(|_| SearchAppError::WindowsStatus {
                operation: "ConvertSecurityDescriptorToStringSecurityDescriptorW(decode)",
                code: 0,
            });
        free_pwstr(dacl_text);
        let dacl_sddl = dacl_sddl?;

        let mut control = 0u16;
        let mut revision = 0u32;
        unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) }.map_err(
            |source| SearchAppError::Windows {
                operation: "GetSecurityDescriptorControl",
                source,
            },
        )?;
        let dacl_protected = control & SE_DACL_PROTECTED.0 != 0;
        Ok(OriginalSecurity {
            owner,
            dacl_sddl,
            dacl_protected,
        })
    })();
    free_descriptor(descriptor);
    result
}

fn restore_security_windows(
    path: &Path,
    security: &OriginalSecurity,
) -> Result<(), SearchAppError> {
    enable_restore_privileges();
    let wide_path = wide_null(&path.to_string_lossy());
    let wide_owner = wide_null(&security.owner);
    let wide_dacl = wide_null(&security.dacl_sddl);

    let mut owner_sid = PSID::default();
    unsafe { ConvertStringSidToSidW(PCWSTR(wide_owner.as_ptr()), &mut owner_sid) }.map_err(
        |source| SearchAppError::Windows {
            operation: "ConvertStringSidToSidW",
            source,
        },
    )?;
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let convert = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(wide_dacl.as_ptr()),
            SDDL_REVISION_1,
            &mut descriptor,
            None,
        )
    };
    if let Err(source) = convert {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(owner_sid.0)));
        }
        return Err(SearchAppError::Windows {
            operation: "ConvertStringSecurityDescriptorToSecurityDescriptorW",
            source,
        });
    }

    let result = (|| -> Result<(), SearchAppError> {
        let mut present = windows::core::BOOL(0);
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = windows::core::BOOL(0);
        unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }
            .map_err(|source| SearchAppError::Windows {
            operation: "GetSecurityDescriptorDacl",
            source,
        })?;
        if !present.as_bool() {
            return Err(SearchAppError::StateInconsistent(
                "recorded DACL SDDL contains no DACL".to_owned(),
            ));
        }
        let mut info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        info |= if security.dacl_protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let status = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(wide_path.as_ptr()),
                SE_FILE_OBJECT,
                info,
                Some(owner_sid),
                None,
                Some(dacl as *const ACL),
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(status_error("SetNamedSecurityInfoW", status));
        }
        Ok(())
    })();

    free_descriptor(descriptor);
    unsafe {
        let _ = LocalFree(Some(HLOCAL(owner_sid.0)));
    }
    result
}

fn run_system_tool(tool: &'static str, args: &[&std::ffi::OsStr]) -> Result<(), SearchAppError> {
    let output = Command::new(tool)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|source| SearchAppError::File {
            action: "run system tool",
            path: PathBuf::from(tool),
            source,
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(SearchAppError::Tool {
            tool,
            code: output.status.code(),
            stderr: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

impl SearchAppBackend for WindowsSearchAppBackend {
    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_security(&self, path: &Path) -> Result<OriginalSecurity, SearchAppError> {
        read_security_windows(path)
    }

    fn terminate_searchapp(&self) -> Result<(), SearchAppError> {
        let output = Command::new("taskkill.exe")
            .args(["/F", "/IM", SEARCHAPP_EXE_NAME])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        match output {
            Ok(output) if output.status.success() || output.status.code() == Some(128) => Ok(()),
            Ok(output) => {
                let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
                warn!(code = ?output.status.code(), %stderr, "taskkill SearchApp.exe returned a non-zero status");
                Ok(()) // Rename will surface a sharing violation if it is still running.
            }
            Err(err) => {
                warn!(error = %err, "failed to launch taskkill.exe for SearchApp.exe");
                Ok(())
            }
        }
    }

    fn make_writable(&self, path: &Path) -> Result<(), SearchAppError> {
        run_system_tool(
            "takeown.exe",
            &[
                std::ffi::OsStr::new("/F"),
                path.as_os_str(),
                std::ffi::OsStr::new("/A"),
            ],
        )?;
        run_system_tool(
            "icacls.exe",
            &[
                path.as_os_str(),
                std::ffi::OsStr::new("/grant"),
                std::ffi::OsStr::new("*S-1-5-32-544:F"),
            ],
        )
    }

    fn rename(&self, from: &Path, to: &Path) -> Result<(), SearchAppError> {
        fs::rename(from, to).map_err(|source| SearchAppError::File {
            action: "rename",
            path: from.to_path_buf(),
            source,
        })
    }

    fn restore_security(
        &self,
        path: &Path,
        security: &OriginalSecurity,
    ) -> Result<(), SearchAppError> {
        restore_security_windows(path, security)
    }
}

/// Preflight for `disable-searchapp` (non-mutating).
pub fn preflight_disable(operation: &'static str) -> Result<(), SearchAppError> {
    if !is_process_elevated() {
        return Err(SearchAppError::NotElevated(operation));
    }
    locate_searchapp()?;
    Ok(())
}

/// Preflight for restoring SearchApp only when suppression is active.
pub fn preflight_restore_if_disabled(operation: &'static str) -> Result<(), SearchAppError> {
    if state_file_path().is_file() && !is_process_elevated() {
        return Err(SearchAppError::NotElevated(operation));
    }
    Ok(())
}

/// Production `disable-searchapp`.
pub fn disable_searchapp(dry_run: bool) -> Result<SearchAppReport, SearchAppError> {
    let original = locate_searchapp()?;
    if !dry_run && !is_process_elevated() && !state_file_path().is_file() {
        return Err(SearchAppError::NotElevated("disable-searchapp"));
    }
    let paths = SearchAppPaths::from_original(original);
    disable_searchapp_with(
        &WindowsSearchAppBackend,
        &paths,
        &state_file_path(),
        dry_run,
    )
}

/// Production `recover-searchapp`: restore from `--from <path>` or the newest
/// valid backup under `%PROGRAMDATA%\RustSearchEngine\backups`.
pub fn recover_searchapp(
    from: Option<&Path>,
    dry_run: bool,
) -> Result<SearchAppReport, SearchAppError> {
    let state_path = state_file_path();
    if !dry_run {
        // Recovery mutates SearchApp/ACL/state; require elevation up front.
        if !is_process_elevated() {
            return Err(SearchAppError::NotElevated("recover-searchapp"));
        }
    }
    let fallback_original = locate_searchapp().unwrap_or_else(|_| {
        PathBuf::from(r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy")
            .join(SEARCHAPP_EXE_NAME)
    });
    recover_searchapp_with(
        &WindowsSearchAppBackend,
        &state_path,
        &backups_dir_path(),
        from,
        &fallback_original,
        dry_run,
    )
}

/// Production `enable-searchapp`.
pub fn enable_searchapp(dry_run: bool) -> Result<SearchAppReport, SearchAppError> {
    let state_path = state_file_path();
    let fallback_original = locate_searchapp().unwrap_or_else(|_| {
        PathBuf::from(r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy")
            .join(SEARCHAPP_EXE_NAME)
    });
    if !dry_run && state_path.is_file() && !is_process_elevated() {
        return Err(SearchAppError::NotElevated("enable-searchapp"));
    }
    enable_searchapp_with(
        &WindowsSearchAppBackend,
        &state_path,
        &fallback_original,
        dry_run,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct MockEntry {
        owner: String,
        dacl_sddl: String,
        dacl_protected: bool,
    }

    struct MockSearchApp {
        entries: RefCell<HashMap<PathBuf, MockEntry>>,
        mutations: RefCell<Vec<String>>,
        fail_rename: RefCell<bool>,
    }

    impl MockSearchApp {
        fn new(original: &Path, security: &OriginalSecurity) -> Self {
            let mut entries = HashMap::new();
            entries.insert(
                original.to_path_buf(),
                MockEntry {
                    owner: security.owner.clone(),
                    dacl_sddl: security.dacl_sddl.clone(),
                    dacl_protected: security.dacl_protected,
                },
            );
            Self {
                entries: RefCell::new(entries),
                mutations: RefCell::new(Vec::new()),
                fail_rename: RefCell::new(false),
            }
        }

        fn snapshot(&self, path: &Path) -> Option<MockEntry> {
            self.entries.borrow().get(path).cloned()
        }
    }

    impl SearchAppBackend for MockSearchApp {
        fn path_exists(&self, path: &Path) -> bool {
            self.entries.borrow().contains_key(path)
        }

        fn read_security(&self, path: &Path) -> Result<OriginalSecurity, SearchAppError> {
            let entries = self.entries.borrow();
            let entry = entries
                .get(path)
                .ok_or_else(|| SearchAppError::NotFound(path.to_path_buf()))?;
            Ok(OriginalSecurity {
                owner: entry.owner.clone(),
                dacl_sddl: entry.dacl_sddl.clone(),
                dacl_protected: entry.dacl_protected,
            })
        }

        fn terminate_searchapp(&self) -> Result<(), SearchAppError> {
            self.mutations.borrow_mut().push("terminate".to_owned());
            Ok(())
        }

        fn make_writable(&self, path: &Path) -> Result<(), SearchAppError> {
            self.mutations
                .borrow_mut()
                .push(format!("make_writable:{}", path.to_string_lossy()));
            Ok(())
        }

        fn rename(&self, from: &Path, to: &Path) -> Result<(), SearchAppError> {
            if *self.fail_rename.borrow() {
                return Err(SearchAppError::File {
                    action: "rename",
                    path: from.to_path_buf(),
                    source: io::Error::from_raw_os_error(5),
                });
            }
            self.mutations.borrow_mut().push(format!(
                "rename:{}->{}",
                from.display(),
                to.display()
            ));
            let mut entries = self.entries.borrow_mut();
            let entry = entries.remove(from).ok_or_else(|| SearchAppError::File {
                action: "rename",
                path: from.to_path_buf(),
                source: io::Error::from(io::ErrorKind::NotFound),
            })?;
            entries.insert(to.to_path_buf(), entry);
            Ok(())
        }

        fn restore_security(
            &self,
            path: &Path,
            security: &OriginalSecurity,
        ) -> Result<(), SearchAppError> {
            self.mutations.borrow_mut().push(format!(
                "restore_security:{} owner={} dacl={} protected={}",
                path.display(),
                security.owner,
                security.dacl_sddl,
                security.dacl_protected
            ));
            let mut entries = self.entries.borrow_mut();
            let entry = entries
                .get_mut(path)
                .ok_or_else(|| SearchAppError::NotFound(path.to_path_buf()))?;
            entry.owner = security.owner.clone();
            entry.dacl_sddl = security.dacl_sddl.clone();
            entry.dacl_protected = security.dacl_protected;
            Ok(())
        }
    }

    fn original_security() -> OriginalSecurity {
        OriginalSecurity {
            owner: "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464".to_owned(),
            dacl_sddl: "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;BU)".to_owned(),
            dacl_protected: true,
        }
    }

    fn fixture(tag: &str) -> (tempfile::TempDir, SearchAppPaths, PathBuf, MockSearchApp) {
        let dir = tempfile::tempdir().expect("temp dir");
        let original = dir
            .path()
            .join("SystemApps")
            .join("Microsoft.Windows.Search_test")
            .join(SEARCHAPP_EXE_NAME);
        let paths = SearchAppPaths::from_original(original.clone());
        let state_path = dir.path().join("appdata").join(STATE_FILE_NAME);
        let backend = MockSearchApp::new(&original, &original_security());
        let _ = tag;
        (dir, paths, state_path, backend)
    }

    #[test]
    fn disable_then_enable_restores_exact_recorded_state() {
        let (_dir, paths, state_path, backend) = fixture("roundtrip");
        let before = backend.snapshot(&paths.original).expect("original entry");

        let report =
            disable_searchapp_with(&backend, &paths, &state_path, false).expect("disable succeeds");
        assert!(report.changed);
        assert!(!report.already_in_desired_state);
        assert!(!backend.path_exists(&paths.original));
        assert!(backend.path_exists(&paths.backup));
        let state = SearchAppState::load(&state_path)
            .expect("load state")
            .expect("state exists");
        assert_eq!(state.original_path, paths.original.to_string_lossy());
        assert_eq!(state.backup_path, paths.backup.to_string_lossy());
        assert_eq!(state.original_owner, before.owner);
        assert_eq!(state.original_dacl_sddl, before.dacl_sddl);
        assert_eq!(state.original_dacl_protected, before.dacl_protected);

        // Idempotent second disable does not touch anything.
        let again =
            disable_searchapp_with(&backend, &paths, &state_path, false).expect("second disable");
        assert!(!again.changed);
        assert!(again.already_in_desired_state);

        let restored = enable_searchapp_with(&backend, &state_path, &paths.original, false)
            .expect("enable succeeds");
        assert!(restored.changed);
        assert!(!state_path.exists());
        assert!(backend.path_exists(&paths.original));
        assert!(!backend.path_exists(&paths.backup));
        assert_eq!(backend.snapshot(&paths.original).expect("restored"), before);

        let mutations = backend.mutations.borrow();
        assert!(mutations.iter().any(|m| m == "terminate"));
        assert!(mutations.iter().any(|m| m.starts_with("make_writable:")));
        assert!(mutations.iter().any(|m| m.starts_with("restore_security:")));
        assert_eq!(
            mutations
                .iter()
                .filter(|m| m.starts_with("rename:"))
                .count(),
            2
        );

        // Enabling when already enabled is idempotent.
        let already = enable_searchapp_with(&backend, &state_path, &paths.original, false)
            .expect("enable when enabled");
        assert!(!already.changed);
        assert!(already.already_in_desired_state);
    }

    #[test]
    fn dry_run_never_mutates_files_acls_processes_or_state() {
        let (_dir, paths, state_path, backend) = fixture("dry-run");
        let before = backend.snapshot(&paths.original);

        let report =
            disable_searchapp_with(&backend, &paths, &state_path, true).expect("disable dry run");
        assert!(report.dry_run);
        assert!(!report.changed);
        assert!(report.actions.iter().any(|a| a.contains("Would rename")));
        assert!(report.actions.iter().any(|a| a.contains("Dry run")));
        assert!(backend.mutations.borrow().is_empty());
        assert!(!state_path.exists());
        assert_eq!(backend.snapshot(&paths.original), before);

        // Real disable, then dry-run enable must not restore or delete state.
        disable_searchapp_with(&backend, &paths, &state_path, false).expect("real disable");
        let mutations_before = backend.mutations.borrow().len();
        let state_before = SearchAppState::load(&state_path)
            .expect("load")
            .expect("state");
        let report = enable_searchapp_with(&backend, &state_path, &paths.original, true)
            .expect("enable dry run");
        assert!(report.dry_run);
        assert!(!report.changed);
        assert!(report.actions.iter().any(|a| a.contains("Would rename")));
        assert_eq!(backend.mutations.borrow().len(), mutations_before);
        assert!(state_path.exists());
        assert!(backend.path_exists(&paths.backup));
        assert!(!backend.path_exists(&paths.original));
        assert_eq!(
            SearchAppState::load(&state_path)
                .expect("load")
                .expect("state"),
            state_before
        );
    }

    #[test]
    fn failed_rename_rolls_back_security_and_leaves_no_state() {
        let (_dir, paths, state_path, backend) = fixture("rollback");
        *backend.fail_rename.borrow_mut() = true;

        let err = disable_searchapp_with(&backend, &paths, &state_path, false)
            .expect_err("rename failure must propagate");
        assert!(matches!(err, SearchAppError::File { .. }));
        assert!(!state_path.exists());
        assert!(backend.path_exists(&paths.original));
        assert!(!backend.path_exists(&paths.backup));
        assert!(backend
            .mutations
            .borrow()
            .iter()
            .any(|m| m.starts_with("restore_security:")));
    }

    #[test]
    fn enable_handles_partial_restore_and_inconsistent_state() {
        let (_dir, paths, state_path, backend) = fixture("partial");
        disable_searchapp_with(&backend, &paths, &state_path, false).expect("disable");
        // Simulate a previous enable that renamed the file back but failed to
        // restore security / remove state.
        backend
            .rename(&paths.backup, &paths.original)
            .expect("manual rename back");
        let report = enable_searchapp_with(&backend, &state_path, &paths.original, false)
            .expect("partial restore retries security");
        assert!(report.changed);
        assert!(!state_path.exists());
        assert_eq!(
            backend.snapshot(&paths.original),
            Some(MockEntry {
                owner: original_security().owner,
                dacl_sddl: original_security().dacl_sddl,
                dacl_protected: original_security().dacl_protected,
            })
        );

        // Inconsistent state: backup missing and original missing.
        let state = SearchAppState {
            original_path: r"C:\missing\SearchApp.exe".to_owned(),
            backup_path: r"C:\missing\SearchApp.exe.bak".to_owned(),
            original_owner: "S-1-5-18".to_owned(),
            original_dacl_sddl: "D:".to_owned(),
            original_dacl_protected: false,
        };
        state.save(&state_path).expect("save state");
        let err = enable_searchapp_with(&backend, &state_path, &paths.original, false)
            .expect_err("missing both must fail");
        assert!(matches!(err, SearchAppError::StateInconsistent(_)));
    }

    #[test]
    fn locate_searchapp_finds_package_directory_and_state_roundtrips() {
        let dir = tempfile::tempdir().expect("temp dir");
        let system_apps = dir.path().join("SystemApps");
        let package = system_apps.join("Microsoft.Windows.Search_cw5n1h2txyewy");
        fs::create_dir_all(&package).expect("create package dir");
        fs::create_dir_all(system_apps.join("Microsoft.Windows.Other_test")).expect("other dir");
        fs::write(package.join(SEARCHAPP_EXE_NAME), b"stub").expect("write stub");
        assert_eq!(
            locate_searchapp_in(&system_apps),
            Some(package.join(SEARCHAPP_EXE_NAME))
        );

        let state_path = dir.path().join("state").join(STATE_FILE_NAME);
        let state = SearchAppState {
            original_path: r"C:\Windows\SystemApps\Microsoft.Windows.Search_x\SearchApp.exe"
                .to_owned(),
            backup_path: r"C:\Windows\SystemApps\Microsoft.Windows.Search_x\SearchApp.exe.bak"
                .to_owned(),
            original_owner: "S-1-5-80-1".to_owned(),
            original_dacl_sddl: "D:(A;;FA;;;SY)".to_owned(),
            original_dacl_protected: false,
        };
        state.save(&state_path).expect("save");
        assert_eq!(
            SearchAppState::load(&state_path).expect("load"),
            Some(state)
        );
    }

    #[test]
    fn state_backups_rotate_and_keep_the_newest_five() {
        let (_dir, paths, state_path, backend) = fixture("backups");
        let backups_dir = state_path.parent().expect("parent").join(BACKUPS_DIR_NAME);
        let report =
            disable_searchapp_with_backups(&backend, &paths, &state_path, &backups_dir, 1, false)
                .expect("disable with backup");
        assert!(report.changed);
        let state = SearchAppState::load(&state_path)
            .expect("load")
            .expect("state");
        let first_backup = backups_dir.join(state_backup_file_name(1));
        assert!(first_backup.is_file());
        // The backup is a complete copy of the primary state.
        assert_eq!(
            SearchAppState::load(&first_backup).expect("load backup"),
            Some(state.clone())
        );

        // Write unrelated files that must not count as backups.
        fs::write(backups_dir.join("notes.txt"), b"ignore").expect("write other");
        fs::write(backups_dir.join("searchapp_state.bad.toml"), b"ignore").expect("write bad");

        // Add seven more backups with increasing timestamps.
        for timestamp in 2..=8 {
            state
                .write_backup(&backups_dir, timestamp)
                .expect("write backup");
        }
        let listed: Vec<u64> = list_state_backups(&backups_dir)
            .expect("list backups")
            .into_iter()
            .map(|(timestamp, _)| timestamp)
            .collect();
        assert_eq!(listed, vec![4, 5, 6, 7, 8]);
        assert_eq!(listed.len(), MAX_STATE_BACKUPS);
        for removed in 1..=3 {
            assert!(!backups_dir.join(state_backup_file_name(removed)).exists());
        }
        assert!(backups_dir.join("notes.txt").is_file());
        assert!(backups_dir.join("searchapp_state.bad.toml").is_file());
    }

    #[test]
    fn recover_restores_from_newest_backup_when_primary_is_lost() {
        let (_dir, paths, state_path, backend) = fixture("recover-lost");
        let before = backend.snapshot(&paths.original).expect("original");
        let backups_dir = state_path.parent().expect("parent").join(BACKUPS_DIR_NAME);
        disable_searchapp_with_backups(&backend, &paths, &state_path, &backups_dir, 10, false)
            .expect("disable");
        let state = SearchAppState::load(&state_path)
            .expect("load")
            .expect("state");

        // Add a newer valid backup and a corrupt newer-than-that backup. The
        // scanner must skip the corrupt one and choose the newest valid.
        state.write_backup(&backups_dir, 20).expect("newer backup");
        fs::write(
            backups_dir.join(state_backup_file_name(30)),
            b"this is not valid toml {{{",
        )
        .expect("write corrupt backup");

        // Lose the primary state file.
        fs::remove_file(&state_path).expect("remove primary");
        let report = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            None,
            &paths.original,
            false,
        )
        .expect("recover");
        assert_eq!(report.operation, "recover-searchapp");
        assert!(report.changed);
        assert!(report
            .actions
            .iter()
            .any(|action| action.contains(&state_backup_file_name(20))));
        assert!(!state_path.exists());
        assert!(backend.path_exists(&paths.original));
        assert!(!backend.path_exists(&paths.backup));
        assert_eq!(backend.snapshot(&paths.original), Some(before));

        // Idempotent: running recover again is a no-op.
        let mutations_after_recovery = backend.mutations.borrow().len();
        let again = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            None,
            &paths.original,
            false,
        )
        .expect("second recover");
        assert!(!again.changed);
        assert!(again.already_in_desired_state);
        assert_eq!(backend.mutations.borrow().len(), mutations_after_recovery);
    }

    #[test]
    fn recover_handles_corrupt_primary_from_override_and_dry_run() {
        let (_dir, paths, state_path, backend) = fixture("recover-corrupt");
        let before = backend.snapshot(&paths.original).expect("original");
        let backups_dir = state_path.parent().expect("parent").join(BACKUPS_DIR_NAME);
        disable_searchapp_with_backups(&backend, &paths, &state_path, &backups_dir, 100, false)
            .expect("disable");
        let valid_state = SearchAppState::load(&state_path)
            .expect("load")
            .expect("state");
        fs::write(&state_path, b"corrupt primary \x00").expect("corrupt primary");

        // Dry-run reports a plan, does not overwrite the corrupt primary, and
        // does not touch SearchApp.
        let mutations_before = backend.mutations.borrow().len();
        let dry = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            None,
            &paths.original,
            true,
        )
        .expect("dry run");
        assert!(dry.dry_run);
        assert!(!dry.changed);
        assert_eq!(backend.mutations.borrow().len(), mutations_before);
        assert_eq!(
            fs::read(&state_path).expect("primary still corrupt"),
            b"corrupt primary \x00"
        );
        assert!(backend.path_exists(&paths.backup));
        assert!(!backend.path_exists(&paths.original));

        // Real recovery overwrites the corrupt primary with the newest valid
        // backup and restores SearchApp exactly.
        let report = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            None,
            &paths.original,
            false,
        )
        .expect("recover corrupt primary");
        assert!(report.changed);
        assert!(report
            .actions
            .iter()
            .any(|a| a.contains("recovered state file")));
        assert!(!state_path.exists());
        assert_eq!(backend.snapshot(&paths.original), Some(before.clone()));

        // --from override: suppress again, lose the primary, and point --from
        // at an explicit copy placed outside the backups directory.
        disable_searchapp_with_backups(&backend, &paths, &state_path, &backups_dir, 200, false)
            .expect("disable again");
        fs::remove_file(&state_path).expect("remove primary");
        let override_dir = tempfile::tempdir().expect("override dir");
        let override_path = override_dir.path().join("manual_searchapp_state.toml");
        toml::to_string_pretty(&valid_state)
            .map(|text| fs::write(&override_path, text).expect("write override"))
            .expect("serialize override");
        let report = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            Some(&override_path),
            &paths.original,
            false,
        )
        .expect("recover from override");
        assert!(report.changed);
        assert!(report
            .actions
            .iter()
            .any(|action| action.contains("manual_searchapp_state.toml")));
        assert_eq!(backend.snapshot(&paths.original), Some(before));

        // Explicit missing --from and empty backup dir are clear errors.
        let err = recover_searchapp_with(
            &backend,
            &state_path,
            &backups_dir,
            Some(&override_dir.path().join("missing.toml")),
            &paths.original,
            true,
        )
        .expect_err("missing --from");
        assert!(matches!(err, SearchAppError::BackupNotFound(_)));
        let empty_dir = tempfile::tempdir().expect("empty dir");
        let err = recover_searchapp_with(
            &backend,
            &state_path,
            &empty_dir.path().join("backups"),
            None,
            &paths.original,
            true,
        )
        .expect_err("no backups");
        assert!(matches!(err, SearchAppError::NoValidBackup(_)));
    }
}
