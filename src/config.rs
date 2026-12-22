//! Configuration file handling.
//!
//! Location: `%PROGRAMDATA%\RustSearchEngine\config.toml` (falling back to
//! `C:\ProgramData` if `PROGRAMDATA` is unset). The file contains:
//!
//! ```toml
//! roots = ["C:\\Users\\me\\Documents"]
//! pipe_name = "\\\\.\\pipe\\rust_search_engine"
//! log_level = "info"
//! ```
//!
//! `RUST_SEARCH_ENGINE_ROOT` still overrides `roots` for backward compatibility
//! with Milestone 1; when set it replaces the configured root list.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::indexer::default_root;
use crate::ipc::PIPE_NAME;

/// Directory created under `%PROGRAMDATA%` for configuration and logs.
pub const APP_DIR_NAME: &str = "RustSearchEngine";
/// Configuration file name inside [`APP_DIR_NAME`].
pub const CONFIG_FILE_NAME: &str = "config.toml";
/// Log directory name inside [`APP_DIR_NAME`].
pub const LOGS_DIR_NAME: &str = "logs";
/// Default log filter when none is configured.
pub const DEFAULT_LOG_LEVEL: &str = "info";
/// Environment variable that overrides configured roots (Milestone 1 compatibility).
pub const ROOT_ENV_VAR: &str = "RUST_SEARCH_ENGINE_ROOT";

fn default_pipe_name() -> String {
    PIPE_NAME.to_owned()
}

fn default_log_level() -> String {
    DEFAULT_LOG_LEVEL.to_owned()
}

/// Requested indexing strategy from config/CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IndexerMode {
    /// Use MFT + USN on NTFS with sufficient privileges, otherwise walk + notify.
    #[default]
    Auto,
    /// Prefer MFT + USN; falls back to walk with a warning if unavailable.
    Mft,
    /// Always use the directory walk + notify watcher.
    Walk,
}

impl IndexerMode {
    /// Canonical lowercase name used in config, CLI, logs, and protocol fields.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Mft => "mft",
            Self::Walk => "walk",
        }
    }

    /// Parse `auto`, `mft`, or `walk` (case-insensitive).
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "mft" => Some(Self::Mft),
            "walk" => Some(Self::Walk),
            _ => None,
        }
    }
}

impl fmt::Display for IndexerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Service configuration loaded at startup and written by `install-service`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    /// One or more root directories to index.
    #[serde(default)]
    pub roots: Vec<String>,
    /// Named Pipe name to bind/connect to.
    #[serde(default = "default_pipe_name")]
    pub pipe_name: String,
    /// Log verbosity: `trace`, `debug`, `info`, `warn`, `error`, or `off`.
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Requested indexing strategy: `auto`, `mft`, or `walk`.
    #[serde(default)]
    pub indexer_mode: IndexerMode,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            pipe_name: default_pipe_name(),
            log_level: default_log_level(),
            indexer_mode: IndexerMode::Auto,
        }
    }
}

/// Errors while loading, normalizing, or saving configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to access configuration file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed to parse configuration file '{path}': {source}")]
    Parse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize configuration: {0}")]
    Serialize(#[from] toml::ser::Error),

    #[error("configured root '{path}' is not available: {source}")]
    RootUnavailable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("configured root is not a directory: {0}")]
    RootNotDirectory(PathBuf),

    #[error("no index roots are configured and no default root is available")]
    NoRoots,
}

/// `%PROGRAMDATA%`, or `C:\ProgramData` if the variable is absent/empty.
pub fn program_data_dir() -> PathBuf {
    std::env::var_os("PROGRAMDATA")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
}

/// `%PROGRAMDATA%\RustSearchEngine`.
pub fn app_data_dir() -> PathBuf {
    program_data_dir().join(APP_DIR_NAME)
}

/// `%PROGRAMDATA%\RustSearchEngine\config.toml`.
pub fn config_path() -> PathBuf {
    app_data_dir().join(CONFIG_FILE_NAME)
}

/// `%PROGRAMDATA%\RustSearchEngine\logs`.
pub fn logs_dir() -> PathBuf {
    app_data_dir().join(LOGS_DIR_NAME)
}

/// Resolve a root to its canonical on-disk path without a `\\?\` verbatim
/// prefix, so scan results and watcher event paths share one spelling.
pub fn normalize_root(path: &Path) -> io::Result<PathBuf> {
    let canonical = fs::canonicalize(path)?;
    let text = canonical.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return Ok(PathBuf::from(format!(r"\\{rest}")));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        return Ok(PathBuf::from(rest));
    }
    Ok(canonical)
}

impl Config {
    /// Configuration with one explicit root and default pipe/log settings.
    pub fn for_root(root: impl Into<String>) -> Self {
        Self {
            roots: vec![root.into()],
            ..Self::default()
        }
    }

    /// Parse a TOML configuration string. Missing optional fields use defaults.
    pub fn from_toml_str(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Serialize this configuration as pretty TOML.
    pub fn to_toml_string(&self) -> Result<String, ConfigError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// Load configuration from `path`. A missing file yields [`Config::default`];
    /// parse and I/O errors are returned to the caller.
    pub fn load_from(path: &Path) -> Result<Self, ConfigError> {
        match fs::read_to_string(path) {
            Ok(text) => Self::from_toml_str(&text).map_err(|source| ConfigError::Parse {
                path: path.to_path_buf(),
                source,
            }),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Best-effort load for CLI log-level discovery: unreadable or invalid
    /// configuration falls back to defaults instead of blocking local commands.
    pub fn load_or_default(path: &Path) -> Self {
        Self::load_from(path).unwrap_or_default()
    }

    /// Write this configuration to `path`, creating parent directories.
    pub fn save_to(&self, path: &Path) -> Result<(), ConfigError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|source| ConfigError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let text = self.to_toml_string()?;
        fs::write(path, text).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Raw root candidates, applying the environment override and fallback:
    /// `RUST_SEARCH_ENGINE_ROOT` wins over `roots`; empty `roots` falls back to
    /// [`default_root`].
    pub fn root_candidates(&self, env_override: Option<&OsStr>) -> Vec<PathBuf> {
        if let Some(value) = env_override.filter(|value| !value.is_empty()) {
            return vec![PathBuf::from(value)];
        }

        let roots: Vec<PathBuf> = self
            .roots
            .iter()
            .filter(|root| !root.trim().is_empty())
            .map(PathBuf::from)
            .collect();
        if roots.is_empty() {
            vec![default_root()]
        } else {
            roots
        }
    }

    /// Raw root candidates using the process environment.
    pub fn root_candidates_from_env(&self) -> Vec<PathBuf> {
        self.root_candidates(std::env::var_os(ROOT_ENV_VAR).as_deref())
    }

    /// Resolve, normalize, and deduplicate root candidates for an explicit
    /// environment override. Every root must exist and be a directory.
    pub fn resolved_roots_with(
        &self,
        env_override: Option<&OsStr>,
    ) -> Result<Vec<PathBuf>, ConfigError> {
        let candidates = self.root_candidates(env_override);
        if candidates.is_empty() {
            return Err(ConfigError::NoRoots);
        }

        let mut resolved: Vec<PathBuf> = Vec::with_capacity(candidates.len());
        let mut seen: Vec<String> = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            let normalized =
                normalize_root(&candidate).map_err(|source| ConfigError::RootUnavailable {
                    path: candidate.clone(),
                    source,
                })?;
            if !normalized.is_dir() {
                return Err(ConfigError::RootNotDirectory(normalized));
            }
            let key = normalized.to_string_lossy().to_lowercase();
            if !seen.contains(&key) {
                seen.push(key);
                resolved.push(normalized);
            }
        }
        Ok(resolved)
    }

    /// Resolve roots using the process environment.
    pub fn resolved_roots(&self) -> Result<Vec<PathBuf>, ConfigError> {
        self.resolved_roots_with(std::env::var_os(ROOT_ENV_VAR).as_deref())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rse-config-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn parses_full_config() {
        let text = r#"
roots = ["C:\\Users\\me\\Documents", "D:\\Projects"]
pipe_name = "\\\\.\\pipe\\custom_search"
log_level = "debug"
indexer_mode = "walk"
"#;
        let config = Config::from_toml_str(text).expect("parse");
        assert_eq!(
            config.roots,
            vec![
                r"C:\Users\me\Documents".to_owned(),
                r"D:\Projects".to_owned()
            ]
        );
        assert_eq!(config.pipe_name, r"\\.\pipe\custom_search");
        assert_eq!(config.log_level, "debug");
        assert_eq!(config.indexer_mode, IndexerMode::Walk);
    }

    #[test]
    fn missing_optional_fields_use_defaults() {
        let config = Config::from_toml_str(r#"roots = ["C:\\data"]"#).expect("parse");
        assert_eq!(config.roots, vec![r"C:\data".to_owned()]);
        assert_eq!(config.pipe_name, PIPE_NAME);
        assert_eq!(config.log_level, DEFAULT_LOG_LEVEL);
        assert_eq!(config.indexer_mode, IndexerMode::Auto);
    }

    #[test]
    fn indexer_mode_parses_and_rejects_unknown_values() {
        assert_eq!(IndexerMode::parse("AUTO"), Some(IndexerMode::Auto));
        assert_eq!(IndexerMode::parse(" mft "), Some(IndexerMode::Mft));
        assert_eq!(IndexerMode::parse("walk"), Some(IndexerMode::Walk));
        assert_eq!(IndexerMode::parse("bogus"), None);
        assert!(Config::from_toml_str("indexer_mode = \"bogus\"").is_err());
    }

    #[test]
    fn missing_file_returns_default_config() {
        let dir = unique_temp_dir("missing");
        let config = Config::load_from(&dir.join("config.toml")).expect("missing file is ok");
        assert_eq!(config, Config::default());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn invalid_toml_is_an_error() {
        let err = Config::from_toml_str("roots = [not valid").expect_err("invalid toml");
        assert!(err.to_string().contains("expected"));
    }

    #[test]
    fn save_and_load_roundtrip_creates_parent_directory() {
        let dir = unique_temp_dir("roundtrip");
        let path = dir.join("nested").join("config.toml");
        let config = Config {
            roots: vec![r"C:\one".to_owned(), r"D:\two".to_owned()],
            pipe_name: r"\\.\pipe\rse_test".to_owned(),
            log_level: "warn".to_owned(),
            indexer_mode: IndexerMode::Mft,
        };
        config.save_to(&path).expect("save");
        let text = fs::read_to_string(&path).expect("read config");
        assert!(text.contains("roots = "));
        assert!(text.contains("log_level = \"warn\""));
        assert!(text.contains("indexer_mode = \"mft\""));

        let loaded = Config::load_from(&path).expect("load");
        assert_eq!(loaded, config);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn environment_override_wins_over_configured_roots() {
        let config = Config {
            roots: vec![r"C:\from_config".to_owned()],
            ..Config::default()
        };
        let candidates = config.root_candidates(Some(OsStr::new(r"D:\from_env")));
        assert_eq!(candidates, vec![PathBuf::from(r"D:\from_env")]);

        // An empty override is ignored.
        let candidates = config.root_candidates(Some(OsStr::new("")));
        assert_eq!(candidates, vec![PathBuf::from(r"C:\from_config")]);
    }

    #[test]
    fn empty_roots_fall_back_to_default_root() {
        let config = Config::default();
        let candidates = config.root_candidates(Some(OsStr::new("")));
        assert_eq!(candidates, vec![default_root()]);
    }

    #[test]
    fn resolved_roots_normalize_deduplicate_and_validate() {
        let first = unique_temp_dir("first");
        let second = unique_temp_dir("second");
        let config = Config {
            roots: vec![
                first.to_string_lossy().into_owned(),
                second.to_string_lossy().into_owned(),
                first.to_string_lossy().into_owned(),
            ],
            ..Config::default()
        };
        let roots = config
            .resolved_roots_with(Some(OsStr::new("")))
            .expect("resolve roots");
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0], normalize_root(&first).expect("normalize first"));
        assert_eq!(roots[1], normalize_root(&second).expect("normalize second"));
        assert!(!roots[0].to_string_lossy().starts_with(r"\\?\"));

        // Environment override replaces the configured list.
        let overridden = config
            .resolved_roots_with(Some(second.as_os_str()))
            .expect("resolve override");
        assert_eq!(overridden.len(), 1);
        assert_eq!(overridden[0], normalize_root(&second).expect("normalize"));

        let _ = fs::remove_dir_all(first);
        let _ = fs::remove_dir_all(second);
    }

    #[test]
    fn missing_configured_root_is_an_error() {
        let dir = unique_temp_dir("missing-root");
        let missing = dir.join("does-not-exist");
        let config = Config::for_root(missing.to_string_lossy().into_owned());
        let err = config
            .resolved_roots_with(Some(OsStr::new("")))
            .expect_err("missing root");
        assert!(matches!(err, ConfigError::RootUnavailable { .. }));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn file_configured_as_root_is_an_error() {
        let dir = unique_temp_dir("file-root");
        let file = dir.join("not-a-dir.txt");
        fs::write(&file, b"x").expect("write");
        let config = Config::for_root(file.to_string_lossy().into_owned());
        let err = config
            .resolved_roots_with(Some(OsStr::new("")))
            .expect_err("file root");
        assert!(matches!(err, ConfigError::RootNotDirectory(_)));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn program_data_paths_are_under_app_directory() {
        let config = config_path();
        assert_eq!(config.file_name(), Some(OsStr::new(CONFIG_FILE_NAME)));
        assert_eq!(
            config.parent().and_then(Path::file_name),
            Some(OsStr::new(APP_DIR_NAME))
        );
        assert_eq!(logs_dir().file_name(), Some(OsStr::new(LOGS_DIR_NAME)));
    }
}
