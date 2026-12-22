//! Reversible control of the Windows Search backend service (`WSearch`).
//!
//! `disable-wsearch` records the service's prior start type and running state
//! in `%PROGRAMDATA%\RustSearchEngine\wsearch_state.toml`, stops the service,
//! and sets its start type to Disabled. `enable-wsearch` restores the recorded
//! start type, starts the service again when it was running before, and removes
//! the state file. Both operations are idempotent and support `--dry-run`.
//!
//! What stops working while `WSearch` is disabled:
//! * File Explorer search (search box / F3) returns no indexed results.
//! * Outlook search in versions that delegate to the Windows Search indexer.
//! * Start Menu search over indexed content (already replaced by `SearchApp`
//!   suppression + the Rust popup).
//! * Windows libraries / indexed-location search and third-party apps using
//!   the Windows Search OLE DB provider.
//!
//! All mutating calls are behind [`WSearchBackend`] so tests can exercise
//! disable → enable round-trips, rollback, idempotency and dry-run without
//! touching the real service.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;
use windows::core::PCWSTR;
use windows::Win32::System::Services::{
    ChangeServiceConfigW, CloseServiceHandle, OpenSCManagerW, OpenServiceW, ENUM_SERVICE_TYPE,
    SC_MANAGER_CONNECT, SERVICE_CHANGE_CONFIG, SERVICE_ERROR, SERVICE_NO_CHANGE,
    SERVICE_START_TYPE,
};
use windows_service::service::{ServiceAccess, ServiceStartType, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error as WindowsServiceError;

use crate::config;

/// Service name in the Service Control Manager.
pub const WSEARCH_SERVICE_NAME: &str = "WSearch";
/// State file name inside `%PROGRAMDATA%\RustSearchEngine`.
pub const STATE_FILE_NAME: &str = "wsearch_state.toml";

/// Time to wait for a start/stop transition.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval while waiting for a state transition.
pub const CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(200);

const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// SCM start type for a service, recorded/restored verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartType {
    Boot,
    System,
    Automatic,
    Manual,
    Disabled,
}

impl StartType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Boot => "boot",
            Self::System => "system",
            Self::Automatic => "automatic",
            Self::Manual => "manual",
            Self::Disabled => "disabled",
        }
    }

    /// Raw `SERVICE_*_START` value used by `ChangeServiceConfigW`.
    pub fn to_raw(self) -> u32 {
        match self {
            Self::Boot => 0,
            Self::System => 1,
            Self::Automatic => 2,
            Self::Manual => 3,
            Self::Disabled => 4,
        }
    }

    pub fn from_windows_service(value: ServiceStartType) -> Result<Self, WSearchError> {
        match value {
            ServiceStartType::BootStart => Ok(Self::Boot),
            ServiceStartType::SystemStart => Ok(Self::System),
            ServiceStartType::AutoStart => Ok(Self::Automatic),
            ServiceStartType::OnDemand => Ok(Self::Manual),
            ServiceStartType::Disabled => Ok(Self::Disabled),
        }
    }
}

/// Current status of the Windows Search service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WSearchServiceInfo {
    pub state: ServiceState,
    pub start_type: StartType,
}

impl WSearchServiceInfo {
    pub fn is_running(self) -> bool {
        matches!(
            self.state,
            ServiceState::Running | ServiceState::StartPending
        )
    }
}

/// Prior state recorded before disabling WSearch; used to restore it exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WSearchState {
    pub service_name: String,
    pub previous_start_type: StartType,
    pub was_running: bool,
}

impl WSearchState {
    pub fn load(path: &Path) -> Result<Option<Self>, WSearchError> {
        match fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str(&text)
                    .map(Some)
                    .map_err(|source| WSearchError::StateParse {
                        path: path.to_path_buf(),
                        source,
                    })
            }
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(WSearchError::StateIo {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    /// Save atomically via a sibling temporary file.
    pub fn save(&self, path: &Path) -> Result<(), WSearchError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).map_err(|source| WSearchError::StateIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }
        let text = toml::to_string_pretty(self)?;
        let temp = path.with_extension("toml.tmp");
        fs::write(&temp, text).map_err(|source| WSearchError::StateIo {
            path: temp.clone(),
            source,
        })?;
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        fs::rename(&temp, path).map_err(|source| WSearchError::StateIo {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn remove(path: &Path) -> Result<(), WSearchError> {
        match fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(WSearchError::StateIo {
                path: path.to_path_buf(),
                source,
            }),
        }
    }
}

/// Errors from WSearch control.
#[derive(Debug, Error)]
pub enum WSearchError {
    #[error("{0} requires Administrator privileges; run it from an elevated prompt")]
    NotElevated(&'static str),

    #[error("Windows Search service '{0}' is not installed")]
    NotInstalled(String),

    #[error("WSearch state is inconsistent: {0}")]
    StateInconsistent(String),

    #[error("failed to access WSearch state file '{path}': {source}")]
    StateIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("failed to parse WSearch state file '{path}': {source}")]
    StateParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize WSearch state: {0}")]
    StateSerialize(#[from] toml::ser::Error),

    #[error("Windows service API '{operation}' failed: {source}")]
    Windows {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("Windows service API '{operation}' returned Win32 error {code}")]
    WindowsStatus { operation: &'static str, code: u32 },

    #[error("SCM API '{operation}' failed: {source}")]
    Scm {
        operation: &'static str,
        #[source]
        source: WindowsServiceError,
    },

    #[error("timed out after {timeout:?} waiting for service '{service}' to reach {target} (last state: {last:?})")]
    Timeout {
        service: String,
        target: &'static str,
        last: ServiceState,
        timeout: Duration,
    },

    #[error("service '{service}' failed to start (state: {last:?})")]
    StartFailed { service: String, last: ServiceState },
}

impl WSearchError {
    pub fn is_admin_required(&self) -> bool {
        match self {
            Self::NotElevated(_) => true,
            Self::Windows { source, .. } => {
                crate::mft::win32_error_code(source) == Some(ERROR_ACCESS_DENIED)
            }
            Self::WindowsStatus { code, .. } => *code == ERROR_ACCESS_DENIED,
            Self::Scm { source, .. } => win32_code(source) == Some(ERROR_ACCESS_DENIED as i32),
            _ => false,
        }
    }
}

fn win32_code(err: &WindowsServiceError) -> Option<i32> {
    match err {
        WindowsServiceError::Winapi(io_err) => io_err.raw_os_error(),
        _ => None,
    }
}

/// Backend abstraction for testability and dry-run.
pub trait WSearchBackend {
    fn query(&self, service: &str) -> Result<Option<WSearchServiceInfo>, WSearchError>;
    fn stop(&self, service: &str) -> Result<(), WSearchError>;
    fn set_start_type(&self, service: &str, start_type: StartType) -> Result<(), WSearchError>;
    fn start(&self, service: &str) -> Result<(), WSearchError>;
}

/// Report returned by disable/enable (real or dry-run).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WSearchReport {
    pub operation: &'static str,
    pub dry_run: bool,
    pub changed: bool,
    pub already_in_desired_state: bool,
    pub actions: Vec<String>,
    pub state_path: PathBuf,
}

/// Stop `WSearch` and set its start type to Disabled, recording the prior
/// start type and running state first. Idempotent; `dry_run` prints the plan
/// without stopping the service, changing its configuration, or writing state.
pub fn disable_wsearch_with(
    backend: &dyn WSearchBackend,
    service: &str,
    state_path: &Path,
    dry_run: bool,
) -> Result<WSearchReport, WSearchError> {
    let Some(info) = backend.query(service)? else {
        return Err(WSearchError::NotInstalled(service.to_owned()));
    };
    let prefix = if dry_run { "Would " } else { "" };
    let mut actions = Vec::new();

    if state_path.is_file() {
        let state = WSearchState::load(state_path)?.ok_or_else(|| {
            WSearchError::StateInconsistent(format!(
                "state file '{}' disappeared while reading",
                state_path.display()
            ))
        })?;
        if info.start_type == StartType::Disabled && !info.is_running() {
            return Ok(WSearchReport {
                operation: "disable-wsearch",
                dry_run,
                changed: false,
                already_in_desired_state: true,
                actions: vec![format!(
                    "WSearch is already disabled (state file '{}' records previous start type {} and was_running={})",
                    state_path.display(),
                    state.previous_start_type.as_str(),
                    state.was_running
                )],
                state_path: state_path.to_path_buf(),
            });
        }
        actions.push(format!(
            "{prefix}complete in-progress disable using recorded previous start type {} (was_running={}) from '{}'",
            state.previous_start_type.as_str(),
            state.was_running,
            state_path.display()
        ));
        if info.is_running() {
            actions.push(format!("{prefix}stop service '{service}'"));
        }
        if info.start_type != StartType::Disabled {
            actions.push(format!(
                "{prefix}set '{service}' start type to disabled (currently {})",
                info.start_type.as_str()
            ));
        }
        if dry_run {
            actions.push("Dry run: no service, start type, or state was changed.".to_owned());
            return Ok(WSearchReport {
                operation: "disable-wsearch",
                dry_run: true,
                changed: false,
                already_in_desired_state: false,
                actions,
                state_path: state_path.to_path_buf(),
            });
        }
        if info.is_running() {
            backend.stop(service)?;
        }
        if info.start_type != StartType::Disabled {
            backend.set_start_type(service, StartType::Disabled)?;
        }
        let after = backend
            .query(service)?
            .ok_or_else(|| WSearchError::NotInstalled(service.to_owned()))?;
        if after.start_type != StartType::Disabled || after.is_running() {
            return Err(WSearchError::StateInconsistent(format!(
                "service '{service}' is still start_type={} state={:?} after disable",
                after.start_type.as_str(),
                after.state
            )));
        }
        return Ok(WSearchReport {
            operation: "disable-wsearch",
            dry_run: false,
            changed: true,
            already_in_desired_state: false,
            actions,
            state_path: state_path.to_path_buf(),
        });
    }

    actions.push(format!(
        "{prefix}record previous start type {} and running state {} in '{}'",
        info.start_type.as_str(),
        info.is_running(),
        state_path.display()
    ));
    if info.is_running() {
        actions.push(format!("{prefix}stop service '{service}'"));
    }
    if info.start_type == StartType::Disabled {
        actions.push(format!("'{service}' start type is already disabled"));
    } else {
        actions.push(format!(
            "{prefix}set '{service}' start type to disabled (was {})",
            info.start_type.as_str()
        ));
    }
    if dry_run {
        actions.push("Dry run: no service, start type, or state was changed.".to_owned());
        return Ok(WSearchReport {
            operation: "disable-wsearch",
            dry_run: true,
            changed: false,
            already_in_desired_state: false,
            actions,
            state_path: state_path.to_path_buf(),
        });
    }

    let state = WSearchState {
        service_name: service.to_owned(),
        previous_start_type: info.start_type,
        was_running: info.is_running(),
    };
    state.save(state_path)?;

    if info.is_running() {
        if let Err(err) = backend.stop(service) {
            // Nothing was changed in the SCM; drop the state file so the
            // operation is a clean no-op.
            let _ = WSearchState::remove(state_path);
            return Err(err);
        }
    }
    if info.start_type != StartType::Disabled {
        if let Err(err) = backend.set_start_type(service, StartType::Disabled) {
            // Roll back: restore the running state if it was running and drop
            // the state file because the start type was never changed.
            if state.was_running {
                let _ = backend.start(service);
            }
            let _ = WSearchState::remove(state_path);
            return Err(err);
        }
    }

    let after = backend
        .query(service)?
        .ok_or_else(|| WSearchError::NotInstalled(service.to_owned()))?;
    if after.start_type != StartType::Disabled || after.is_running() {
        // Keep the state file so a retry can complete/restore.
        return Err(WSearchError::StateInconsistent(format!(
            "service '{service}' is still start_type={} state={:?} after disable",
            after.start_type.as_str(),
            after.state
        )));
    }

    info!(
        service,
        previous_start_type = state.previous_start_type.as_str(),
        was_running = state.was_running,
        state = %state_path.display(),
        "WSearch disabled and prior state recorded"
    );
    Ok(WSearchReport {
        operation: "disable-wsearch",
        dry_run: false,
        changed: true,
        already_in_desired_state: false,
        actions,
        state_path: state_path.to_path_buf(),
    })
}

/// Restore the recorded start type, start `WSearch` again when it was running
/// before disable, and remove the state file. Idempotent when no state exists.
pub fn enable_wsearch_with(
    backend: &dyn WSearchBackend,
    service: &str,
    state_path: &Path,
    dry_run: bool,
) -> Result<WSearchReport, WSearchError> {
    if !state_path.is_file() {
        return Ok(WSearchReport {
            operation: "enable-wsearch",
            dry_run,
            changed: false,
            already_in_desired_state: true,
            actions: vec![format!(
                "WSearch is not managed by disable-wsearch (no state file at '{}'); nothing to restore",
                state_path.display()
            )],
            state_path: state_path.to_path_buf(),
        });
    }
    let state = WSearchState::load(state_path)?.ok_or_else(|| {
        WSearchError::StateInconsistent(format!(
            "state file '{}' disappeared while reading",
            state_path.display()
        ))
    })?;
    let Some(info) = backend.query(service)? else {
        return Err(WSearchError::NotInstalled(service.to_owned()));
    };
    let prefix = if dry_run { "Would " } else { "" };
    let need_start_type = info.start_type != state.previous_start_type;
    let need_start = state.was_running && !info.is_running();
    let mut actions = Vec::new();
    if need_start_type {
        actions.push(format!(
            "{prefix}restore '{service}' start type to {} (currently {})",
            state.previous_start_type.as_str(),
            info.start_type.as_str()
        ));
    } else {
        actions.push(format!(
            "'{service}' start type is already {}",
            state.previous_start_type.as_str()
        ));
    }
    if need_start {
        actions.push(format!(
            "{prefix}start service '{service}' (it was running before disable)"
        ));
    } else if state.was_running {
        actions.push(format!("service '{service}' is already running"));
    } else {
        actions.push(format!(
            "service '{service}' was not running before disable; not starting it"
        ));
    }
    actions.push(format!(
        "{prefix}remove state file '{}'",
        state_path.display()
    ));

    if dry_run {
        actions.push("Dry run: no service, start type, or state was changed.".to_owned());
        return Ok(WSearchReport {
            operation: "enable-wsearch",
            dry_run: true,
            changed: false,
            already_in_desired_state: !need_start_type && !need_start,
            actions,
            state_path: state_path.to_path_buf(),
        });
    }

    if need_start_type {
        // Keep the state file on failure so a retry can restore the rest.
        backend.set_start_type(service, state.previous_start_type)?;
    }
    if need_start {
        backend.start(service)?;
    }
    let after = backend
        .query(service)?
        .ok_or_else(|| WSearchError::NotInstalled(service.to_owned()))?;
    if after.start_type != state.previous_start_type || (state.was_running && !after.is_running()) {
        return Err(WSearchError::StateInconsistent(format!(
            "service '{service}' is start_type={} state={:?} after restore (wanted {} and running={})",
            after.start_type.as_str(),
            after.state,
            state.previous_start_type.as_str(),
            state.was_running
        )));
    }
    WSearchState::remove(state_path)?;

    info!(
        service,
        restored_start_type = state.previous_start_type.as_str(),
        was_running = state.was_running,
        state = %state_path.display(),
        "WSearch restored to prior state"
    );
    Ok(WSearchReport {
        operation: "enable-wsearch",
        dry_run: false,
        changed: true,
        already_in_desired_state: false,
        actions,
        state_path: state_path.to_path_buf(),
    })
}

// ---------------------------------------------------------------------------
// Production backend (SCM)
// ---------------------------------------------------------------------------

/// Production WSearch backend using `windows-service` for status/config and
/// `ChangeServiceConfigW` with `SERVICE_NO_CHANGE` for all other fields so the
/// service's binary path/arguments are never rewritten.
pub struct WindowsWSearchBackend;

impl WindowsWSearchBackend {
    fn open_manager() -> Result<ServiceManager, WSearchError> {
        ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT).map_err(
            |source| WSearchError::Scm {
                operation: "open Service Control Manager",
                source,
            },
        )
    }
}

impl WSearchBackend for WindowsWSearchBackend {
    fn query(&self, service: &str) -> Result<Option<WSearchServiceInfo>, WSearchError> {
        let manager = Self::open_manager()?;
        let service = match manager.open_service(
            service,
            ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
        ) {
            Ok(service) => service,
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Ok(None)
            }
            Err(source) => {
                return Err(WSearchError::Scm {
                    operation: "open service",
                    source,
                })
            }
        };
        let status = service.query_status().map_err(|source| WSearchError::Scm {
            operation: "query service status",
            source,
        })?;
        let config = service.query_config().map_err(|source| WSearchError::Scm {
            operation: "query service config",
            source,
        })?;
        let start_type = StartType::from_windows_service(config.start_type)?;
        Ok(Some(WSearchServiceInfo {
            state: status.current_state,
            start_type,
        }))
    }

    fn stop(&self, service: &str) -> Result<(), WSearchError> {
        let manager = Self::open_manager()?;
        let opened = match manager
            .open_service(service, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        {
            Ok(service) => service,
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Err(WSearchError::NotInstalled(service.to_owned()))
            }
            Err(source) => {
                return Err(WSearchError::Scm {
                    operation: "open service for stop",
                    source,
                })
            }
        };
        let status = opened.query_status().map_err(|source| WSearchError::Scm {
            operation: "query service status",
            source,
        })?;
        if status.current_state == ServiceState::Stopped
            || status.current_state == ServiceState::StopPending
        {
            // Already stopped or stopping: wait for the transition below.
        } else {
            match opened.stop() {
                Ok(_) => {}
                Err(source) if win32_code(&source) == Some(ERROR_SERVICE_NOT_ACTIVE) => {}
                Err(source) => {
                    return Err(WSearchError::Scm {
                        operation: "stop service",
                        source,
                    })
                }
            }
        }
        wait_for_state(&opened, service, "Stopped", |state| {
            state == ServiceState::Stopped
        })
    }

    fn set_start_type(&self, service: &str, start_type: StartType) -> Result<(), WSearchError> {
        let name = wide_null(service);
        // SAFETY: `name` is a NUL-terminated UTF-16 string that outlives the
        // calls; handles returned by OpenSCManagerW/OpenServiceW are closed.
        unsafe {
            let manager = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|source| WSearchError::Windows {
                    operation: "OpenSCManagerW",
                    source,
                })?;
            let opened = OpenServiceW(manager, PCWSTR(name.as_ptr()), SERVICE_CHANGE_CONFIG);
            let result = match opened {
                Ok(handle) => {
                    let changed = ChangeServiceConfigW(
                        handle,
                        ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                        SERVICE_START_TYPE(start_type.to_raw()),
                        SERVICE_ERROR(SERVICE_NO_CHANGE),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        None,
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                        PCWSTR::null(),
                    );
                    let _ = CloseServiceHandle(handle);
                    changed.map_err(|source| WSearchError::Windows {
                        operation: "ChangeServiceConfigW",
                        source,
                    })
                }
                Err(source) => Err(WSearchError::Windows {
                    operation: "OpenServiceW(SERVICE_CHANGE_CONFIG)",
                    source,
                }),
            };
            let _ = CloseServiceHandle(manager);
            result
        }
    }

    fn start(&self, service: &str) -> Result<(), WSearchError> {
        let manager = Self::open_manager()?;
        let opened = match manager
            .open_service(service, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        {
            Ok(service) => service,
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Err(WSearchError::NotInstalled(service.to_owned()))
            }
            Err(source) => {
                return Err(WSearchError::Scm {
                    operation: "open service for start",
                    source,
                })
            }
        };
        let status = opened.query_status().map_err(|source| WSearchError::Scm {
            operation: "query service status",
            source,
        })?;
        if status.current_state == ServiceState::Running {
            return Ok(());
        }
        match opened.start::<&str>(&[]) {
            Ok(()) => {}
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_ALREADY_RUNNING) => {}
            Err(source) => {
                return Err(WSearchError::Scm {
                    operation: "start service",
                    source,
                })
            }
        }
        let deadline = Instant::now() + CONTROL_TIMEOUT;
        loop {
            let current = opened.query_status().map_err(|source| WSearchError::Scm {
                operation: "query service status",
                source,
            })?;
            match current.current_state {
                ServiceState::Running => return Ok(()),
                ServiceState::Stopped => {
                    return Err(WSearchError::StartFailed {
                        service: service.to_owned(),
                        last: current.current_state,
                    })
                }
                last if Instant::now() >= deadline => {
                    return Err(WSearchError::Timeout {
                        service: service.to_owned(),
                        target: "Running",
                        last,
                        timeout: CONTROL_TIMEOUT,
                    })
                }
                _ => thread::sleep(CONTROL_POLL_INTERVAL),
            }
        }
    }
}

fn wait_for_state(
    service: &windows_service::service::Service,
    name: &str,
    target: &'static str,
    mut is_target: impl FnMut(ServiceState) -> bool,
) -> Result<(), WSearchError> {
    let deadline = Instant::now() + CONTROL_TIMEOUT;
    loop {
        let status = service.query_status().map_err(|source| WSearchError::Scm {
            operation: "query service status",
            source,
        })?;
        if is_target(status.current_state) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(WSearchError::Timeout {
                service: name.to_owned(),
                target,
                last: status.current_state,
                timeout: CONTROL_TIMEOUT,
            });
        }
        thread::sleep(CONTROL_POLL_INTERVAL);
    }
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `%PROGRAMDATA%\RustSearchEngine\wsearch_state.toml`.
pub fn state_file_path() -> PathBuf {
    config::app_data_dir().join(STATE_FILE_NAME)
}

/// Fail with a clear "Administrator required" message when `elevated` is false.
pub fn ensure_elevated(operation: &'static str, elevated: bool) -> Result<(), WSearchError> {
    if elevated {
        Ok(())
    } else {
        Err(WSearchError::NotElevated(operation))
    }
}

/// Production `disable-wsearch`.
pub fn disable_wsearch(dry_run: bool) -> Result<WSearchReport, WSearchError> {
    if !dry_run {
        ensure_elevated("disable-wsearch", crate::searchapp::is_process_elevated())?;
    }
    disable_wsearch_with(
        &WindowsWSearchBackend,
        WSEARCH_SERVICE_NAME,
        &state_file_path(),
        dry_run,
    )
}

/// Production `enable-wsearch`.
pub fn enable_wsearch(dry_run: bool) -> Result<WSearchReport, WSearchError> {
    let state_path = state_file_path();
    if !dry_run && state_path.is_file() {
        ensure_elevated("enable-wsearch", crate::searchapp::is_process_elevated())?;
    }
    enable_wsearch_with(
        &WindowsWSearchBackend,
        WSEARCH_SERVICE_NAME,
        &state_path,
        dry_run,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    #[derive(Debug)]
    struct MockState {
        installed: bool,
        state: ServiceState,
        start_type: StartType,
        stop_calls: usize,
        start_calls: usize,
        set_calls: Vec<StartType>,
        mutations: Vec<String>,
        fail_stop: bool,
        fail_set: bool,
        fail_start: bool,
    }

    struct MockWSearch {
        inner: RefCell<MockState>,
    }

    impl MockWSearch {
        fn new(start_type: StartType, state: ServiceState) -> Self {
            Self {
                inner: RefCell::new(MockState {
                    installed: true,
                    state,
                    start_type,
                    stop_calls: 0,
                    start_calls: 0,
                    set_calls: Vec::new(),
                    mutations: Vec::new(),
                    fail_stop: false,
                    fail_set: false,
                    fail_start: false,
                }),
            }
        }

        fn info(&self) -> (StartType, ServiceState) {
            let inner = self.inner.borrow();
            (inner.start_type, inner.state)
        }

        fn mutations(&self) -> Vec<String> {
            self.inner.borrow().mutations.clone()
        }
    }

    impl WSearchBackend for MockWSearch {
        fn query(&self, _service: &str) -> Result<Option<WSearchServiceInfo>, WSearchError> {
            let inner = self.inner.borrow();
            if !inner.installed {
                return Ok(None);
            }
            Ok(Some(WSearchServiceInfo {
                state: inner.state,
                start_type: inner.start_type,
            }))
        }

        fn stop(&self, _service: &str) -> Result<(), WSearchError> {
            let mut inner = self.inner.borrow_mut();
            inner.mutations.push("stop".to_owned());
            inner.stop_calls += 1;
            if inner.fail_stop {
                return Err(WSearchError::WindowsStatus {
                    operation: "stop",
                    code: 5,
                });
            }
            inner.state = ServiceState::Stopped;
            Ok(())
        }

        fn set_start_type(
            &self,
            _service: &str,
            start_type: StartType,
        ) -> Result<(), WSearchError> {
            let mut inner = self.inner.borrow_mut();
            inner.mutations.push(format!("set:{}", start_type.as_str()));
            inner.set_calls.push(start_type);
            if inner.fail_set {
                return Err(WSearchError::WindowsStatus {
                    operation: "set_start_type",
                    code: 5,
                });
            }
            inner.start_type = start_type;
            Ok(())
        }

        fn start(&self, _service: &str) -> Result<(), WSearchError> {
            let mut inner = self.inner.borrow_mut();
            inner.mutations.push("start".to_owned());
            inner.start_calls += 1;
            if inner.fail_start {
                return Err(WSearchError::WindowsStatus {
                    operation: "start",
                    code: 5,
                });
            }
            inner.state = ServiceState::Running;
            Ok(())
        }
    }

    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let state_path = dir.path().join("appdata").join(STATE_FILE_NAME);
        (dir, state_path)
    }

    #[test]
    fn disable_then_enable_restores_prior_start_type_and_running_state() {
        let (_dir, state_path) = fixture();
        let backend = MockWSearch::new(StartType::Automatic, ServiceState::Running);

        let report = disable_wsearch_with(&backend, "WSearch", &state_path, false)
            .expect("disable succeeds");
        assert!(report.changed);
        assert!(!report.already_in_desired_state);
        assert_eq!(backend.info(), (StartType::Disabled, ServiceState::Stopped));
        assert_eq!(backend.mutations(), vec!["stop", "set:disabled"]);
        let state = WSearchState::load(&state_path)
            .expect("load")
            .expect("state exists");
        assert_eq!(state.service_name, "WSearch");
        assert_eq!(state.previous_start_type, StartType::Automatic);
        assert!(state.was_running);

        // Idempotent second disable touches nothing.
        let before = backend.mutations();
        let again =
            disable_wsearch_with(&backend, "WSearch", &state_path, false).expect("second disable");
        assert!(!again.changed);
        assert!(again.already_in_desired_state);
        assert_eq!(backend.mutations(), before);
        assert!(again.actions[0].contains("already disabled"));

        let restored =
            enable_wsearch_with(&backend, "WSearch", &state_path, false).expect("enable succeeds");
        assert!(restored.changed);
        assert!(!state_path.exists());
        assert_eq!(
            backend.info(),
            (StartType::Automatic, ServiceState::Running)
        );
        assert_eq!(
            backend.mutations(),
            vec!["stop", "set:disabled", "set:automatic", "start"]
        );
        let restarted = backend.inner.borrow().start_calls;
        assert_eq!(restarted, 1);

        // Idempotent enable when no state exists.
        let already = enable_wsearch_with(&backend, "WSearch", &state_path, false)
            .expect("enable when enabled");
        assert!(!already.changed);
        assert!(already.already_in_desired_state);
        assert_eq!(backend.inner.borrow().start_calls, restarted);
    }

    #[test]
    fn disabled_service_that_was_not_running_is_not_started_on_enable() {
        let (_dir, state_path) = fixture();
        let backend = MockWSearch::new(StartType::Manual, ServiceState::Stopped);
        disable_wsearch_with(&backend, "WSearch", &state_path, false).expect("disable");
        assert_eq!(backend.inner.borrow().stop_calls, 0);
        assert!(!backend.inner.borrow().was_running());
        enable_wsearch_with(&backend, "WSearch", &state_path, false).expect("enable");
        assert_eq!(backend.info(), (StartType::Manual, ServiceState::Stopped));
        assert_eq!(backend.inner.borrow().start_calls, 0);
    }

    impl MockState {
        fn was_running(&self) -> bool {
            self.state == ServiceState::Running
        }
    }

    #[test]
    fn dry_run_never_mutates_service_or_writes_state() {
        let (_dir, state_path) = fixture();
        let backend = MockWSearch::new(StartType::Automatic, ServiceState::Running);
        let report = disable_wsearch_with(&backend, "WSearch", &state_path, true).expect("dry run");
        assert!(report.dry_run);
        assert!(!report.changed);
        assert!(backend.mutations().is_empty());
        assert!(!state_path.exists());
        assert!(report
            .actions
            .iter()
            .any(|action| action.contains("Dry run")));

        disable_wsearch_with(&backend, "WSearch", &state_path, false).expect("real disable");
        let mutations_before = backend.mutations();
        let report =
            enable_wsearch_with(&backend, "WSearch", &state_path, true).expect("enable dry run");
        assert!(report.dry_run);
        assert!(!report.changed);
        assert_eq!(backend.mutations(), mutations_before);
        assert!(state_path.exists());
        assert_eq!(backend.info(), (StartType::Disabled, ServiceState::Stopped));
    }

    #[test]
    fn partial_disable_resumes_and_failures_preserve_or_roll_back_state() {
        let (_dir, state_path) = fixture();
        // Simulate an interrupted disable: state exists with previous
        // Automatic/Running, but the service is still running with Disabled
        // start type (stop succeeded? no: start type changed then crash).
        WSearchState {
            service_name: "WSearch".to_owned(),
            previous_start_type: StartType::Automatic,
            was_running: true,
        }
        .save(&state_path)
        .expect("seed state");
        let backend = MockWSearch::new(StartType::Disabled, ServiceState::Running);
        let report =
            disable_wsearch_with(&backend, "WSearch", &state_path, false).expect("resume disable");
        assert!(report.changed);
        assert_eq!(backend.mutations(), vec!["stop"]);
        assert_eq!(backend.info(), (StartType::Disabled, ServiceState::Stopped));

        // Enable failure starting the service keeps the state file for retry.
        backend.inner.borrow_mut().fail_start = true;
        let err = enable_wsearch_with(&backend, "WSearch", &state_path, false)
            .expect_err("start failure must propagate");
        assert!(matches!(err, WSearchError::WindowsStatus { .. }));
        assert!(state_path.exists());
        assert_eq!(
            backend.info(),
            (StartType::Automatic, ServiceState::Stopped)
        );

        // Retry succeeds and removes the state file.
        backend.inner.borrow_mut().fail_start = false;
        enable_wsearch_with(&backend, "WSearch", &state_path, false).expect("retry enable");
        assert!(!state_path.exists());
        assert_eq!(
            backend.info(),
            (StartType::Automatic, ServiceState::Running)
        );

        // Fresh disable failure changing start type restarts the service and
        // leaves no state file.
        let backend = MockWSearch::new(StartType::Automatic, ServiceState::Running);
        backend.inner.borrow_mut().fail_set = true;
        let err = disable_wsearch_with(&backend, "WSearch", &state_path, false)
            .expect_err("set failure must propagate");
        assert!(matches!(err, WSearchError::WindowsStatus { .. }));
        assert!(!state_path.exists());
        assert_eq!(backend.mutations(), vec!["stop", "set:disabled", "start"]);
        assert_eq!(
            backend.info(),
            (StartType::Automatic, ServiceState::Running)
        );
    }

    #[test]
    fn missing_service_and_elevation_errors_are_clear() {
        let (_dir, state_path) = fixture();
        let backend = MockWSearch::new(StartType::Automatic, ServiceState::Running);
        backend.inner.borrow_mut().installed = false;
        let err = disable_wsearch_with(&backend, "WSearch", &state_path, true)
            .expect_err("missing service");
        assert!(matches!(err, WSearchError::NotInstalled(_)));

        let err = ensure_elevated("disable-wsearch", false).expect_err("not elevated");
        assert!(err.is_admin_required());
        assert!(err.to_string().contains("Administrator"));
        ensure_elevated("disable-wsearch", true).expect("elevated ok");
    }
}
