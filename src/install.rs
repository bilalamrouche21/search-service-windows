//! Windows Service installation and control via the Service Control Manager.
//!
//! All SCM access goes through the [`ScmBackend`] trait. Production code uses
//! [`WindowsScm`] (which calls `windows-service`'s `ServiceManager` / `Service`
//! APIs); unit tests use an in-memory mock so install/uninstall/start/stop and
//! their idempotency/error paths are exercised without registering a real
//! service or requiring Administrator rights.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use thiserror::Error;
use tracing::info;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error as WindowsServiceError;

use crate::config::{self, Config, ConfigError};
use crate::indexer::default_root;
use crate::service::{SERVICE_DISPLAY_NAME, SERVICE_NAME};

/// Default timeout for start/stop/uninstall state transitions.
pub const SERVICE_CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
/// Poll interval while waiting for the SCM state to change.
pub const SERVICE_CONTROL_POLL_INTERVAL: Duration = Duration::from_millis(200);

/// Recovery policy applied when installing the service: restart after 5 s,
/// 10 s, then 30 s for every subsequent failure; reset the failure counter
/// after 24 hours without a failure.
pub const RECOVERY_RESTART_DELAYS_SECS: [u64; 3] = [5, 10, 30];
pub const RECOVERY_RESET_PERIOD_SECS: u64 = 24 * 60 * 60;

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;
const ERROR_SERVICE_MARKED_FOR_DELETE: i32 = 1072;
const ERROR_SERVICE_EXISTS: i32 = 1073;

/// SCM start type requested for installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartMode {
    Automatic,
    Manual,
}

impl ServiceStartMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Automatic => "automatic",
            Self::Manual => "manual",
        }
    }
}

/// One SCM failure action (`SC_ACTION_RESTART`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryAction {
    pub restart_after: Duration,
}

/// Recovery policy passed to `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPolicy {
    pub actions: Vec<RecoveryAction>,
    pub reset_after: Duration,
}

impl Default for RecoveryPolicy {
    fn default() -> Self {
        Self {
            actions: RECOVERY_RESTART_DELAYS_SECS
                .iter()
                .map(|&seconds| RecoveryAction {
                    restart_after: Duration::from_secs(seconds),
                })
                .collect(),
            reset_after: Duration::from_secs(RECOVERY_RESET_PERIOD_SECS),
        }
    }
}

/// Install-time options exposed by `install-service`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    /// Install with Manual start instead of Automatic.
    pub manual_start: bool,
}

/// Options for `uninstall-service` (`--purge`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UninstallOptions {
    /// When set, remove this data directory after deleting the service.
    pub purge_data_dir: Option<PathBuf>,
}

/// Result of uninstalling, including whether the data directory was purged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UninstallResult {
    pub outcome: UninstallOutcome,
    pub purged_data_dir: bool,
}

/// Service creation parameters passed to an [`ScmBackend`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub display_name: String,
    pub executable_path: PathBuf,
    pub start_mode: ServiceStartMode,
    pub recovery: RecoveryPolicy,
}

/// Result of uninstalling a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UninstallOutcome {
    Removed,
    NotInstalled,
}

/// Result of starting a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartOutcome {
    Started,
    AlreadyRunning,
}

/// Result of stopping a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StopOutcome {
    Stopped,
    AlreadyStopped,
}

/// Errors from SCM operations and service control.
#[derive(Debug, Error)]
pub enum InstallError {
    #[error("{action} failed: {source}")]
    Scm {
        action: &'static str,
        #[source]
        source: WindowsServiceError,
    },

    #[error("service '{0}' is already installed")]
    AlreadyInstalled(String),

    #[error("service '{0}' is not installed")]
    NotInstalled(String),

    #[error(
        "timed out after {timeout:?} waiting for service '{name}' to reach {target} (last state: {last:?})"
    )]
    Timeout {
        name: String,
        target: &'static str,
        last: Option<ServiceState>,
        timeout: Duration,
    },

    #[error("service '{name}' failed to start (state: {state:?})")]
    StartFailed { name: String, state: ServiceState },

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error("failed to determine the current executable path: {0}")]
    CurrentExe(#[source] io::Error),

    #[error("failed to purge application data directory '{path}': {source}")]
    Purge {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}

impl InstallError {
    /// Raw Win32 error code for errors that came from the SCM.
    pub fn win32_code(&self) -> Option<i32> {
        match self {
            Self::Scm { source, .. } => win32_code(source),
            _ => None,
        }
    }

    /// True when Windows denied access (usually because the shell is not
    /// elevated).
    pub fn access_denied(&self) -> bool {
        if self.win32_code() == Some(ERROR_ACCESS_DENIED) {
            return true;
        }
        // Creating the config directory under %PROGRAMDATA% can also fail with
        // access denied for a standard user before the SCM is asked to create
        // the service.
        let config_denied = matches!(
            self,
            Self::Config(ConfigError::Io { source, .. })
                if source.kind() == io::ErrorKind::PermissionDenied
                    || source.raw_os_error() == Some(ERROR_ACCESS_DENIED)
        );
        let purge_denied = matches!(
            self,
            Self::Purge { source, .. }
                if source.kind() == io::ErrorKind::PermissionDenied
                    || source.raw_os_error() == Some(ERROR_ACCESS_DENIED)
        );
        config_denied || purge_denied
    }

    /// Actionable hint for the CLI, when one applies.
    pub fn hint(&self) -> Option<&'static str> {
        if self.access_denied() {
            Some("Run this command from an elevated (Administrator) prompt.")
        } else if self.win32_code() == Some(ERROR_SERVICE_MARKED_FOR_DELETE) {
            Some("The service is marked for deletion; close Services (services.msc) or wait a moment, then retry.")
        } else {
            match self {
                Self::AlreadyInstalled(_) => {
                    Some("Run `uninstall-service` first if you want to reinstall it.")
                }
                Self::NotInstalled(_) => Some("Install it first with `install-service`."),
                _ => None,
            }
        }
    }
}

/// Abstraction over the Service Control Manager so control logic is testable.
pub trait ScmBackend: Send + Sync {
    /// Verify that the caller may create services (opens the SCM with
    /// `CREATE_SERVICE`). Default is a no-op for mocks.
    fn check_create_access(&self) -> Result<(), InstallError> {
        Ok(())
    }
    /// Current state of `name`, or `None` if the service is not installed.
    fn service_state(&self, name: &str) -> Result<Option<ServiceState>, InstallError>;
    /// Register a new service with the requested access mask on the created
    /// service handle (recovery registration needs `CHANGE_CONFIG | START`).
    fn create_service(&self, spec: &ServiceSpec, access: ServiceAccess)
        -> Result<(), InstallError>;
    /// Mark an installed service for deletion.
    fn delete_service(&self, name: &str) -> Result<(), InstallError>;
    /// Ask the SCM to start an installed service.
    fn start_service(&self, name: &str) -> Result<(), InstallError>;
    /// Ask the SCM to stop an installed service.
    fn stop_service(&self, name: &str) -> Result<(), InstallError>;
}

/// Access rights requested on the service handle returned by `CreateServiceW`.
///
/// `ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS)` requires both
/// `SERVICE_CHANGE_CONFIG` and `SERVICE_START` whenever any failure action is
/// `SC_ACTION_RESTART`; requesting `CHANGE_CONFIG` alone makes
/// `update_failure_actions` fail with `ERROR_ACCESS_DENIED` even for an
/// elevated caller. `QUERY_STATUS` is kept for the post-create checks.
pub fn service_create_access(has_restart_actions: bool) -> ServiceAccess {
    let mut access = ServiceAccess::CHANGE_CONFIG | ServiceAccess::QUERY_STATUS;
    if has_restart_actions {
        access |= ServiceAccess::START;
    }
    access
}

/// Production SCM backend using `windows-service`.
pub struct WindowsScm;

impl WindowsScm {
    fn open_manager(access: ServiceManagerAccess) -> Result<ServiceManager, InstallError> {
        ServiceManager::local_computer(None::<&OsStr>, access).map_err(|source| InstallError::Scm {
            action: "open Service Control Manager",
            source,
        })
    }
}

impl ScmBackend for WindowsScm {
    fn check_create_access(&self) -> Result<(), InstallError> {
        // Opening with CREATE_SERVICE returns access denied for non-elevated
        // callers before any config file is written or service is registered.
        let _manager = Self::open_manager(
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )?;
        Ok(())
    }

    fn service_state(&self, name: &str) -> Result<Option<ServiceState>, InstallError> {
        let manager = Self::open_manager(ServiceManagerAccess::CONNECT)?;
        let service = match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
            Ok(service) => service,
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Ok(None)
            }
            Err(source) => {
                return Err(InstallError::Scm {
                    action: "open service",
                    source,
                })
            }
        };
        match service.query_status() {
            Ok(status) => Ok(Some(status.current_state)),
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
            Err(source) => Err(InstallError::Scm {
                action: "query service status",
                source,
            }),
        }
    }

    fn create_service(
        &self,
        spec: &ServiceSpec,
        access: ServiceAccess,
    ) -> Result<(), InstallError> {
        let manager = Self::open_manager(
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        )?;
        let start_type = match spec.start_mode {
            ServiceStartMode::Automatic => ServiceStartType::AutoStart,
            ServiceStartMode::Manual => ServiceStartType::OnDemand,
        };
        let info = ServiceInfo {
            name: OsString::from(spec.name.as_str()),
            display_name: OsString::from(spec.display_name.as_str()),
            service_type: ServiceType::OWN_PROCESS,
            start_type,
            error_control: ServiceErrorControl::Normal,
            executable_path: spec.executable_path.clone(),
            launch_arguments: Vec::new(),
            dependencies: Vec::new(),
            // None runs as LocalSystem.
            account_name: None,
            account_password: None,
        };
        // `access` carries CHANGE_CONFIG | START when recovery actions contain
        // SC_ACTION_RESTART, as required by ChangeServiceConfig2W below.
        let service =
            manager
                .create_service(&info, access)
                .map_err(|source| match win32_code(&source) {
                    Some(ERROR_SERVICE_EXISTS) => InstallError::AlreadyInstalled(spec.name.clone()),
                    _ => InstallError::Scm {
                        action: "create service",
                        source,
                    },
                })?;

        if !spec.recovery.actions.is_empty() {
            let actions: Vec<ServiceAction> = spec
                .recovery
                .actions
                .iter()
                .map(|action| ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: action.restart_after,
                })
                .collect();
            service
                .update_failure_actions(ServiceFailureActions {
                    reset_period: ServiceFailureResetPeriod::After(spec.recovery.reset_after),
                    reboot_msg: None,
                    command: None,
                    actions: Some(actions),
                })
                .map_err(|source| InstallError::Scm {
                    action: "register recovery actions",
                    source,
                })?;
        }
        Ok(())
    }

    fn delete_service(&self, name: &str) -> Result<(), InstallError> {
        let manager = Self::open_manager(ServiceManagerAccess::CONNECT)?;
        let service = match manager.open_service(
            name,
            ServiceAccess::DELETE | ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        ) {
            Ok(service) => service,
            Err(source) if win32_code(&source) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
                return Ok(())
            }
            Err(source) => {
                return Err(InstallError::Scm {
                    action: "open service for deletion",
                    source,
                })
            }
        };
        service.delete().map_err(|source| InstallError::Scm {
            action: "delete service",
            source,
        })
    }

    fn start_service(&self, name: &str) -> Result<(), InstallError> {
        let manager = Self::open_manager(ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
            .map_err(|source| InstallError::Scm {
                action: "open service",
                source,
            })?;
        service
            .start::<&str>(&[])
            .map_err(|source| InstallError::Scm {
                action: "start service",
                source,
            })
    }

    fn stop_service(&self, name: &str) -> Result<(), InstallError> {
        let manager = Self::open_manager(ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
            .map_err(|source| InstallError::Scm {
                action: "open service",
                source,
            })?;
        service
            .stop()
            .map(|_| ())
            .map_err(|source| InstallError::Scm {
                action: "stop service",
                source,
            })
    }
}

fn win32_code(err: &WindowsServiceError) -> Option<i32> {
    match err {
        WindowsServiceError::Winapi(io_err) => io_err.raw_os_error(),
        _ => None,
    }
}

/// Install the service using `scm`, writing the configuration file first.
///
/// Returns the path of the written config file. Fails with
/// [`InstallError::AlreadyInstalled`] if the service already exists.
pub fn install_service_with(
    scm: &dyn ScmBackend,
    config_file: &Path,
    root: &Path,
    executable: &Path,
) -> Result<PathBuf, InstallError> {
    install_service_with_options(
        scm,
        config_file,
        root,
        executable,
        &InstallOptions::default(),
    )
}

/// Like [`install_service_with`] with explicit start-mode options.
pub fn install_service_with_options(
    scm: &dyn ScmBackend,
    config_file: &Path,
    root: &Path,
    executable: &Path,
    options: &InstallOptions,
) -> Result<PathBuf, InstallError> {
    if !root.is_dir() {
        return Err(ConfigError::RootNotDirectory(root.to_path_buf()).into());
    }
    // Check SCM create permission before touching the config file so a
    // non-elevated install fails cleanly without leaving a new config behind.
    scm.check_create_access()?;
    if scm.service_state(SERVICE_NAME)?.is_some() {
        return Err(InstallError::AlreadyInstalled(SERVICE_NAME.to_owned()));
    }

    let config = Config::for_root(root.to_string_lossy().into_owned());
    config.save_to(config_file)?;

    let recovery = RecoveryPolicy::default();
    let start_mode = if options.manual_start {
        ServiceStartMode::Manual
    } else {
        ServiceStartMode::Automatic
    };
    let spec = ServiceSpec {
        name: SERVICE_NAME.to_owned(),
        display_name: SERVICE_DISPLAY_NAME.to_owned(),
        executable_path: executable.to_path_buf(),
        start_mode,
        recovery: recovery.clone(),
    };
    let create_access = service_create_access(!recovery.actions.is_empty());
    scm.create_service(&spec, create_access)?;
    info!(
        service = SERVICE_NAME,
        start_mode = start_mode.as_str(),
        recovery_actions = ?recovery
            .actions
            .iter()
            .map(|action| action.restart_after.as_secs())
            .collect::<Vec<_>>(),
        reset_seconds = recovery.reset_after.as_secs(),
        "service installed and recovery actions registered"
    );
    Ok(config_file.to_path_buf())
}

/// Production install: resolve `root` (or default), locate this executable,
/// write `%PROGRAMDATA%\RustSearchEngine\config.toml`, and register the service
/// with recovery actions. Automatic start unless `options.manual_start` is set.
pub fn install_service(
    root: Option<&Path>,
    options: &InstallOptions,
) -> Result<PathBuf, InstallError> {
    let candidate = root.map(Path::to_path_buf).unwrap_or_else(default_root);
    let normalized =
        config::normalize_root(&candidate).map_err(|source| ConfigError::RootUnavailable {
            path: candidate.clone(),
            source,
        })?;
    if !normalized.is_dir() {
        return Err(ConfigError::RootNotDirectory(normalized).into());
    }
    let executable = std::env::current_exe().map_err(InstallError::CurrentExe)?;
    install_service_with_options(
        &WindowsScm,
        &config::config_path(),
        &normalized,
        &executable,
        options,
    )
}

/// Stop the service if needed, delete it, wait until it is gone, and
/// optionally purge `%PROGRAMDATA%\RustSearchEngine`.
///
/// Uninstalling a service that is not installed still succeeds (and still
/// purges the data directory when requested). Without `options.purge_data_dir`
/// config/logs remain untouched.
pub fn uninstall_service_with_options(
    scm: &dyn ScmBackend,
    name: &str,
    timeout: Duration,
    poll_interval: Duration,
    options: &UninstallOptions,
) -> Result<UninstallResult, InstallError> {
    let outcome = if scm.service_state(name)?.is_none() {
        UninstallOutcome::NotInstalled
    } else {
        stop_service_with(scm, name, timeout, poll_interval)?;
        scm.delete_service(name)?;

        let deadline = Instant::now() + timeout;
        loop {
            match scm.service_state(name) {
                Ok(None) => break UninstallOutcome::Removed,
                Ok(Some(state)) => {
                    if Instant::now() >= deadline {
                        return Err(InstallError::Timeout {
                            name: name.to_owned(),
                            target: "deleted",
                            last: Some(state),
                            timeout,
                        });
                    }
                }
                Err(err) if err.win32_code() == Some(ERROR_SERVICE_MARKED_FOR_DELETE) => {
                    if Instant::now() >= deadline {
                        return Err(InstallError::Timeout {
                            name: name.to_owned(),
                            target: "deleted",
                            last: Some(ServiceState::StopPending),
                            timeout,
                        });
                    }
                }
                Err(err) => return Err(err),
            }
            thread::sleep(poll_interval);
        }
    };

    let mut purged_data_dir = false;
    if let Some(data_dir) = &options.purge_data_dir {
        match fs::remove_dir_all(data_dir) {
            Ok(()) => purged_data_dir = true,
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(InstallError::Purge {
                    path: data_dir.clone(),
                    source,
                })
            }
        }
    }

    Ok(UninstallResult {
        outcome,
        purged_data_dir,
    })
}

/// Stop the service if needed, delete it, and wait until it is gone.
/// Uninstalling a service that is not installed returns
/// [`UninstallOutcome::NotInstalled`] rather than an error.
pub fn uninstall_service_with(
    scm: &dyn ScmBackend,
    name: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<UninstallOutcome, InstallError> {
    Ok(uninstall_service_with_options(
        scm,
        name,
        timeout,
        poll_interval,
        &UninstallOptions::default(),
    )?
    .outcome)
}

/// Production uninstall for `RustSearchService`; `purge` removes
/// `%PROGRAMDATA%\RustSearchEngine` (config and logs) when true.
pub fn uninstall_service(purge: bool) -> Result<UninstallResult, InstallError> {
    let options = UninstallOptions {
        purge_data_dir: purge.then(config::app_data_dir),
    };
    uninstall_service_with_options(
        &WindowsScm,
        SERVICE_NAME,
        SERVICE_CONTROL_TIMEOUT,
        SERVICE_CONTROL_POLL_INTERVAL,
        &options,
    )
}

/// Start the service and wait until it reaches `Running` (or fails).
pub fn start_service_with(
    scm: &dyn ScmBackend,
    name: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<StartOutcome, InstallError> {
    let deadline = Instant::now() + timeout;
    let state = wait_until_settled(scm, name, deadline, timeout, poll_interval)?;
    if state == ServiceState::Running {
        return Ok(StartOutcome::AlreadyRunning);
    }

    match scm.start_service(name) {
        Ok(()) => {}
        Err(err) if err.win32_code() == Some(ERROR_SERVICE_ALREADY_RUNNING) => {
            return Ok(StartOutcome::AlreadyRunning)
        }
        Err(err) => return Err(err),
    }

    let state = wait_until(
        scm,
        name,
        deadline,
        timeout,
        poll_interval,
        "Running",
        |state| matches!(state, ServiceState::Running | ServiceState::Stopped),
    )?;
    if state == ServiceState::Running {
        Ok(StartOutcome::Started)
    } else {
        Err(InstallError::StartFailed {
            name: name.to_owned(),
            state,
        })
    }
}

/// Production start for `RustSearchService`.
pub fn start_service() -> Result<StartOutcome, InstallError> {
    start_service_with(
        &WindowsScm,
        SERVICE_NAME,
        SERVICE_CONTROL_TIMEOUT,
        SERVICE_CONTROL_POLL_INTERVAL,
    )
}

/// Stop the service and wait until it reaches `Stopped`.
pub fn stop_service_with(
    scm: &dyn ScmBackend,
    name: &str,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<StopOutcome, InstallError> {
    let deadline = Instant::now() + timeout;
    let state = wait_until_settled(scm, name, deadline, timeout, poll_interval)?;
    if state == ServiceState::Stopped {
        return Ok(StopOutcome::AlreadyStopped);
    }

    match scm.stop_service(name) {
        Ok(()) => {}
        Err(err) if err.win32_code() == Some(ERROR_SERVICE_NOT_ACTIVE) => {
            return Ok(StopOutcome::AlreadyStopped)
        }
        Err(err) => return Err(err),
    }

    wait_until(
        scm,
        name,
        deadline,
        timeout,
        poll_interval,
        "Stopped",
        |state| state == ServiceState::Stopped,
    )?;
    Ok(StopOutcome::Stopped)
}

/// Production stop for `RustSearchService`.
pub fn stop_service() -> Result<StopOutcome, InstallError> {
    stop_service_with(
        &WindowsScm,
        SERVICE_NAME,
        SERVICE_CONTROL_TIMEOUT,
        SERVICE_CONTROL_POLL_INTERVAL,
    )
}

/// Production status query for `RustSearchService`.
pub fn query_service_status() -> Result<Option<ServiceState>, InstallError> {
    WindowsScm.service_state(SERVICE_NAME)
}

fn is_pending(state: ServiceState) -> bool {
    matches!(
        state,
        ServiceState::StartPending
            | ServiceState::StopPending
            | ServiceState::ContinuePending
            | ServiceState::PausePending
    )
}

fn get_state(scm: &dyn ScmBackend, name: &str) -> Result<ServiceState, InstallError> {
    scm.service_state(name)?
        .ok_or_else(|| InstallError::NotInstalled(name.to_owned()))
}

fn wait_until_settled(
    scm: &dyn ScmBackend,
    name: &str,
    deadline: Instant,
    timeout: Duration,
    poll_interval: Duration,
) -> Result<ServiceState, InstallError> {
    loop {
        let state = get_state(scm, name)?;
        if !is_pending(state) {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err(InstallError::Timeout {
                name: name.to_owned(),
                target: "a settled state",
                last: Some(state),
                timeout,
            });
        }
        thread::sleep(poll_interval);
    }
}

#[allow(clippy::too_many_arguments)]
fn wait_until(
    scm: &dyn ScmBackend,
    name: &str,
    deadline: Instant,
    timeout: Duration,
    poll_interval: Duration,
    target: &'static str,
    mut is_target: impl FnMut(ServiceState) -> bool,
) -> Result<ServiceState, InstallError> {
    loop {
        let state = get_state(scm, name)?;
        if is_target(state) {
            return Ok(state);
        }
        if Instant::now() >= deadline {
            return Err(InstallError::Timeout {
                name: name.to_owned(),
                target,
                last: Some(state),
                timeout,
            });
        }
        thread::sleep(poll_interval);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Debug)]
    struct MockState {
        installed: bool,
        state: ServiceState,
        poll_script: VecDeque<ServiceState>,
        start_script: VecDeque<ServiceState>,
        stop_script: VecDeque<ServiceState>,
        create_calls: usize,
        delete_calls: usize,
        start_calls: usize,
        stop_calls: usize,
        start_error_code: Option<i32>,
        create_access_error: Option<i32>,
        last_spec: Option<ServiceSpec>,
        last_create_access: Option<ServiceAccess>,
    }

    struct MockScm {
        inner: Mutex<MockState>,
    }

    impl MockScm {
        fn new() -> Self {
            Self {
                inner: Mutex::new(MockState {
                    installed: false,
                    state: ServiceState::Stopped,
                    poll_script: VecDeque::new(),
                    start_script: VecDeque::from([
                        ServiceState::StartPending,
                        ServiceState::Running,
                    ]),
                    stop_script: VecDeque::from([ServiceState::StopPending, ServiceState::Stopped]),
                    create_calls: 0,
                    delete_calls: 0,
                    start_calls: 0,
                    stop_calls: 0,
                    start_error_code: None,
                    create_access_error: None,
                    last_spec: None,
                    last_create_access: None,
                }),
            }
        }

        fn set_state(&self, state: ServiceState) {
            self.inner.lock().expect("mock lock").state = state;
        }

        fn install_for_test(&self) {
            let mut inner = self.inner.lock().expect("mock lock");
            inner.installed = true;
            inner.state = ServiceState::Stopped;
        }
    }

    impl ScmBackend for MockScm {
        fn check_create_access(&self) -> Result<(), InstallError> {
            let inner = self.inner.lock().expect("mock lock");
            if let Some(code) = inner.create_access_error {
                return Err(InstallError::Scm {
                    action: "open Service Control Manager",
                    source: WindowsServiceError::Winapi(io::Error::from_raw_os_error(code)),
                });
            }
            Ok(())
        }

        fn service_state(&self, _name: &str) -> Result<Option<ServiceState>, InstallError> {
            let mut inner = self.inner.lock().expect("mock lock");
            if !inner.installed {
                return Ok(None);
            }
            if let Some(next) = inner.poll_script.pop_front() {
                inner.state = next;
            }
            Ok(Some(inner.state))
        }

        fn create_service(
            &self,
            spec: &ServiceSpec,
            access: ServiceAccess,
        ) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("mock lock");
            if inner.installed {
                return Err(InstallError::AlreadyInstalled(spec.name.clone()));
            }
            inner.installed = true;
            inner.state = ServiceState::Stopped;
            inner.create_calls += 1;
            inner.last_spec = Some(spec.clone());
            inner.last_create_access = Some(access);
            Ok(())
        }

        fn delete_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("mock lock");
            inner.delete_calls += 1;
            inner.installed = false;
            Ok(())
        }

        fn start_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("mock lock");
            if let Some(code) = inner.start_error_code.take() {
                return Err(InstallError::Scm {
                    action: "start service",
                    source: WindowsServiceError::Winapi(io::Error::from_raw_os_error(code)),
                });
            }
            inner.start_calls += 1;
            inner.state = ServiceState::StartPending;
            inner.poll_script = inner.start_script.clone();
            Ok(())
        }

        fn stop_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("mock lock");
            inner.stop_calls += 1;
            inner.state = ServiceState::StopPending;
            inner.poll_script = inner.stop_script.clone();
            Ok(())
        }
    }

    fn temp_config_path(tag: &str) -> (PathBuf, PathBuf) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = std::env::temp_dir().join(format!(
            "rse-install-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let root = base.join("root");
        std::fs::create_dir_all(&root).expect("create root");
        (base.join("config.toml"), root)
    }

    #[test]
    fn install_writes_config_and_second_install_fails_clearly() {
        let (config_file, root) = temp_config_path("install");
        let scm = MockScm::new();
        let exe = PathBuf::from(r"C:\Program Files\RustSearchEngine\rust-search-engine.exe");

        let written =
            install_service_with(&scm, &config_file, &root, &exe).expect("first install succeeds");
        assert_eq!(written, config_file);

        let config = Config::load_from(&config_file).expect("load written config");
        assert_eq!(config.roots, vec![root.to_string_lossy().into_owned()]);
        assert_eq!(config.pipe_name, crate::ipc::PIPE_NAME);
        assert_eq!(config.log_level, "info");
        assert_eq!(config.indexer_mode, crate::config::IndexerMode::Auto);

        {
            let inner = scm.inner.lock().expect("mock lock");
            assert_eq!(inner.create_calls, 1);
            let spec = inner.last_spec.as_ref().expect("spec recorded");
            assert_eq!(spec.name, SERVICE_NAME);
            assert_eq!(spec.display_name, SERVICE_DISPLAY_NAME);
            assert_eq!(spec.executable_path, exe);
            assert_eq!(spec.start_mode, ServiceStartMode::Automatic);
            let delays: Vec<u64> = spec
                .recovery
                .actions
                .iter()
                .map(|action| action.restart_after.as_secs())
                .collect();
            assert_eq!(delays, vec![5, 10, 30]);
            assert_eq!(spec.recovery.reset_after, Duration::from_secs(24 * 60 * 60));

            // Recovery actions contain SC_ACTION_RESTART, so the created
            // service handle must carry both CHANGE_CONFIG and START for
            // ChangeServiceConfig2W(SERVICE_CONFIG_FAILURE_ACTIONS).
            let access = inner.last_create_access.expect("create access recorded");
            assert!(access.contains(ServiceAccess::CHANGE_CONFIG));
            assert!(access.contains(ServiceAccess::START));
            assert!(access.contains(ServiceAccess::QUERY_STATUS));
        }

        let err = install_service_with(&scm, &config_file, &root, &exe)
            .expect_err("second install must fail");
        assert!(matches!(err, InstallError::AlreadyInstalled(_)));
        assert!(err.to_string().contains("already installed"));
        assert!(err.hint().unwrap().contains("uninstall-service"));
        assert_eq!(scm.inner.lock().expect("mock lock").create_calls, 1);

        let _ = std::fs::remove_dir_all(config_file.parent().expect("parent"));
    }

    #[test]
    fn install_manual_uses_manual_start_type_and_keeps_recovery_actions() {
        let (config_file, root) = temp_config_path("manual");
        let scm = MockScm::new();
        let exe = PathBuf::from(r"C:\Program Files\RustSearchEngine\rust-search-engine.exe");

        install_service_with_options(
            &scm,
            &config_file,
            &root,
            &exe,
            &InstallOptions { manual_start: true },
        )
        .expect("manual install succeeds");
        let inner = scm.inner.lock().expect("mock lock");
        let spec = inner.last_spec.as_ref().expect("spec recorded");
        assert_eq!(spec.start_mode, ServiceStartMode::Manual);
        assert_eq!(spec.recovery.actions.len(), 3);
        assert_eq!(
            spec.recovery.actions[0].restart_after,
            Duration::from_secs(5)
        );
        assert_eq!(
            spec.recovery.actions[1].restart_after,
            Duration::from_secs(10)
        );
        assert_eq!(
            spec.recovery.actions[2].restart_after,
            Duration::from_secs(30)
        );
        let _ = std::fs::remove_dir_all(config_file.parent().expect("parent"));
    }

    #[test]
    fn create_service_access_includes_start_for_restart_recovery_actions() {
        let with_restart = service_create_access(true);
        assert!(with_restart.contains(ServiceAccess::CHANGE_CONFIG));
        assert!(with_restart.contains(ServiceAccess::START));
        assert!(with_restart.contains(ServiceAccess::QUERY_STATUS));

        let without_restart = service_create_access(false);
        assert!(without_restart.contains(ServiceAccess::CHANGE_CONFIG));
        assert!(without_restart.contains(ServiceAccess::QUERY_STATUS));
        assert!(!without_restart.contains(ServiceAccess::START));
    }

    #[test]
    fn uninstall_purge_removes_app_data_and_without_purge_keeps_it() {
        // Without --purge the data directory is untouched.
        let config_file = temp_config_path("keep-data").0;
        let app_dir = config_file.parent().expect("parent").to_path_buf();
        std::fs::create_dir_all(app_dir.join("logs")).expect("create logs dir");
        std::fs::write(&config_file, b"roots = []\n").expect("write config");
        std::fs::write(app_dir.join("logs").join("app.log"), b"log").expect("write log");

        let scm = MockScm::new();
        let result = uninstall_service_with_options(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(50),
            Duration::from_millis(1),
            &UninstallOptions::default(),
        )
        .expect("uninstall without purge");
        assert_eq!(result.outcome, UninstallOutcome::NotInstalled);
        assert!(!result.purged_data_dir);
        assert!(config_file.exists());
        assert!(app_dir.join("logs").join("app.log").exists());

        // With --purge the whole %PROGRAMDATA%\RustSearchEngine directory is removed.
        let result = uninstall_service_with_options(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(50),
            Duration::from_millis(1),
            &UninstallOptions {
                purge_data_dir: Some(app_dir.clone()),
            },
        )
        .expect("uninstall with purge");
        assert_eq!(result.outcome, UninstallOutcome::NotInstalled);
        assert!(result.purged_data_dir);
        assert!(!app_dir.exists());
    }

    #[test]
    fn uninstall_with_purge_stops_deletes_and_removes_data() {
        let (config_file, root) = temp_config_path("purge-installed");
        let app_dir = config_file.parent().expect("parent").to_path_buf();
        let scm = MockScm::new();
        install_service_with(
            &scm,
            &config_file,
            &root,
            Path::new(r"C:\Program Files\RustSearchEngine\rust-search-engine.exe"),
        )
        .expect("install");
        std::fs::write(app_dir.join("extra.log"), b"log").expect("write log");
        scm.set_state(ServiceState::Running);

        let result = uninstall_service_with_options(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(200),
            Duration::from_millis(1),
            &UninstallOptions {
                purge_data_dir: Some(app_dir.clone()),
            },
        )
        .expect("uninstall purge");
        assert_eq!(result.outcome, UninstallOutcome::Removed);
        assert!(result.purged_data_dir);
        assert!(!app_dir.exists());
        assert_eq!(scm.inner.lock().expect("mock lock").stop_calls, 1);
        assert_eq!(scm.inner.lock().expect("mock lock").delete_calls, 1);
    }

    #[test]
    fn uninstall_of_missing_service_is_idempotent() {
        let scm = MockScm::new();
        let outcome = uninstall_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(50),
            Duration::from_millis(1),
        )
        .expect("uninstall missing service");
        assert_eq!(outcome, UninstallOutcome::NotInstalled);
        let inner = scm.inner.lock().expect("mock lock");
        assert_eq!(inner.stop_calls, 0);
        assert_eq!(inner.delete_calls, 0);
    }

    #[test]
    fn uninstall_stops_running_service_then_deletes_and_second_uninstall_is_noop() {
        let scm = MockScm::new();
        scm.install_for_test();
        scm.set_state(ServiceState::Running);

        let outcome = uninstall_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(200),
            Duration::from_millis(1),
        )
        .expect("uninstall running service");
        assert_eq!(outcome, UninstallOutcome::Removed);
        {
            let inner = scm.inner.lock().expect("mock lock");
            assert_eq!(inner.stop_calls, 1);
            assert_eq!(inner.delete_calls, 1);
            assert!(!inner.installed);
        }

        let outcome = uninstall_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(50),
            Duration::from_millis(1),
        )
        .expect("second uninstall");
        assert_eq!(outcome, UninstallOutcome::NotInstalled);
        assert_eq!(scm.inner.lock().expect("mock lock").delete_calls, 1);
    }

    #[test]
    fn start_waits_for_running_and_already_running_is_idempotent() {
        let scm = MockScm::new();
        scm.install_for_test();

        let outcome = start_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(500),
            Duration::from_millis(1),
        )
        .expect("start service");
        assert_eq!(outcome, StartOutcome::Started);
        assert_eq!(scm.inner.lock().expect("mock lock").start_calls, 1);
        assert_eq!(
            scm.inner.lock().expect("mock lock").state,
            ServiceState::Running
        );

        let outcome = start_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(500),
            Duration::from_millis(1),
        )
        .expect("start running service");
        assert_eq!(outcome, StartOutcome::AlreadyRunning);
        assert_eq!(scm.inner.lock().expect("mock lock").start_calls, 1);
    }

    #[test]
    fn start_returns_error_when_service_reports_already_running() {
        let scm = MockScm::new();
        scm.install_for_test();
        scm.inner.lock().expect("mock lock").start_error_code = Some(ERROR_SERVICE_ALREADY_RUNNING);

        let outcome = start_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(200),
            Duration::from_millis(1),
        )
        .expect("already running is mapped to success");
        assert_eq!(outcome, StartOutcome::AlreadyRunning);
    }

    #[test]
    fn start_times_out_when_service_stays_start_pending() {
        let scm = MockScm::new();
        scm.install_for_test();
        scm.inner.lock().expect("mock lock").start_script.clear();

        let err = start_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(30),
            Duration::from_millis(5),
        )
        .expect_err("stuck StartPending must time out");
        assert!(matches!(err, InstallError::Timeout { .. }));
        assert!(err.to_string().contains("timed out"));
    }

    #[test]
    fn start_missing_service_is_not_installed() {
        let scm = MockScm::new();
        let err = start_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(50),
            Duration::from_millis(1),
        )
        .expect_err("missing service");
        assert!(matches!(err, InstallError::NotInstalled(_)));
    }

    #[test]
    fn stop_waits_for_stopped_and_already_stopped_is_idempotent() {
        let scm = MockScm::new();
        scm.install_for_test();

        let outcome = stop_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(200),
            Duration::from_millis(1),
        )
        .expect("stop already stopped");
        assert_eq!(outcome, StopOutcome::AlreadyStopped);
        assert_eq!(scm.inner.lock().expect("mock lock").stop_calls, 0);

        scm.set_state(ServiceState::Running);
        let outcome = stop_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(500),
            Duration::from_millis(1),
        )
        .expect("stop running service");
        assert_eq!(outcome, StopOutcome::Stopped);
        assert_eq!(scm.inner.lock().expect("mock lock").stop_calls, 1);
        assert_eq!(
            scm.inner.lock().expect("mock lock").state,
            ServiceState::Stopped
        );
    }

    #[test]
    fn stop_times_out_when_service_stays_stop_pending() {
        let scm = MockScm::new();
        scm.install_for_test();
        scm.set_state(ServiceState::Running);
        scm.inner.lock().expect("mock lock").stop_script.clear();

        let err = stop_service_with(
            &scm,
            SERVICE_NAME,
            Duration::from_millis(30),
            Duration::from_millis(5),
        )
        .expect_err("stuck StopPending must time out");
        assert!(matches!(err, InstallError::Timeout { .. }));
    }

    #[test]
    fn install_access_denied_leaves_no_config_behind() {
        let (config_file, root) = temp_config_path("denied");
        let scm = MockScm::new();
        scm.inner.lock().expect("mock lock").create_access_error = Some(ERROR_ACCESS_DENIED);

        let err = install_service_with(
            &scm,
            &config_file,
            &root,
            Path::new(r"C:\Program Files\RustSearchEngine\rust-search-engine.exe"),
        )
        .expect_err("access denied");
        assert!(err.access_denied());
        assert!(err.hint().unwrap().contains("Administrator"));
        assert!(
            !config_file.exists(),
            "config must not be written on access denied"
        );
        assert_eq!(scm.inner.lock().expect("mock lock").create_calls, 0);

        let _ = std::fs::remove_dir_all(config_file.parent().expect("parent"));
    }

    #[test]
    fn access_denied_errors_include_admin_hint() {
        let err = InstallError::Scm {
            action: "open Service Control Manager",
            source: WindowsServiceError::Winapi(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED)),
        };
        assert!(err.access_denied());
        assert_eq!(err.win32_code(), Some(ERROR_ACCESS_DENIED));
        assert!(err.hint().unwrap().contains("Administrator"));
        assert!(err.to_string().contains("open Service Control Manager"));
    }
}
