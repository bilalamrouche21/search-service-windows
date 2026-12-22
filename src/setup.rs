//! One-shot replacement setup, reversal, and verification.
//!
//! * `setup-replace`: install service (Automatic + recovery, started) →
//!   suppress `SearchApp.exe` → disable `WSearch` → register the hotkey
//!   autostart entry. Each step is verified; a failure rolls back every step
//!   completed in this run in reverse order.
//! * `uninstall-replace`: remove hotkey autostart → restore `WSearch` → restore
//!   `SearchApp.exe` → uninstall the service.
//! * `verify-setup`: read-only checklist with text or `--json` output.
//!
//! All three are built on the existing [`ScmBackend`], [`SearchAppBackend`],
//! [`WSearchBackend`] and [`AutostartStore`] abstractions so the orchestration,
//! rollback, and checklist logic are unit-tested with mocks and dry-run never
//! mutates the live system.

use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use thiserror::Error;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
use windows_service::service::{ServiceAccess, ServiceState};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::Error as WindowsServiceError;

use crate::config::{self, Config};
use crate::hotkey::{
    self, autostart_command, AutostartOutcome, AutostartStore, RegistryRunStore,
    HOTKEY_AUTOSTART_NAME,
};
use crate::indexer::default_root;
use crate::install::{
    self, InstallError, InstallOptions, ScmBackend, UninstallOptions, WindowsScm,
    SERVICE_CONTROL_POLL_INTERVAL, SERVICE_CONTROL_TIMEOUT,
};
use crate::ipc;
use crate::memory::format_bytes;
use crate::proto::PROTOCOL_VERSION;
use crate::searchapp::{
    self, SearchAppBackend, SearchAppPaths, SearchAppState, WindowsSearchAppBackend,
};
use crate::service::{SERVICE_DISPLAY_NAME, SERVICE_NAME};
use crate::wsearch::{
    self, StartType, WSearchBackend, WSearchServiceInfo, WSearchState, WindowsWSearchBackend,
    WSEARCH_SERVICE_NAME,
};

/// Timeout used while waiting for the Rust service to start.
pub const SETUP_START_TIMEOUT: Duration = SERVICE_CONTROL_TIMEOUT;
/// Poll interval used while waiting for the Rust service to start.
pub const SETUP_START_POLL: Duration = SERVICE_CONTROL_POLL_INTERVAL;

/// Windows Search backend processes that should be gone after `setup-replace`.
pub const WINDOWS_SEARCH_PROCESS_NAMES: &[&str] = &[
    "SearchIndexer.exe",
    "SearchProtocolHost.exe",
    "SearchFilterHost.exe",
    "SearchApp.exe",
    "SearchUI.exe",
    "SearchHost.exe",
];

static PRODUCTION_SCM: WindowsScm = WindowsScm;
static PRODUCTION_SEARCHAPP: WindowsSearchAppBackend = WindowsSearchAppBackend;
static PRODUCTION_WSEARCH: WindowsWSearchBackend = WindowsWSearchBackend;
static PRODUCTION_AUTOSTART: RegistryRunStore = RegistryRunStore;

/// Precondition / elevation errors before orchestration starts.
#[derive(Debug, Error)]
pub enum SetupError {
    #[error("{0} requires Administrator privileges; run it from an elevated prompt")]
    NotElevated(&'static str),

    #[error("{0}")]
    Precondition(String),
}

impl SetupError {
    pub fn is_admin_required(&self) -> bool {
        matches!(self, Self::NotElevated(_))
    }
}

/// Status of one setup/uninstall step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepStatus {
    Completed,
    Skipped,
    Planned,
    Failed,
}

impl StepStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "OK",
            Self::Skipped => "SKIP",
            Self::Planned => "PLAN",
            Self::Failed => "FAIL",
        }
    }
}

/// One step in a setup/uninstall/rollback report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub name: &'static str,
    pub status: StepStatus,
    pub detail: String,
}

impl StepReport {
    pub fn new(name: &'static str, status: StepStatus, detail: impl Into<String>) -> Self {
        Self {
            name,
            status,
            detail: detail.into(),
        }
    }
}

/// Result of `setup-replace` or `uninstall-replace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetupReport {
    pub operation: &'static str,
    pub dry_run: bool,
    pub success: bool,
    pub steps: Vec<StepReport>,
    pub rollback: Vec<StepReport>,
    pub rolled_back: bool,
    pub error: Option<String>,
}

impl SetupReport {
    fn new(operation: &'static str, dry_run: bool) -> Self {
        Self {
            operation,
            dry_run,
            success: false,
            steps: Vec::new(),
            rollback: Vec::new(),
            rolled_back: true,
            error: None,
        }
    }

    /// Human-readable multi-line summary printed by the CLI.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let header = if self.dry_run {
            format!("Dry run: {} (no changes made)", self.operation)
        } else if self.success {
            format!("{}: completed", self.operation)
        } else {
            format!("{}: FAILED", self.operation)
        };
        let _ = writeln!(out, "{header}");
        for step in &self.steps {
            let _ = writeln!(
                out,
                "  [{}] {}: {}",
                step.status.as_str(),
                step.name,
                step.detail
            );
        }
        if !self.rollback.is_empty() {
            let _ = writeln!(
                out,
                "Rollback ({}):",
                if self.rolled_back {
                    "completed"
                } else {
                    "INCOMPLETE"
                }
            );
            for step in &self.rollback {
                let _ = writeln!(
                    out,
                    "  [{}] {}: {}",
                    step.status.as_str(),
                    step.name,
                    step.detail
                );
            }
        }
        if let Some(error) = &self.error {
            let _ = writeln!(out, "Error: {error}");
        }
        out
    }
}

/// Context for the orchestrator: trait objects plus all paths/timestamps.
pub struct SetupContext<'a> {
    pub scm: &'a dyn ScmBackend,
    pub searchapp_backend: &'a dyn SearchAppBackend,
    pub searchapp_paths: SearchAppPaths,
    pub searchapp_state_path: PathBuf,
    pub searchapp_backups_dir: PathBuf,
    pub wsearch_backend: &'a dyn WSearchBackend,
    pub wsearch_service: &'a str,
    pub wsearch_state_path: PathBuf,
    pub autostart_store: &'a dyn AutostartStore,
    pub hotkey_exe: PathBuf,
    pub config_file: PathBuf,
    pub root: PathBuf,
    pub executable: PathBuf,
    pub timestamp: u64,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
struct CompletedSteps {
    service: bool,
    searchapp: bool,
    wsearch: bool,
    hotkey: bool,
    previous_autostart: Option<String>,
}

fn error_text(err: &InstallError) -> String {
    match err.hint() {
        Some(hint) => format!("{err} ({hint})"),
        None => err.to_string(),
    }
}

fn rollback_setup(ctx: &SetupContext<'_>, completed: &CompletedSteps) -> (Vec<StepReport>, bool) {
    let mut steps = Vec::new();
    let mut all_ok = true;

    if completed.hotkey {
        let result = match &completed.previous_autostart {
            Some(previous) => ctx
                .autostart_store
                .write(HOTKEY_AUTOSTART_NAME, previous)
                .map(|()| format!("restored previous hotkey autostart value {previous}")),
            None => hotkey::uninstall_autostart(ctx.autostart_store, false)
                .map(|report| report.actions.join("; ")),
        };
        match result {
            Ok(detail) => steps.push(StepReport::new(
                "rollback: install-hotkey",
                StepStatus::Completed,
                detail,
            )),
            Err(err) => {
                all_ok = false;
                steps.push(StepReport::new(
                    "rollback: install-hotkey",
                    StepStatus::Failed,
                    err.to_string(),
                ));
            }
        }
    }
    if completed.wsearch {
        match wsearch::enable_wsearch_with(
            ctx.wsearch_backend,
            ctx.wsearch_service,
            &ctx.wsearch_state_path,
            false,
        ) {
            Ok(report) => steps.push(StepReport::new(
                "rollback: disable-wsearch",
                StepStatus::Completed,
                report.actions.join("; "),
            )),
            Err(err) => {
                all_ok = false;
                steps.push(StepReport::new(
                    "rollback: disable-wsearch",
                    StepStatus::Failed,
                    err.to_string(),
                ));
            }
        }
    }
    if completed.searchapp {
        match searchapp::enable_searchapp_with(
            ctx.searchapp_backend,
            &ctx.searchapp_state_path,
            &ctx.searchapp_paths.original,
            false,
        ) {
            Ok(report) => steps.push(StepReport::new(
                "rollback: disable-searchapp",
                StepStatus::Completed,
                report.actions.join("; "),
            )),
            Err(err) => {
                all_ok = false;
                steps.push(StepReport::new(
                    "rollback: disable-searchapp",
                    StepStatus::Failed,
                    err.to_string(),
                ));
            }
        }
    }
    if completed.service {
        match install::uninstall_service_with_options(
            ctx.scm,
            SERVICE_NAME,
            SERVICE_CONTROL_TIMEOUT,
            SERVICE_CONTROL_POLL_INTERVAL,
            &UninstallOptions::default(),
        ) {
            Ok(result) => steps.push(StepReport::new(
                "rollback: install-service",
                StepStatus::Completed,
                format!(
                    "uninstalled service '{SERVICE_NAME}' ({:?})",
                    result.outcome
                ),
            )),
            Err(err) => {
                all_ok = false;
                steps.push(StepReport::new(
                    "rollback: install-service",
                    StepStatus::Failed,
                    error_text(&err),
                ));
            }
        }
    }
    (steps, all_ok)
}

fn fail_setup(
    mut report: SetupReport,
    ctx: &SetupContext<'_>,
    step: &'static str,
    error: String,
    completed: &CompletedSteps,
) -> SetupReport {
    report
        .steps
        .push(StepReport::new(step, StepStatus::Failed, error.clone()));
    let (rollback, all_ok) = rollback_setup(ctx, completed);
    report.rollback = rollback;
    report.rolled_back = all_ok;
    report.error = Some(if all_ok {
        format!("{step} failed: {error} (previous steps rolled back)")
    } else {
        format!("{step} failed: {error} (rollback incomplete; see rollback steps)")
    });
    report.success = false;
    report
}

/// Run the full one-shot replacement using `ctx`. In dry-run mode every step
/// reports its plan and no backend is mutated.
pub fn setup_replace_with(ctx: &SetupContext<'_>) -> SetupReport {
    let mut report = SetupReport::new("setup-replace", ctx.dry_run);

    if ctx.dry_run {
        report.steps.push(StepReport::new(
            "install-service",
            StepStatus::Planned,
            format!(
                "Would install service '{SERVICE_NAME}' ('{SERVICE_DISPLAY_NAME}', Automatic start, recovery restart 5s/10s/30s reset 24h) from '{}' indexing '{}', write config '{}', and start it until Running",
                ctx.executable.display(),
                ctx.root.display(),
                ctx.config_file.display()
            ),
        ));
        match searchapp::disable_searchapp_with_backups(
            ctx.searchapp_backend,
            &ctx.searchapp_paths,
            &ctx.searchapp_state_path,
            &ctx.searchapp_backups_dir,
            ctx.timestamp,
            true,
        ) {
            Ok(plan) => report.steps.push(StepReport::new(
                "disable-searchapp",
                StepStatus::Planned,
                plan.actions.join("; "),
            )),
            Err(err) => {
                report.steps.push(StepReport::new(
                    "disable-searchapp",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("disable-searchapp plan failed: {err}"));
                return report;
            }
        }
        match wsearch::disable_wsearch_with(
            ctx.wsearch_backend,
            ctx.wsearch_service,
            &ctx.wsearch_state_path,
            true,
        ) {
            Ok(plan) => report.steps.push(StepReport::new(
                "disable-wsearch",
                StepStatus::Planned,
                plan.actions.join("; "),
            )),
            Err(err) => {
                report.steps.push(StepReport::new(
                    "disable-wsearch",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("disable-wsearch plan failed: {err}"));
                return report;
            }
        }
        match hotkey::install_autostart(ctx.autostart_store, &ctx.hotkey_exe, true) {
            Ok(plan) => report.steps.push(StepReport::new(
                "install-hotkey",
                StepStatus::Planned,
                plan.actions.join("; "),
            )),
            Err(err) => {
                report.steps.push(StepReport::new(
                    "install-hotkey",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("install-hotkey plan failed: {err}"));
                return report;
            }
        }
        report.success = true;
        return report;
    }

    let mut completed = CompletedSteps::default();

    // ---- 1. install-service (Automatic + recovery) and start it -------------
    let existing = match ctx.scm.service_state(SERVICE_NAME) {
        Ok(state) => state,
        Err(err) => {
            return fail_setup(report, ctx, "install-service", error_text(&err), &completed)
        }
    };
    let installed_now = existing.is_none();
    if installed_now {
        match install::install_service_with_options(
            ctx.scm,
            &ctx.config_file,
            &ctx.root,
            &ctx.executable,
            &InstallOptions::default(),
        ) {
            Ok(_) => completed.service = true,
            Err(err) => {
                return fail_setup(report, ctx, "install-service", error_text(&err), &completed)
            }
        }
    }
    match install::start_service_with(ctx.scm, SERVICE_NAME, SETUP_START_TIMEOUT, SETUP_START_POLL)
    {
        Ok(outcome) => {
            let state = match ctx.scm.service_state(SERVICE_NAME) {
                Ok(Some(state)) => state,
                Ok(None) => {
                    return fail_setup(
                        report,
                        ctx,
                        "install-service",
                        format!("service '{SERVICE_NAME}' disappeared after start"),
                        &completed,
                    )
                }
                Err(err) => {
                    return fail_setup(report, ctx, "install-service", error_text(&err), &completed)
                }
            };
            if state != ServiceState::Running {
                return fail_setup(
                    report,
                    ctx,
                    "install-service",
                    format!("service '{SERVICE_NAME}' is {state:?} after start, expected Running"),
                    &completed,
                );
            }
            let detail = if installed_now {
                format!(
                    "Installed service '{SERVICE_NAME}' (Automatic + recovery) and started it ({outcome:?})"
                )
            } else {
                format!(
                    "Service '{SERVICE_NAME}' was already installed; ensured it is Running ({outcome:?}; existing configuration left unchanged)"
                )
            };
            report.steps.push(StepReport::new(
                "install-service",
                if installed_now {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                detail,
            ));
        }
        Err(err) => {
            return fail_setup(report, ctx, "install-service", error_text(&err), &completed)
        }
    }

    // ---- 2. disable-searchapp (with state backups) ---------------------------
    match searchapp::disable_searchapp_with_backups(
        ctx.searchapp_backend,
        &ctx.searchapp_paths,
        &ctx.searchapp_state_path,
        &ctx.searchapp_backups_dir,
        ctx.timestamp,
        false,
    ) {
        Ok(step) => {
            let changed = step.changed;
            completed.searchapp = changed;
            let verified = ctx
                .searchapp_backend
                .path_exists(&ctx.searchapp_paths.backup)
                && !ctx
                    .searchapp_backend
                    .path_exists(&ctx.searchapp_paths.original)
                && ctx.searchapp_state_path.is_file();
            if !verified {
                return fail_setup(
                    report,
                    ctx,
                    "disable-searchapp",
                    format!(
                        "verification failed: expected '{}' absent, '{}' present, and state file '{}' present",
                        ctx.searchapp_paths.original.display(),
                        ctx.searchapp_paths.backup.display(),
                        ctx.searchapp_state_path.display()
                    ),
                    &completed,
                );
            }
            let detail = if changed {
                format!(
                    "Suppressed '{}' -> '{}'; state file '{}'; backup in '{}'",
                    ctx.searchapp_paths.original.display(),
                    ctx.searchapp_paths.backup.display(),
                    ctx.searchapp_state_path.display(),
                    ctx.searchapp_backups_dir.display()
                )
            } else {
                step.actions.join("; ")
            };
            report.steps.push(StepReport::new(
                "disable-searchapp",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                detail,
            ));
        }
        Err(err) => {
            return fail_setup(
                report,
                ctx,
                "disable-searchapp",
                err.to_string(),
                &completed,
            )
        }
    }

    // ---- 3. disable-wsearch --------------------------------------------------
    match wsearch::disable_wsearch_with(
        ctx.wsearch_backend,
        ctx.wsearch_service,
        &ctx.wsearch_state_path,
        false,
    ) {
        Ok(step) => {
            let changed = step.changed;
            completed.wsearch = changed;
            let verified = matches!(
                ctx.wsearch_backend.query(ctx.wsearch_service),
                Ok(Some(WSearchServiceInfo {
                    state,
                    start_type: StartType::Disabled,
                })) if state == ServiceState::Stopped
            );
            if !verified {
                return fail_setup(
                    report,
                    ctx,
                    "disable-wsearch",
                    format!(
                        "verification failed: service '{}' is not Disabled + Stopped",
                        ctx.wsearch_service
                    ),
                    &completed,
                );
            }
            let detail = if changed {
                format!(
                    "Stopped '{}', set start type Disabled, recorded prior state in '{}'",
                    ctx.wsearch_service,
                    ctx.wsearch_state_path.display()
                )
            } else {
                step.actions.join("; ")
            };
            report.steps.push(StepReport::new(
                "disable-wsearch",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                detail,
            ));
        }
        Err(err) => return fail_setup(report, ctx, "disable-wsearch", err.to_string(), &completed),
    }

    // ---- 4. install-hotkey ---------------------------------------------------
    let previous_autostart = match ctx.autostart_store.read(HOTKEY_AUTOSTART_NAME) {
        Ok(value) => value,
        Err(err) => return fail_setup(report, ctx, "install-hotkey", err.to_string(), &completed),
    };
    match hotkey::install_autostart(ctx.autostart_store, &ctx.hotkey_exe, false) {
        Ok(step) => {
            let changed = !matches!(step.outcome, AutostartOutcome::Unchanged);
            completed.hotkey = changed;
            completed.previous_autostart = previous_autostart;
            let expected = autostart_command(&ctx.hotkey_exe);
            let verified = matches!(
                ctx.autostart_store.read(HOTKEY_AUTOSTART_NAME),
                Ok(Some(value)) if value == expected
            );
            if !verified {
                return fail_setup(
                    report,
                    ctx,
                    "install-hotkey",
                    format!(
                        "verification failed: HKCU Run value '{HOTKEY_AUTOSTART_NAME}' is not {expected}"
                    ),
                    &completed,
                );
            }
            report.steps.push(StepReport::new(
                "install-hotkey",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                step.actions.join("; "),
            ));
        }
        Err(err) => return fail_setup(report, ctx, "install-hotkey", err.to_string(), &completed),
    }

    report.success = true;
    report
}

/// Reverse a `setup-replace`: uninstall-hotkey → enable-wsearch →
/// enable-searchapp → uninstall-service. Idempotent; stops at the first
/// failure (earlier reversals remain done, remaining components keep their
/// state for a retry).
pub fn uninstall_replace_with(ctx: &SetupContext<'_>) -> SetupReport {
    let mut report = SetupReport::new("uninstall-replace", ctx.dry_run);

    if ctx.dry_run {
        match hotkey::uninstall_autostart(ctx.autostart_store, true) {
            Ok(plan) => {
                let status = if matches!(plan.outcome, AutostartOutcome::NotInstalled) {
                    StepStatus::Skipped
                } else {
                    StepStatus::Planned
                };
                report.steps.push(StepReport::new(
                    "uninstall-hotkey",
                    status,
                    plan.actions.join("; "),
                ));
            }
            Err(err) => {
                report.steps.push(StepReport::new(
                    "uninstall-hotkey",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("uninstall-hotkey plan failed: {err}"));
                return report;
            }
        }
        match wsearch::enable_wsearch_with(
            ctx.wsearch_backend,
            ctx.wsearch_service,
            &ctx.wsearch_state_path,
            true,
        ) {
            Ok(plan) => {
                let status = if plan.already_in_desired_state {
                    StepStatus::Skipped
                } else {
                    StepStatus::Planned
                };
                report.steps.push(StepReport::new(
                    "enable-wsearch",
                    status,
                    plan.actions.join("; "),
                ));
            }
            Err(err) => {
                report.steps.push(StepReport::new(
                    "enable-wsearch",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("enable-wsearch plan failed: {err}"));
                return report;
            }
        }
        match searchapp::enable_searchapp_with(
            ctx.searchapp_backend,
            &ctx.searchapp_state_path,
            &ctx.searchapp_paths.original,
            true,
        ) {
            Ok(plan) => {
                let status = if plan.already_in_desired_state {
                    StepStatus::Skipped
                } else {
                    StepStatus::Planned
                };
                report.steps.push(StepReport::new(
                    "enable-searchapp",
                    status,
                    plan.actions.join("; "),
                ));
            }
            Err(err) => {
                report.steps.push(StepReport::new(
                    "enable-searchapp",
                    StepStatus::Failed,
                    err.to_string(),
                ));
                report.error = Some(format!("enable-searchapp plan failed: {err}"));
                return report;
            }
        }
        match ctx.scm.service_state(SERVICE_NAME) {
            Ok(Some(state)) => report.steps.push(StepReport::new(
                "uninstall-service",
                StepStatus::Planned,
                format!(
                    "Would stop service '{SERVICE_NAME}' (currently {state:?}) if needed and delete it; config/logs kept"
                ),
            )),
            Ok(None) => report.steps.push(StepReport::new(
                "uninstall-service",
                StepStatus::Skipped,
                format!("Service '{SERVICE_NAME}' is not installed"),
            )),
            Err(err) => {
                report.steps.push(StepReport::new(
                    "uninstall-service",
                    StepStatus::Failed,
                    error_text(&err),
                ));
                report.error = Some(format!("uninstall-service plan failed: {}", error_text(&err)));
                return report;
            }
        }
        report.success = true;
        return report;
    }

    // ---- 1. uninstall-hotkey -------------------------------------------------
    match hotkey::uninstall_autostart(ctx.autostart_store, false) {
        Ok(step) => {
            let changed = matches!(step.outcome, AutostartOutcome::Removed);
            report.steps.push(StepReport::new(
                "uninstall-hotkey",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                step.actions.join("; "),
            ));
        }
        Err(err) => {
            report.steps.push(StepReport::new(
                "uninstall-hotkey",
                StepStatus::Failed,
                err.to_string(),
            ));
            report.error = Some(format!("uninstall-hotkey failed: {err}"));
            return report;
        }
    }

    // ---- 2. enable-wsearch ---------------------------------------------------
    let wsearch_state_before = WSearchState::load(&ctx.wsearch_state_path).ok().flatten();
    match wsearch::enable_wsearch_with(
        ctx.wsearch_backend,
        ctx.wsearch_service,
        &ctx.wsearch_state_path,
        false,
    ) {
        Ok(step) => {
            let changed = step.changed;
            let verified = if let Some(state) = &wsearch_state_before {
                !ctx.wsearch_state_path.exists()
                    && matches!(
                        ctx.wsearch_backend.query(ctx.wsearch_service),
                        Ok(Some(WSearchServiceInfo {
                            state: current,
                            start_type,
                        })) if start_type == state.previous_start_type
                            && (!state.was_running
                                || matches!(current, ServiceState::Running))
                    )
            } else {
                true
            };
            if !verified {
                report.steps.push(StepReport::new(
                    "enable-wsearch",
                    StepStatus::Failed,
                    format!(
                        "verification failed: service '{}' did not return to its recorded state",
                        ctx.wsearch_service
                    ),
                ));
                report.error = Some("enable-wsearch verification failed".to_owned());
                return report;
            }
            report.steps.push(StepReport::new(
                "enable-wsearch",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                step.actions.join("; "),
            ));
        }
        Err(err) => {
            report.steps.push(StepReport::new(
                "enable-wsearch",
                StepStatus::Failed,
                err.to_string(),
            ));
            let suffix = if ctx.wsearch_state_path.is_file() {
                " (state file kept for retry)"
            } else {
                ""
            };
            report.error = Some(format!("enable-wsearch failed: {err}{suffix}"));
            return report;
        }
    }

    // ---- 3. enable-searchapp -------------------------------------------------
    match searchapp::enable_searchapp_with(
        ctx.searchapp_backend,
        &ctx.searchapp_state_path,
        &ctx.searchapp_paths.original,
        false,
    ) {
        Ok(step) => {
            let changed = step.changed;
            let verified = !ctx.searchapp_state_path.exists()
                && ctx
                    .searchapp_backend
                    .path_exists(&ctx.searchapp_paths.original)
                && !ctx
                    .searchapp_backend
                    .path_exists(&ctx.searchapp_paths.backup);
            if !verified {
                report.steps.push(StepReport::new(
                    "enable-searchapp",
                    StepStatus::Failed,
                    "verification failed: SearchApp.exe was not restored to its original path"
                        .to_owned(),
                ));
                report.error = Some("enable-searchapp verification failed".to_owned());
                return report;
            }
            report.steps.push(StepReport::new(
                "enable-searchapp",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                step.actions.join("; "),
            ));
        }
        Err(err) => {
            report.steps.push(StepReport::new(
                "enable-searchapp",
                StepStatus::Failed,
                err.to_string(),
            ));
            report.error = Some(format!(
                "enable-searchapp failed: {err}. If the primary state file is lost or corrupt, run `recover-searchapp` first."
            ));
            return report;
        }
    }

    // ---- 4. uninstall-service ------------------------------------------------
    match install::uninstall_service_with_options(
        ctx.scm,
        SERVICE_NAME,
        SERVICE_CONTROL_TIMEOUT,
        SERVICE_CONTROL_POLL_INTERVAL,
        &UninstallOptions::default(),
    ) {
        Ok(result) => {
            let changed = matches!(result.outcome, install::UninstallOutcome::Removed);
            report.steps.push(StepReport::new(
                "uninstall-service",
                if changed {
                    StepStatus::Completed
                } else {
                    StepStatus::Skipped
                },
                if changed {
                    format!("Stopped (if running) and uninstalled service '{SERVICE_NAME}'; config/logs kept")
                } else {
                    format!("Service '{SERVICE_NAME}' was not installed")
                },
            ));
        }
        Err(err) => {
            report.steps.push(StepReport::new(
                "uninstall-service",
                StepStatus::Failed,
                error_text(&err),
            ));
            report.error = Some(format!("uninstall-service failed: {}", error_text(&err)));
            return report;
        }
    }

    report.success = true;
    report
}

// ---------------------------------------------------------------------------
// Production context / wrappers
// ---------------------------------------------------------------------------

fn current_exe_and_hotkey() -> Result<(PathBuf, PathBuf), SetupError> {
    let exe = std::env::current_exe().map_err(|err| {
        SetupError::Precondition(format!("failed to resolve current executable: {err}"))
    })?;
    let parent = exe.parent().ok_or_else(|| {
        SetupError::Precondition("current executable has no parent directory".to_owned())
    })?;
    Ok((exe.clone(), parent.join("rse-hotkey.exe")))
}

fn fallback_searchapp_paths() -> SearchAppPaths {
    SearchAppPaths::from_original(
        PathBuf::from(r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy")
            .join(searchapp::SEARCHAPP_EXE_NAME),
    )
}

fn resolve_searchapp_paths_for_setup() -> Result<SearchAppPaths, SetupError> {
    let state_path = searchapp::state_file_path();
    if state_path.is_file() {
        let state = SearchAppState::load(&state_path)
            .map_err(|err| {
                SetupError::Precondition(format!(
                    "existing SearchApp state file '{}' is unreadable: {err}; run `recover-searchapp` or restore the state first",
                    state_path.display()
                ))
            })?
            .ok_or_else(|| {
                SetupError::Precondition(format!(
                    "SearchApp state file '{}' disappeared",
                    state_path.display()
                ))
            })?;
        return Ok(SearchAppPaths {
            original: PathBuf::from(state.original_path),
            backup: PathBuf::from(state.backup_path),
        });
    }
    match searchapp::locate_searchapp() {
        Ok(original) => Ok(SearchAppPaths::from_original(original)),
        Err(err) => Err(SetupError::Precondition(format!(
            "cannot locate SearchApp.exe for setup-replace: {err}"
        ))),
    }
}

fn resolve_searchapp_paths_for_restore() -> SearchAppPaths {
    let state_path = searchapp::state_file_path();
    if let Ok(Some(state)) = SearchAppState::load(&state_path) {
        return SearchAppPaths {
            original: PathBuf::from(state.original_path),
            backup: PathBuf::from(state.backup_path),
        };
    }
    match searchapp::locate_searchapp() {
        Ok(original) => SearchAppPaths::from_original(original),
        Err(_) => fallback_searchapp_paths(),
    }
}

fn build_production_context(
    root: Option<&Path>,
    dry_run: bool,
    install_direction: bool,
) -> Result<SetupContext<'static>, SetupError> {
    let candidate = root.map(Path::to_path_buf).unwrap_or_else(default_root);
    let normalized = config::normalize_root(&candidate).map_err(|err| {
        SetupError::Precondition(format!(
            "failed to resolve root '{}': {err}",
            candidate.display()
        ))
    })?;
    if !normalized.is_dir() {
        return Err(SetupError::Precondition(format!(
            "root is not a directory: {}",
            normalized.display()
        )));
    }
    let (executable, hotkey_exe) = current_exe_and_hotkey()?;
    if install_direction && !hotkey_exe.is_file() {
        return Err(SetupError::Precondition(format!(
            "hotkey helper not found at '{}'; build all binaries (cargo build --release) first",
            hotkey_exe.display()
        )));
    }
    let searchapp_paths = if install_direction {
        resolve_searchapp_paths_for_setup()?
    } else {
        resolve_searchapp_paths_for_restore()
    };
    Ok(SetupContext {
        scm: &PRODUCTION_SCM,
        searchapp_backend: &PRODUCTION_SEARCHAPP,
        searchapp_paths,
        searchapp_state_path: searchapp::state_file_path(),
        searchapp_backups_dir: searchapp::backups_dir_path(),
        wsearch_backend: &PRODUCTION_WSEARCH,
        wsearch_service: WSEARCH_SERVICE_NAME,
        wsearch_state_path: wsearch::state_file_path(),
        autostart_store: &PRODUCTION_AUTOSTART,
        hotkey_exe,
        config_file: config::config_path(),
        root: normalized,
        executable,
        timestamp: searchapp::now_unix_seconds(),
        dry_run,
    })
}

/// Production `setup-replace` (elevated unless `dry_run`).
pub fn setup_replace(root: Option<&Path>, dry_run: bool) -> Result<SetupReport, SetupError> {
    if !dry_run && !searchapp::is_process_elevated() {
        return Err(SetupError::NotElevated("setup-replace"));
    }
    let ctx = build_production_context(root, dry_run, true)?;
    Ok(setup_replace_with(&ctx))
}

/// Production `uninstall-replace` (elevated unless `dry_run`).
pub fn uninstall_replace(dry_run: bool) -> Result<SetupReport, SetupError> {
    if !dry_run && !searchapp::is_process_elevated() {
        return Err(SetupError::NotElevated("uninstall-replace"));
    }
    let ctx = build_production_context(None, dry_run, false)?;
    Ok(uninstall_replace_with(&ctx))
}

// ---------------------------------------------------------------------------
// verify-setup
// ---------------------------------------------------------------------------

/// Service check data for the verification checklist.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServiceCheckInfo {
    pub installed: bool,
    pub state: String,
    pub start_type: Option<String>,
}

/// Named-pipe health data for verification.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PipeCheckInfo {
    pub protocol_version: u32,
    pub index_ready: bool,
    pub indexer_mode: String,
    pub files_indexed: u64,
    pub error: Option<String>,
}

/// SearchApp file presence data for verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SearchAppCheckInfo {
    pub original_present: bool,
    pub backup_present: bool,
    pub state_file_present: bool,
}

/// Process identity and memory counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessMemorySnapshot {
    pub name: String,
    pub pid: u32,
    pub working_set_bytes: u64,
    pub private_bytes: u64,
}

/// Abstraction over all read-only checks so `verify-setup` is testable.
pub trait VerifyBackend {
    fn service_info(&self) -> Result<ServiceCheckInfo, String>;
    fn pipe_health(&self, pipe_name: &str) -> Result<PipeCheckInfo, String>;
    fn searchapp_info(&self) -> Result<SearchAppCheckInfo, String>;
    fn wsearch_info(&self) -> Result<ServiceCheckInfo, String>;
    fn hotkey_run_value(&self) -> Result<Option<String>, String>;
    fn process_snapshot(&self, name: &str) -> Option<ProcessMemorySnapshot>;
    fn windows_search_processes(&self) -> Vec<ProcessMemorySnapshot>;
}

/// PASS/FAIL/MANUAL status for one checklist item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyStatus {
    Pass,
    Fail,
    Manual,
}

impl VerifyStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Manual => "MANUAL",
        }
    }
}

/// One verification checklist item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyCheck {
    pub id: &'static str,
    pub label: &'static str,
    pub status: VerifyStatus,
    pub detail: String,
}

/// Working-set row for one of our processes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkingSetInfo {
    pub name: String,
    pub running: bool,
    pub pid: Option<u32>,
    pub working_set_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
}

/// Full verification result, renderable as text or JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    pub all_passed: bool,
    pub checks: Vec<VerifyCheck>,
    pub working_sets: Vec<WorkingSetInfo>,
    pub windows_search_processes: Vec<ProcessMemorySnapshot>,
}

fn format_process_memory(bytes: u64) -> String {
    if bytes == 0 {
        "working set unavailable (protected process)".to_owned()
    } else {
        format!("working set {}", format_bytes(bytes as usize))
    }
}

fn json_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        match ch {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(escaped, "\\u{:04x}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped
}

impl VerifyReport {
    /// Machine-readable JSON for `verify-setup --json`.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n  \"all_passed\": ");
        out.push_str(if self.all_passed { "true" } else { "false" });
        out.push_str(",\n  \"checks\": [\n");
        for (index, check) in self.checks.iter().enumerate() {
            let _ = writeln!(
                out,
                "    {{\"id\": \"{}\", \"label\": \"{}\", \"status\": \"{}\", \"detail\": \"{}\"}}{}",
                json_escape(check.id),
                json_escape(check.label),
                check.status.as_str(),
                json_escape(&check.detail),
                if index + 1 < self.checks.len() { "," } else { "" }
            );
        }
        out.push_str("  ],\n  \"working_sets\": [\n");
        for (index, entry) in self.working_sets.iter().enumerate() {
            let pid = entry
                .pid
                .map_or_else(|| "null".to_owned(), |pid| pid.to_string());
            let ws = entry
                .working_set_bytes
                .map_or_else(|| "null".to_owned(), |value| value.to_string());
            let private = entry
                .private_bytes
                .map_or_else(|| "null".to_owned(), |value| value.to_string());
            let _ = writeln!(
                out,
                "    {{\"name\": \"{}\", \"running\": {}, \"pid\": {}, \"working_set_bytes\": {}, \"private_bytes\": {}}}{}",
                json_escape(&entry.name),
                entry.running,
                pid,
                ws,
                private,
                if index + 1 < self.working_sets.len() { "," } else { "" }
            );
        }
        if self.windows_search_processes.is_empty() {
            out.push_str("  ],\n  \"windows_search_processes\": []\n}\n");
            return out;
        }
        out.push_str("  ],\n  \"windows_search_processes\": [\n");
        for (index, proc) in self.windows_search_processes.iter().enumerate() {
            let _ = writeln!(
                out,
                "    {{\"name\": \"{}\", \"pid\": {}, \"working_set_bytes\": {}}}{}",
                json_escape(&proc.name),
                proc.pid,
                proc.working_set_bytes,
                if index + 1 < self.windows_search_processes.len() {
                    ","
                } else {
                    ""
                }
            );
        }
        out.push_str("  ]\n}\n");
        out
    }

    /// Human-readable checklist output for `verify-setup`.
    pub fn render_text(&self) -> String {
        let passed = self
            .checks
            .iter()
            .filter(|check| check.status == VerifyStatus::Pass)
            .count();
        let failed = self
            .checks
            .iter()
            .filter(|check| check.status == VerifyStatus::Fail)
            .count();
        let manual = self
            .checks
            .iter()
            .filter(|check| check.status == VerifyStatus::Manual)
            .count();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "verify-setup: {passed} passed, {failed} failed, {manual} manual"
        );
        for check in &self.checks {
            let _ = writeln!(
                out,
                "[{}] {}: {}",
                check.status.as_str(),
                check.label,
                check.detail
            );
        }
        let _ = writeln!(out, "\nWorking sets:");
        for entry in &self.working_sets {
            if entry.running {
                let _ = writeln!(
                    out,
                    "  {}: working set {} (private {}, pid {})",
                    entry.name,
                    format_bytes(entry.working_set_bytes.unwrap_or(0) as usize),
                    format_bytes(entry.private_bytes.unwrap_or(0) as usize),
                    entry.pid.unwrap_or(0)
                );
            } else {
                let _ = writeln!(out, "  {}: not running", entry.name);
            }
        }
        let _ = writeln!(out, "\nWindows Search processes:");
        if self.windows_search_processes.is_empty() {
            let _ = writeln!(out, "  none");
        } else {
            for proc in &self.windows_search_processes {
                let _ = writeln!(
                    out,
                    "  {}: {} (pid {})",
                    proc.name,
                    format_process_memory(proc.working_set_bytes),
                    proc.pid
                );
            }
        }
        let _ = writeln!(out);
        if self.all_passed {
            let _ = writeln!(
                out,
                "Result: PASS (all automated checks passed; complete the manual Win+S check above)."
            );
        } else {
            let _ = writeln!(
                out,
                "Result: FAIL — fix the failing checks above (run `setup-replace` elevated, or `recover-searchapp` if the SearchApp state file is missing)."
            );
        }
        out
    }
}

const POPUP_MANUAL_INSTRUCTIONS: &str = "Press Win+S; the dark 'RustSearchPopup' panel should appear at the bottom-left above the taskbar. Type part of a file name, use Up/Down, press Enter to open, Shift+Enter to open its folder, and Esc to close.";

/// Run the read-only verification checklist against `backend`.
pub fn verify_setup_with(backend: &dyn VerifyBackend, pipe_name: &str) -> VerifyReport {
    let mut checks = Vec::new();

    // 1. Service installed + Running + Automatic start.
    let service_check = match backend.service_info() {
        Ok(info) => {
            let pass = info.installed
                && info.state.eq_ignore_ascii_case("Running")
                && info
                    .start_type
                    .as_deref()
                    .is_some_and(|start| start.eq_ignore_ascii_case("automatic"));
            VerifyCheck {
                id: "service_running",
                label: "Service installed and Running (Automatic start)",
                status: if pass {
                    VerifyStatus::Pass
                } else {
                    VerifyStatus::Fail
                },
                detail: if info.installed {
                    format!(
                        "installed=true, state={}, start_type={}",
                        info.state,
                        info.start_type.as_deref().unwrap_or("unknown")
                    )
                } else {
                    "service is not installed".to_owned()
                },
            }
        }
        Err(err) => VerifyCheck {
            id: "service_running",
            label: "Service installed and Running (Automatic start)",
            status: VerifyStatus::Fail,
            detail: format!("query failed: {err}"),
        },
    };
    checks.push(service_check);

    // 2. Pipe responds with index_ready=true.
    let pipe_check = match backend.pipe_health(pipe_name) {
        Ok(info) => {
            let pass = info.error.is_none()
                && info.protocol_version == PROTOCOL_VERSION
                && info.index_ready;
            let detail = if let Some(error) = &info.error {
                format!("server error: {error}")
            } else if info.protocol_version != PROTOCOL_VERSION {
                format!(
                    "protocol mismatch: server v{}, expected v{}",
                    info.protocol_version, PROTOCOL_VERSION
                )
            } else if !info.index_ready {
                format!(
                    "index_ready=false (indexer mode '{}', {} files indexed so far)",
                    info.indexer_mode, info.files_indexed
                )
            } else {
                format!(
                    "pipe '{}': index_ready=true, protocol v{}, indexer mode '{}', {} files indexed",
                    pipe_name, info.protocol_version, info.indexer_mode, info.files_indexed
                )
            };
            VerifyCheck {
                id: "pipe_ready",
                label: "Named pipe responds with index_ready=true",
                status: if pass {
                    VerifyStatus::Pass
                } else {
                    VerifyStatus::Fail
                },
                detail,
            }
        }
        Err(err) => VerifyCheck {
            id: "pipe_ready",
            label: "Named pipe responds with index_ready=true",
            status: VerifyStatus::Fail,
            detail: format!("pipe '{}' unavailable: {err}", pipe_name),
        },
    };
    checks.push(pipe_check);

    // 3. SearchApp.exe renamed to .bak (and state/backup safety net present).
    let searchapp_check = match backend.searchapp_info() {
        Ok(info) => {
            let pass = !info.original_present && info.backup_present && info.state_file_present;
            let detail = if pass {
                "SearchApp.exe absent, SearchApp.exe.bak present, state file present".to_owned()
            } else if !info.original_present && info.backup_present && !info.state_file_present {
                "backup present but state file is missing; run `recover-searchapp` before restoring"
                    .to_owned()
            } else if info.original_present && !info.backup_present {
                "SearchApp.exe is still at its original path (not suppressed)".to_owned()
            } else if info.original_present && info.backup_present {
                "both SearchApp.exe and SearchApp.exe.bak exist (inconsistent; run `recover-searchapp` or inspect manually)".to_owned()
            } else {
                "neither SearchApp.exe nor SearchApp.exe.bak was found".to_owned()
            };
            VerifyCheck {
                id: "searchapp_renamed",
                label: "SearchApp.exe is renamed to .bak (state file present)",
                status: if pass {
                    VerifyStatus::Pass
                } else {
                    VerifyStatus::Fail
                },
                detail,
            }
        }
        Err(err) => VerifyCheck {
            id: "searchapp_renamed",
            label: "SearchApp.exe is renamed to .bak (state file present)",
            status: VerifyStatus::Fail,
            detail: format!("check failed: {err}"),
        },
    };
    checks.push(searchapp_check);

    // 4. WSearch service Disabled and stopped.
    let wsearch_check = match backend.wsearch_info() {
        Ok(info) => {
            let pass = info.installed
                && info
                    .start_type
                    .as_deref()
                    .is_some_and(|start| start.eq_ignore_ascii_case("disabled"))
                && info.state.eq_ignore_ascii_case("Stopped");
            VerifyCheck {
                id: "wsearch_disabled",
                label: "WSearch service is Disabled",
                status: if pass {
                    VerifyStatus::Pass
                } else {
                    VerifyStatus::Fail
                },
                detail: if info.installed {
                    format!(
                        "installed=true, state={}, start_type={}",
                        info.state,
                        info.start_type.as_deref().unwrap_or("unknown")
                    )
                } else {
                    "WSearch service is not installed".to_owned()
                },
            }
        }
        Err(err) => VerifyCheck {
            id: "wsearch_disabled",
            label: "WSearch service is Disabled",
            status: VerifyStatus::Fail,
            detail: format!("query failed: {err}"),
        },
    };
    checks.push(wsearch_check);

    // 5. HKCU Run value.
    let hotkey_autostart_check = match backend.hotkey_run_value() {
        Ok(Some(value)) => VerifyCheck {
            id: "hotkey_autostart",
            label: "HKCU Run key has RustSearchEngineHotkey",
            status: VerifyStatus::Pass,
            detail: format!("HKCU\\...\\Run\\{HOTKEY_AUTOSTART_NAME} = {value}"),
        },
        Ok(None) => VerifyCheck {
            id: "hotkey_autostart",
            label: "HKCU Run key has RustSearchEngineHotkey",
            status: VerifyStatus::Fail,
            detail: format!("value '{HOTKEY_AUTOSTART_NAME}' was not found in HKCU Run"),
        },
        Err(err) => VerifyCheck {
            id: "hotkey_autostart",
            label: "HKCU Run key has RustSearchEngineHotkey",
            status: VerifyStatus::Fail,
            detail: format!("registry read failed: {err}"),
        },
    };
    checks.push(hotkey_autostart_check);

    // 6. rse-hotkey.exe running.
    let hotkey_process = backend.process_snapshot("rse-hotkey.exe");
    let hotkey_process_check = match &hotkey_process {
        Some(proc) => VerifyCheck {
            id: "hotkey_running",
            label: "rse-hotkey.exe is running",
            status: VerifyStatus::Pass,
            detail: format!(
                "pid {}, working set {}",
                proc.pid,
                format_bytes(proc.working_set_bytes as usize)
            ),
        },
        None => VerifyCheck {
            id: "hotkey_running",
            label: "rse-hotkey.exe is running",
            status: VerifyStatus::Fail,
            detail: "process not found (run rse-hotkey.exe or sign out/in after setup-replace)"
                .to_owned(),
        },
    };
    checks.push(hotkey_process_check);

    // 7. Manual Win+S popup check.
    checks.push(VerifyCheck {
        id: "popup_wins",
        label: "rse-search-popup.exe launches on Win+S",
        status: VerifyStatus::Manual,
        detail: POPUP_MANUAL_INSTRUCTIONS.to_owned(),
    });

    // 8. Remaining Windows Search backend processes.
    let search_processes = backend.windows_search_processes();
    let search_process_check = if search_processes.is_empty() {
        VerifyCheck {
            id: "search_processes_gone",
            label: "No Windows Search backend processes running (SearchIndexer.exe gone)",
            status: VerifyStatus::Pass,
            detail: "none of SearchIndexer/SearchProtocolHost/SearchFilterHost/SearchApp/SearchUI/SearchHost are running".to_owned(),
        }
    } else {
        let list = search_processes
            .iter()
            .map(|proc| {
                format!(
                    "{} (pid {}, {})",
                    proc.name,
                    proc.pid,
                    format_process_memory(proc.working_set_bytes)
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        VerifyCheck {
            id: "search_processes_gone",
            label: "No Windows Search backend processes running (SearchIndexer.exe gone)",
            status: VerifyStatus::Fail,
            detail: format!("still running: {list}"),
        }
    };
    checks.push(search_process_check);

    let working_sets = [
        "rust-search-engine.exe",
        "rse-hotkey.exe",
        "rse-search-popup.exe",
    ]
    .iter()
    .map(|name| match backend.process_snapshot(name) {
        Some(proc) => WorkingSetInfo {
            name: (*name).to_owned(),
            running: true,
            pid: Some(proc.pid),
            working_set_bytes: Some(proc.working_set_bytes),
            private_bytes: Some(proc.private_bytes),
        },
        None => WorkingSetInfo {
            name: (*name).to_owned(),
            running: false,
            pid: None,
            working_set_bytes: None,
            private_bytes: None,
        },
    })
    .collect();

    let all_passed = checks
        .iter()
        .filter(|check| check.status != VerifyStatus::Manual)
        .all(|check| check.status == VerifyStatus::Pass);

    VerifyReport {
        all_passed,
        checks,
        working_sets,
        windows_search_processes: search_processes,
    }
}

fn service_state_name(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "Stopped",
        ServiceState::StartPending => "StartPending",
        ServiceState::StopPending => "StopPending",
        ServiceState::Running => "Running",
        ServiceState::ContinuePending => "ContinuePending",
        ServiceState::PausePending => "PausePending",
        ServiceState::Paused => "Paused",
    }
}

fn win32_code(err: &WindowsServiceError) -> Option<i32> {
    match err {
        WindowsServiceError::Winapi(io_err) => io_err.raw_os_error(),
        _ => None,
    }
}

fn query_service_check(name: &str) -> Result<ServiceCheckInfo, String> {
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|err| err.to_string())?;
    let service = match manager.open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG,
    ) {
        Ok(service) => service,
        Err(err) if win32_code(&err) == Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            return Ok(ServiceCheckInfo {
                installed: false,
                state: "not installed".to_owned(),
                start_type: None,
            })
        }
        Err(err) => return Err(err.to_string()),
    };
    let status = service.query_status().map_err(|err| err.to_string())?;
    let config = service.query_config().map_err(|err| err.to_string())?;
    let start_type = StartType::from_windows_service(config.start_type)
        .map(|start| start.as_str().to_owned())
        .unwrap_or_else(|_| "unknown".to_owned());
    Ok(ServiceCheckInfo {
        installed: true,
        state: service_state_name(status.current_state).to_owned(),
        start_type: Some(start_type),
    })
}

fn list_processes() -> Vec<(u32, String)> {
    let mut result = Vec::new();
    // SAFETY: the snapshot handle is closed below; PROCESSENTRY32W is
    // initialized with its size and reused across Process32NextW calls.
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return result;
        };
        if snapshot.0.is_null() {
            return result;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&unit| unit == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                result.push((entry.th32ProcessID, name));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    result
}

fn process_memory(pid: u32) -> Option<(u64, u64)> {
    // SAFETY: OpenProcess handle is closed exactly once; counters is
    // initialized with cb set to its own size.
    unsafe {
        let handle: HANDLE = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        let ok = GetProcessMemoryInfo(handle, &mut counters, counters.cb).is_ok();
        let _ = CloseHandle(handle);
        ok.then_some((
            counters.WorkingSetSize as u64,
            counters.PagefileUsage as u64,
        ))
    }
}

/// Production read-only verification backend.
pub struct SystemVerifyBackend;

impl VerifyBackend for SystemVerifyBackend {
    fn service_info(&self) -> Result<ServiceCheckInfo, String> {
        query_service_check(SERVICE_NAME)
    }

    fn pipe_health(&self, pipe_name: &str) -> Result<PipeCheckInfo, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| format!("failed to build runtime: {err}"))?;
        match runtime.block_on(ipc::status_on(pipe_name)) {
            Ok(response) => Ok(PipeCheckInfo {
                protocol_version: response.protocol_version,
                index_ready: response.index_ready,
                indexer_mode: response.indexer_mode.as_str().to_owned(),
                files_indexed: response.files_indexed_so_far,
                error: response.error,
            }),
            Err(err) => Err(err.to_string()),
        }
    }

    fn searchapp_info(&self) -> Result<SearchAppCheckInfo, String> {
        let windows_dir = std::env::var_os("WINDIR")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
        let system_apps = windows_dir.join("SystemApps");
        let mut original_present = false;
        let mut backup_present = false;
        if let Ok(entries) = fs::read_dir(&system_apps) {
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                    continue;
                }
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if !name.starts_with("microsoft.windows.search_") {
                    continue;
                }
                let dir = entry.path();
                original_present |= dir.join(searchapp::SEARCHAPP_EXE_NAME).is_file();
                backup_present |= dir.join(searchapp::SEARCHAPP_BACKUP_NAME).is_file();
            }
        }
        Ok(SearchAppCheckInfo {
            original_present,
            backup_present,
            state_file_present: searchapp::state_file_path().is_file(),
        })
    }

    fn wsearch_info(&self) -> Result<ServiceCheckInfo, String> {
        match WindowsWSearchBackend.query(WSEARCH_SERVICE_NAME) {
            Ok(Some(info)) => Ok(ServiceCheckInfo {
                installed: true,
                state: service_state_name(info.state).to_owned(),
                start_type: Some(info.start_type.as_str().to_owned()),
            }),
            Ok(None) => Ok(ServiceCheckInfo {
                installed: false,
                state: "not installed".to_owned(),
                start_type: None,
            }),
            Err(err) => Err(err.to_string()),
        }
    }

    fn hotkey_run_value(&self) -> Result<Option<String>, String> {
        RegistryRunStore
            .read(HOTKEY_AUTOSTART_NAME)
            .map_err(|err| err.to_string())
    }

    fn process_snapshot(&self, name: &str) -> Option<ProcessMemorySnapshot> {
        let current_pid = std::process::id();
        let (pid, actual_name) = list_processes().into_iter().find(|(pid, process_name)| {
            *pid != current_pid && process_name.eq_ignore_ascii_case(name)
        })?;
        let (working_set_bytes, private_bytes) = process_memory(pid).unwrap_or((0, 0));
        Some(ProcessMemorySnapshot {
            name: actual_name,
            pid,
            working_set_bytes,
            private_bytes,
        })
    }

    fn windows_search_processes(&self) -> Vec<ProcessMemorySnapshot> {
        let current_pid = std::process::id();
        let mut found: Vec<ProcessMemorySnapshot> = list_processes()
            .into_iter()
            .filter(|(pid, name)| {
                *pid != current_pid
                    && WINDOWS_SEARCH_PROCESS_NAMES
                        .iter()
                        .any(|candidate| name.eq_ignore_ascii_case(candidate))
            })
            .map(|(pid, name)| {
                let (working_set_bytes, private_bytes) = process_memory(pid).unwrap_or((0, 0));
                ProcessMemorySnapshot {
                    name,
                    pid,
                    working_set_bytes,
                    private_bytes,
                }
            })
            .collect();
        found.sort_by(|left, right| {
            left.name
                .to_ascii_lowercase()
                .cmp(&right.name.to_ascii_lowercase())
                .then_with(|| left.pid.cmp(&right.pid))
        });
        found
    }
}

/// Production `verify-setup`: read-only; prints text or JSON to stdout.
pub fn verify_setup(json: bool) -> VerifyReport {
    let pipe_name = Config::load_or_default(&config::config_path()).pipe_name;
    let report = verify_setup_with(&SystemVerifyBackend, &pipe_name);
    if json {
        print!("{}", report.to_json());
    } else {
        print!("{}", report.render_text());
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::io;
    use std::sync::Mutex;

    use crate::install::{RecoveryPolicy, ServiceSpec};
    use crate::searchapp::{OriginalSecurity, SearchAppError};
    use crate::wsearch::WSearchError;

    // ---- Mock SCM ---------------------------------------------------------

    struct MockScmState {
        installed: bool,
        state: ServiceState,
        install_calls: usize,
        start_calls: usize,
        delete_calls: usize,
        fail_access: bool,
        fail_install: bool,
        fail_start: bool,
        fail_delete: bool,
        last_spec: Option<ServiceSpec>,
    }

    struct MockScm {
        inner: Mutex<MockScmState>,
    }

    impl MockScm {
        fn new() -> Self {
            Self {
                inner: Mutex::new(MockScmState {
                    installed: false,
                    state: ServiceState::Stopped,
                    install_calls: 0,
                    start_calls: 0,
                    delete_calls: 0,
                    fail_access: false,
                    fail_install: false,
                    fail_start: false,
                    fail_delete: false,
                    last_spec: None,
                }),
            }
        }

        fn scm_error(action: &'static str, code: i32) -> InstallError {
            InstallError::Scm {
                action,
                source: WindowsServiceError::Winapi(io::Error::from_raw_os_error(code)),
            }
        }

        fn is_installed(&self) -> bool {
            self.inner.lock().expect("lock").installed
        }

        fn state(&self) -> ServiceState {
            self.inner.lock().expect("lock").state
        }
    }

    impl ScmBackend for MockScm {
        fn check_create_access(&self) -> Result<(), InstallError> {
            let inner = self.inner.lock().expect("lock");
            if inner.fail_access {
                return Err(Self::scm_error("open SCM", 5));
            }
            Ok(())
        }

        fn service_state(&self, _name: &str) -> Result<Option<ServiceState>, InstallError> {
            let inner = self.inner.lock().expect("lock");
            Ok(inner.installed.then_some(inner.state))
        }

        fn create_service(
            &self,
            spec: &ServiceSpec,
            _access: ServiceAccess,
        ) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("lock");
            if inner.fail_install {
                return Err(Self::scm_error("create service", 5));
            }
            if inner.installed {
                return Err(InstallError::AlreadyInstalled(spec.name.clone()));
            }
            inner.installed = true;
            inner.state = ServiceState::Stopped;
            inner.install_calls += 1;
            inner.last_spec = Some(spec.clone());
            Ok(())
        }

        fn delete_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("lock");
            if inner.fail_delete {
                return Err(Self::scm_error("delete service", 5));
            }
            inner.delete_calls += 1;
            inner.installed = false;
            inner.state = ServiceState::Stopped;
            Ok(())
        }

        fn start_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("lock");
            if inner.fail_start {
                return Err(Self::scm_error("start service", 5));
            }
            inner.start_calls += 1;
            inner.state = ServiceState::Running;
            Ok(())
        }

        fn stop_service(&self, _name: &str) -> Result<(), InstallError> {
            let mut inner = self.inner.lock().expect("lock");
            inner.state = ServiceState::Stopped;
            Ok(())
        }
    }

    // ---- Mock SearchApp ---------------------------------------------------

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
                .push(format!("make_writable:{}", path.display()));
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
            self.mutations
                .borrow_mut()
                .push(format!("restore_security:{}", path.display()));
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

    // ---- Mock WSearch -----------------------------------------------------

    struct MockWSearchState {
        installed: bool,
        state: ServiceState,
        start_type: StartType,
        mutations: Vec<String>,
        fail_set: bool,
        fail_start: bool,
    }

    struct MockWSearch {
        inner: RefCell<MockWSearchState>,
    }

    impl MockWSearch {
        fn new(start_type: StartType, state: ServiceState) -> Self {
            Self {
                inner: RefCell::new(MockWSearchState {
                    installed: true,
                    state,
                    start_type,
                    mutations: Vec::new(),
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

    // ---- Mock autostart store --------------------------------------------

    struct MockAutostartStore {
        values: RefCell<HashMap<String, String>>,
        writes: RefCell<Vec<String>>,
        fail_write: RefCell<bool>,
    }

    impl MockAutostartStore {
        fn new() -> Self {
            Self {
                values: RefCell::new(HashMap::new()),
                writes: RefCell::new(Vec::new()),
                fail_write: RefCell::new(false),
            }
        }

        fn get(&self, name: &str) -> Option<String> {
            self.values.borrow().get(name).cloned()
        }
    }

    impl AutostartStore for MockAutostartStore {
        fn read(&self, name: &str) -> Result<Option<String>, hotkey::HotkeyError> {
            Ok(self.values.borrow().get(name).cloned())
        }

        fn write(&self, name: &str, value: &str) -> Result<(), hotkey::HotkeyError> {
            if *self.fail_write.borrow() {
                return Err(hotkey::HotkeyError::Registry {
                    action: "set HKCU Run value",
                    code: 5,
                });
            }
            self.writes.borrow_mut().push(format!("{name}={value}"));
            self.values
                .borrow_mut()
                .insert(name.to_owned(), value.to_owned());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), hotkey::HotkeyError> {
            self.writes.borrow_mut().push(format!("delete:{name}"));
            self.values.borrow_mut().remove(name);
            Ok(())
        }
    }

    // ---- Fixture ----------------------------------------------------------

    struct Fixture {
        _dir: tempfile::TempDir,
        scm: MockScm,
        searchapp: MockSearchApp,
        paths: SearchAppPaths,
        searchapp_state: PathBuf,
        searchapp_backups: PathBuf,
        wsearch: MockWSearch,
        wsearch_state: PathBuf,
        autostart: MockAutostartStore,
        root: PathBuf,
        config_file: PathBuf,
        executable: PathBuf,
        hotkey_exe: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("temp dir");
            let base = dir.path();
            let original = base
                .join("SystemApps")
                .join("Microsoft.Windows.Search_test")
                .join(searchapp::SEARCHAPP_EXE_NAME);
            let paths = SearchAppPaths::from_original(original.clone());
            let security = OriginalSecurity {
                owner: "S-1-5-80-1".to_owned(),
                dacl_sddl: "D:(A;;FA;;;SY)(A;;0x1200a9;;;BA)".to_owned(),
                dacl_protected: true,
            };
            let root = base.join("root");
            fs::create_dir_all(&root).expect("create root");
            let appdata = base.join("appdata");
            fs::create_dir_all(&appdata).expect("create appdata");
            let bin = base.join("bin");
            fs::create_dir_all(&bin).expect("create bin");
            Self {
                scm: MockScm::new(),
                searchapp: MockSearchApp::new(&original, &security),
                paths,
                searchapp_state: appdata.join(searchapp::STATE_FILE_NAME),
                searchapp_backups: appdata.join(searchapp::BACKUPS_DIR_NAME),
                wsearch: MockWSearch::new(StartType::Automatic, ServiceState::Running),
                wsearch_state: appdata.join(wsearch::STATE_FILE_NAME),
                autostart: MockAutostartStore::new(),
                root,
                config_file: appdata.join("config.toml"),
                executable: bin.join("rust-search-engine.exe"),
                hotkey_exe: bin.join("rse-hotkey.exe"),
                _dir: dir,
            }
        }

        fn context(&self, dry_run: bool) -> SetupContext<'_> {
            SetupContext {
                scm: &self.scm,
                searchapp_backend: &self.searchapp,
                searchapp_paths: self.paths.clone(),
                searchapp_state_path: self.searchapp_state.clone(),
                searchapp_backups_dir: self.searchapp_backups.clone(),
                wsearch_backend: &self.wsearch,
                wsearch_service: "WSearch",
                wsearch_state_path: self.wsearch_state.clone(),
                autostart_store: &self.autostart,
                hotkey_exe: self.hotkey_exe.clone(),
                config_file: self.config_file.clone(),
                root: self.root.clone(),
                executable: self.executable.clone(),
                timestamp: 42,
                dry_run,
            }
        }
    }

    // ---- Setup / uninstall orchestration tests ----------------------------

    #[test]
    fn setup_replace_runs_all_steps_and_uninstall_replace_reverses_them() {
        let fixture = Fixture::new();
        let before = fixture
            .searchapp
            .snapshot(&fixture.paths.original)
            .expect("original entry");
        let ctx = fixture.context(false);
        let report = setup_replace_with(&ctx);
        assert!(report.success, "{}", report.render_text());
        assert_eq!(report.operation, "setup-replace");
        assert_eq!(report.steps.len(), 4);
        assert!(report
            .steps
            .iter()
            .all(|step| step.status == StepStatus::Completed));

        // Service installed Automatic with recovery and Running.
        assert!(fixture.scm.is_installed());
        assert_eq!(fixture.scm.state(), ServiceState::Running);
        let spec = fixture
            .scm
            .inner
            .lock()
            .expect("lock")
            .last_spec
            .clone()
            .expect("spec");
        assert_eq!(spec.start_mode, install::ServiceStartMode::Automatic);
        assert_eq!(spec.recovery, RecoveryPolicy::default());
        assert!(fixture.config_file.is_file());

        // SearchApp suppressed with primary state and timestamped backup.
        assert!(!fixture.searchapp.path_exists(&fixture.paths.original));
        assert!(fixture.searchapp.path_exists(&fixture.paths.backup));
        assert!(fixture.searchapp_state.is_file());
        assert!(fixture
            .searchapp_backups
            .join(searchapp::state_backup_file_name(42))
            .is_file());

        // WSearch disabled + recorded.
        assert_eq!(
            fixture.wsearch.info(),
            (StartType::Disabled, ServiceState::Stopped)
        );
        assert!(fixture.wsearch_state.is_file());

        // Hotkey autostart registered.
        assert_eq!(
            fixture.autostart.get(HOTKEY_AUTOSTART_NAME),
            Some(autostart_command(&fixture.hotkey_exe))
        );

        let ctx = fixture.context(false);
        let report = uninstall_replace_with(&ctx);
        assert!(report.success, "{}", report.render_text());
        assert_eq!(report.operation, "uninstall-replace");
        assert_eq!(report.steps.len(), 4);
        assert!(report
            .steps
            .iter()
            .all(|step| step.status == StepStatus::Completed));

        assert!(!fixture.scm.is_installed());
        assert_eq!(fixture.scm.state(), ServiceState::Stopped);
        assert!(fixture.searchapp.path_exists(&fixture.paths.original));
        assert!(!fixture.searchapp.path_exists(&fixture.paths.backup));
        assert!(!fixture.searchapp_state.exists());
        assert_eq!(
            fixture.searchapp.snapshot(&fixture.paths.original),
            Some(before)
        );
        assert_eq!(
            fixture.wsearch.info(),
            (StartType::Automatic, ServiceState::Running)
        );
        assert!(!fixture.wsearch_state.exists());
        assert_eq!(fixture.autostart.get(HOTKEY_AUTOSTART_NAME), None);
        // Config is kept by uninstall-service (without --purge).
        assert!(fixture.config_file.is_file());

        // Idempotent second uninstall: everything skipped, still success.
        let ctx = fixture.context(false);
        let again = uninstall_replace_with(&ctx);
        assert!(again.success, "{}", again.render_text());
        assert!(again
            .steps
            .iter()
            .all(|step| step.status == StepStatus::Skipped));
    }

    #[test]
    fn setup_dry_run_plans_everything_without_mutating() {
        let fixture = Fixture::new();
        let ctx = fixture.context(true);
        let report = setup_replace_with(&ctx);
        assert!(report.success, "{}", report.render_text());
        assert!(report.dry_run);
        assert_eq!(report.steps.len(), 4);
        assert!(report
            .steps
            .iter()
            .all(|step| step.status == StepStatus::Planned));
        assert!(report.rollback.is_empty());

        assert!(!fixture.scm.is_installed());
        assert!(!fixture.config_file.exists());
        assert!(fixture.searchapp.path_exists(&fixture.paths.original));
        assert!(!fixture.searchapp.path_exists(&fixture.paths.backup));
        assert!(fixture.searchapp.mutations.borrow().is_empty());
        assert!(!fixture.searchapp_state.exists());
        assert!(!fixture.searchapp_backups.exists());
        assert_eq!(
            fixture.wsearch.info(),
            (StartType::Automatic, ServiceState::Running)
        );
        assert!(fixture.wsearch.mutations().is_empty());
        assert!(!fixture.wsearch_state.exists());
        assert_eq!(fixture.autostart.get(HOTKEY_AUTOSTART_NAME), None);
        assert!(fixture.autostart.writes.borrow().is_empty());
    }

    #[test]
    fn setup_failure_during_disable_wsearch_rolls_back_service_and_searchapp() {
        let fixture = Fixture::new();
        let before = fixture
            .searchapp
            .snapshot(&fixture.paths.original)
            .expect("original entry");
        fixture.wsearch.inner.borrow_mut().fail_set = true;
        let ctx = fixture.context(false);
        let report = setup_replace_with(&ctx);
        assert!(!report.success);
        assert!(report
            .error
            .as_deref()
            .is_some_and(|err| err.contains("disable-wsearch")));
        assert_eq!(report.steps.len(), 3);
        assert_eq!(report.steps[0].name, "install-service");
        assert_eq!(report.steps[0].status, StepStatus::Completed);
        assert_eq!(report.steps[1].name, "disable-searchapp");
        assert_eq!(report.steps[1].status, StepStatus::Completed);
        assert_eq!(report.steps[2].name, "disable-wsearch");
        assert_eq!(report.steps[2].status, StepStatus::Failed);
        assert!(report.rolled_back);
        let rollback_names: Vec<&str> = report.rollback.iter().map(|s| s.name).collect();
        assert_eq!(
            rollback_names,
            vec!["rollback: disable-searchapp", "rollback: install-service"]
        );
        assert!(report
            .rollback
            .iter()
            .all(|step| step.status == StepStatus::Completed));

        // Baseline restored: no service, SearchApp back exactly, WSearch untouched.
        assert!(!fixture.scm.is_installed());
        assert!(fixture.searchapp.path_exists(&fixture.paths.original));
        assert!(!fixture.searchapp.path_exists(&fixture.paths.backup));
        assert_eq!(
            fixture.searchapp.snapshot(&fixture.paths.original),
            Some(before)
        );
        assert!(!fixture.searchapp_state.exists());
        // WSearch failure rolls back its own stop/start; start type never changed.
        assert_eq!(
            fixture.wsearch.info(),
            (StartType::Automatic, ServiceState::Running)
        );
        assert!(!fixture.wsearch_state.exists());
        assert_eq!(fixture.autostart.get(HOTKEY_AUTOSTART_NAME), None);
    }

    #[test]
    fn setup_failure_at_install_hotkey_rolls_back_wsearch_searchapp_and_service() {
        let fixture = Fixture::new();
        let before = fixture
            .searchapp
            .snapshot(&fixture.paths.original)
            .expect("original entry");
        *fixture.autostart.fail_write.borrow_mut() = true;
        let ctx = fixture.context(false);
        let report = setup_replace_with(&ctx);
        assert!(!report.success);
        assert_eq!(report.steps.len(), 4);
        assert_eq!(report.steps[3].name, "install-hotkey");
        assert_eq!(report.steps[3].status, StepStatus::Failed);
        assert!(report.rolled_back);
        let rollback_names: Vec<&str> = report.rollback.iter().map(|s| s.name).collect();
        assert_eq!(
            rollback_names,
            vec![
                "rollback: disable-wsearch",
                "rollback: disable-searchapp",
                "rollback: install-service"
            ]
        );
        assert!(!fixture.scm.is_installed());
        assert!(fixture.searchapp.path_exists(&fixture.paths.original));
        assert_eq!(
            fixture.searchapp.snapshot(&fixture.paths.original),
            Some(before)
        );
        assert_eq!(
            fixture.wsearch.info(),
            (StartType::Automatic, ServiceState::Running)
        );
        assert!(!fixture.wsearch_state.exists());
        assert_eq!(fixture.autostart.get(HOTKEY_AUTOSTART_NAME), None);
        assert!(fixture.autostart.writes.borrow().is_empty());
    }

    // ---- verify-setup tests ------------------------------------------------

    struct MockVerifyBackend {
        service: ServiceCheckInfo,
        pipe: Result<PipeCheckInfo, String>,
        searchapp: SearchAppCheckInfo,
        wsearch: ServiceCheckInfo,
        run_value: Option<String>,
        processes: HashMap<String, ProcessMemorySnapshot>,
        search_processes: Vec<ProcessMemorySnapshot>,
    }

    impl MockVerifyBackend {
        fn all_pass() -> Self {
            let mut processes = HashMap::new();
            processes.insert(
                "rust-search-engine.exe".to_owned(),
                ProcessMemorySnapshot {
                    name: "rust-search-engine.exe".to_owned(),
                    pid: 100,
                    working_set_bytes: 12 * 1024 * 1024,
                    private_bytes: 4 * 1024 * 1024,
                },
            );
            processes.insert(
                "rse-hotkey.exe".to_owned(),
                ProcessMemorySnapshot {
                    name: "rse-hotkey.exe".to_owned(),
                    pid: 200,
                    working_set_bytes: 5 * 1024 * 1024,
                    private_bytes: 1024 * 1024,
                },
            );
            Self {
                service: ServiceCheckInfo {
                    installed: true,
                    state: "Running".to_owned(),
                    start_type: Some("automatic".to_owned()),
                },
                pipe: Ok(PipeCheckInfo {
                    protocol_version: PROTOCOL_VERSION,
                    index_ready: true,
                    indexer_mode: "walk".to_owned(),
                    files_indexed: 1234,
                    error: None,
                }),
                searchapp: SearchAppCheckInfo {
                    original_present: false,
                    backup_present: true,
                    state_file_present: true,
                },
                wsearch: ServiceCheckInfo {
                    installed: true,
                    state: "Stopped".to_owned(),
                    start_type: Some("disabled".to_owned()),
                },
                run_value: Some(r#""C:\bin\rse-hotkey.exe""#.to_owned()),
                processes,
                search_processes: Vec::new(),
            }
        }
    }

    impl VerifyBackend for MockVerifyBackend {
        fn service_info(&self) -> Result<ServiceCheckInfo, String> {
            Ok(self.service.clone())
        }
        fn pipe_health(&self, _pipe_name: &str) -> Result<PipeCheckInfo, String> {
            self.pipe.clone()
        }
        fn searchapp_info(&self) -> Result<SearchAppCheckInfo, String> {
            Ok(self.searchapp)
        }
        fn wsearch_info(&self) -> Result<ServiceCheckInfo, String> {
            Ok(self.wsearch.clone())
        }
        fn hotkey_run_value(&self) -> Result<Option<String>, String> {
            Ok(self.run_value.clone())
        }
        fn process_snapshot(&self, name: &str) -> Option<ProcessMemorySnapshot> {
            self.processes.get(name).cloned()
        }
        fn windows_search_processes(&self) -> Vec<ProcessMemorySnapshot> {
            self.search_processes.clone()
        }
    }

    #[test]
    fn verify_setup_reports_all_pass_and_manual_popup_step() {
        let backend = MockVerifyBackend::all_pass();
        let report = verify_setup_with(&backend, "rust-search-engine");
        assert!(report.all_passed, "{}", report.render_text());
        let statuses: HashMap<&str, VerifyStatus> = report
            .checks
            .iter()
            .map(|check| (check.id, check.status))
            .collect();
        for id in [
            "service_running",
            "pipe_ready",
            "searchapp_renamed",
            "wsearch_disabled",
            "hotkey_autostart",
            "hotkey_running",
            "search_processes_gone",
        ] {
            assert_eq!(statuses.get(id), Some(&VerifyStatus::Pass), "check {id}");
        }
        assert_eq!(statuses.get("popup_wins"), Some(&VerifyStatus::Manual));
        assert_eq!(report.working_sets.len(), 3);
        assert!(report.working_sets[0].running);
        assert_eq!(report.working_sets[0].pid, Some(100));
        assert!(!report.working_sets[2].running); // popup not running when idle
        assert!(report.windows_search_processes.is_empty());

        let text = report.render_text();
        assert!(text.contains("[PASS] Service installed and Running"));
        assert!(text.contains("[MANUAL] rse-search-popup.exe launches on Win+S"));
        assert!(text.contains("rse-search-popup.exe: not running"));
        assert!(text.contains("Result: PASS"));
        let json = report.to_json();
        assert!(json.contains("\"all_passed\": true"));
        assert!(json.contains("\"id\": \"popup_wins\""));
        assert!(json.contains("\"status\": \"MANUAL\""));
        assert!(json.contains("\"name\": \"rse-hotkey.exe\""));
        assert!(json.contains("\"windows_search_processes\": []"));
    }

    #[test]
    fn verify_setup_reports_one_failing_check_and_search_processes() {
        let mut backend = MockVerifyBackend::all_pass();
        backend.pipe = Ok(PipeCheckInfo {
            protocol_version: PROTOCOL_VERSION,
            index_ready: false,
            indexer_mode: "walk".to_owned(),
            files_indexed: 10,
            error: None,
        });
        let report = verify_setup_with(&backend, "rust-search-engine");
        assert!(!report.all_passed);
        let pipe = report
            .checks
            .iter()
            .find(|check| check.id == "pipe_ready")
            .expect("pipe check");
        assert_eq!(pipe.status, VerifyStatus::Fail);
        assert!(pipe.detail.contains("index_ready=false"));
        assert!(report
            .checks
            .iter()
            .filter(|check| check.id != "pipe_ready")
            .all(|check| check.status != VerifyStatus::Fail));
        assert!(report.to_json().contains("\"all_passed\": false"));
        assert!(report.render_text().contains("Result: FAIL"));

        // Remaining Windows Search processes fail the last check.
        let mut backend = MockVerifyBackend::all_pass();
        backend.search_processes = vec![ProcessMemorySnapshot {
            name: "SearchIndexer.exe".to_owned(),
            pid: 777,
            working_set_bytes: 90 * 1024 * 1024,
            private_bytes: 50 * 1024 * 1024,
        }];
        let report = verify_setup_with(&backend, "rust-search-engine");
        assert!(!report.all_passed);
        let proc_check = report
            .checks
            .iter()
            .find(|check| check.id == "search_processes_gone")
            .expect("process check");
        assert_eq!(proc_check.status, VerifyStatus::Fail);
        assert!(proc_check.detail.contains("SearchIndexer.exe"));
        assert!(report
            .render_text()
            .contains("SearchIndexer.exe: working set"));

        // Missing hotkey Run value and non-running hotkey process each fail.
        let mut backend = MockVerifyBackend::all_pass();
        backend.run_value = None;
        backend.processes.remove("rse-hotkey.exe");
        let report = verify_setup_with(&backend, "rust-search-engine");
        assert!(!report.all_passed);
        assert_eq!(
            report
                .checks
                .iter()
                .find(|check| check.id == "hotkey_autostart")
                .map(|check| check.status),
            Some(VerifyStatus::Fail)
        );
        assert_eq!(
            report
                .checks
                .iter()
                .find(|check| check.id == "hotkey_running")
                .map(|check| check.status),
            Some(VerifyStatus::Fail)
        );
    }

    #[test]
    fn verify_setup_reports_missing_state_file_and_service_not_installed() {
        let mut backend = MockVerifyBackend::all_pass();
        backend.searchapp = SearchAppCheckInfo {
            original_present: false,
            backup_present: true,
            state_file_present: false,
        };
        backend.service = ServiceCheckInfo::default();
        let report = verify_setup_with(&backend, "rust-search-engine");
        assert!(!report.all_passed);
        let searchapp = report
            .checks
            .iter()
            .find(|check| check.id == "searchapp_renamed")
            .expect("searchapp check");
        assert_eq!(searchapp.status, VerifyStatus::Fail);
        assert!(searchapp.detail.contains("recover-searchapp"));
        let service = report
            .checks
            .iter()
            .find(|check| check.id == "service_running")
            .expect("service check");
        assert_eq!(service.status, VerifyStatus::Fail);
        assert!(service.detail.contains("not installed"));
    }
}
