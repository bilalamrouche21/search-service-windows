//! Windows Service host for `RustSearchService`.
//!
//! Lifecycle:
//! 1. Register the control handler (accepts Stop and Shutdown).
//! 2. Report `StartPending`.
//! 3. Load `%PROGRAMDATA%\RustSearchEngine\config.toml`, resolve roots, bind
//!    the Named Pipe with an explicit DACL, and report `Running` immediately.
//! 4. Build the initial index and start filesystem watching in the background
//!    (via [`crate::engine`]); queries during the build answer
//!    `index_ready = false` with progress.
//! 5. Serve until Stop/Shutdown, then report `Stopped`.
//!
//! Indexing no longer runs inside `StartPending`, so large roots cannot exceed
//! the SCM's 30-second start hint.

use std::ffi::OsString;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use parking_lot::Mutex;
use tokio::sync::oneshot;
use tracing::{error, info};
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{
    self, ServiceControlHandlerResult, ServiceStatusHandle,
};
use windows_service::service_dispatcher;
use windows_service::{define_windows_service, Result as ServiceResult};

use crate::config::{self, Config};
use crate::engine;
use crate::ipc::IpcServer;
use crate::live::LiveIndex;

/// Service key name registered with the Service Control Manager.
pub const SERVICE_NAME: &str = "RustSearchService";

/// Human-readable display name used when installing the service.
pub const SERVICE_DISPLAY_NAME: &str = "Rust Search Engine";

/// Environment variable that overrides configured roots (Milestone 1
/// compatibility; wins over the config file).
pub const SERVICE_ROOT_ENV: &str = config::ROOT_ENV_VAR;

const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

define_windows_service!(ffi_service_main, service_main);

/// Register with the Service Control Manager and block until the service stops.
///
/// Initializes file logging for the whole dispatcher lifetime using the
/// configured log level (`%PROGRAMDATA%\RustSearchEngine\config.toml`).
/// Calling this from a normal console returns Windows error 1063.
pub fn run() -> ServiceResult<()> {
    let startup_config = Config::load_or_default(&config::config_path());
    let _log_guard = crate::logging::init(&startup_config.log_level, false);
    info!(
        service = SERVICE_NAME,
        protocol_version = crate::proto::PROTOCOL_VERSION,
        "service dispatcher starting"
    );

    let result = service_dispatcher::start(SERVICE_NAME, ffi_service_main);
    match &result {
        Ok(()) => info!("service dispatcher stopped"),
        Err(err) => error!(error = %err, "service dispatcher failed"),
    }
    result
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        error!(error = ?err, "service error");
    }
}

/// Stop signal shared between the SCM control handler and the async engine.
struct StopSignal {
    sender: Mutex<Option<oneshot::Sender<()>>>,
}

impl StopSignal {
    fn new(sender: oneshot::Sender<()>) -> Self {
        Self {
            sender: Mutex::new(Some(sender)),
        }
    }

    fn signal(&self) {
        if let Some(sender) = self.sender.lock().take() {
            let _ = sender.send(());
        }
    }
}

/// Run one full service lifecycle. Normally called through [`run`] and the SCM.
pub fn run_service() -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let stop_signal = Arc::new(StopSignal::new(stop_tx));
    let handler_signal = Arc::clone(&stop_signal);

    let event_handler = move |control_event: ServiceControl| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                info!(?control_event, "stop requested by Service Control Manager");
                handler_signal.signal();
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };

    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .context("failed to register the service control handler")?;

    status_handle
        .set_service_status(service_status(
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::NO_ERROR,
            1,
            Duration::from_secs(30),
        ))
        .context("failed to report StartPending")?;

    let result = load_config_and_run(stop_rx, &status_handle);

    let exit_code = if result.is_ok() {
        ServiceExitCode::NO_ERROR
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    let _ = status_handle.set_service_status(service_status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        exit_code,
        0,
        Duration::default(),
    ));

    match &result {
        Ok(()) => info!("service stopped"),
        Err(err) => error!(error = ?err, "service stopped with error"),
    }
    result
}

fn load_config_and_run(
    stop_rx: oneshot::Receiver<()>,
    status_handle: &ServiceStatusHandle,
) -> anyhow::Result<()> {
    let config_file = config::config_path();
    let config = Config::load_from(&config_file)
        .with_context(|| format!("failed to load configuration '{}'", config_file.display()))?;
    let roots = config
        .resolved_roots()
        .context("failed to resolve configured index roots")?;
    let decision = engine::select_strategy(config.indexer_mode, &roots);
    info!(
        roots = ?roots,
        pipe_name = %config.pipe_name,
        log_level = %config.log_level,
        requested_indexer_mode = %config.indexer_mode,
        config = %config_file.display(),
        "service configuration loaded"
    );

    let live = Arc::new(LiveIndex::building_with_mode(
        roots.clone(),
        decision.mode.as_str(),
    ));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("rse-service")
        .enable_all()
        .build()
        .context("failed to build the Tokio runtime")?;

    let result = runtime.block_on(async move {
        let server = IpcServer::bind(&config.pipe_name)
            .with_context(|| format!("failed to bind named pipe '{}'", config.pipe_name))?;
        info!(
            pipe_name = %config.pipe_name,
            dacl = crate::security::PIPE_SDDL,
            "named pipe bound"
        );

        // Report Running as soon as the pipe is bound. The initial index build
        // continues in the background and answers `index_ready = false` until
        // it finishes, so StartPending never spans a large scan.
        status_handle
            .set_service_status(service_status(
                ServiceState::Running,
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
                ServiceExitCode::NO_ERROR,
                0,
                Duration::default(),
            ))
            .context("failed to report Running")?;
        info!(service = SERVICE_NAME, "service running");

        let shutdown = async move {
            let _ = stop_rx.await;
        };
        engine::run_engine(decision, roots, live, server, shutdown).await
    });

    // Bound how long Stop waits if a blocking initial scan is still running.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    result
}

fn service_status(
    current_state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> ServiceStatus {
    ServiceStatus {
        service_type: SERVICE_TYPE,
        current_state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_identity_is_stable() {
        assert_eq!(SERVICE_NAME, "RustSearchService");
        assert_eq!(SERVICE_DISPLAY_NAME, "Rust Search Engine");
        assert_eq!(SERVICE_ROOT_ENV, "RUST_SEARCH_ENGINE_ROOT");
    }

    #[test]
    fn stop_signal_is_idempotent() {
        let (tx, mut rx) = oneshot::channel();
        let signal = StopSignal::new(tx);
        signal.signal();
        signal.signal();
        assert!(rx.try_recv().is_ok());
    }
}
