//! Shared runtime engine used by both the Windows Service and `run-server`.
//!
//! Responsibilities:
//! * Select the indexer strategy (`mft` + USN on NTFS with sufficient
//!   privileges, otherwise `walk` + notify) and log the decision.
//! * Build the initial index in a blocking background task while the IPC server
//!   is already accepting requests and answering with `index_ready = false`.
//! * Start the matching live updater (USN journal tailer or notify watcher).
//! * Tear everything down cleanly when the IPC server exits or shutdown fires.

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{error, info, warn};

use crate::config::IndexerMode;
use crate::indexer::{FileIndex, IndexBase};
use crate::ipc::IpcServer;
use crate::live::LiveIndex;
use crate::mft::{self, MftError, MftIndex, ResolvedIndexerMode, VolumeInfo};
use crate::usn::{self, UsnError, UsnHandle};
use crate::watcher::{self, WatcherHandle};

/// Delay before retrying a failed initial index build.
const INITIAL_BUILD_RETRY: Duration = Duration::from_secs(10);
/// Bound on waiting for the USN tailer thread to join during shutdown.
const USN_SHUTDOWN_GRACE: Duration = Duration::from_secs(3);

/// Result of probing volumes and resolving the requested indexer mode.
#[derive(Debug, Clone)]
pub struct StrategyDecision {
    pub mode: ResolvedIndexerMode,
    pub requested: IndexerMode,
    pub drive_root: Option<PathBuf>,
    pub volume: VolumeInfo,
    pub reason: String,
}

/// Probe all configured roots and aggregate a single [`VolumeInfo`] describing
/// whether the MFT + USN path can serve them (all NTFS on one drive with USN
/// access). Purely reads volume metadata/journal access; no indexing work.
pub fn probe_roots(roots: &[PathBuf]) -> VolumeInfo {
    if roots.is_empty() {
        return VolumeInfo {
            drive_root: None,
            file_system: String::new(),
            usn_available: false,
            detail: "no index roots configured".to_owned(),
        };
    }

    let mut cache: Vec<VolumeInfo> = Vec::new();
    let mut common_drive: Option<PathBuf> = None;
    let mut count = 0usize;
    let mut failure: Option<String> = None;

    for root in roots {
        let info = if let Some(drive) = mft::drive_root_for_path(root) {
            if let Some(cached) = cache.iter().find(|cached| {
                cached
                    .drive_root
                    .as_ref()
                    .is_some_and(|d| d.as_os_str().eq_ignore_ascii_case(drive.as_os_str()))
            }) {
                cached.clone()
            } else {
                let probed = mft::probe_volume(root);
                cache.push(probed.clone());
                probed
            }
        } else {
            mft::probe_volume(root)
        };

        if failure.is_some() {
            continue;
        }
        let Some(drive) = info.drive_root.clone() else {
            failure = Some(info.detail.clone());
            continue;
        };
        if let Some(existing) = &common_drive {
            if !existing.as_os_str().eq_ignore_ascii_case(drive.as_os_str()) {
                failure = Some(format!(
                    "roots span multiple volumes ({} and {})",
                    existing.display(),
                    drive.display()
                ));
                continue;
            }
        } else {
            common_drive = Some(drive);
        }
        if !info.is_ntfs() {
            failure = Some(info.detail.clone());
            continue;
        }
        if !info.usn_available {
            failure = Some(info.detail.clone());
            continue;
        }
        count += 1;
    }

    if let Some(reason) = failure {
        return VolumeInfo {
            drive_root: common_drive,
            file_system: String::new(),
            usn_available: false,
            detail: reason,
        };
    }

    VolumeInfo {
        drive_root: common_drive.clone(),
        file_system: "NTFS".to_owned(),
        usn_available: true,
        detail: format!(
            "{count} root(s) on NTFS volume {} with USN journal access",
            common_drive
                .as_ref()
                .map(|drive| drive.display().to_string())
                .unwrap_or_default()
        ),
    }
}

/// Select the indexer strategy for `roots`, probing the real volumes.
pub fn select_strategy(requested: IndexerMode, roots: &[PathBuf]) -> StrategyDecision {
    let volume = probe_roots(roots);
    let mode = mft::select_indexer_mode(requested, &volume);
    let reason = match (requested, mode) {
        (IndexerMode::Walk, _) => "manual walk override".to_owned(),
        (IndexerMode::Mft, ResolvedIndexerMode::Mft) => {
            "manual mft override on NTFS with USN access".to_owned()
        }
        (IndexerMode::Mft, ResolvedIndexerMode::Walk) => {
            format!("mft requested but unavailable: {}", volume.detail)
        }
        (IndexerMode::Auto, ResolvedIndexerMode::Mft) => format!("auto: {}", volume.detail),
        (IndexerMode::Auto, ResolvedIndexerMode::Walk) => {
            format!("auto fallback to walk: {}", volume.detail)
        }
    };
    let drive_root = if mode == ResolvedIndexerMode::Mft {
        volume.drive_root.clone()
    } else {
        None
    };
    StrategyDecision {
        mode,
        requested,
        drive_root,
        volume,
        reason,
    }
}

/// Log the selected strategy at info level (used by `run-engine` and local scan).
/// A fallback from `auto`/`mft` to `walk` also emits a warning explaining why
/// MFT/USN could not be used.
pub fn log_strategy(decision: &StrategyDecision) {
    info!(
        indexer_mode = decision.mode.as_str(),
        requested = decision.requested.as_str(),
        volume = decision
            .volume
            .drive_root
            .as_ref()
            .map(|drive| drive.display().to_string())
            .unwrap_or_default(),
        usn_available = decision.volume.usn_available,
        reason = %decision.reason,
        "indexer strategy selected"
    );
    if decision.mode == ResolvedIndexerMode::Walk && decision.requested != IndexerMode::Walk {
        warn!(
            indexer_mode = "walk",
            requested = decision.requested.as_str(),
            reason = %decision.reason,
            "falling back to walk + notify: MFT/USN path is unavailable"
        );
    }
}

enum Updater {
    Notify(WatcherHandle),
    Usn(UsnHandle),
}

/// Result of selecting the live updater for the resolved strategy.
enum UpdaterStart<U, W> {
    Usn(U),
    Notify(W),
    Disabled,
}

/// Select the live updater for the resolved strategy. MFT/USN uses the USN
/// tailer and only spawns the notify watcher as an explicit fallback when
/// `usn::spawn` fails; walk mode uses notify directly. Generic over the handle
/// types so the selection logic is testable without elevation or real handles.
fn start_selected_updater<U, W>(
    mode: ResolvedIndexerMode,
    try_usn: impl FnOnce() -> Result<U, UsnError>,
    try_notify: impl FnOnce() -> Option<W>,
) -> UpdaterStart<U, W> {
    match mode {
        ResolvedIndexerMode::Mft => match try_usn() {
            Ok(handle) => UpdaterStart::Usn(handle),
            Err(err) => {
                warn!(
                    error = %err,
                    access_denied = err.is_access_denied(),
                    live_updates = "notify",
                    "USN journal tailing unavailable; falling back to notify watcher"
                );
                match try_notify() {
                    Some(handle) => UpdaterStart::Notify(handle),
                    None => UpdaterStart::Disabled,
                }
            }
        },
        ResolvedIndexerMode::Walk => match try_notify() {
            Some(handle) => UpdaterStart::Notify(handle),
            None => UpdaterStart::Disabled,
        },
    }
}

/// Run the IPC server, background initial indexing, and the selected live
/// updater until `shutdown` resolves or the IPC server fails.
pub async fn run_engine<F>(
    decision: StrategyDecision,
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    server: IpcServer,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    live.set_indexer_mode(decision.mode.as_str());
    log_strategy(&decision);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let stop_task = tokio::spawn({
        let shutdown_tx = shutdown_tx.clone();
        async move {
            shutdown.await;
            let _ = shutdown_tx.send(true);
        }
    });

    let cancel = Arc::new(AtomicBool::new(false));

    // Start the live updater immediately. MFT/USN mode uses the USN tailer
    // (notify is only an explicit fallback if USN spawn fails); walk mode uses
    // the notify watcher. The USN tailer holds its journal position until the
    // base index is ready.
    let updater = match start_selected_updater(
        decision.mode,
        || {
            let drive_root = decision.drive_root.clone().unwrap_or_default();
            usn::spawn(
                drive_root,
                roots.clone(),
                Arc::clone(&live),
                shutdown_rx.clone(),
            )
        },
        || spawn_notify_updater(roots.clone(), Arc::clone(&live), shutdown_rx.clone()),
    ) {
        UpdaterStart::Usn(handle) => Some(Updater::Usn(handle)),
        UpdaterStart::Notify(handle) => Some(handle),
        UpdaterStart::Disabled => None,
    };

    let build_task = tokio::spawn(initial_index_build(
        decision.mode,
        decision.drive_root.clone(),
        Arc::clone(&live),
        roots.clone(),
        shutdown_rx.clone(),
        Arc::clone(&cancel),
    ));

    let server_shutdown = {
        let mut rx = shutdown_rx;
        async move {
            if *rx.borrow() {
                return;
            }
            let _ = rx.changed().await;
        }
    };

    let server_result = server.run(Arc::clone(&live), server_shutdown).await;

    // Stop the updater and any background build regardless of why the server
    // exited. The cancel flag aborts an in-flight MFT scan at the next buffer.
    let _ = shutdown_tx.send(true);
    cancel.store(true, Ordering::Relaxed);
    stop_task.abort();
    build_task.abort();
    let _ = build_task.await;
    if let Some(updater) = updater {
        match updater {
            Updater::Notify(handle) => handle.shutdown().await,
            Updater::Usn(handle) => {
                let join = tokio::task::spawn_blocking(move || handle.shutdown());
                if tokio::time::timeout(USN_SHUTDOWN_GRACE, join)
                    .await
                    .is_err()
                {
                    warn!("timed out waiting for USN tailer thread to stop");
                }
            }
        }
    }

    server_result
        .map_err(anyhow::Error::from)
        .context("Named Pipe IPC server failed")
}

fn spawn_notify_updater(
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    shutdown: watch::Receiver<bool>,
) -> Option<Updater> {
    match watcher::spawn(roots, live, shutdown) {
        Ok(handle) => Some(Updater::Notify(handle)),
        Err(err) => {
            error!(error = %err, "failed to start filesystem watcher; live updates are disabled");
            None
        }
    }
}

async fn initial_index_build(
    mode: ResolvedIndexerMode,
    drive_root: Option<PathBuf>,
    live: Arc<LiveIndex>,
    roots: Vec<PathBuf>,
    mut shutdown: watch::Receiver<bool>,
    cancel: Arc<AtomicBool>,
) {
    loop {
        if *shutdown.borrow() {
            return;
        }

        live.reset_progress();
        let started = Instant::now();
        let elapsed_ms =
            |started: Instant| u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

        let failure: Option<String> = match mode {
            ResolvedIndexerMode::Mft => {
                let Some(drive_root) = drive_root.clone() else {
                    let message = "MFT mode selected without a drive root".to_owned();
                    error!(error = %message, "initial index build failed");
                    live.set_last_error(Some(message));
                    return;
                };
                info!(indexer_mode = "mft", roots = ?roots, "initial MFT index build started");
                let scan_live = Arc::clone(&live);
                let scan_roots = roots.clone();
                let scan_cancel = Arc::clone(&cancel);
                let result = tokio::task::spawn_blocking(move || {
                    MftIndex::scan_volume(
                        &drive_root,
                        &scan_roots,
                        Some(scan_live.progress_counter()),
                        Some(&scan_cancel),
                    )
                })
                .await;
                match result {
                    Ok(Ok(index)) => {
                        let stats = index.stats();
                        let files = index.len();
                        live.finish_initial(index);
                        info!(
                            indexer_mode = "mft",
                            files,
                            scan_errors = stats.scan_errors,
                            arena_bytes = stats.arena_bytes,
                            entry_bytes = stats.entry_bytes,
                            elapsed_ms = elapsed_ms(started),
                            "initial MFT index build complete"
                        );
                        return;
                    }
                    Ok(Err(MftError::Cancelled)) => return,
                    Ok(Err(err)) => Some(err.to_string()),
                    Err(err) => Some(format!("MFT build task failed: {err}")),
                }
            }
            ResolvedIndexerMode::Walk => {
                info!(indexer_mode = "walk", roots = ?roots, "initial walk index build started");
                let scan_live = Arc::clone(&live);
                let scan_roots = roots.clone();
                let result = tokio::task::spawn_blocking(move || {
                    FileIndex::scan_roots_with_progress(
                        &scan_roots,
                        Some(scan_live.progress_counter()),
                    )
                })
                .await;
                match result {
                    Ok(Ok(index)) => {
                        let stats = index.stats();
                        let files = index.len();
                        live.finish_initial(index);
                        info!(
                            indexer_mode = "walk",
                            files,
                            scan_errors = stats.scan_errors,
                            arena_bytes = stats.arena_bytes,
                            entry_bytes = stats.entry_bytes,
                            elapsed_ms = elapsed_ms(started),
                            "initial walk index build complete"
                        );
                        return;
                    }
                    Ok(Err(err)) => Some(err.to_string()),
                    Err(err) => Some(format!("walk build task failed: {err}")),
                }
            }
        };

        if let Some(message) = failure {
            error!(
                error = %message,
                retry_secs = INITIAL_BUILD_RETRY.as_secs(),
                "initial index build failed; will retry"
            );
            live.set_last_error(Some(message));
            live.reset_progress();
        }

        tokio::select! {
            _ = tokio::time::sleep(INITIAL_BUILD_RETRY) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn mft_strategy_uses_usn_and_never_spawns_notify_watcher() {
        let watcher_called = Cell::new(false);
        let result = start_selected_updater::<&str, &str>(
            ResolvedIndexerMode::Mft,
            || Ok("usn-handle"),
            || {
                watcher_called.set(true);
                Some("notify-handle")
            },
        );
        assert!(matches!(result, UpdaterStart::Usn("usn-handle")));
        assert!(
            !watcher_called.get(),
            "notify watcher must not be spawned when MFT/USN starts successfully"
        );
    }

    #[test]
    fn mft_strategy_falls_back_to_notify_only_when_usn_spawn_fails() {
        let usn_called = Cell::new(false);
        let watcher_called = Cell::new(false);
        let result = start_selected_updater::<&str, &str>(
            ResolvedIndexerMode::Mft,
            || {
                usn_called.set(true);
                Err(UsnError::JournalNotActive("no journal".to_owned()))
            },
            || {
                watcher_called.set(true);
                Some("notify-handle")
            },
        );
        assert!(usn_called.get());
        assert!(watcher_called.get());
        assert!(matches!(result, UpdaterStart::Notify("notify-handle")));
    }

    #[test]
    fn walk_strategy_spawns_notify_without_trying_usn() {
        let usn_called = Cell::new(false);
        let result = start_selected_updater::<&str, &str>(
            ResolvedIndexerMode::Walk,
            || {
                usn_called.set(true);
                Ok("usn-handle")
            },
            || Some("notify-handle"),
        );
        assert!(!usn_called.get());
        assert!(matches!(result, UpdaterStart::Notify("notify-handle")));
    }
}
