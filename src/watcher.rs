//! Live filesystem watching for the index.
//!
//! `notify::RecommendedWatcher` watches every configured root recursively. Raw
//! events are sent to a Tokio task that debounces them in fixed windows
//! (250 ms by default), resolves the affected paths into [`IndexOp`]s in a
//! blocking task, and applies them to the shared [`LiveIndex`] in bounded
//! chunks. Queries are never performed inside the watcher task and the live
//! index only holds its write lock for small chunks.
//!
//! Events that arrive while the initial index is still building are buffered
//! and applied once the base index is ready, so changes made during startup
//! are not lost.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use notify::event::{ModifyKind, RenameMode};
use notify::{recommended_watcher, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use thiserror::Error;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, Instant};
use tracing::{debug, info, warn};
use walkdir::WalkDir;

use crate::live::{IndexOp, LiveIndex};
use crate::metrics::{LoopCounter, LoopRateLogger};

/// Default debounce/coalescing window for filesystem events.
pub const DEFAULT_DEBOUNCE: Duration = Duration::from_millis(250);

/// Flush a pending batch early if this many raw events accumulate, bounding
/// memory during large directory-copy storms.
const MAX_PENDING_EVENTS: usize = 8_192;

/// Errors returned when setting up the filesystem watcher.
#[derive(Debug, Error)]
pub enum WatcherError {
    #[error("failed to create filesystem watcher: {0}")]
    Create(#[from] notify::Error),

    #[error("failed to watch root '{path}': {source}")]
    Watch {
        path: PathBuf,
        #[source]
        source: notify::Error,
    },
}

/// Handle that keeps the watcher alive and owns its tokio task.
pub struct WatcherHandle {
    _watcher: RecommendedWatcher,
    task: JoinHandle<()>,
}

impl WatcherHandle {
    /// Wait for the watcher task to exit after shutdown has been signalled.
    ///
    /// If the task is waiting on a blocking filesystem scan/compaction, abort
    /// the task after a short grace period so service stop is not delayed by a
    /// rebuild; the caller's runtime shutdown bounds the detached blocking work.
    pub async fn shutdown(self) {
        const SHUTDOWN_GRACE: Duration = Duration::from_secs(1);
        let Self { _watcher, mut task } = self;
        if tokio::time::timeout(SHUTDOWN_GRACE, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
        drop(_watcher);
    }

    /// Abort the watcher task immediately (used on error paths).
    pub fn abort(&self) {
        self.task.abort();
    }
}

/// Start watching `roots` with the default 250 ms debounce window.
pub fn spawn(
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    shutdown: watch::Receiver<bool>,
) -> Result<WatcherHandle, WatcherError> {
    spawn_with_debounce(roots, live, shutdown, DEFAULT_DEBOUNCE)
}

/// Start watching `roots` with an explicit debounce window (tests use a
/// shorter window to stay fast).
pub fn spawn_with_debounce(
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    shutdown: watch::Receiver<bool>,
    debounce: Duration,
) -> Result<WatcherHandle, WatcherError> {
    let (event_tx, event_rx) = mpsc::unbounded_channel::<Event>();
    let mut watcher = recommended_watcher(move |result: notify::Result<Event>| match result {
        Ok(event) => {
            let _ = event_tx.send(event);
        }
        Err(err) => warn!(error = %err, "filesystem watcher reported an error"),
    })?;

    for root in &roots {
        watcher
            .watch(root, RecursiveMode::Recursive)
            .map_err(|source| WatcherError::Watch {
                path: root.clone(),
                source,
            })?;
    }
    info!(roots = roots.len(), "watching configured roots for changes");

    let task = tokio::spawn(run_actor(event_rx, live, shutdown, debounce));
    Ok(WatcherHandle {
        _watcher: watcher,
        task,
    })
}

static WATCHER_LOOP_ITERATIONS: LoopCounter = LoopCounter::new();
static WATCHER_EVENTS: LoopCounter = LoopCounter::new();

async fn run_actor(
    mut events: mpsc::UnboundedReceiver<Event>,
    live: Arc<LiveIndex>,
    mut shutdown: watch::Receiver<bool>,
    debounce: Duration,
) {
    let mut pending: Vec<Event> = Vec::new();
    let mut deadline: Option<Instant> = None;
    let mut rescan_needed = false;
    let mut metrics = LoopRateLogger::new("notify-watcher");

    loop {
        if *shutdown.borrow() {
            break;
        }
        WATCHER_LOOP_ITERATIONS.incr();
        metrics.log_if_due(&WATCHER_LOOP_ITERATIONS, &WATCHER_EVENTS);

        let sleep_at = deadline.unwrap_or_else(|| Instant::now() + debounce);
        tokio::select! {
            biased;

            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    break;
                }
            }

            maybe_event = events.recv() => {
                match maybe_event {
                    Some(event) => {
                        WATCHER_EVENTS.incr();
                        if event.need_rescan() {
                            rescan_needed = true;
                        }
                        pending.push(event);
                        if deadline.is_none() {
                            deadline = Some(Instant::now() + debounce);
                        }
                        if pending.len() >= MAX_PENDING_EVENTS {
                            flush(
                                &live,
                                &mut pending,
                                &mut deadline,
                                &mut rescan_needed,
                                debounce,
                            )
                            .await;
                        }
                    }
                    None => break,
                }
            }

            _ = sleep_until(sleep_at), if deadline.is_some() => {
                flush(
                    &live,
                    &mut pending,
                    &mut deadline,
                    &mut rescan_needed,
                    debounce,
                )
                .await;
            }
        }
    }

    debug!(pending_events = pending.len(), "filesystem watcher stopped");
}

async fn flush(
    live: &Arc<LiveIndex>,
    pending: &mut Vec<Event>,
    deadline: &mut Option<Instant>,
    rescan_needed: &mut bool,
    debounce: Duration,
) {
    if pending.is_empty() {
        *deadline = None;
        return;
    }

    // Buffer events until the initial base index exists; they are reconciled
    // against that base on the next debounce tick after it becomes ready.
    if !live.is_ready() {
        *deadline = Some(Instant::now() + debounce);
        return;
    }

    let events = std::mem::take(pending);
    *deadline = None;
    let event_count = events.len();

    let live_for_batch = Arc::clone(live);
    let applied = tokio::task::spawn_blocking(move || {
        let ops = resolve_events(&events);
        let op_count = ops.len();
        let summary = live_for_batch.apply_ops(&ops);
        (op_count, summary)
    })
    .await;

    match applied {
        Ok((op_count, summary)) => {
            debug!(
                events = event_count,
                ops = op_count,
                changed = summary.changed,
                files = summary.files,
                "applied filesystem watcher batch"
            );
        }
        Err(err) => {
            warn!(error = %err, "filesystem watcher batch task failed");
            return;
        }
    }

    if *rescan_needed || live.needs_compaction() {
        let reason = if *rescan_needed {
            "watcher requested rescan"
        } else {
            "overlay compaction threshold reached"
        };
        *rescan_needed = false;
        info!(reason, "rebuilding live index base");
        let live_for_compaction = Arc::clone(live);
        match tokio::task::spawn_blocking(move || live_for_compaction.compact()).await {
            Ok(Ok(stats)) => info!(
                before = stats.before_files,
                after = stats.after_files,
                "live index rebuild complete"
            ),
            Ok(Err(err)) => warn!(
                error = %err,
                "live index rebuild failed; keeping current base and overlay"
            ),
            Err(err) => warn!(error = %err, "live index rebuild task failed"),
        }
    }
}

/// Translate notify events into live-index operations, preserving order.
fn resolve_events(events: &[Event]) -> Vec<IndexOp> {
    let mut ops = Vec::new();
    for event in events {
        resolve_event(event.kind, &event.paths, &mut ops);
    }
    ops
}

fn resolve_event(kind: EventKind, paths: &[PathBuf], ops: &mut Vec<IndexOp>) {
    match kind {
        EventKind::Access(_) => {}
        EventKind::Create(_) => {
            for path in paths {
                add_path(path, ops);
            }
        }
        EventKind::Remove(_) => {
            for path in paths {
                remove_path(path, ops);
            }
        }
        EventKind::Modify(ModifyKind::Name(mode)) => match mode {
            RenameMode::Both => match (paths.first(), paths.get(1)) {
                (Some(from), Some(to)) => {
                    remove_path(from, ops);
                    add_path(to, ops);
                }
                _ => {
                    for path in paths {
                        resolve_unknown(path, ops);
                    }
                }
            },
            RenameMode::From => {
                if let Some(from) = paths.first() {
                    remove_path(from, ops);
                }
            }
            RenameMode::To => {
                if let Some(to) = paths.first() {
                    add_path(to, ops);
                }
            }
            RenameMode::Any | RenameMode::Other => {
                for path in paths {
                    resolve_unknown(path, ops);
                }
            }
        },
        EventKind::Modify(_) => {
            for path in paths {
                resolve_modify(path, ops);
            }
        }
        EventKind::Any | EventKind::Other => {
            for path in paths {
                resolve_unknown(path, ops);
            }
        }
    }
}

fn resolve_modify(path: &Path, ops: &mut Vec<IndexOp>) {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if let Some(path) = path_to_string(path) {
                ops.push(IndexOp::UpsertFile(path));
            }
        }
        Ok(_) => {
            // Directory metadata changes do not alter indexed file names;
            // child events handle content changes under directories.
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => remove_path(path, ops),
        Err(err) => debug!(path = %path.display(), error = %err, "cannot stat modified path"),
    }
}

fn resolve_unknown(path: &Path, ops: &mut Vec<IndexOp>) {
    if path.exists() {
        add_path(path, ops);
    } else {
        remove_path(path, ops);
    }
}

fn add_path(path: &Path, ops: &mut Vec<IndexOp>) {
    match fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            if let Some(path) = path_to_string(path) {
                ops.push(IndexOp::UpsertFile(path));
            }
        }
        Ok(metadata) if metadata.is_dir() => collect_directory_files(path, ops),
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            // Created and removed within the same debounce window.
        }
        Err(err) => debug!(path = %path.display(), error = %err, "cannot stat created path"),
    }
}

fn collect_directory_files(dir: &Path, ops: &mut Vec<IndexOp>) {
    for entry in WalkDir::new(dir).follow_links(false).into_iter() {
        match entry {
            Ok(entry) if entry.file_type().is_file() => {
                if let Some(path) = path_to_string(entry.path()) {
                    ops.push(IndexOp::UpsertFile(path));
                }
            }
            Ok(_) => {}
            Err(err) => debug!(path = %dir.display(), error = %err, "cannot walk new directory"),
        }
    }
}

fn remove_path(path: &Path, ops: &mut Vec<IndexOp>) {
    if let Some(path) = path_to_string(path) {
        ops.push(IndexOp::RemovePath(path));
    }
}

fn path_to_string(path: &Path) -> Option<String> {
    Some(path.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::normalize_root;
    use crate::indexer::FileIndex;
    use crate::proto::MatchMode;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn unique_root(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rse-watcher-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create temp root");
        normalize_root(&dir).expect("normalize temp root")
    }

    async fn wait_until(mut condition: impl FnMut() -> bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if condition() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    fn total(live: &LiveIndex, query: &str) -> u64 {
        live.search(query, MatchMode::Substring, 10).total_matches
    }

    #[test]
    fn synthetic_events_produce_ordered_add_remove_rename_ops() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path();
        let new = root.join("new.txt");
        let old = root.join("old.txt");
        let gone = root.join("gone.txt");
        fs::write(&new, b"new").expect("write new file");

        let events = vec![
            Event::new(EventKind::Any), // no paths: contributes nothing
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(old.clone())
                .add_path(new.clone()),
            Event::new(EventKind::Remove(notify::event::RemoveKind::File)).add_path(gone.clone()),
        ];
        let ops = resolve_events(&events);
        assert_eq!(
            ops,
            vec![
                IndexOp::RemovePath(old.to_string_lossy().into_owned()),
                IndexOp::UpsertFile(new.to_string_lossy().into_owned()),
                IndexOp::RemovePath(gone.to_string_lossy().into_owned()),
            ]
        );
    }

    #[test]
    fn synthetic_rename_from_and_to_events_map_to_remove_and_add() {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path();
        let from = root.join("before.txt");
        let to = root.join("after.txt");
        fs::write(&to, b"after").expect("write after file");
        let ops = resolve_events(&[
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
                .add_path(from.clone()),
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To))).add_path(to.clone()),
        ]);
        assert_eq!(
            ops,
            vec![
                IndexOp::RemovePath(from.to_string_lossy().into_owned()),
                IndexOp::UpsertFile(to.to_string_lossy().into_owned()),
            ]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watcher_applies_add_rename_and_remove_with_real_notify() {
        let root = unique_root("sequence");
        fs::write(root.join("initial.txt"), b"i").expect("seed file");
        let live = Arc::new(LiveIndex::from_index(FileIndex::scan(&root).expect("scan")));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = spawn_with_debounce(
            vec![root.clone()],
            Arc::clone(&live),
            shutdown_rx,
            Duration::from_millis(50),
        )
        .expect("start watcher");

        // Give the OS watcher a moment to become fully active.
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Add.
        let created = root.join("created_live.txt");
        fs::write(&created, b"new").expect("create file");
        assert!(
            wait_until(|| total(&live, "created_live") == 1, Duration::from_secs(5)).await,
            "created file did not appear"
        );

        // Rename.
        let renamed = root.join("renamed_live.txt");
        fs::rename(&created, &renamed).expect("rename file");
        assert!(
            wait_until(
                || total(&live, "created_live") == 0 && total(&live, "renamed_live") == 1,
                Duration::from_secs(5)
            )
            .await,
            "renamed file did not replace old name"
        );

        // Remove.
        fs::remove_file(&renamed).expect("remove file");
        assert!(
            wait_until(|| total(&live, "renamed_live") == 0, Duration::from_secs(5)).await,
            "removed file did not disappear"
        );

        // New directory with a nested file, then remove the whole tree.
        let subdir = root.join("newdir");
        fs::create_dir(&subdir).expect("create dir");
        fs::write(subdir.join("nested_live.txt"), b"n").expect("create nested file");
        assert!(
            wait_until(|| total(&live, "nested_live") == 1, Duration::from_secs(5)).await,
            "nested file in new directory did not appear"
        );
        fs::remove_dir_all(&subdir).expect("remove dir tree");
        assert!(
            wait_until(|| total(&live, "nested_live") == 0, Duration::from_secs(5)).await,
            "files under removed directory did not disappear"
        );

        // Unrelated initial file is still indexed.
        assert_eq!(total(&live, "initial"), 1);

        shutdown_tx.send(true).expect("signal watcher shutdown");
        handle.shutdown().await;
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watcher_handles_bulk_create_and_remove_storm() {
        let root = unique_root("storm");
        let live = Arc::new(LiveIndex::from_index(
            FileIndex::scan(&root).expect("scan empty root"),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = spawn_with_debounce(
            vec![root.clone()],
            Arc::clone(&live),
            shutdown_rx,
            Duration::from_millis(50),
        )
        .expect("start watcher");
        tokio::time::sleep(Duration::from_millis(100)).await;

        let storm = root.join("storm");
        fs::create_dir(&storm).expect("create storm dir");
        for index in 0..300 {
            fs::write(storm.join(format!("bulk_{index:03}.tmp")), b"x").expect("write storm file");
        }
        assert!(
            wait_until(|| total(&live, "bulk_") == 300, Duration::from_secs(15)).await,
            "bulk-created files were not all indexed (saw {})",
            total(&live, "bulk_")
        );

        fs::remove_dir_all(&storm).expect("remove storm dir");
        assert!(
            wait_until(|| total(&live, "bulk_") == 0, Duration::from_secs(15)).await,
            "bulk-removed files were not all removed (saw {})",
            total(&live, "bulk_")
        );

        shutdown_tx.send(true).expect("signal watcher shutdown");
        handle.shutdown().await;
        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn events_during_initial_build_are_applied_when_index_becomes_ready() {
        let root = unique_root("startup-race");
        fs::write(root.join("seed.txt"), b"s").expect("seed file");
        let live = Arc::new(LiveIndex::building(vec![root.clone()]));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let handle = spawn_with_debounce(
            vec![root.clone()],
            Arc::clone(&live),
            shutdown_rx,
            Duration::from_millis(50),
        )
        .expect("start watcher");
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Snapshot the base before the new file exists, then create an event
        // while the live index is still "building".
        let base = FileIndex::scan(&root).expect("initial scan");
        let late = root.join("late_arrival.txt");
        fs::write(&late, b"l").expect("create late file");
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(!live.is_ready());
        assert_eq!(total(&live, "late_arrival"), 0);

        live.finish_initial(base);
        assert!(
            wait_until(|| total(&live, "late_arrival") == 1, Duration::from_secs(5)).await,
            "buffered startup event was not applied after index became ready"
        );

        shutdown_tx.send(true).expect("signal watcher shutdown");
        handle.shutdown().await;
        let _ = fs::remove_dir_all(root);
    }
}
