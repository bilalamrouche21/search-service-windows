//! USN journal tailing for live index updates on NTFS.
//!
//! The tailer starts from `USN_JOURNAL_DATA.NextUsn` captured when the handle
//! is bound (before the initial MFT scan), waits for the live base index to be
//! installed, then repeatedly calls `FSCTL_READ_USN_JOURNAL` with a blocking
//! timeout. Records are translated into [`IndexOp`]s and applied in bounded
//! chunks, coalescing a burst into one batch (up to 250 ms of non-blocking
//! follow-up reads) so queries are never blocked for a whole burst.
//!
//! Journal reset/wrap conditions (`ERROR_JOURNAL_DELETE_IN_PROGRESS`,
//! `ERROR_JOURNAL_ENTRY_DELETED`, a journal-id change, an out-of-window start
//! USN, or a gap larger than the journal maximum size) drop the live base and
//! trigger a fresh MFT scan before tailing resumes.

use std::collections::HashMap;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use thiserror::Error;
use tokio::sync::watch;
use tracing::{debug, error, info, warn};
use walkdir::WalkDir;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Ioctl::{
    FSCTL_READ_USN_JOURNAL, READ_USN_JOURNAL_DATA_V0, USN_REASON_BASIC_INFO_CHANGE,
    USN_REASON_DATA_EXTEND, USN_REASON_DATA_TRUNCATION, USN_REASON_FILE_CREATE,
    USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME, USN_REASON_RENAME_OLD_NAME,
};
use windows::Win32::System::IO::CancelSynchronousIo;

use crate::indexer::{path_under_any_root, path_under_root, IndexBase};
use crate::live::{IndexOp, LiveIndex};
use crate::metrics::{LoopCounter, LoopRateLogger};
use crate::mft::{
    normalize_frn, parse_usn_records, win32_error_code, MftError, MftIndex, UsnJournalInfo,
    UsnRecord, VolumeHandle,
};

/// Blocking timeout for the first read of each tailing iteration, in seconds.
///
/// Windows interprets `READ_USN_JOURNAL_DATA_V0.Timeout` in **seconds** and
/// ignores it completely unless `BytesToWaitFor` is nonzero.
pub const READ_TIMEOUT_SECS: u64 = 1;
/// Millisecond form of [`READ_TIMEOUT_SECS`] kept for readability/compatibility.
pub const READ_TIMEOUT_MS: u64 = READ_TIMEOUT_SECS * 1_000;
/// Nonzero `BytesToWaitFor` makes `FSCTL_READ_USN_JOURNAL` block until at
/// least one new journal record arrives (or the I/O is canceled). With zero,
/// Windows ignores `Timeout` and returns immediately at end-of-journal, which
/// would make an idle tailing loop spin at 100% CPU.
pub const BYTES_TO_WAIT_FOR: u64 = 1;
/// Coalescing window for non-blocking catch-up reads after the first batch.
pub const CATCH_UP_DEBOUNCE: Duration = Duration::from_millis(250);
/// Backoff after a read cycle returns with no new records, so the outer tailing
/// loop can never spin even if the OS returns an empty batch immediately.
pub const NO_PROGRESS_BACKOFF: Duration = Duration::from_millis(100);
/// Time `UsnHandle::shutdown` spends trying to cancel a blocked journal read.
const SHUTDOWN_CANCEL_GRACE: Duration = Duration::from_secs(2);

static USN_LOOP_ITERATIONS: LoopCounter = LoopCounter::new();
static USN_READ_CALLS: LoopCounter = LoopCounter::new();

const INITIAL_USN_BUFFER_BYTES: usize = 64 * 1024;
const MAX_USN_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MAX_BATCHES_PER_TICK: usize = 64;
const MAX_OPS_PER_TICK: usize = 50_000;
const MAX_CATCH_UP_BATCHES: usize = 100_000;

const ERROR_ACCESS_DENIED_CODE: u32 = 5;
const ERROR_SEM_TIMEOUT_CODE: u32 = 121;
const ERROR_INSUFFICIENT_BUFFER_CODE: u32 = 122;
const ERROR_MORE_DATA_CODE: u32 = 234;
const ERROR_JOURNAL_DELETE_IN_PROGRESS_CODE: u32 = 1178;
const ERROR_JOURNAL_NOT_ACTIVE_CODE: u32 = 1179;
const ERROR_JOURNAL_ENTRY_DELETED_CODE: u32 = 1181;
const ERROR_OPERATION_ABORTED_CODE: u32 = 995;
const ERROR_CANCELLED_CODE: u32 = 1223;

/// Errors from USN journal querying/reading/tailing.
#[derive(Debug, Error)]
pub enum UsnError {
    #[error(transparent)]
    Mft(#[from] MftError),

    #[error("USN journal wrap/reset detected: {0}")]
    Wrap(JournalWrap),

    #[error("USN journal is not active: {0}")]
    JournalNotActive(String),

    #[error("USN journal read '{operation}' failed: {source}")]
    Read {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("USN journal batch buffer of {size} bytes is too small")]
    BufferTooSmall { size: usize },

    #[error("USN catch-up exceeded {MAX_CATCH_UP_BATCHES} batches")]
    TooManyBatches,

    #[error("failed to spawn USN tailer thread: {0}")]
    ThreadSpawn(#[source] std::io::Error),
}

impl UsnError {
    /// True when the underlying failure was Windows access denied.
    pub fn is_access_denied(&self) -> bool {
        match self {
            Self::Mft(err) => err.is_access_denied(),
            Self::Read { source, .. } => win32_error_code(source) == Some(ERROR_ACCESS_DENIED_CODE),
            _ => false,
        }
    }
}

/// Why the saved USN position can no longer be tailed safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalWrap {
    JournalIdChanged,
    StartAheadOfJournal,
    OlderThanFirstUsn,
    GapExceedsMaximumSize,
    JournalReset,
}

impl std::fmt::Display for JournalWrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            Self::JournalIdChanged => "journal id changed",
            Self::StartAheadOfJournal => "saved USN is ahead of the journal",
            Self::OlderThanFirstUsn => "saved USN is older than the first valid USN",
            Self::GapExceedsMaximumSize => "gap from saved USN exceeds journal maximum size",
            Self::JournalReset => "journal delete in progress or entries deleted",
        };
        f.write_str(text)
    }
}

/// Filename-index effect of a USN reason bitmask.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsnAction {
    Add,
    Remove,
    Ignore,
}

/// Map `USN_REASON_*` flags to a filename-index action.
///
/// * `FILE_CREATE` / `RENAME_NEW_NAME` -> add/upsert the path from the record.
/// * `FILE_DELETE` / `RENAME_OLD_NAME` -> remove the path from the record.
/// * `DATA_EXTEND`, `DATA_TRUNCATION`, `BASIC_INFO_CHANGE`, and all other
///   flags (including `CLOSE` on an already-indexed file) are no-ops for a
///   filename index. A record carrying both an add flag and a data flag is an
///   add; delete/rename-old takes precedence over rename-new/create bits.
pub fn classify_reason(reason: u32) -> UsnAction {
    if reason & (USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME) != 0 {
        UsnAction::Remove
    } else if reason & (USN_REASON_FILE_CREATE | USN_REASON_RENAME_NEW_NAME) != 0 {
        UsnAction::Add
    } else {
        // DATA_EXTEND, DATA_TRUNCATION, BASIC_INFO_CHANGE, CLOSE, etc.
        let _ = (
            USN_REASON_DATA_EXTEND,
            USN_REASON_DATA_TRUNCATION,
            USN_REASON_BASIC_INFO_CHANGE,
        );
        UsnAction::Ignore
    }
}

/// Result of translating one USN record with a resolved parent directory path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsnTranslation {
    Ignore,
    Upsert(String),
    Remove(String),
}

/// Pure record translation: resolve `parent_reference` through `resolve_parent`
/// (which must return a directory path, with or without a trailing separator)
/// and combine it with the record's file name.
pub fn translate_record<F>(record: &UsnRecord, mut resolve_parent: F) -> UsnTranslation
where
    F: FnMut(u64) -> Option<String>,
{
    let action = classify_reason(record.reason);
    if action == UsnAction::Ignore || record.file_name.is_empty() {
        return UsnTranslation::Ignore;
    }
    let Some(mut parent_path) = resolve_parent(record.parent_record_number()) else {
        return UsnTranslation::Ignore;
    };
    if !parent_path.ends_with(['\\', '/']) {
        parent_path.push('\\');
    }
    parent_path.push_str(&record.file_name);
    match action {
        UsnAction::Add => UsnTranslation::Upsert(parent_path),
        UsnAction::Remove => UsnTranslation::Remove(parent_path),
        UsnAction::Ignore => UsnTranslation::Ignore,
    }
}

/// One `FSCTL_READ_USN_JOURNAL` result: next USN to read from and parsed records.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UsnBatch {
    pub next_usn: i64,
    pub records: Vec<UsnRecord>,
}

/// Detect journal wrap/reset before reading from `start_usn`.
///
/// A gap larger than `maximum_size` (or an out-of-window start) means required
/// records may have been overwritten, so the caller must rebuild from MFT.
pub fn detect_journal_wrap(
    start_usn: i64,
    expected_journal_id: u64,
    journal: &UsnJournalInfo,
) -> Option<JournalWrap> {
    if journal.journal_id != expected_journal_id {
        return Some(JournalWrap::JournalIdChanged);
    }
    if start_usn > journal.next_usn {
        return Some(JournalWrap::StartAheadOfJournal);
    }
    if start_usn < journal.first_usn {
        return Some(JournalWrap::OlderThanFirstUsn);
    }
    let gap = u64::try_from(journal.next_usn.saturating_sub(start_usn)).unwrap_or(u64::MAX);
    if journal.maximum_size > 0 && gap > journal.maximum_size {
        return Some(JournalWrap::GapExceedsMaximumSize);
    }
    None
}

/// Result of draining journal batches until the snapshot `NextUsn` is reached.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DrainedUsn {
    pub records: Vec<UsnRecord>,
    pub next_usn: i64,
    pub batches: usize,
}

/// Pure batch-draining loop: repeatedly calls `read(start_usn, journal_id)`
/// until `NextUsn` catches up with the snapshot in `journal`, or a read makes
/// no progress. Returns [`UsnError::Wrap`] if `start_usn` is out of window.
pub fn drain_usn_batches<F>(
    start_usn: i64,
    journal: &UsnJournalInfo,
    mut read: F,
) -> Result<DrainedUsn, UsnError>
where
    F: FnMut(i64, u64) -> Result<UsnBatch, UsnError>,
{
    if let Some(wrap) = detect_journal_wrap(start_usn, journal.journal_id, journal) {
        return Err(UsnError::Wrap(wrap));
    }
    let target_next_usn = journal.next_usn;
    let mut current = start_usn;
    let mut drained = DrainedUsn {
        next_usn: start_usn,
        ..DrainedUsn::default()
    };

    while current < target_next_usn {
        if drained.batches >= MAX_CATCH_UP_BATCHES {
            return Err(UsnError::TooManyBatches);
        }
        let batch = read(current, journal.journal_id)?;
        drained.batches += 1;
        drained.records.extend(batch.records);
        if batch.next_usn <= current {
            break; // no progress; caller will retry/block on the next iteration
        }
        current = batch.next_usn;
        drained.next_usn = current;
    }
    Ok(drained)
}

fn read_i64_le(buffer: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        buffer.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

/// Build the `FSCTL_READ_USN_JOURNAL` input for a blocking or non-blocking
/// read. `timeout_secs > 0` enables blocking (`Timeout` in seconds plus a
/// nonzero `BytesToWaitFor`); `0` performs a non-blocking catch-up read.
pub(crate) fn usn_read_request(
    start_usn: i64,
    journal_id: u64,
    timeout_secs: u64,
) -> READ_USN_JOURNAL_DATA_V0 {
    READ_USN_JOURNAL_DATA_V0 {
        StartUsn: start_usn,
        ReasonMask: u32::MAX,
        ReturnOnlyOnClose: 0,
        Timeout: timeout_secs,
        BytesToWaitFor: if timeout_secs > 0 {
            BYTES_TO_WAIT_FOR
        } else {
            0
        },
        UsnJournalID: journal_id,
    }
}

/// Parse the output buffer of one successful `FSCTL_READ_USN_JOURNAL` call.
/// A buffer shorter than the 8-byte next-USN header (or one whose next USN did
/// not advance) yields an empty batch with `next_usn == start_usn`.
pub(crate) fn parse_usn_batch_output(output: &[u8], returned: usize, start_usn: i64) -> UsnBatch {
    let returned = returned.min(output.len());
    if returned < 8 {
        return UsnBatch {
            next_usn: start_usn,
            records: Vec::new(),
        };
    }
    let next_usn = read_i64_le(output, 0).unwrap_or(start_usn).max(start_usn);
    let (records, parse_errors) = parse_usn_records(&output[8..returned]);
    if parse_errors > 0 {
        warn!(parse_errors, "malformed records in USN journal batch");
    }
    UsnBatch { next_usn, records }
}

/// Read one USN batch starting at `start_usn`. `timeout_secs > 0` blocks until
/// at least one record arrives (or the I/O is canceled); `0` is a non-blocking
/// catch-up read. Grows the buffer on `ERROR_INSUFFICIENT_BUFFER` /
/// `ERROR_MORE_DATA`.
pub(crate) fn read_usn_batch(
    handle: &VolumeHandle,
    start_usn: i64,
    journal_id: u64,
    timeout_secs: u64,
) -> Result<UsnBatch, UsnError> {
    let input = usn_read_request(start_usn, journal_id, timeout_secs);
    // SAFETY: READ_USN_JOURNAL_DATA_V0 is repr(C) and lives for the call.
    let input_bytes = unsafe {
        std::slice::from_raw_parts(
            &input as *const READ_USN_JOURNAL_DATA_V0 as *const u8,
            std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>(),
        )
    };
    let mut buffer_size = INITIAL_USN_BUFFER_BYTES;
    loop {
        USN_READ_CALLS.incr();
        let mut output = vec![0u8; buffer_size];
        match handle.ioctl(FSCTL_READ_USN_JOURNAL, input_bytes, &mut output) {
            Ok(returned) => return Ok(parse_usn_batch_output(&output, returned, start_usn)),
            Err(source) => match win32_error_code(&source) {
                Some(ERROR_JOURNAL_DELETE_IN_PROGRESS_CODE)
                | Some(ERROR_JOURNAL_ENTRY_DELETED_CODE) => {
                    return Err(UsnError::Wrap(JournalWrap::JournalReset));
                }
                Some(ERROR_JOURNAL_NOT_ACTIVE_CODE) => {
                    return Err(UsnError::JournalNotActive(format!(
                        "FSCTL_READ_USN_JOURNAL returned ERROR_JOURNAL_NOT_ACTIVE: {source}"
                    )));
                }
                Some(ERROR_SEM_TIMEOUT_CODE)
                | Some(ERROR_OPERATION_ABORTED_CODE)
                | Some(ERROR_CANCELLED_CODE) => {
                    return Ok(UsnBatch {
                        next_usn: start_usn,
                        records: Vec::new(),
                    });
                }
                Some(ERROR_INSUFFICIENT_BUFFER_CODE) | Some(ERROR_MORE_DATA_CODE) => {
                    if buffer_size >= MAX_USN_BUFFER_BYTES {
                        return Err(UsnError::BufferTooSmall { size: buffer_size });
                    }
                    buffer_size = (buffer_size * 2).min(MAX_USN_BUFFER_BYTES);
                }
                Some(ERROR_ACCESS_DENIED_CODE) => {
                    return Err(UsnError::Mft(MftError::AccessDenied {
                        operation: "FSCTL_READ_USN_JOURNAL",
                        source,
                    }));
                }
                _ => {
                    return Err(UsnError::Read {
                        operation: "FSCTL_READ_USN_JOURNAL",
                        source,
                    });
                }
            },
        }
    }
}

/// Runtime directory-path overrides for USN records whose parent directory was
/// created or renamed after the last MFT base build.
#[derive(Default)]
struct UsnRuntimeState {
    /// Normalized directory FRN -> full path ending with a separator.
    extra_dirs: HashMap<u64, String>,
}

impl UsnRuntimeState {
    fn resolve_parent(&self, parent_frn: u64, live: &LiveIndex) -> Option<String> {
        let normalized = normalize_frn(parent_frn);
        if let Some(path) = self.extra_dirs.get(&normalized) {
            return Some(path.clone());
        }
        live.dir_path_by_frn(normalized)
    }

    fn translate_batch(
        &mut self,
        records: &[UsnRecord],
        live: &LiveIndex,
        roots: &[PathBuf],
        ops: &mut Vec<IndexOp>,
    ) {
        for record in records {
            let action = classify_reason(record.reason);
            if action == UsnAction::Ignore || record.file_name.is_empty() {
                continue;
            }
            let Some(parent_path) = self.resolve_parent(record.parent_record_number(), live) else {
                debug!(
                    parent_frn = record.parent_record_number(),
                    "USN record parent directory is unresolved; skipping"
                );
                continue;
            };
            let mut path = parent_path;
            if !path.ends_with(['\\', '/']) {
                path.push('\\');
            }
            path.push_str(&record.file_name);
            let is_dir = record.is_directory();
            let frn = record.record_number();

            match action {
                UsnAction::Remove => {
                    if !path_under_any_root(&path, roots) {
                        continue;
                    }
                    ops.push(IndexOp::RemovePath(path.clone()));
                    if is_dir {
                        let mut prefix = path.trim_end_matches(['\\', '/']).to_owned();
                        prefix.push('\\');
                        let prefix_lower = prefix.to_lowercase();
                        self.extra_dirs
                            .retain(|_, value| !value.to_lowercase().starts_with(&prefix_lower));
                        self.extra_dirs.remove(&frn);
                    }
                }
                UsnAction::Add => {
                    if record.is_system() {
                        continue;
                    }
                    if is_dir {
                        if path_under_any_root(&path, roots) {
                            let mut dir_prefix = path.trim_end_matches(['\\', '/']).to_owned();
                            dir_prefix.push('\\');
                            self.extra_dirs.insert(frn, dir_prefix);
                            collect_directory_files(Path::new(&path), roots, ops);
                        }
                    } else if path_under_any_root(&path, roots) {
                        ops.push(IndexOp::UpsertFile(path));
                    }
                }
                UsnAction::Ignore => {}
            }
        }
    }
}

fn collect_directory_files(dir: &Path, roots: &[PathBuf], ops: &mut Vec<IndexOp>) {
    for entry in WalkDir::new(dir).follow_links(false).into_iter() {
        match entry {
            Ok(entry) if entry.file_type().is_file() => {
                let path = entry.path().to_string_lossy().into_owned();
                if path_under_root(&path, dir) && path_under_any_root(&path, roots) {
                    ops.push(IndexOp::UpsertFile(path));
                }
            }
            Ok(_) => {}
            Err(err) => {
                debug!(path = %dir.display(), error = %err, "cannot walk new directory for USN")
            }
        }
    }
}

/// Handle that keeps the USN tailer thread alive and joins it on shutdown.
pub struct UsnHandle {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl UsnHandle {
    /// Signal the tailer to stop and wait for the thread to finish. Because the
    /// first journal read blocks in the kernel until a record arrives or I/O is
    /// canceled, cancel any pending synchronous I/O on the tailer thread while
    /// waiting for it to observe the stop flag.
    pub fn shutdown(mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let handle = HANDLE(thread.as_raw_handle());
            let deadline = Instant::now() + SHUTDOWN_CANCEL_GRACE;
            while !thread.is_finished() && Instant::now() < deadline {
                // SAFETY: `handle` is the live OS thread handle owned by
                // `thread`; CancelSynchronousIo only cancels blocking I/O in
                // that thread and is harmless when no I/O is pending.
                unsafe {
                    let _ = CancelSynchronousIo(handle);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            if thread.is_finished() {
                let _ = thread.join();
            } else {
                warn!("USN tailer did not stop within shutdown grace after I/O cancellation");
            }
        }
    }
}

fn shutdown_requested(stop: &AtomicBool, shutdown: &watch::Receiver<bool>) -> bool {
    stop.load(Ordering::Relaxed) || *shutdown.borrow()
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool, shutdown: &watch::Receiver<bool>) {
    let deadline = Instant::now() + duration;
    while Instant::now() < deadline {
        if shutdown_requested(stop, shutdown) {
            return;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(remaining.min(Duration::from_millis(25)));
    }
}

/// Open the volume, query the journal position, and start the tailing thread.
///
/// Binding the journal position before the initial MFT scan means events that
/// happen while the scan is running remain in the journal and are replayed once
/// the base index becomes ready.
pub fn spawn(
    drive_root: PathBuf,
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    shutdown: watch::Receiver<bool>,
) -> Result<UsnHandle, UsnError> {
    let handle = VolumeHandle::open(&drive_root)?;
    let journal = handle.query_usn_journal()?;
    info!(
        drive_root = %drive_root.display(),
        journal_id = format_args!("{:#x}", journal.journal_id),
        first_usn = journal.first_usn,
        next_usn = journal.next_usn,
        maximum_size = journal.maximum_size,
        "USN journal position on bind"
    );

    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread = std::thread::Builder::new()
        .name("rse-usn".to_owned())
        .spawn(move || {
            tail_loop(
                handle,
                drive_root,
                roots,
                live,
                journal,
                thread_stop,
                shutdown,
            );
        })
        .map_err(UsnError::ThreadSpawn)?;
    Ok(UsnHandle {
        stop,
        thread: Some(thread),
    })
}

/// Result of one tailing read cycle (one blocking read plus bounded
/// non-blocking catch-up reads).
#[derive(Debug, Default)]
struct UsnCycleState {
    next_usn: i64,
    batches: usize,
    wrap: Option<JournalWrap>,
    read_error: Option<UsnError>,
    made_progress: bool,
}

/// Read one blocking batch plus bounded non-blocking catch-up batches. The
/// first call always uses `READ_TIMEOUT_SECS` (blocking, nonzero
/// `BytesToWaitFor`); catch-up calls use timeout `0` so they return promptly.
/// Translation is delegated to `translate`, which returns the current pending
/// operation count used for the per-tick limit.
fn run_usn_read_cycle<R, T>(
    start_usn: i64,
    journal_id: u64,
    mut read: R,
    mut translate: T,
) -> UsnCycleState
where
    R: FnMut(i64, u64, u64) -> Result<UsnBatch, UsnError>,
    T: FnMut(&[UsnRecord]) -> usize,
{
    let mut state = UsnCycleState {
        next_usn: start_usn,
        ..UsnCycleState::default()
    };
    let mut pending_ops_len = 0usize;
    let catch_up_start = Instant::now();

    loop {
        let timeout_secs = if state.batches == 0 {
            READ_TIMEOUT_SECS
        } else {
            if catch_up_start.elapsed() >= CATCH_UP_DEBOUNCE
                || state.batches >= MAX_BATCHES_PER_TICK
                || pending_ops_len >= MAX_OPS_PER_TICK
            {
                break;
            }
            0
        };
        match read(state.next_usn, journal_id, timeout_secs) {
            Ok(batch) => {
                let progressed = batch.next_usn > state.next_usn;
                let empty_records = batch.records.is_empty();
                if !empty_records {
                    pending_ops_len = translate(&batch.records);
                }
                if progressed {
                    state.next_usn = batch.next_usn;
                    state.made_progress = true;
                }
                state.batches += 1;
                if !progressed || (state.batches > 1 && empty_records) {
                    break;
                }
            }
            Err(UsnError::Wrap(wrap)) => {
                state.wrap = Some(wrap);
                break;
            }
            Err(err) => {
                state.read_error = Some(err);
                break;
            }
        }
    }
    state
}

/// Backoff to apply after a read cycle that produced no progress. Wraps and
/// read errors have their own rebuild/error handling and do not use this.
fn idle_backoff_for(state: &UsnCycleState) -> Option<Duration> {
    if !state.made_progress && state.wrap.is_none() && state.read_error.is_none() {
        Some(NO_PROGRESS_BACKOFF)
    } else {
        None
    }
}

fn tail_loop(
    handle: VolumeHandle,
    drive_root: PathBuf,
    roots: Vec<PathBuf>,
    live: Arc<LiveIndex>,
    initial_journal: UsnJournalInfo,
    stop: Arc<AtomicBool>,
    shutdown: watch::Receiver<bool>,
) {
    let mut runtime = UsnRuntimeState::default();
    let mut next_usn = initial_journal.next_usn;
    let mut expected_journal_id = initial_journal.journal_id;
    let mut metrics = LoopRateLogger::new("usn-tailer");

    while !shutdown_requested(&stop, &shutdown) {
        // Wait until a base index exists (initial build or post-wrap rebuild).
        if !live.is_ready() {
            sleep_interruptible(Duration::from_millis(50), &stop, &shutdown);
            continue;
        }
        USN_LOOP_ITERATIONS.incr();
        metrics.log_if_due(&USN_LOOP_ITERATIONS, &USN_READ_CALLS);

        // Refresh journal metadata each tick so journal-id changes, wraps, and
        // gaps larger than MaximumSize are detected before reading.
        let journal = match handle.query_usn_journal() {
            Ok(journal) => journal,
            Err(err) => {
                error!(error = %err, "USN journal query failed");
                sleep_interruptible(Duration::from_secs(1), &stop, &shutdown);
                continue;
            }
        };
        if let Some(wrap) = detect_journal_wrap(next_usn, expected_journal_id, &journal) {
            info!(wrap = %wrap, "USN journal wrap detected; rebuilding MFT index");
            match rebuild_after_wrap(
                &handle,
                &drive_root,
                &roots,
                &live,
                &stop,
                &shutdown,
                &mut runtime,
            ) {
                Some((journal_after, resume_usn)) => {
                    expected_journal_id = journal_after.journal_id;
                    next_usn = resume_usn;
                    continue;
                }
                None => break, // shutdown during rebuild
            }
        }
        expected_journal_id = journal.journal_id;

        let mut pending_ops: Vec<IndexOp> = Vec::new();
        let mut record_count = 0usize;
        let cycle = run_usn_read_cycle(
            next_usn,
            expected_journal_id,
            |start, journal_id, timeout_secs| {
                read_usn_batch(&handle, start, journal_id, timeout_secs)
            },
            |records| {
                record_count += records.len();
                runtime.translate_batch(records, &live, &roots, &mut pending_ops);
                pending_ops.len()
            },
        );
        next_usn = cycle.next_usn;
        let batches = cycle.batches;
        let wrap_from_read = cycle.wrap;
        if let Some(err) = cycle.read_error.as_ref() {
            error!(error = %err, "USN journal read failed");
            if err.is_access_denied() {
                live.set_last_error(Some(err.to_string()));
            }
            sleep_interruptible(Duration::from_millis(500), &stop, &shutdown);
        }
        let idle_backoff = idle_backoff_for(&cycle);

        if let Some(wrap) = wrap_from_read {
            info!(wrap = %wrap, "USN journal reset while reading; rebuilding MFT index");
            match rebuild_after_wrap(
                &handle,
                &drive_root,
                &roots,
                &live,
                &stop,
                &shutdown,
                &mut runtime,
            ) {
                Some((journal_after, resume_usn)) => {
                    expected_journal_id = journal_after.journal_id;
                    next_usn = resume_usn;
                    continue;
                }
                None => break,
            }
        }

        if !pending_ops.is_empty() {
            let summary = live.apply_ops(&pending_ops);
            debug!(
                records = record_count,
                ops = pending_ops.len(),
                changed = summary.changed,
                files = summary.files,
                batches,
                "applied USN journal batch"
            );
            if live.needs_compaction() {
                info!(
                    reason = "overlay compaction threshold reached",
                    "rebuilding live index base"
                );
                match live.compact() {
                    Ok(stats) => {
                        runtime.extra_dirs.clear();
                        info!(
                            before = stats.before_files,
                            after = stats.after_files,
                            "live index rebuild complete"
                        );
                    }
                    Err(err) => warn!(error = %err, "live index rebuild failed; keeping overlay"),
                }
            }
        }
        if let Some(backoff) = idle_backoff {
            // No new journal records: never retry immediately. This is a
            // safety net in addition to the blocking kernel read.
            sleep_interruptible(backoff, &stop, &shutdown);
        }
    }

    debug!("USN tailer stopped");
}

/// Drop the live base and rebuild it from a fresh MFT scan, retrying until it
/// succeeds or shutdown is requested. Returns the refreshed journal metadata
/// and the USN position from which tailing should resume.
fn rebuild_after_wrap(
    handle: &VolumeHandle,
    drive_root: &Path,
    roots: &[PathBuf],
    live: &LiveIndex,
    stop: &AtomicBool,
    shutdown: &watch::Receiver<bool>,
    runtime: &mut UsnRuntimeState,
) -> Option<(UsnJournalInfo, i64)> {
    live.begin_rebuild();
    runtime.extra_dirs.clear();

    loop {
        if shutdown_requested(stop, shutdown) {
            return None;
        }
        let journal_before = match handle.query_usn_journal() {
            Ok(journal) => journal,
            Err(err) => {
                error!(error = %err, "USN journal query failed during wrap rebuild");
                live.set_last_error(Some(err.to_string()));
                sleep_interruptible(Duration::from_secs(2), stop, shutdown);
                continue;
            }
        };
        info!(
            journal_id = format_args!("{:#x}", journal_before.journal_id),
            next_usn = journal_before.next_usn,
            "starting fresh MFT scan after USN journal wrap"
        );
        live.reset_progress();
        match MftIndex::scan_volume(drive_root, roots, Some(live.progress_counter()), Some(stop)) {
            Ok(mft) => {
                let files = mft.len();
                live.finish_initial(mft);
                runtime.extra_dirs.clear();
                let journal_after = match handle.query_usn_journal() {
                    Ok(journal) => journal,
                    Err(err) => {
                        error!(error = %err, "USN journal query failed after wrap rebuild");
                        live.set_last_error(Some(err.to_string()));
                        sleep_interruptible(Duration::from_secs(2), stop, shutdown);
                        continue;
                    }
                };
                // Resume from the journal position captured *before* the scan
                // when the journal was not recreated, replaying changes that
                // happened during the scan (operations are idempotent).
                let resume_usn = if journal_after.journal_id == journal_before.journal_id {
                    journal_before.next_usn
                } else {
                    journal_after.next_usn
                };
                info!(
                    files,
                    journal_id = format_args!("{:#x}", journal_after.journal_id),
                    resume_usn,
                    "MFT rebuild after USN wrap complete"
                );
                return Some((journal_after, resume_usn));
            }
            Err(MftError::Cancelled) => return None,
            Err(err) => {
                error!(error = %err, "MFT rebuild after USN wrap failed; retrying");
                live.set_last_error(Some(err.to_string()));
                sleep_interruptible(Duration::from_secs(2), stop, shutdown);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::test_support::{
        dir_record, file_record, record, system_file_record, usn_record_v2,
    };
    use std::fs;
    use windows::Win32::System::Ioctl::USN_REASON_CLOSE;

    fn journal(max_size: u64, first_usn: i64, next_usn: i64) -> UsnJournalInfo {
        UsnJournalInfo {
            journal_id: 0xABCD,
            first_usn,
            next_usn,
            lowest_valid_usn: first_usn,
            max_usn: 10_000_000,
            maximum_size: max_size,
            allocation_delta: 512,
        }
    }

    #[test]
    fn reason_flags_map_to_add_remove_ignore() {
        assert_eq!(classify_reason(USN_REASON_FILE_CREATE), UsnAction::Add);
        assert_eq!(classify_reason(USN_REASON_RENAME_NEW_NAME), UsnAction::Add);
        assert_eq!(classify_reason(USN_REASON_FILE_DELETE), UsnAction::Remove);
        assert_eq!(
            classify_reason(USN_REASON_RENAME_OLD_NAME),
            UsnAction::Remove
        );
        assert_eq!(
            classify_reason(USN_REASON_FILE_DELETE | USN_REASON_RENAME_OLD_NAME),
            UsnAction::Remove
        );
        assert_eq!(
            classify_reason(USN_REASON_FILE_CREATE | USN_REASON_DATA_EXTEND),
            UsnAction::Add
        );
        assert_eq!(
            classify_reason(USN_REASON_RENAME_NEW_NAME | USN_REASON_CLOSE),
            UsnAction::Add
        );
        for reason in [
            USN_REASON_DATA_EXTEND,
            USN_REASON_DATA_TRUNCATION,
            USN_REASON_BASIC_INFO_CHANGE,
            USN_REASON_CLOSE,
            0,
        ] {
            assert_eq!(
                classify_reason(reason),
                UsnAction::Ignore,
                "reason {reason:#x}"
            );
        }
    }

    #[test]
    fn synthetic_records_translate_through_parent_resolution() {
        let records = [
            record(100, 10, "created.txt", 0x80, USN_REASON_FILE_CREATE),
            record(101, 10, "old.txt", 0x80, USN_REASON_RENAME_OLD_NAME),
            record(101, 10, "new.txt", 0x80, USN_REASON_RENAME_NEW_NAME),
            record(102, 10, "deleted.txt", 0x80, USN_REASON_FILE_DELETE),
            record(103, 10, "grown.txt", 0x80, USN_REASON_DATA_EXTEND),
            record(104, 10, "meta.txt", 0x80, USN_REASON_BASIC_INFO_CHANGE),
            record(105, 999, "orphan.txt", 0x80, USN_REASON_FILE_CREATE),
        ];
        let resolve = |frn: u64| match frn {
            10 => Some(r"C:\Users\me\Docs\".to_owned()),
            _ => None,
        };
        assert_eq!(
            translate_record(&records[0], resolve),
            UsnTranslation::Upsert(r"C:\Users\me\Docs\created.txt".to_owned())
        );
        assert_eq!(
            translate_record(&records[1], resolve),
            UsnTranslation::Remove(r"C:\Users\me\Docs\old.txt".to_owned())
        );
        assert_eq!(
            translate_record(&records[2], resolve),
            UsnTranslation::Upsert(r"C:\Users\me\Docs\new.txt".to_owned())
        );
        assert_eq!(
            translate_record(&records[3], resolve),
            UsnTranslation::Remove(r"C:\Users\me\Docs\deleted.txt".to_owned())
        );
        assert_eq!(
            translate_record(&records[4], resolve),
            UsnTranslation::Ignore
        );
        assert_eq!(
            translate_record(&records[5], resolve),
            UsnTranslation::Ignore
        );
        assert_eq!(
            translate_record(&records[6], resolve),
            UsnTranslation::Ignore
        );
    }

    #[test]
    fn journal_wrap_detection_handles_gap_and_window_boundaries() {
        let info = journal(1000, 100, 5000);
        assert_eq!(
            detect_journal_wrap(100, info.journal_id, &info),
            Some(JournalWrap::GapExceedsMaximumSize)
        );
        assert_eq!(
            detect_journal_wrap(50, info.journal_id, &info),
            Some(JournalWrap::OlderThanFirstUsn)
        );
        assert_eq!(
            detect_journal_wrap(5001, info.journal_id, &info),
            Some(JournalWrap::StartAheadOfJournal)
        );
        assert_eq!(
            detect_journal_wrap(100, info.journal_id + 1, &info),
            Some(JournalWrap::JournalIdChanged)
        );
        // Gap 500 <= maximum_size 1000 and start is inside the window.
        assert_eq!(detect_journal_wrap(4500, info.journal_id, &info), None);
        assert_eq!(detect_journal_wrap(5000, info.journal_id, &info), None);
        // Zero maximum_size disables the gap check but not window checks.
        let no_limit = journal(0, 100, 5000);
        assert_eq!(
            detect_journal_wrap(100, no_limit.journal_id, &no_limit),
            None
        );
    }

    #[test]
    fn drain_batches_loops_until_next_usn_is_caught_up() {
        let info = journal(10_000, 100, 300);
        let mut starts = Vec::new();
        let mut script = std::collections::VecDeque::from([
            UsnBatch {
                next_usn: 200,
                records: vec![record(1, 10, "a.txt", 0x80, USN_REASON_FILE_CREATE)],
            },
            UsnBatch {
                next_usn: 250,
                records: vec![record(2, 10, "b.txt", 0x80, USN_REASON_FILE_DELETE)],
            },
            UsnBatch {
                next_usn: 300,
                records: vec![record(3, 10, "c.txt", 0x80, USN_REASON_FILE_CREATE)],
            },
        ]);
        let drained = drain_usn_batches(100, &info, |start, journal_id| {
            assert_eq!(journal_id, info.journal_id);
            starts.push(start);
            script
                .pop_front()
                .ok_or(UsnError::JournalNotActive("script exhausted".to_owned()))
        })
        .expect("drain batches");
        assert_eq!(starts, vec![100, 200, 250]);
        assert_eq!(drained.batches, 3);
        assert_eq!(drained.next_usn, 300);
        assert_eq!(drained.records.len(), 3);
        assert_eq!(drained.records[0].file_name, "a.txt");
        assert_eq!(drained.records[2].file_name, "c.txt");
    }

    #[test]
    fn drain_batches_rejects_wrapped_start_and_stops_on_no_progress() {
        let info = journal(100, 100, 5000);
        let mut called = false;
        let err = drain_usn_batches(100, &info, |_, _| {
            called = true;
            Ok(UsnBatch::default())
        })
        .expect_err("gap must be detected before reading");
        assert!(matches!(
            err,
            UsnError::Wrap(JournalWrap::GapExceedsMaximumSize)
        ));
        assert!(!called);

        let info = journal(10_000, 100, 500);
        let drained = drain_usn_batches(100, &info, |start, _| {
            Ok(UsnBatch {
                next_usn: start, // no progress
                records: Vec::new(),
            })
        })
        .expect("no-progress read should stop the loop");
        assert_eq!(drained.batches, 1);
        assert_eq!(drained.next_usn, 100);
        assert!(drained.records.is_empty());
    }

    #[test]
    fn runtime_state_translates_synthetic_usn_records_against_mft_base() {
        let roots = vec![PathBuf::from(r"C:\Users\me")];
        let records = vec![
            dir_record(10, 5, "Users"),
            dir_record(11, 10, "me"),
            dir_record(12, 11, "Docs"),
            file_record(100, 12, "existing.txt"),
        ];
        let mft = MftIndex::from_records(&records, r"C:\", &roots).expect("mft");
        let live = LiveIndex::from_mft_index(mft, roots.clone());

        let batch = vec![
            record(200, 12, "created.txt", 0x80, USN_REASON_FILE_CREATE),
            record(100, 12, "existing.txt", 0x80, USN_REASON_RENAME_OLD_NAME),
            record(100, 12, "renamed.txt", 0x80, USN_REASON_RENAME_NEW_NAME),
            record(201, 12, "deleted.txt", 0x80, USN_REASON_FILE_DELETE),
            record(202, 12, "grown.txt", 0x80, USN_REASON_DATA_EXTEND),
            system_file_record(203, 12, "desktop.ini"),
            record(
                204,
                12,
                "system-create.ini",
                0x80 | 0x4,
                USN_REASON_FILE_CREATE,
            ),
            record(205, 999, "unknown-parent.txt", 0x80, USN_REASON_FILE_CREATE),
            record(206, 12, "outside.txt", 0x80, USN_REASON_FILE_CREATE),
        ];
        let mut runtime = UsnRuntimeState::default();
        let mut ops = Vec::new();
        runtime.translate_batch(&batch, &live, &roots, &mut ops);
        assert_eq!(
            ops,
            vec![
                IndexOp::UpsertFile(r"C:\Users\me\Docs\created.txt".to_owned()),
                IndexOp::RemovePath(r"C:\Users\me\Docs\existing.txt".to_owned()),
                IndexOp::UpsertFile(r"C:\Users\me\Docs\renamed.txt".to_owned()),
                IndexOp::RemovePath(r"C:\Users\me\Docs\deleted.txt".to_owned()),
                IndexOp::UpsertFile(r"C:\Users\me\Docs\outside.txt".to_owned()),
            ]
        );
        // The path filter applies when paths are outside configured roots.
        let outside_roots = vec![PathBuf::from(r"C:\Users\me\Other")];
        let mut filtered = Vec::new();
        let mut runtime = UsnRuntimeState::default();
        runtime.translate_batch(&batch, &live, &outside_roots, &mut filtered);
        assert!(filtered.iter().all(|op| match op {
            IndexOp::UpsertFile(path) => path.starts_with(r"C:\Users\me\Other"),
            IndexOp::RemovePath(_) => false,
        }));
    }

    #[test]
    fn runtime_state_tracks_new_directories_for_child_events() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = crate::config::normalize_root(temp.path()).expect("normalize");
        fs::create_dir(root.join("newdir")).expect("create newdir");
        fs::write(root.join("newdir").join("child.txt"), b"x").expect("write child");

        // Empty MFT base: resolution relies entirely on the USN tailer's
        // dynamic directory map for the newly created directory.
        let mft = MftIndex::from_records(&[], r"C:\", &[]).expect("empty mft");
        let live = LiveIndex::from_mft_index(mft, vec![root.clone()]);
        let mut runtime = UsnRuntimeState::default();
        let mut new_dir_path = root.join("newdir").to_string_lossy().into_owned();
        new_dir_path.push('\\');
        runtime.extra_dirs.insert(500, new_dir_path);

        let mut ops = Vec::new();
        let records = [record(501, 500, "child.txt", 0x80, USN_REASON_FILE_CREATE)];
        runtime.translate_batch(&records, &live, std::slice::from_ref(&root), &mut ops);
        assert_eq!(ops.len(), 1);
        let IndexOp::UpsertFile(path) = &ops[0] else {
            panic!("expected upsert");
        };
        assert!(
            path.ends_with(r"newdir\child.txt"),
            "unexpected path {path}"
        );

        // Removing the directory path clears the dynamic override.
        let mut remove_ops = Vec::new();
        let remove_record = record(500, 5, "newdir", 0x10, USN_REASON_FILE_DELETE);
        // Seed the parent (volume root) override so the directory path resolves.
        runtime
            .extra_dirs
            .insert(5, root.to_string_lossy().into_owned());
        runtime.translate_batch(
            &[remove_record],
            &live,
            std::slice::from_ref(&root),
            &mut remove_ops,
        );
        assert!(remove_ops
            .iter()
            .any(|op| matches!(op, IndexOp::RemovePath(p) if p.ends_with("newdir"))));
        assert!(!runtime.extra_dirs.contains_key(&500));
    }

    #[test]
    fn synthetic_v2_record_roundtrips_with_reason_mapping() {
        let bytes = usn_record_v2(42, 10, "sample.txt", 0x80, USN_REASON_FILE_CREATE, 5);
        let (record, _) = crate::mft::parse_usn_record_at(&bytes).expect("record");
        assert_eq!(normalize_frn(record.file_reference), 42);
        assert_eq!(classify_reason(record.reason), UsnAction::Add);
        assert_eq!(record.file_name, "sample.txt");
    }

    #[test]
    fn usn_read_request_blocks_only_when_timeout_is_positive() {
        // Windows ignores Timeout when BytesToWaitFor is zero; a blocking read
        // must request both a positive Timeout (in seconds) and nonzero
        // BytesToWaitFor so an idle tailer sleeps in the kernel.
        let blocking = usn_read_request(123, 0xABC, READ_TIMEOUT_SECS);
        assert_eq!(blocking.StartUsn, 123);
        assert_eq!(blocking.UsnJournalID, 0xABC);
        assert_eq!(blocking.Timeout, READ_TIMEOUT_SECS);
        assert_eq!(blocking.Timeout, 1, "Timeout is documented in seconds");
        assert!(blocking.BytesToWaitFor > 0);

        // Catch-up reads must stay non-blocking: zero Timeout AND zero
        // BytesToWaitFor, otherwise they would wait for new records too.
        let catch_up = usn_read_request(123, 0xABC, 0);
        assert_eq!(catch_up.Timeout, 0);
        assert_eq!(catch_up.BytesToWaitFor, 0);
    }

    #[test]
    fn synthetic_empty_usn_buffer_parses_as_no_progress_and_records_parse() {
        let start_usn = 500i64;
        let mut empty = vec![0u8; 8];
        empty[..8].copy_from_slice(&start_usn.to_le_bytes());
        let batch = parse_usn_batch_output(&empty, empty.len(), start_usn);
        assert_eq!(batch.next_usn, start_usn);
        assert!(batch.records.is_empty());

        // Short/truncated buffers also report no progress.
        let short = parse_usn_batch_output(&empty, 4, start_usn);
        assert_eq!(short.next_usn, start_usn);
        assert!(short.records.is_empty());

        // A synthetic buffer with a real record parses both next USN and record.
        let record_bytes = usn_record_v2(42, 10, "sample.txt", 0x80, USN_REASON_FILE_CREATE, 5);
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&600i64.to_le_bytes());
        buffer.extend_from_slice(&record_bytes);
        let batch = parse_usn_batch_output(&buffer, buffer.len(), start_usn);
        assert_eq!(batch.next_usn, 600);
        assert_eq!(batch.records.len(), 1);
        assert_eq!(batch.records[0].file_name, "sample.txt");
    }

    #[test]
    fn usn_read_cycle_with_no_records_reads_once_and_requests_backoff() {
        let mut calls = Vec::new();
        let mut translated = 0usize;
        let state = run_usn_read_cycle(
            500,
            0xABC,
            |start, journal_id, timeout_secs| {
                calls.push((start, journal_id, timeout_secs));
                Ok(UsnBatch {
                    next_usn: start,
                    records: Vec::new(),
                })
            },
            |_| {
                translated += 1;
                1
            },
        );
        // Only the single blocking read is attempted; there is no immediate
        // retry loop on an empty/no-progress batch.
        assert_eq!(calls, vec![(500, 0xABC, READ_TIMEOUT_SECS)]);
        assert_eq!(state.batches, 1);
        assert!(!state.made_progress);
        assert!(state.wrap.is_none());
        assert!(state.read_error.is_none());
        assert_eq!(translated, 0);
        // The tail loop must sleep before retrying when there is no progress.
        assert_eq!(idle_backoff_for(&state), Some(NO_PROGRESS_BACKOFF));
        assert!(NO_PROGRESS_BACKOFF >= Duration::from_millis(50));
    }

    #[test]
    fn usn_read_cycle_uses_blocking_first_read_then_nonblocking_catch_up() {
        let mut calls = Vec::new();
        let mut script = std::collections::VecDeque::from([
            Ok(UsnBatch {
                next_usn: 600,
                records: vec![record(1, 10, "a.txt", 0x80, USN_REASON_FILE_CREATE)],
            }),
            Ok(UsnBatch {
                next_usn: 600,
                records: Vec::new(),
            }),
        ]);
        let mut records_seen = 0usize;
        let state = run_usn_read_cycle(
            500,
            0xABC,
            |start, _journal_id, timeout_secs| {
                calls.push((start, timeout_secs));
                script.pop_front().unwrap_or(Ok(UsnBatch {
                    next_usn: start,
                    records: Vec::new(),
                }))
            },
            |records| {
                records_seen += records.len();
                records_seen
            },
        );
        assert_eq!(calls, vec![(500, READ_TIMEOUT_SECS), (600, 0)]);
        assert_eq!(state.next_usn, 600);
        assert!(state.made_progress);
        assert_eq!(state.batches, 2);
        assert_eq!(records_seen, 1);
        assert_eq!(idle_backoff_for(&state), None);
    }

    #[test]
    fn usn_read_cycle_keeps_wrap_and_error_handling_without_idle_backoff() {
        let wrap_state = run_usn_read_cycle(
            500,
            0xABC,
            |_, _, _| Err(UsnError::Wrap(JournalWrap::JournalReset)),
            |_| 0,
        );
        assert_eq!(wrap_state.wrap, Some(JournalWrap::JournalReset));
        assert_eq!(idle_backoff_for(&wrap_state), None);

        let error_state = run_usn_read_cycle(
            500,
            0xABC,
            |_, _, _| Err(UsnError::JournalNotActive("inactive".to_owned())),
            |_| 0,
        );
        assert!(matches!(
            error_state.read_error,
            Some(UsnError::JournalNotActive(_))
        ));
        assert_eq!(idle_backoff_for(&error_state), None);
    }
}
