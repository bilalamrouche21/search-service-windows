//! Thread-safe live index: an immutable compact base index plus a small
//! incremental overlay (tombstones + additions), with periodic compaction.
//!
//! The base can be either the walk-built [`FileIndex`] or the compact
//! MFT-built [`MftIndex`]; both implement [`IndexBase`] so overlay and query
//! logic is shared. The initial scan/rebuild and compaction build a base
//! outside the write lock, so queries keep running against the previous base
//! while a new one is prepared. Updater batches are applied to the overlay in
//! small locked chunks so queries can interleave between chunks.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::Arc;

use parking_lot::{Mutex, RwLock};
use thiserror::Error;

use crate::indexer::{
    directory_prefix_lower, file_name_of, match_file_name, FileIndex, IndexBase, IndexError,
};
use crate::mft::{self, MftError, MftIndex};
use crate::proto::MatchMode;

/// Minimum overlay size before automatic compaction is considered, and the
/// fraction of the base index that triggers it.
const COMPACT_MIN_OVERLAY: usize = 1024;
const COMPACT_BASE_FRACTION_DENOMINATOR: usize = 8;
const APPLY_CHUNK_SIZE: usize = 128;

/// A filesystem change to apply to the live index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IndexOp {
    /// Insert `path` if absent, resurrect it if tombstoned, or replace its
    /// stored spelling/casing if it already exists as an addition.
    UpsertFile(String),
    /// Remove the exact path and every path beneath it if it names a directory.
    RemovePath(String),
}

/// Summary of one [`LiveIndex::apply_ops`] call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ApplySummary {
    /// Number of overlay entries added, removed, or changed.
    pub changed: usize,
    /// Live file count after the batch (or build progress when not ready).
    pub files: u64,
    /// Whether the initial base index is available.
    pub index_ready: bool,
}

/// Result of a live search, including index readiness/progress/strategy metadata.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveSearchResults {
    pub matches: Vec<String>,
    pub total_matches: u64,
    pub truncated: bool,
    pub index_ready: bool,
    pub files_indexed_so_far: u64,
    pub indexer_mode: String,
    pub last_error: Option<String>,
}

/// Result of a base-index compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CompactionStats {
    pub before_files: u64,
    pub after_files: u64,
}

/// Errors while rebuilding the base index during compaction.
#[derive(Debug, Error)]
pub enum LiveError {
    #[error(transparent)]
    Walk(#[from] IndexError),

    #[error(transparent)]
    Mft(#[from] MftError),

    #[error("MFT compaction requires roots on one local NTFS drive")]
    UnsupportedMftRoots,
}

struct IndexState {
    base: Option<Arc<dyn IndexBase>>,
    /// Indices into the base that have been removed.
    tombstones: HashSet<usize>,
    /// Added/replacement files since the last base build, keyed by lowercased
    /// full path and storing the real path for output. Disjoint from `base`.
    additions: HashMap<Box<str>, Box<str>>,
}

impl IndexState {
    fn new(base: Option<Arc<dyn IndexBase>>) -> Self {
        Self {
            base,
            tombstones: HashSet::new(),
            additions: HashMap::new(),
        }
    }

    fn total_files(&self) -> usize {
        let base_len = self.base.as_ref().map_or(0, |base| base.len());
        base_len.saturating_sub(self.tombstones.len()) + self.additions.len()
    }

    fn upsert(&mut self, path: &str) -> bool {
        if let Some(base) = self.base.as_deref() {
            if let Some(index) = base.find_entry_ci(path) {
                // Already present, or resurrect a tombstoned base entry.
                return self.tombstones.remove(&index);
            }
        }

        let key = path.to_lowercase();
        if let Some(existing) = self.additions.get_mut(key.as_str()) {
            if existing.as_ref() != path {
                *existing = path.into();
                return true;
            }
            return false;
        }
        self.additions.insert(key.into_boxed_str(), path.into());
        true
    }

    fn remove_exact(&mut self, path: &str) -> bool {
        let key = path.to_lowercase();
        let mut removed = self.additions.remove(key.as_str()).is_some();
        if let Some(base) = self.base.as_deref() {
            if let Some(index) = base.find_entry_ci(path) {
                if self.tombstones.insert(index) {
                    removed = true;
                }
            }
        }
        removed
    }

    fn remove_tree(&mut self, path: &str) -> usize {
        let mut removed = usize::from(self.remove_exact(path));
        let prefix_lower = directory_prefix_lower(path);
        let addition_keys: Vec<Box<str>> = self
            .additions
            .keys()
            .filter(|key| key.starts_with(prefix_lower.as_str()))
            .cloned()
            .collect();
        for key in addition_keys {
            self.additions.remove(&key);
            removed += 1;
        }
        if let Some(base) = self.base.as_deref() {
            removed += base.remove_tree_into(path, &mut self.tombstones);
        }
        removed
    }
}

/// Shared, queryable index state with background-build progress.
pub struct LiveIndex {
    inner: RwLock<IndexState>,
    roots: Vec<PathBuf>,
    progress: AtomicU64,
    indexer_mode: Mutex<String>,
    last_error: Mutex<Option<String>>,
}

impl LiveIndex {
    /// Create an index in the "building" state with the default `"walk"` label.
    pub fn building(roots: Vec<PathBuf>) -> Self {
        Self::building_with_mode(roots, "walk")
    }

    /// Create an index in the "building" state with an explicit indexer mode
    /// label (`"mft"` or `"walk"`) surfaced in status/search responses.
    pub fn building_with_mode(roots: Vec<PathBuf>, indexer_mode: &str) -> Self {
        Self {
            inner: RwLock::new(IndexState::new(None)),
            roots,
            progress: AtomicU64::new(0),
            indexer_mode: Mutex::new(indexer_mode.to_owned()),
            last_error: Mutex::new(None),
        }
    }

    /// Create a ready index from an already-built walk [`FileIndex`].
    pub fn from_index(index: FileIndex) -> Self {
        let progress = index.len() as u64;
        let roots = index.roots().to_vec();
        Self {
            inner: RwLock::new(IndexState::new(Some(Arc::new(index)))),
            roots,
            progress: AtomicU64::new(progress),
            indexer_mode: Mutex::new("walk".to_owned()),
            last_error: Mutex::new(None),
        }
    }

    /// Create a ready index from an already-built compact [`MftIndex`].
    pub fn from_mft_index(index: MftIndex, roots: Vec<PathBuf>) -> Self {
        let progress = index.len() as u64;
        Self {
            inner: RwLock::new(IndexState::new(Some(Arc::new(index)))),
            roots,
            progress: AtomicU64::new(progress),
            indexer_mode: Mutex::new("mft".to_owned()),
            last_error: Mutex::new(None),
        }
    }

    /// Roots this live index tracks.
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Counter incremented during the initial background build (walk or MFT).
    pub fn progress_counter(&self) -> &AtomicU64 {
        &self.progress
    }

    /// Reset progress before a retry of the initial build.
    pub fn reset_progress(&self) {
        self.progress.store(0, AtomicOrdering::Relaxed);
    }

    /// Selected indexer mode label (`"mft"` or `"walk"`).
    pub fn indexer_mode(&self) -> String {
        self.indexer_mode.lock().clone()
    }

    /// Change the indexer mode label (for example when forced MFT degrades to walk).
    pub fn set_indexer_mode(&self, mode: &str) {
        *self.indexer_mode.lock() = mode.to_owned();
    }

    /// Last initial/rebuild error, if any.
    pub fn last_error(&self) -> Option<String> {
        self.last_error.lock().clone()
    }

    /// Record or clear the last build error.
    pub fn set_last_error(&self, error: Option<String>) {
        *self.last_error.lock() = error;
    }

    /// Atomically install a new base index, clear the overlay and last error,
    /// and publish the final file count as progress.
    pub fn finish_initial<I: IndexBase + 'static>(&self, index: I) {
        let files = index.len() as u64;
        let mut state = self.inner.write();
        state.base = Some(Arc::new(index));
        state.tombstones.clear();
        state.additions.clear();
        *self.last_error.lock() = None;
        self.progress.store(files, AtomicOrdering::Release);
    }

    /// Drop the current base and overlay and return to the "building" state
    /// (used for a fresh MFT rebuild after a USN journal wrap). Queries during
    /// the rebuild answer `index_ready = false` with rebuild progress.
    pub fn begin_rebuild(&self) {
        let mut state = self.inner.write();
        state.base = None;
        state.tombstones.clear();
        state.additions.clear();
        *self.last_error.lock() = None;
        self.progress.store(0, AtomicOrdering::Release);
    }

    /// True once a base index has been installed.
    pub fn is_ready(&self) -> bool {
        self.inner.read().base.is_some()
    }

    /// Current live file count when ready, or build progress when not ready.
    pub fn file_count(&self) -> u64 {
        let state = self.inner.read();
        if state.base.is_some() {
            state.total_files() as u64
        } else {
            self.progress.load(AtomicOrdering::Relaxed)
        }
    }

    /// Resolve a directory FRN through the current MFT base (used by USN tailing).
    pub fn dir_path_by_frn(&self, frn: u64) -> Option<String> {
        let state = self.inner.read();
        state.base.as_deref()?.dir_path_by_frn(frn)
    }

    /// Search the live index for `query`.
    pub fn search(&self, query: &str, mode: MatchMode, limit: usize) -> LiveSearchResults {
        let indexer_mode = self.indexer_mode();
        let last_error = self.last_error();
        let state = self.inner.read();
        let Some(base) = state.base.as_deref() else {
            return LiveSearchResults {
                index_ready: false,
                files_indexed_so_far: self.progress.load(AtomicOrdering::Relaxed),
                indexer_mode,
                last_error,
                ..LiveSearchResults::default()
            };
        };

        let files = state.total_files() as u64;
        if query.is_empty() {
            return LiveSearchResults {
                index_ready: true,
                files_indexed_so_far: files,
                indexer_mode,
                last_error,
                ..LiveSearchResults::default()
            };
        }

        let mut base_results = base.search_with_tombstones(query, mode, limit, &state.tombstones);
        let mut total_matches = base_results.total_matches;

        if !state.additions.is_empty() {
            let ascii_query = query.is_ascii();
            let lowered_query = if ascii_query {
                String::new()
            } else {
                query.to_lowercase()
            };
            for path in state.additions.values() {
                if match_file_name(file_name_of(path), query, mode, ascii_query, &lowered_query) {
                    total_matches += 1;
                    if base_results.matches.len() < limit {
                        base_results.matches.push(path.to_string());
                    }
                }
            }
        }

        LiveSearchResults {
            truncated: total_matches > base_results.matches.len() as u64,
            matches: base_results.matches,
            total_matches,
            index_ready: true,
            files_indexed_so_far: files,
            indexer_mode,
            last_error,
        }
    }

    /// Apply an updater batch in bounded chunks, releasing the write lock
    /// between chunks so concurrent queries are not blocked for the whole
    /// batch. No-op while the initial index is still building.
    pub fn apply_ops(&self, ops: &[IndexOp]) -> ApplySummary {
        let mut changed = 0usize;
        for chunk in ops.chunks(APPLY_CHUNK_SIZE) {
            let mut state = self.inner.write();
            if state.base.is_none() {
                return ApplySummary {
                    changed,
                    files: self.progress.load(AtomicOrdering::Relaxed),
                    index_ready: false,
                };
            }
            for op in chunk {
                match op {
                    IndexOp::UpsertFile(path) => changed += usize::from(state.upsert(path)),
                    IndexOp::RemovePath(path) => changed += state.remove_tree(path),
                }
            }
        }

        let state = self.inner.read();
        ApplySummary {
            changed,
            files: state.total_files() as u64,
            index_ready: state.base.is_some(),
        }
    }

    /// True when tombstones + additions have grown large enough to justify a
    /// full rebuild from disk.
    pub fn needs_compaction(&self) -> bool {
        let state = self.inner.read();
        let Some(base) = state.base.as_deref() else {
            return false;
        };
        let overlay = state.tombstones.len() + state.additions.len();
        overlay >= COMPACT_MIN_OVERLAY
            && overlay.saturating_mul(COMPACT_BASE_FRACTION_DENOMINATOR) >= base.len()
    }

    /// Rebuild the base index from the configured roots and clear the overlay.
    ///
    /// An MFT base is rebuilt through a fresh MFT scan; a walk base through a
    /// directory scan. The scan runs without holding the write lock, so
    /// queries continue on the old base while disk is scanned.
    pub fn compact(&self) -> Result<CompactionStats, LiveError> {
        let (before_files, roots, is_mft) = {
            let state = self.inner.read();
            let Some(base) = state.base.as_deref() else {
                return Ok(CompactionStats::default());
            };
            (
                state.total_files() as u64,
                self.roots.clone(),
                base.is_mft(),
            )
        };

        let rebuilt: Arc<dyn IndexBase> = if is_mft {
            let Some(drive_root) = mft::drive_root_for_roots(&roots) else {
                return Err(LiveError::UnsupportedMftRoots);
            };
            Arc::new(MftIndex::scan_volume(&drive_root, &roots, None, None)?)
        } else {
            Arc::new(FileIndex::scan_roots(&roots)?)
        };
        let after_files = rebuilt.len() as u64;

        let mut state = self.inner.write();
        state.base = Some(rebuilt);
        state.tombstones.clear();
        state.additions.clear();
        *self.last_error.lock() = None;
        self.progress.store(after_files, AtomicOrdering::Release);

        Ok(CompactionStats {
            before_files,
            after_files,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mft::test_support::{dir_record, file_record};
    use std::fs;

    fn temp_fixture() -> (tempfile::TempDir, LiveIndex) {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::create_dir_all(dir.path().join("sub")).expect("sub dir");
        fs::write(dir.path().join("alpha.txt"), b"a").expect("write");
        fs::write(dir.path().join("beta.txt"), b"b").expect("write");
        fs::write(dir.path().join("sub").join("gamma.txt"), b"g").expect("write");
        let index = FileIndex::scan(dir.path()).expect("scan");
        (dir, LiveIndex::from_index(index))
    }

    fn names(results: &LiveSearchResults) -> Vec<String> {
        let mut names: Vec<String> = results
            .matches
            .iter()
            .map(|path| file_name_of(path).to_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn building_index_reports_not_ready_and_progress_until_finished() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("needle.txt"), b"x").expect("write");
        let live = LiveIndex::building(vec![dir.path().to_path_buf()]);

        let before = live.search("needle", MatchMode::Substring, 10);
        assert!(!before.index_ready);
        assert_eq!(before.files_indexed_so_far, 0);
        assert!(before.matches.is_empty());

        live.progress_counter().store(7, AtomicOrdering::Relaxed);
        let during = live.search("needle", MatchMode::Substring, 10);
        assert!(!during.index_ready);
        assert_eq!(during.files_indexed_so_far, 7);

        let index = FileIndex::scan(dir.path()).expect("scan");
        live.finish_initial(index);
        let after = live.search("needle", MatchMode::Substring, 10);
        assert!(after.index_ready);
        assert_eq!(after.files_indexed_so_far, 1);
        assert_eq!(names(&after), ["needle.txt"]);
        assert_eq!(after.indexer_mode, "walk");
    }

    #[test]
    fn building_with_mode_exposes_mode_and_last_error_until_success() {
        let roots = vec![PathBuf::from(r"C:\data")];
        let live = LiveIndex::building_with_mode(roots.clone(), "mft");
        live.set_last_error(Some("initial MFT build failed".to_owned()));
        let failing = live.search("x", MatchMode::Substring, 10);
        assert!(!failing.index_ready);
        assert_eq!(failing.indexer_mode, "mft");
        assert_eq!(
            failing.last_error.as_deref(),
            Some("initial MFT build failed")
        );

        let records = vec![
            dir_record(10, 5, "data"),
            file_record(100, 10, "report.txt"),
        ];
        let mft = MftIndex::from_records(&records, r"C:\", &roots).expect("synthetic mft");
        live.finish_initial(mft);
        let ready = live.search("report", MatchMode::Substring, 10);
        assert!(ready.index_ready);
        assert_eq!(ready.indexer_mode, "mft");
        assert_eq!(ready.last_error, None);
        assert_eq!(ready.matches, vec![r"C:\data\report.txt".to_owned()]);
        assert_eq!(live.dir_path_by_frn(10), Some(r"C:\data\".to_owned()));
    }

    #[test]
    fn begin_rebuild_returns_to_building_until_new_base_installed() {
        let (dir, live) = temp_fixture();
        assert!(live.is_ready());
        live.begin_rebuild();
        assert!(!live.is_ready());
        let during = live.search("alpha", MatchMode::Substring, 10);
        assert!(!during.index_ready);
        assert_eq!(during.files_indexed_so_far, 0);
        live.finish_initial(FileIndex::scan(dir.path()).expect("rescan"));
        assert!(live.is_ready());
        assert_eq!(
            live.search("alpha", MatchMode::Substring, 10).total_matches,
            1
        );
    }

    #[test]
    fn mft_base_supports_overlay_add_remove_and_tree_removal() {
        let roots = vec![PathBuf::from(r"C:\Users\me")];
        let records = vec![
            dir_record(10, 5, "Users"),
            dir_record(11, 10, "me"),
            dir_record(12, 11, "Documents"),
            file_record(100, 12, "report.pdf"),
            file_record(101, 12, "notes.txt"),
        ];
        let index = MftIndex::from_records(&records, r"C:\", &roots).expect("mft");
        let live = LiveIndex::from_mft_index(index, roots);
        assert_eq!(
            live.search("report", MatchMode::Substring, 10)
                .total_matches,
            1
        );

        let added = live.apply_ops(&[IndexOp::UpsertFile(r"C:\Users\me\new.txt".to_owned())]);
        assert_eq!(added.files, 3);
        assert_eq!(
            live.search("new", MatchMode::Substring, 10).total_matches,
            1
        );

        let removed = live.apply_ops(&[IndexOp::RemovePath(r"C:\Users\me\Documents".to_owned())]);
        assert_eq!(removed.files, 1);
        assert_eq!(
            live.search("report", MatchMode::Substring, 10)
                .total_matches,
            0
        );
        assert_eq!(
            live.search("notes", MatchMode::Substring, 10).total_matches,
            0
        );
        // Added overlay entry remains.
        assert_eq!(
            live.search("new", MatchMode::Substring, 10).total_matches,
            1
        );
    }

    #[test]
    fn add_remove_replace_and_rename_sequence() {
        let (dir, live) = temp_fixture();
        let root = dir.path().to_string_lossy().into_owned();

        let added = format!(r"{root}\new_report.txt");
        let summary = live.apply_ops(&[IndexOp::UpsertFile(added.clone())]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 4);
        assert_eq!(
            names(&live.search("new_report", MatchMode::Substring, 10)),
            ["new_report.txt"]
        );

        // Duplicate add is a no-op.
        let summary = live.apply_ops(&[IndexOp::UpsertFile(added.clone())]);
        assert_eq!(summary.changed, 0);
        assert_eq!(summary.files, 4);

        // Rename: remove old, add new in one batch.
        let renamed = format!(r"{root}\renamed_report.txt");
        let summary = live.apply_ops(&[
            IndexOp::RemovePath(added.clone()),
            IndexOp::UpsertFile(renamed.clone()),
        ]);
        assert_eq!(summary.changed, 2);
        assert_eq!(summary.files, 4);
        assert_eq!(
            live.search("new_report", MatchMode::Substring, 10)
                .total_matches,
            0
        );
        assert_eq!(
            names(&live.search("renamed_report", MatchMode::Substring, 10)),
            ["renamed_report.txt"]
        );

        // Remove a file from the base index (tombstone), then resurrect it.
        let alpha = format!(r"{root}\alpha.txt");
        let summary = live.apply_ops(&[IndexOp::RemovePath(alpha.clone())]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 3);
        assert_eq!(
            live.search("alpha", MatchMode::Substring, 10).total_matches,
            0
        );

        let summary = live.apply_ops(&[IndexOp::UpsertFile(alpha.clone())]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 4);
        assert_eq!(
            names(&live.search("alpha", MatchMode::Substring, 10)),
            ["alpha.txt"]
        );

        // Removing a directory path removes the whole subtree.
        let summary = live.apply_ops(&[IndexOp::RemovePath(format!(r"{root}\sub"))]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 3);
        assert_eq!(
            live.search("gamma", MatchMode::Substring, 10).total_matches,
            0
        );
    }

    #[test]
    fn path_lookups_are_case_insensitive() {
        let (dir, live) = temp_fixture();
        let root = dir.path().to_string_lossy().into_owned();

        // Existing base file with different casing: add is a no-op, remove works.
        let alpha_upper = format!(r"{}\ALPHA.TXT", root.to_uppercase());
        let summary = live.apply_ops(&[IndexOp::UpsertFile(alpha_upper.clone())]);
        assert_eq!(summary.changed, 0);
        assert_eq!(summary.files, 3);

        let summary = live.apply_ops(&[IndexOp::RemovePath(alpha_upper)]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 2);

        // Added file removed using a different casing.
        let added = format!(r"{root}\MixedCase.TXT");
        live.apply_ops(&[IndexOp::UpsertFile(added)]);
        let summary = live.apply_ops(&[IndexOp::RemovePath(format!(
            r"{}\mixedcase.txt",
            root.to_uppercase()
        ))]);
        assert_eq!(summary.changed, 1);
        assert_eq!(summary.files, 2);
        assert_eq!(
            live.search("mixedcase", MatchMode::Substring, 10)
                .total_matches,
            0
        );
    }

    #[test]
    fn large_batch_is_applied_in_chunks() {
        let (dir, live) = temp_fixture();
        let root = dir.path().to_string_lossy().into_owned();
        let ops: Vec<IndexOp> = (0..300)
            .map(|i| IndexOp::UpsertFile(format!(r"{root}\bulk_{i:04}.dat")))
            .collect();
        let summary = live.apply_ops(&ops);
        assert_eq!(summary.changed, 300);
        assert_eq!(summary.files, 303);
        assert_eq!(
            live.search("bulk_", MatchMode::Substring, 1000)
                .total_matches,
            300
        );

        let removals: Vec<IndexOp> = (0..300)
            .map(|i| IndexOp::RemovePath(format!(r"{root}\bulk_{i:04}.dat")))
            .collect();
        let summary = live.apply_ops(&removals);
        assert_eq!(summary.changed, 300);
        assert_eq!(summary.files, 3);
    }

    #[test]
    fn operations_are_ignored_while_building() {
        let live = LiveIndex::building(vec![PathBuf::from(r"C:\nonexistent")]);
        let summary = live.apply_ops(&[IndexOp::UpsertFile(r"C:\x\y.txt".to_owned())]);
        assert!(!summary.index_ready);
        assert_eq!(summary.changed, 0);
        assert!(!live.is_ready());
    }

    #[test]
    fn needs_compaction_tracks_overlay_size() {
        let (_dir, live) = temp_fixture();
        assert!(!live.needs_compaction());
        let root = live.roots()[0].to_string_lossy().into_owned();
        // A small fixture needs at least COMPACT_MIN_OVERLAY overlay entries.
        let ops: Vec<IndexOp> = (0..COMPACT_MIN_OVERLAY)
            .map(|i| IndexOp::UpsertFile(format!(r"{root}\overlay_{i}.tmp")))
            .collect();
        live.apply_ops(&ops);
        assert!(live.needs_compaction());
    }

    #[test]
    fn compaction_rebuilds_base_from_disk_and_keeps_results_consistent() {
        let (dir, live) = temp_fixture();
        let root = dir.path().to_string_lossy().into_owned();

        // Apply changes on disk and in the overlay, then force compaction.
        fs::remove_file(dir.path().join("alpha.txt")).expect("delete");
        fs::write(dir.path().join("fresh.txt"), b"f").expect("write");
        live.apply_ops(&[
            IndexOp::RemovePath(format!(r"{root}\alpha.txt")),
            IndexOp::UpsertFile(format!(r"{root}\fresh.txt")),
        ]);

        let stats = live.compact().expect("compact");
        assert_eq!(stats.before_files, 3);
        assert_eq!(stats.after_files, 3);
        assert_eq!(live.file_count(), 3);
        assert_eq!(
            live.search("alpha", MatchMode::Substring, 10).total_matches,
            0
        );
        assert_eq!(
            names(&live.search("fresh", MatchMode::Substring, 10)),
            ["fresh.txt"]
        );
        assert!(!live.needs_compaction());
    }
}
