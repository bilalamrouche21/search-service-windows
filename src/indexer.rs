//! Compact in-memory file index with a parallel directory scan.
//!
//! Layout (Milestone 5 — front-coded by parent directory):
//! * Each directory prefix is stored once in a directory table, and files are
//!   grouped by their parent directory in case-insensitive order.
//! * Within a directory, names are sorted and front-coded: each file stores a
//!   4-byte code (shared-prefix byte length with the previous name in the same
//!   directory + suffix byte length, both `u16`) and only its suffix in one
//!   UTF-8 suffix pool. Search reconstructs names lazily with one rolling
//!   `String` buffer per directory; a full path is materialized only for a
//!   matching result.
//! * Directory paths are stored once per directory (including the trailing
//!   separator) so the old per-file full-path arena is eliminated.
//!
//! Paths are stored in the lossy UTF-8 form of `Path::to_string_lossy`; valid
//! Unicode paths round-trip exactly. Matching is performed on file names only
//! (not directory components) and is case-insensitive.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;

use rayon::prelude::*;
use thiserror::Error;
use walkdir::WalkDir;

use crate::proto::MatchMode;

/// Upper bound for raw scan and compressed pools because offsets are 32-bit.
const MAX_ARENA_BYTES: usize = u32::MAX as usize;
/// Shared-prefix and suffix lengths are packed into 16-bit fields.
const MAX_FRONT_CODE_FIELD: usize = u16::MAX as usize;

/// Byte length of the longest common prefix of two strings that ends on a
/// UTF-8 character boundary in both. Two different multi-byte characters can
/// share leading bytes (for example `é` and `ê` both start with `0xC3`), so a
/// raw byte prefix must be shortened to a boundary before it can be used to
/// slice a suffix or truncate a reconstructed name.
pub(crate) fn common_prefix_len(left: &str, right: &str) -> usize {
    let raw = left
        .as_bytes()
        .iter()
        .zip(right.as_bytes())
        .take_while(|(a, b)| a == b)
        .count();
    let mut boundary = raw;
    while boundary > 0 && (!left.is_char_boundary(boundary) || !right.is_char_boundary(boundary)) {
        boundary -= 1;
    }
    boundary
}

fn encode_varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7F) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_varint(bytes: &[u8], pos: &mut usize) -> Option<usize> {
    let mut value = 0usize;
    let mut shift = 0u32;
    loop {
        let byte = *bytes.get(*pos)?;
        *pos += 1;
        if shift >= usize::BITS || ((byte & 0x7F) as usize) > (usize::MAX >> shift) {
            return None;
        }
        value |= ((byte & 0x7F) as usize) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

/// Append a front-coding code as two varints (prefix length, suffix length).
/// Most file names need only two bytes per file instead of the old 4-byte
/// fixed code. Returns `false` if either length exceeds the `u16` bound.
pub(crate) fn encode_front_code(prefix_len: usize, suffix_len: usize, out: &mut Vec<u8>) -> bool {
    if prefix_len > MAX_FRONT_CODE_FIELD || suffix_len > MAX_FRONT_CODE_FIELD {
        return false;
    }
    encode_varint(prefix_len, out);
    encode_varint(suffix_len, out);
    true
}

/// Read one varint front-coding code from `codes` at `code_pos`.
pub(crate) fn read_front_code(codes: &[u8], code_pos: &mut usize) -> Option<(usize, usize)> {
    let mut pos = *code_pos;
    let prefix_len = decode_varint(codes, &mut pos)?;
    let suffix_len = decode_varint(codes, &mut pos)?;
    *code_pos = pos;
    Some((prefix_len, suffix_len))
}

/// Decode one front-coded file name into `previous` (which must hold the
/// previous name in the same directory before the call). A `(0, 0)` code marks
/// an empty slot and returns `false` without changing `previous`; the code and
/// suffix cursors advance past the slot either way.
pub(crate) fn decode_front_code(
    previous: &mut String,
    codes: &[u8],
    code_pos: &mut usize,
    suffixes: &str,
    suffix_pos: &mut usize,
) -> bool {
    let Some((prefix_len, suffix_len)) = read_front_code(codes, code_pos) else {
        return false;
    };
    if prefix_len == 0 && suffix_len == 0 {
        return false;
    }
    let start = *suffix_pos;
    let Some(end) = start.checked_add(suffix_len) else {
        return false;
    };
    if prefix_len > previous.len() || !previous.is_char_boundary(prefix_len) {
        return false;
    }
    let Some(suffix) = suffixes.get(start..end) else {
        return false;
    };
    previous.truncate(prefix_len);
    previous.push_str(suffix);
    *suffix_pos = end;
    true
}

/// Errors returned while building an index.
#[derive(Debug, Error)]
pub enum IndexError {
    #[error("cannot access index root '{path}': {source}")]
    RootUnavailable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("index root is not a directory: {0}")]
    RootNotDirectory(PathBuf),

    #[error("no index roots were configured")]
    NoRoots,

    #[error("index is too large: path data exceeds the 4 GiB offset limit")]
    TooLarge,

    #[error("failed to create the indexing thread pool: {0}")]
    ThreadPool(#[from] rayon::ThreadPoolBuildError),
}

/// One file in the temporary raw scan arena. Path bytes are
/// `arena[start..next_start]`; the file name is the final `name_len` bytes of
/// that path. The final index does not keep these entries; they are replaced by
/// a 4-byte front-coding code per file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    start: u32,
    name_len: u32,
}

/// Memory and scan statistics for an index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IndexStats {
    /// Number of indexed files.
    pub file_count: usize,
    /// Bytes of (compressed) text pools stored by the index: front-coded file
    /// suffix pools plus directory names.
    pub arena_bytes: usize,
    /// Bytes used by metadata tables (varint front-coded file codes, directory
    /// table, checkpoints, and any MFT directory/FRN tables).
    pub entry_bytes: usize,
    /// Diagnostic breakdown: directory-path text pool bytes (walk) or
    /// directory component bytes (MFT).
    pub dir_path_bytes: usize,
    /// Diagnostic breakdown: front-coded filename suffix pool bytes.
    pub name_suffix_bytes: usize,
    /// Logical uncompressed full-path text bytes before front-coding (useful
    /// for before/after memory accounting).
    pub uncompressed_text_bytes: usize,
    /// Directory entries that could not be read (for example, access denied).
    pub scan_errors: u64,
}

/// Result of a search over a [`FileIndex`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SearchResults {
    /// Matched full paths, capped at the requested limit.
    pub matches: Vec<String>,
    /// Exact total number of matches in the index.
    pub total_matches: u64,
    /// True when `total_matches` is larger than `matches.len()`.
    pub truncated: bool,
}

/// Common query interface implemented by the walk-built [`FileIndex`] and the
/// compact MFT-built [`crate::mft::MftIndex`], so [`crate::live::LiveIndex`]
/// can hold either base representation without duplicating overlay logic.
pub trait IndexBase: Send + Sync {
    /// Number of live base entries (excluding tombstones).
    fn len(&self) -> usize;

    /// True when the base has no files.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Find the base entry index for an exact full path (case-insensitive on
    /// Windows), used by the live overlay to apply removals and upserts.
    fn find_entry_ci(&self, path: &str) -> Option<usize>;

    /// Search file names, skipping base entries whose index is in `tombstones`.
    fn search_with_tombstones(
        &self,
        query: &str,
        mode: MatchMode,
        limit: usize,
        tombstones: &HashSet<usize>,
    ) -> SearchResults;

    /// Add every base entry at or below `dir_path` (and the exact path if it is
    /// a file) to `tombstones`; returns the number of newly inserted indices.
    fn remove_tree_into(&self, dir_path: &str, tombstones: &mut HashSet<usize>) -> usize;

    /// First indexed full path in base order (used by `index-scan`'s sample search).
    fn first_path(&self) -> Option<String>;

    /// Size/memory breakdown for logging and CLI stats.
    fn stats(&self) -> IndexStats;

    /// Approximate heap + inline memory owned by this base index.
    fn estimated_memory_bytes(&self) -> usize;

    /// True for the MFT-built compact base (used to choose the rebuild path).
    fn is_mft(&self) -> bool {
        false
    }

    /// Resolve a normalized directory FRN to its full path ending in a
    /// separator (`C:\dir\`). Only the MFT base supports this (for USN tailing).
    fn dir_path_by_frn(&self, _frn: u64) -> Option<String> {
        None
    }
}

/// True when `path` is equal to or below `root`, compared ASCII
/// case-insensitively with a Unicode lowercase fallback for non-ASCII paths.
pub fn path_under_root(path: &str, root: &Path) -> bool {
    let root_text = root.to_string_lossy();
    let root_trimmed = root_text.trim_end_matches(['\\', '/']);
    if root_trimmed.is_empty() {
        return true;
    }
    if path.is_ascii() && root_trimmed.is_ascii() {
        let root_bytes = root_trimmed.as_bytes();
        if path.len() < root_bytes.len()
            || !path.as_bytes()[..root_bytes.len()].eq_ignore_ascii_case(root_bytes)
        {
            return false;
        }
        path.len() == root_bytes.len() || matches!(path.as_bytes()[root_bytes.len()], b'\\' | b'/')
    } else {
        let path_lower = path.to_lowercase();
        let root_lower = root_trimmed.to_lowercase();
        if !path_lower.starts_with(&root_lower) {
            return false;
        }
        path_lower.len() == root_lower.len()
            || matches!(
                path_lower.as_bytes().get(root_lower.len()),
                Some(b'\\' | b'/')
            )
    }
}

/// True when `path` is under any configured root.
pub fn path_under_any_root(path: &str, roots: &[PathBuf]) -> bool {
    roots.iter().any(|root| path_under_root(path, root))
}

/// Lowercased directory prefix ending in a separator (`c:\dir\`).
pub(crate) fn directory_prefix_lower(dir: &str) -> String {
    let trimmed = dir.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        dir.to_lowercase()
    } else {
        format!("{trimmed}\\").to_lowercase()
    }
}

/// Per-worker shard used while scanning. Shards are merged without allocating a
/// separate `String` for every discovered file.
#[derive(Debug, Default)]
struct Shard {
    arena: String,
    entries: Vec<Entry>,
    errors: u64,
    overflow: bool,
}

/// Every Nth directory stores a full path checkpoint for O(1)-ish random
/// access while the directory table itself is front-coded.
const DIR_CHECKPOINT_INTERVAL: usize = 32;

/// One directory group in a [`FileIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct WalkDirEntry {
    /// Offset of this directory's first varint filename code in `file_codes`.
    code_offset: u32,
    /// Offset of this directory's first filename suffix in `name_suffixes`.
    suffix_offset: u32,
    first_file: u32,
    file_count: u32,
    /// Shared prefix length with the previous directory path (boundary-safe).
    path_prefix_len: u16,
    /// Suffix byte length in `dir_path_suffixes`.
    path_suffix_len: u16,
    /// Offset of this directory's path suffix in `dir_path_suffixes`.
    path_suffix_offset: u32,
}

/// Full-path checkpoint for a directory index that is a multiple of
/// [`DIR_CHECKPOINT_INTERVAL`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirCheckpoint {
    dir_index: u32,
    path_offset: u32,
    path_len: u32,
}

/// An immutable, compact, in-memory index of front-coded directory paths and
/// file names grouped by parent directory.
///
/// Directories are sorted by a case-insensitive directory-path ordering and
/// front-coded against the previous directory. File names are sorted
/// case-insensitively inside each directory and front-coded against the
/// previous name in that directory. Filename front-coding codes are varints in
/// `file_codes`; full paths are materialized only for matches/lookups.
pub struct FileIndex {
    roots: Vec<PathBuf>,
    dirs: Vec<WalkDirEntry>,
    dir_path_suffixes: String,
    dir_checkpoints: Vec<DirCheckpoint>,
    dir_checkpoint_paths: String,
    file_codes: Vec<u8>,
    name_suffixes: String,
    file_count: usize,
    scan_errors: u64,
    uncompressed_text_bytes: usize,
}

impl fmt::Debug for FileIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileIndex")
            .field("roots", &self.roots)
            .field("file_count", &self.file_count)
            .field("directories", &self.dirs.len())
            .field("dir_path_bytes", &self.dir_path_suffixes.len())
            .field("dir_checkpoint_bytes", &self.dir_checkpoint_paths.len())
            .field("name_suffix_bytes", &self.name_suffixes.len())
            .field("file_code_bytes", &self.file_codes.len())
            .field("uncompressed_text_bytes", &self.uncompressed_text_bytes)
            .field("scan_errors", &self.scan_errors)
            .finish()
    }
}

/// Default scan root: the current user's profile, or `C:\` if `USERPROFILE`
/// is not set.
pub fn default_root() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\"))
}

impl FileIndex {
    /// Scan `root` recursively and build an index of all regular files.
    ///
    /// This is [`Self::scan_roots`] for a single root.
    pub fn scan(root: impl AsRef<Path>) -> Result<Self, IndexError> {
        Self::scan_roots(&[root.as_ref().to_path_buf()])
    }

    /// Scan one or more root directories and build one combined index.
    ///
    /// Traversal uses `walkdir` without following links (so symlinks and
    /// junctions are not descended into), while per-entry processing and arena
    /// construction run in parallel on a temporary Rayon thread pool. The pool
    /// is dropped when the scan finishes so it does not hold stacks while idle.
    /// Paths discovered through overlapping roots are deduplicated
    /// case-insensitively and entries are sorted for live-index lookups.
    ///
    /// Unreadable directories are skipped and counted in
    /// [`IndexStats::scan_errors`]. An unreadable root itself is an error.
    pub fn scan_roots(roots: &[PathBuf]) -> Result<Self, IndexError> {
        Self::scan_roots_with_progress(roots, None)
    }

    /// Like [`Self::scan_roots`], additionally incrementing `progress` as each
    /// file is discovered. Progress can slightly exceed the final unique count
    /// when roots overlap, because deduplication happens during finalization.
    pub fn scan_roots_with_progress(
        roots: &[PathBuf],
        progress: Option<&AtomicU64>,
    ) -> Result<Self, IndexError> {
        if roots.is_empty() {
            return Err(IndexError::NoRoots);
        }
        for root in roots {
            let metadata = fs::metadata(root).map_err(|source| IndexError::RootUnavailable {
                path: root.clone(),
                source,
            })?;
            if !metadata.is_dir() {
                return Err(IndexError::RootNotDirectory(root.clone()));
            }
        }

        let pool = rayon::ThreadPoolBuilder::new()
            .thread_name(|index| format!("rse-index-{index}"))
            .build()?;
        let shard = pool.install(|| {
            if roots.len() == 1 {
                scan_parallel(&roots[0], progress)
            } else {
                let mut combined = Shard::default();
                let shards: Vec<Shard> = roots
                    .par_iter()
                    .map(|root| scan_parallel(root, progress))
                    .collect();
                for shard in shards {
                    combined = merge_shards(combined, shard);
                    if combined.overflow {
                        break;
                    }
                }
                combined
            }
        });
        drop(pool);

        let Shard {
            arena,
            entries,
            errors,
            overflow,
        } = shard;
        if overflow {
            return Err(IndexError::TooLarge);
        }

        let pools = finalize_compressed(arena, entries)?;

        Ok(Self {
            roots: roots.to_vec(),
            dirs: pools.dirs,
            dir_path_suffixes: pools.dir_path_suffixes,
            dir_checkpoints: pools.dir_checkpoints,
            dir_checkpoint_paths: pools.dir_checkpoint_paths,
            file_codes: pools.file_codes,
            name_suffixes: pools.name_suffixes,
            file_count: pools.file_count,
            scan_errors: errors,
            uncompressed_text_bytes: pools.uncompressed_text_bytes,
        })
    }

    /// Primary root directory this index was built from (the first configured
    /// root, or an empty path if somehow there are none).
    pub fn root(&self) -> &Path {
        self.roots
            .first()
            .map(PathBuf::as_path)
            .unwrap_or_else(|| Path::new(""))
    }

    /// All root directories this index was built from.
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// Number of indexed files.
    pub fn len(&self) -> usize {
        self.file_count
    }

    /// True when the index contains no files.
    pub fn is_empty(&self) -> bool {
        self.file_count == 0
    }

    /// Number of entries skipped because of traversal errors.
    pub fn scan_errors(&self) -> u64 {
        self.scan_errors
    }

    /// Size breakdown of the index.
    pub fn stats(&self) -> IndexStats {
        IndexStats {
            file_count: self.file_count,
            arena_bytes: self.dir_path_suffixes.len()
                + self.dir_checkpoint_paths.len()
                + self.name_suffixes.len(),
            entry_bytes: self.file_codes.len()
                + self.dirs.len() * std::mem::size_of::<WalkDirEntry>()
                + self.dir_checkpoints.len() * std::mem::size_of::<DirCheckpoint>(),
            dir_path_bytes: self.dir_path_suffixes.len() + self.dir_checkpoint_paths.len(),
            name_suffix_bytes: self.name_suffixes.len(),
            uncompressed_text_bytes: self.uncompressed_text_bytes,
            scan_errors: self.scan_errors,
        }
    }

    /// Approximate heap + inline memory owned by this index, in bytes.
    pub fn estimated_memory_bytes(&self) -> usize {
        self.dir_path_suffixes.capacity()
            + self.dir_checkpoint_paths.capacity()
            + self.name_suffixes.capacity()
            + self.file_codes.capacity()
            + self.dirs.capacity() * std::mem::size_of::<WalkDirEntry>()
            + self.dir_checkpoints.capacity() * std::mem::size_of::<DirCheckpoint>()
            + std::mem::size_of::<Self>()
            + self
                .roots
                .iter()
                .map(|root| root.as_os_str().len())
                .sum::<usize>()
    }

    /// Iterate over every indexed full path, in index order. Each path is
    /// reconstructed lazily from its front-coded directory and file name.
    pub fn paths(&self) -> impl Iterator<Item = String> + '_ {
        (0..self.file_count).filter_map(move |index| self.path_at_opt(index))
    }

    /// Reconstruct a directory's path from its checkpoint plus the front-coded
    /// directory steps up to `dir_index`.
    fn dir_path_at(&self, dir_index: usize) -> Option<String> {
        self.dirs.get(dir_index)?;
        let checkpoint_index = dir_index / DIR_CHECKPOINT_INTERVAL;
        let checkpoint = self.dir_checkpoints.get(checkpoint_index)?;
        let checkpoint_dir = checkpoint_index * DIR_CHECKPOINT_INTERVAL;
        if checkpoint.dir_index as usize != checkpoint_dir {
            return None;
        }
        let start = checkpoint.path_offset as usize;
        let end = start.checked_add(checkpoint.path_len as usize)?;
        let mut path = self.dir_checkpoint_paths.get(start..end)?.to_owned();
        for step_index in (checkpoint_dir + 1)..=dir_index {
            let step = self.dirs.get(step_index)?;
            if !advance_dir_path(&mut path, step, &self.dir_path_suffixes) {
                return None;
            }
        }
        Some(path)
    }

    /// Reconstruct the file name at `offset_in_dir` inside directory
    /// `dir_index` by decoding the front-coded chain from the directory start.
    fn name_at_in_dir(&self, dir_index: usize, offset_in_dir: usize) -> Option<String> {
        let dir = self.dirs.get(dir_index)?;
        let count = dir.file_count as usize;
        if offset_in_dir >= count {
            return None;
        }
        let mut name = String::new();
        let mut code_pos = dir.code_offset as usize;
        let mut suffix_pos = dir.suffix_offset as usize;
        for offset in 0..=offset_in_dir {
            let decoded = decode_front_code(
                &mut name,
                &self.file_codes,
                &mut code_pos,
                &self.name_suffixes,
                &mut suffix_pos,
            );
            if offset == offset_in_dir {
                return decoded.then_some(name);
            }
        }
        None
    }

    fn path_at_opt(&self, index: usize) -> Option<String> {
        if index >= self.file_count || self.dirs.is_empty() {
            return None;
        }
        let after = self
            .dirs
            .partition_point(|dir| dir.first_file as usize <= index);
        if after == 0 {
            return None;
        }
        let dir_index = after - 1;
        let dir = &self.dirs[dir_index];
        let offset = index.checked_sub(dir.first_file as usize)?;
        if offset >= dir.file_count as usize {
            return None;
        }
        let name = self.name_at_in_dir(dir_index, offset)?;
        let dir_path = self.dir_path_at(dir_index).unwrap_or_default();
        let mut path = String::with_capacity(dir_path.len() + name.len());
        path.push_str(&dir_path);
        path.push_str(&name);
        Some(path)
    }

    /// Reconstructed full path of the entry at `index`.
    #[allow(dead_code)] // used by unit tests and kept for internal callers
    pub(crate) fn path_at(&self, index: usize) -> String {
        self.path_at_opt(index).unwrap_or_default()
    }

    fn find_dir_index_ci(&self, dir: &str) -> Option<usize> {
        let mut low = 0usize;
        let mut high = self.dirs.len();
        while low < high {
            let mid = low + (high - low) / 2;
            let mid_dir = self.dir_path_at(mid).unwrap_or_default();
            match cmp_path_ci(&mid_dir, dir) {
                Ordering::Less => low = mid + 1,
                Ordering::Greater => high = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        // Non-ASCII case variants can sort differently under the ASCII fast
        // path; fall back to a Unicode lowercase scan for those rare paths.
        if !dir.is_ascii() {
            let target = dir.to_lowercase();
            for index in 0..self.dirs.len() {
                if self.dir_path_at(index).unwrap_or_default().to_lowercase() == target {
                    return Some(index);
                }
            }
        }
        None
    }

    /// Look up an exact path using the index's case-insensitive directory and
    /// file-name ordering. Used by the live index overlay for full paths
    /// returned by the watcher.
    pub(crate) fn find_entry_ci(&self, path: &str) -> Option<usize> {
        let (dir, name) = split_path_parts(path);
        if name.is_empty() {
            return None;
        }
        let dir_index = self.find_dir_index_ci(dir)?;
        let dir_entry = self.dirs.get(dir_index)?;
        let mut candidate = String::new();
        let mut code_pos = dir_entry.code_offset as usize;
        let mut suffix_pos = dir_entry.suffix_offset as usize;
        let first = dir_entry.first_file as usize;
        for offset in 0..dir_entry.file_count as usize {
            let slot = first + offset;
            if !decode_front_code(
                &mut candidate,
                &self.file_codes,
                &mut code_pos,
                &self.name_suffixes,
                &mut suffix_pos,
            ) {
                continue;
            }
            let equal = cmp_path_ci(&candidate, name) == Ordering::Equal
                || (!name.is_ascii() && candidate.to_lowercase() == name.to_lowercase());
            if equal {
                return Some(slot);
            }
        }
        None
    }

    /// Search file names for `query`.
    ///
    /// Matching is case-insensitive. ASCII queries use a byte-wise
    /// `eq_ignore_ascii_case` fast path with no allocation; non-ASCII queries
    /// lowercase the query once and the candidate file name on demand.
    /// The empty query matches nothing.
    ///
    /// `limit` caps `matches`; `total_matches` is still counted across the whole
    /// index so callers can tell whether results were truncated.
    pub fn search(&self, query: &str, mode: MatchMode, limit: usize) -> SearchResults {
        self.search_internal(query, mode, limit, None)
    }

    fn search_internal(
        &self,
        query: &str,
        mode: MatchMode,
        limit: usize,
        tombstones: Option<&HashSet<usize>>,
    ) -> SearchResults {
        if query.is_empty() || self.file_count == 0 {
            return SearchResults::default();
        }

        let ascii_query = query.is_ascii();
        let lowered_query = if ascii_query {
            String::new()
        } else {
            query.to_lowercase()
        };

        let mut matches = Vec::with_capacity(limit.min(self.file_count).min(1024));
        let mut total_matches = 0u64;
        // One rolling directory-path buffer and one rolling name buffer:
        // decoding is lazy and only a matching full path is materialized.
        let mut dir_path = String::new();
        let mut name = String::new();

        for dir in &self.dirs {
            if !advance_dir_path(&mut dir_path, dir, &self.dir_path_suffixes) {
                continue;
            }
            let first = dir.first_file as usize;
            let count = dir.file_count as usize;
            let mut code_pos = dir.code_offset as usize;
            let mut suffix_pos = dir.suffix_offset as usize;
            name.clear();
            for offset in 0..count {
                let slot = first + offset;
                if !decode_front_code(
                    &mut name,
                    &self.file_codes,
                    &mut code_pos,
                    &self.name_suffixes,
                    &mut suffix_pos,
                ) {
                    continue;
                }
                if tombstones.is_some_and(|removed| removed.contains(&slot)) {
                    continue;
                }
                if match_file_name(&name, query, mode, ascii_query, &lowered_query) {
                    total_matches += 1;
                    if matches.len() < limit {
                        let mut full = String::with_capacity(dir_path.len() + name.len());
                        full.push_str(&dir_path);
                        full.push_str(&name);
                        matches.push(full);
                    }
                }
            }
        }

        SearchResults {
            truncated: total_matches > matches.len() as u64,
            matches,
            total_matches,
        }
    }
}

impl IndexBase for FileIndex {
    fn len(&self) -> usize {
        self.file_count
    }

    fn find_entry_ci(&self, path: &str) -> Option<usize> {
        FileIndex::find_entry_ci(self, path)
    }

    fn search_with_tombstones(
        &self,
        query: &str,
        mode: MatchMode,
        limit: usize,
        tombstones: &HashSet<usize>,
    ) -> SearchResults {
        self.search_internal(query, mode, limit, Some(tombstones))
    }

    fn remove_tree_into(&self, dir_path: &str, tombstones: &mut HashSet<usize>) -> usize {
        if self.file_count == 0 {
            return 0;
        }
        let prefix_lower = directory_prefix_lower(dir_path);
        let prefix_bytes = prefix_lower.as_bytes();
        let prefix_ascii = prefix_lower.is_ascii();
        let mut removed = 0usize;
        let mut candidate = String::new();
        // Directories are grouped independently of the old globally sorted
        // full-path arena, so scan every directory group whose path falls
        // under the requested directory prefix.
        for dir in &self.dirs {
            if !advance_dir_path(&mut candidate, dir, &self.dir_path_suffixes) {
                continue;
            }
            let matches = if prefix_ascii && candidate.is_ascii() {
                candidate.len() >= prefix_bytes.len()
                    && candidate.as_bytes()[..prefix_bytes.len()].eq_ignore_ascii_case(prefix_bytes)
            } else {
                candidate.to_lowercase().starts_with(prefix_lower.as_str())
            };
            if !matches {
                continue;
            }
            let first = dir.first_file as usize;
            for slot in first..first + dir.file_count as usize {
                if tombstones.insert(slot) {
                    removed += 1;
                }
            }
        }
        removed
    }

    fn first_path(&self) -> Option<String> {
        self.path_at_opt(0)
    }

    fn stats(&self) -> IndexStats {
        FileIndex::stats(self)
    }

    fn estimated_memory_bytes(&self) -> usize {
        FileIndex::estimated_memory_bytes(self)
    }
}

fn scan_parallel(root: &Path, progress: Option<&AtomicU64>) -> Shard {
    WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .par_bridge()
        .fold(Shard::default, |mut shard, item| {
            if shard.overflow {
                return shard;
            }

            let entry = match item {
                Ok(entry) => entry,
                Err(_) => {
                    shard.errors += 1;
                    return shard;
                }
            };

            // Symlinks, junctions, directories and other non-regular files are
            // deliberately not indexed.
            if !entry.file_type().is_file() {
                return shard;
            }

            let path = entry.path().to_string_lossy();
            let Some(name_len) = file_name_len(&path) else {
                return shard;
            };
            let Ok(start) = u32::try_from(shard.arena.len()) else {
                shard.overflow = true;
                return shard;
            };
            if shard.arena.len() as u64 + path.len() as u64 > MAX_ARENA_BYTES as u64 {
                shard.overflow = true;
                return shard;
            }

            shard.arena.push_str(&path);
            shard.entries.push(Entry { start, name_len });
            if let Some(counter) = progress {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            shard
        })
        .reduce(Shard::default, merge_shards)
}

/// Split a full path into its parent directory prefix (including the trailing
/// separator) and its file name. A path without a separator has an empty
/// directory prefix.
pub(crate) fn split_path_parts(path: &str) -> (&str, &str) {
    match path
        .as_bytes()
        .iter()
        .rposition(|&byte| byte == b'\\' || byte == b'/')
    {
        Some(index) => (&path[..=index], &path[index + 1..]),
        None => ("", path),
    }
}

struct WalkItem<'a> {
    dir: &'a str,
    name: &'a str,
}

struct CompressedPools {
    dirs: Vec<WalkDirEntry>,
    dir_path_suffixes: String,
    dir_checkpoints: Vec<DirCheckpoint>,
    dir_checkpoint_paths: String,
    file_codes: Vec<u8>,
    name_suffixes: String,
    file_count: usize,
    uncompressed_text_bytes: usize,
}

/// Advance a rolling directory path buffer by one front-coded directory step.
fn advance_dir_path(path: &mut String, dir: &WalkDirEntry, suffixes: &str) -> bool {
    let start = dir.path_suffix_offset as usize;
    let Some(end) = start.checked_add(dir.path_suffix_len as usize) else {
        return false;
    };
    let Some(suffix) = suffixes.get(start..end) else {
        return false;
    };
    let prefix_len = dir.path_prefix_len as usize;
    if prefix_len > path.len() || !path.is_char_boundary(prefix_len) {
        return false;
    }
    path.truncate(prefix_len);
    path.push_str(suffix);
    true
}

/// Sort raw scanned entries case-insensitively by (parent directory, file
/// name), deduplicate overlapping roots, then build front-coded directory
/// groups, directory checkpoints, varint filename codes, and filename suffix
/// pools. The raw arena is dropped when this function returns, leaving only
/// the compressed pools.
fn finalize_compressed(arena: String, entries: Vec<Entry>) -> Result<CompressedPools, IndexError> {
    let old_len = u32::try_from(arena.len()).map_err(|_| IndexError::TooLarge)? as usize;
    let mut items: Vec<WalkItem<'_>> = Vec::with_capacity(entries.len());
    let mut uncompressed_text_bytes = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        let start = entry.start as usize;
        let end = entries
            .get(index + 1)
            .map_or(old_len, |next| next.start as usize);
        let path = &arena[start..end];
        uncompressed_text_bytes = uncompressed_text_bytes
            .checked_add(path.len())
            .ok_or(IndexError::TooLarge)?;
        let (dir, name) = split_path_parts(path);
        if name.is_empty() {
            continue;
        }
        items.push(WalkItem { dir, name });
    }

    items.sort_unstable_by(|left, right| {
        cmp_path_ci(left.dir, right.dir).then_with(|| cmp_path_ci(left.name, right.name))
    });

    let mut dirs: Vec<WalkDirEntry> = Vec::new();
    let mut dir_path_suffixes = String::new();
    let mut dir_checkpoints: Vec<DirCheckpoint> = Vec::new();
    let mut dir_checkpoint_paths = String::new();
    let mut file_codes: Vec<u8> = Vec::with_capacity(items.len().saturating_mul(2));
    let mut name_suffixes = String::new();
    let mut previous_dir: Option<&str> = None;
    let mut file_count = 0usize;

    let mut group_start = 0usize;
    while group_start < items.len() {
        let group_dir = items[group_start].dir;
        let mut group_end = group_start + 1;
        while group_end < items.len()
            && cmp_path_ci(items[group_end].dir, group_dir) == Ordering::Equal
        {
            group_end += 1;
        }

        let dir_index = u32::try_from(dirs.len()).map_err(|_| IndexError::TooLarge)?;
        if dirs.len() % DIR_CHECKPOINT_INTERVAL == 0 {
            let path_offset =
                u32::try_from(dir_checkpoint_paths.len()).map_err(|_| IndexError::TooLarge)?;
            let path_len = u32::try_from(group_dir.len()).map_err(|_| IndexError::TooLarge)?;
            dir_checkpoint_paths.push_str(group_dir);
            dir_checkpoints.push(DirCheckpoint {
                dir_index,
                path_offset,
                path_len,
            });
        }

        let path_prefix_len =
            previous_dir.map_or(0, |previous| common_prefix_len(previous, group_dir));
        let path_suffix = &group_dir[path_prefix_len..];
        let path_prefix_len = u16::try_from(path_prefix_len).map_err(|_| IndexError::TooLarge)?;
        let path_suffix_len = u16::try_from(path_suffix.len()).map_err(|_| IndexError::TooLarge)?;
        let path_suffix_offset =
            u32::try_from(dir_path_suffixes.len()).map_err(|_| IndexError::TooLarge)?;
        dir_path_suffixes.push_str(path_suffix);

        let code_offset = u32::try_from(file_codes.len()).map_err(|_| IndexError::TooLarge)?;
        let suffix_offset = u32::try_from(name_suffixes.len()).map_err(|_| IndexError::TooLarge)?;
        let first_file = u32::try_from(file_count).map_err(|_| IndexError::TooLarge)?;

        let mut previous: Option<&str> = None;
        let mut count = 0u32;
        for item in &items[group_start..group_end] {
            if let Some(previous) = previous {
                if cmp_path_ci(previous, item.name) == Ordering::Equal {
                    continue; // duplicate from overlapping roots
                }
            }
            let prefix_len = previous.map_or(0, |previous| common_prefix_len(previous, item.name));
            let suffix = &item.name[prefix_len..];
            if !encode_front_code(prefix_len, suffix.len(), &mut file_codes) {
                return Err(IndexError::TooLarge);
            }
            name_suffixes.push_str(suffix);
            previous = Some(item.name);
            count += 1;
        }
        file_count = file_count
            .checked_add(count as usize)
            .ok_or(IndexError::TooLarge)?;

        dirs.push(WalkDirEntry {
            code_offset,
            suffix_offset,
            first_file,
            file_count: count,
            path_prefix_len,
            path_suffix_len,
            path_suffix_offset,
        });
        previous_dir = Some(group_dir);
        group_start = group_end;
    }

    // Rayon shards grow geometrically while scanning. Trim the compressed
    // pools so the idle index holds only the memory it needs.
    dirs.shrink_to_fit();
    dir_path_suffixes.shrink_to_fit();
    dir_checkpoints.shrink_to_fit();
    dir_checkpoint_paths.shrink_to_fit();
    file_codes.shrink_to_fit();
    name_suffixes.shrink_to_fit();

    Ok(CompressedPools {
        dirs,
        dir_path_suffixes,
        dir_checkpoints,
        dir_checkpoint_paths,
        file_codes,
        name_suffixes,
        file_count,
        uncompressed_text_bytes,
    })
}

/// Case-insensitive ordering for full paths (ASCII fast path). Used for the
/// sorted entry table and for base-range prefix removal in the live index.
pub(crate) fn cmp_path_ci(left: &str, right: &str) -> Ordering {
    let mut left = left.bytes();
    let mut right = right.bytes();
    loop {
        match (left.next(), right.next()) {
            (Some(a), Some(b)) => {
                let a = a.to_ascii_lowercase();
                let b = b.to_ascii_lowercase();
                if a != b {
                    return a.cmp(&b);
                }
            }
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
        }
    }
}

fn merge_shards(mut left: Shard, right: Shard) -> Shard {
    if left.overflow || right.overflow {
        left.overflow = true;
        return left;
    }
    let Ok(base) = u32::try_from(left.arena.len()) else {
        left.overflow = true;
        return left;
    };
    if left.arena.len() as u64 + right.arena.len() as u64 > MAX_ARENA_BYTES as u64 {
        left.overflow = true;
        return left;
    }

    left.arena.reserve_exact(right.arena.len());
    left.entries.reserve_exact(right.entries.len());
    for mut entry in right.entries {
        entry.start += base;
        left.entries.push(entry);
    }
    left.arena.push_str(&right.arena);
    left.errors += right.errors;
    left
}

/// Byte length of the final path component, or `None` if the path has no name.
fn file_name_len(path: &str) -> Option<u32> {
    let name_start = path
        .as_bytes()
        .iter()
        .rposition(|&byte| byte == b'\\' || byte == b'/')
        .map_or(0, |index| index + 1);
    let len = path.len().checked_sub(name_start)?;
    if len == 0 {
        return None;
    }
    u32::try_from(len).ok()
}

/// File name (final path component) of an indexed full path.
pub(crate) fn file_name_of(path: &str) -> &str {
    let name_start = path
        .as_bytes()
        .iter()
        .rposition(|&byte| byte == b'\\' || byte == b'/')
        .map_or(0, |index| index + 1);
    &path[name_start..]
}

/// Match a file name using the same rules for the base index and live overlay.
pub(crate) fn match_file_name(
    name: &str,
    query: &str,
    mode: MatchMode,
    ascii_query: bool,
    lowered_query: &str,
) -> bool {
    if ascii_query {
        let query_bytes = query.as_bytes();
        match mode {
            MatchMode::Substring => contains_ignore_ascii_case(name, query_bytes),
            MatchMode::Prefix => starts_with_ignore_ascii_case(name, query_bytes),
        }
    } else {
        let lowered_name = name.to_lowercase();
        match mode {
            MatchMode::Substring => lowered_name.contains(lowered_query),
            MatchMode::Prefix => lowered_name.starts_with(lowered_query),
        }
    }
}

fn contains_ignore_ascii_case(haystack: &str, needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    let haystack = haystack.as_bytes();
    if needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.eq_ignore_ascii_case(needle))
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &[u8]) -> bool {
    let haystack = haystack.as_bytes();
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const FIXTURE_FILES: &[&str] = &[
        "alpha.txt",
        "my_alpha.md",
        "alphabet.txt",
        "Beta.LOG",
        r"sub\ALPHA_two.rs",
        r"sub\nested\Résumé.PDF",
    ];

    fn write_fixture() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temp dir");
        for relative in FIXTURE_FILES {
            let path = dir.path().join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&path, b"fixture").expect("write fixture file");
        }
        dir
    }

    fn file_names(paths: &[String]) -> Vec<String> {
        let mut names: Vec<String> = paths
            .iter()
            .map(|path| {
                Path::new(path)
                    .file_name()
                    .expect("file name")
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    fn fixture_index() -> (tempfile::TempDir, FileIndex) {
        let dir = write_fixture();
        let index = FileIndex::scan(dir.path()).expect("scan fixture");
        (dir, index)
    }

    #[test]
    fn scan_indexes_all_regular_files() {
        let (dir, index) = fixture_index();

        assert_eq!(index.len(), FIXTURE_FILES.len());
        assert!(!index.is_empty());
        assert_eq!(index.scan_errors(), 0);
        assert_eq!(index.root(), dir.path());

        let stats = index.stats();
        assert_eq!(stats.file_count, FIXTURE_FILES.len());
        assert_eq!(stats.scan_errors, 0);
        // Compressed layout: 4-byte front-coding code per file plus the small
        // directory table, instead of the old 8-byte full-path entries.
        assert!(stats.entry_bytes >= FIXTURE_FILES.len() * 4);
        assert!(stats.entry_bytes < FIXTURE_FILES.len() * 8 + 512);

        let expected_uncompressed: usize = FIXTURE_FILES
            .iter()
            .map(|relative| dir.path().join(relative).to_string_lossy().len())
            .sum();
        assert_eq!(stats.uncompressed_text_bytes, expected_uncompressed);
        // Front-coding stores directory prefixes once and only filename
        // suffixes, so stored text is strictly smaller than raw full paths.
        assert!(stats.arena_bytes < stats.uncompressed_text_bytes);
        assert!(index.estimated_memory_bytes() >= stats.arena_bytes + stats.entry_bytes);

        let paths: Vec<String> = index.paths().collect();
        assert_eq!(paths.len(), FIXTURE_FILES.len());
        for relative in FIXTURE_FILES {
            let expected = dir.path().join(relative).to_string_lossy().into_owned();
            assert!(paths.contains(&expected), "missing {expected}");
        }
    }

    #[test]
    fn entry_is_eight_bytes() {
        assert_eq!(std::mem::size_of::<Entry>(), 8);
    }

    #[test]
    fn substring_matching_is_case_insensitive_and_name_only() {
        let (_dir, index) = fixture_index();

        for query in ["alpha", "ALPHA", "lPh", "LPH"] {
            let results = index.search(query, MatchMode::Substring, 50);
            assert_eq!(results.total_matches, 4, "query {query:?}");
            assert!(!results.truncated, "query {query:?}");
            assert_eq!(
                file_names(&results.matches),
                ["ALPHA_two.rs", "alpha.txt", "alphabet.txt", "my_alpha.md"],
                "query {query:?}"
            );
        }

        let results = index.search("beta.log", MatchMode::Substring, 50);
        assert_eq!(file_names(&results.matches), ["Beta.LOG"]);

        let results = index.search("txt", MatchMode::Substring, 50);
        assert_eq!(file_names(&results.matches), ["alpha.txt", "alphabet.txt"]);

        let results = index.search("md", MatchMode::Substring, 50);
        assert_eq!(file_names(&results.matches), ["my_alpha.md"]);

        // Directory components are not part of the match.
        let results = index.search("sub", MatchMode::Substring, 50);
        assert_eq!(results.total_matches, 0);
        assert!(results.matches.is_empty());
        assert!(!results.truncated);
    }

    #[test]
    fn prefix_matching_is_case_insensitive() {
        let (_dir, index) = fixture_index();

        for query in ["alpha", "ALPHA", "AlPh"] {
            let results = index.search(query, MatchMode::Prefix, 50);
            assert_eq!(results.total_matches, 3, "query {query:?}");
            assert_eq!(
                file_names(&results.matches),
                ["ALPHA_two.rs", "alpha.txt", "alphabet.txt"],
                "query {query:?}"
            );
        }

        // "lph" is inside the names, but no file name starts with it.
        let results = index.search("lph", MatchMode::Prefix, 50);
        assert_eq!(results.total_matches, 0);
    }

    #[test]
    fn unicode_matching_is_case_insensitive() {
        let (_dir, index) = fixture_index();

        for query in ["résumé", "RÉSUMÉ", "Résumé"] {
            let results = index.search(query, MatchMode::Substring, 50);
            assert_eq!(results.total_matches, 1, "query {query:?}");
            assert_eq!(file_names(&results.matches), ["Résumé.PDF"]);
        }

        let results = index.search("RÉSUMÉ", MatchMode::Prefix, 50);
        assert_eq!(file_names(&results.matches), ["Résumé.PDF"]);

        // ASCII fast path still finds ASCII bytes inside a non-ASCII name.
        let results = index.search("sum", MatchMode::Substring, 50);
        assert_eq!(file_names(&results.matches), ["Résumé.PDF"]);
    }

    #[test]
    fn results_are_full_paths() {
        let (dir, index) = fixture_index();

        let results = index.search("beta", MatchMode::Substring, 50);
        assert_eq!(results.matches.len(), 1);
        assert_eq!(
            results.matches[0],
            dir.path().join("Beta.LOG").to_string_lossy()
        );

        let all = index.search("", MatchMode::Substring, 50);
        assert_eq!(all, SearchResults::default());
    }

    #[test]
    fn limit_truncates_matches_but_reports_exact_total() {
        let (_dir, index) = fixture_index();

        let results = index.search("alpha", MatchMode::Substring, 2);
        assert_eq!(results.matches.len(), 2);
        assert_eq!(results.total_matches, 4);
        assert!(results.truncated);

        let results = index.search("alpha", MatchMode::Substring, 10);
        assert_eq!(results.matches.len(), 4);
        assert_eq!(results.total_matches, 4);
        assert!(!results.truncated);

        let results = index.search("alpha", MatchMode::Substring, 0);
        assert!(results.matches.is_empty());
        assert_eq!(results.total_matches, 4);
        assert!(results.truncated);
    }

    #[test]
    fn zero_limit_counts_without_returning_matches() {
        let (_dir, index) = fixture_index();
        let results = index.search("beta", MatchMode::Prefix, 0);
        assert!(results.matches.is_empty());
        assert_eq!(results.total_matches, 1);
        assert!(results.truncated);
    }

    #[test]
    fn missing_root_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let missing = dir.path().join("does-not-exist");
        let err = FileIndex::scan(&missing).expect_err("missing root must fail");
        assert!(matches!(err, IndexError::RootUnavailable { .. }));
    }

    #[test]
    fn file_as_root_is_an_error() {
        let dir = tempfile::tempdir().expect("temp dir");
        let file = dir.path().join("single.txt");
        fs::write(&file, b"x").expect("write file");
        let err = FileIndex::scan(&file).expect_err("file root must fail");
        assert!(matches!(err, IndexError::RootNotDirectory(_)));
    }

    #[test]
    fn empty_directory_yields_empty_index() {
        let dir = tempfile::tempdir().expect("temp dir");
        let index = FileIndex::scan(dir.path()).expect("scan empty dir");
        assert!(index.is_empty());
        assert_eq!(index.stats().arena_bytes, 0);
        assert_eq!(
            index
                .search("anything", MatchMode::Substring, 10)
                .total_matches,
            0
        );
    }

    #[test]
    fn duplicate_queries_return_the_same_set() {
        let (_dir, index) = fixture_index();
        let first: BTreeSet<String> = index
            .search("alpha", MatchMode::Substring, 50)
            .matches
            .into_iter()
            .collect();
        let second: BTreeSet<String> = index
            .search("alpha", MatchMode::Substring, 50)
            .matches
            .into_iter()
            .collect();
        assert_eq!(first, second);
    }

    #[test]
    fn default_root_is_absolute() {
        assert!(default_root().is_absolute());
    }

    #[test]
    fn path_under_root_matches_directory_boundaries_case_insensitively() {
        let root = Path::new(r"C:\Users\me");
        assert!(path_under_root(r"C:\Users\me", root));
        assert!(path_under_root(r"c:\users\ME\Documents\a.txt", root));
        assert!(path_under_root(r"C:\Users\me\a.txt", root));
        assert!(!path_under_root(r"C:\Users\me2\a.txt", root));
        assert!(!path_under_root(r"C:\Users\other\a.txt", root));
        let drive = Path::new(r"C:\");
        assert!(path_under_root(r"C:\anything.txt", drive));
        assert!(!path_under_root(r"D:\anything.txt", drive));
    }

    #[test]
    fn multiple_roots_are_combined_and_overlaps_deduplicated() {
        let first = tempfile::tempdir().expect("first temp dir");
        let second = tempfile::tempdir().expect("second temp dir");
        fs::create_dir_all(first.path().join("sub")).expect("sub dir");
        fs::write(first.path().join("one.txt"), b"1").expect("write");
        fs::write(first.path().join("sub").join("two.txt"), b"2").expect("write");
        fs::write(second.path().join("three.txt"), b"3").expect("write");

        // Passing the first root twice, plus its child, must still yield only
        // the three unique files.
        let roots = vec![
            first.path().to_path_buf(),
            second.path().to_path_buf(),
            first.path().to_path_buf(),
            first.path().join("sub"),
        ];
        let index = FileIndex::scan_roots(&roots).expect("scan roots");
        assert_eq!(index.roots(), roots.as_slice());
        assert_eq!(index.root(), first.path());
        assert_eq!(index.len(), 3);
        assert_eq!(
            file_names(&index.search("t", MatchMode::Substring, 50).matches),
            ["one.txt", "three.txt", "two.txt"]
        );
    }

    #[test]
    fn empty_roots_are_rejected() {
        let err = FileIndex::scan_roots(&[]).expect_err("no roots must fail");
        assert!(matches!(err, IndexError::NoRoots));
    }

    #[test]
    fn scan_progress_reaches_file_count() {
        let dir = write_fixture();
        let progress = std::sync::atomic::AtomicU64::new(0);
        let index =
            FileIndex::scan_roots_with_progress(&[dir.path().to_path_buf()], Some(&progress))
                .expect("scan with progress");
        assert_eq!(
            progress.load(std::sync::atomic::Ordering::Relaxed),
            index.len() as u64
        );
    }

    #[test]
    fn entries_are_sorted_and_looked_up_case_insensitively() {
        let (dir, index) = fixture_index();
        let paths: Vec<String> = index.paths().collect();
        assert!(paths
            .windows(2)
            .all(|pair| cmp_path_ci(&pair[0], &pair[1]) == Ordering::Less));

        let beta = dir.path().join("Beta.LOG").to_string_lossy().into_owned();
        let found = index
            .find_entry_ci(&beta.to_uppercase())
            .expect("CI lookup");
        assert_eq!(index.path_at(found), beta);
        assert!(index.find_entry_ci("Z:\\no\\such\\file.txt").is_none());
    }

    #[test]
    fn common_prefix_never_splits_utf8_code_points() {
        // 'é' (C3 A9) and 'ê' (C3 AA) share one raw byte but no boundary-safe
        // prefix; the shared prefix must be zero.
        assert_eq!(common_prefix_len("é.txt", "ê.txt"), 0);
        assert_eq!(common_prefix_len("aé.txt", "aê.txt"), 1);
        assert_eq!(
            common_prefix_len("Résumé.pdf", "Résumé.txt"),
            "Résumé.".len()
        );
        assert_eq!(common_prefix_len("same", "same"), 4);

        // A front-coded chain over adjacent non-ASCII names decodes exactly.
        let names = ["é.txt", "ê.txt", "Résumé_2025.pdf", "Résumé_2026.pdf"];
        let mut pool = String::new();
        let mut codes = Vec::new();
        let mut previous = "";
        for name in names {
            let prefix = common_prefix_len(previous, name);
            let suffix = &name[prefix..];
            assert!(encode_front_code(prefix, suffix.len(), &mut codes));
            pool.push_str(suffix);
            previous = name;
        }
        let mut decoded = String::new();
        let mut code_pos = 0;
        let mut suffix_pos = 0;
        for name in names {
            assert!(decode_front_code(
                &mut decoded,
                &codes,
                &mut code_pos,
                &pool,
                &mut suffix_pos
            ));
            assert_eq!(decoded, name);
        }
        assert_eq!(code_pos, codes.len());
        assert_eq!(suffix_pos, pool.len());
    }

    #[test]
    fn front_code_helpers_roundtrip_sorted_names() {
        // Names are ordered the way the index stores them (case-insensitive).
        let names = [
            "Report_2025.pdf",
            "Report_2026.pdf",
            "Report_2026.txt",
            "Résumé.PDF",
            "Résumé.txt",
            "report_final.txt",
        ];
        let mut suffixes = String::new();
        let mut codes: Vec<u8> = Vec::new();
        let mut previous = "";
        for name in names {
            let prefix_len = common_prefix_len(previous, name);
            let suffix = &name[prefix_len..];
            assert!(encode_front_code(prefix_len, suffix.len(), &mut codes));
            suffixes.push_str(suffix);
            previous = name;
        }
        assert!(suffixes.len() < names.join("").len());
        // Varint codes: most names take 1 byte per length field (2 bytes/file).
        assert!(codes.len() < names.len() * 4);

        let mut decoded = String::new();
        let mut code_pos = 0usize;
        let mut suffix_pos = 0usize;
        for name in names {
            assert!(decode_front_code(
                &mut decoded,
                &codes,
                &mut code_pos,
                &suffixes,
                &mut suffix_pos
            ));
            assert_eq!(decoded, name);
        }
        assert_eq!(code_pos, codes.len());
        assert_eq!(suffix_pos, suffixes.len());
        // A (0, 0) code marks an empty slot without mutating the rolling buffer.
        let empty = [0u8, 0u8];
        let mut empty_pos = 0usize;
        assert!(!decode_front_code(
            &mut decoded,
            &empty,
            &mut empty_pos,
            &suffixes,
            &mut suffix_pos
        ));
        assert_eq!(empty_pos, 2);
        assert_eq!(decoded, names[names.len() - 1]);
        let mut overflow = Vec::new();
        assert!(!encode_front_code(
            usize::from(u16::MAX) + 1,
            0,
            &mut overflow
        ));
        assert!(overflow.is_empty());
    }

    #[test]
    fn compressed_walk_index_searches_reconstructs_and_honours_tombstones() {
        let dir = tempfile::tempdir().expect("temp dir");
        let docs = dir.path().join("Quarterly Reports");
        let nested = docs.join("archive");
        fs::create_dir_all(&nested).expect("create nested dir");
        let root_files = [
            "Quarterly_Report_2025.pdf",
            "Quarterly_Report_2026.pdf",
            "quarterly_report_2026.txt",
            "Résumé_2026.PDF",
            "Résumé_2026.txt",
        ];
        let nested_files = ["Quarterly_Report_2024.pdf", "Quarterly_Report_2024.txt"];
        for name in root_files {
            fs::write(docs.join(name), b"x").expect("write root fixture");
        }
        for name in nested_files {
            fs::write(nested.join(name), b"x").expect("write nested fixture");
        }

        let index = FileIndex::scan(dir.path()).expect("scan");
        assert_eq!(index.len(), root_files.len() + nested_files.len());
        let stats = index.stats();
        assert!(stats.arena_bytes < stats.uncompressed_text_bytes);

        // Round-trip every path exactly once.
        let paths: Vec<String> = index.paths().collect();
        assert_eq!(paths.len(), index.len());
        for name in root_files {
            let expected = docs.join(name).to_string_lossy().into_owned();
            assert!(paths.contains(&expected), "missing {expected}");
            let slot = index
                .find_entry_ci(&expected.to_uppercase())
                .unwrap_or_else(|| panic!("CI lookup failed for {expected}"));
            assert_eq!(index.path_at(slot), expected);
        }
        for name in nested_files {
            let expected = nested.join(name).to_string_lossy().into_owned();
            assert!(paths.contains(&expected), "missing {expected}");
            assert!(index.find_entry_ci(&expected).is_some());
        }

        // Substring and prefix searches are case-insensitive on compressed names.
        let all = index.search("quarterly_report_2026", MatchMode::Substring, 50);
        assert_eq!(all.total_matches, 2);
        let prefix = index.search("QUARTERLY_REPORT_2026", MatchMode::Prefix, 50);
        assert_eq!(prefix.total_matches, 2);
        let all_reports = index.search("quarterly_report", MatchMode::Substring, 50);
        assert_eq!(all_reports.total_matches, 5);
        let nested_only = index.search("2024", MatchMode::Substring, 50);
        assert_eq!(file_names(&nested_only.matches), nested_files);
        let unicode = index.search("RÉSUMÉ", MatchMode::Prefix, 50);
        assert_eq!(unicode.total_matches, 2);

        // Tombstones apply to reconstructed entries and do not shift later names.
        let mut tombstones = HashSet::new();
        assert_eq!(
            index.remove_tree_into(&nested.to_string_lossy(), &mut tombstones),
            2
        );
        let remaining =
            index.search_with_tombstones("quarterly_report", MatchMode::Substring, 50, &tombstones);
        assert_eq!(remaining.total_matches, 3);
        assert!(remaining
            .matches
            .iter()
            .all(|path| !path.contains("archive")));
    }

    #[test]
    fn front_coding_reduces_walk_index_memory_versus_uncompressed_baseline() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut relative_paths = Vec::new();
        let folders = [
            vec!["reports"],
            vec!["reports", "2025"],
            vec!["reports", "2026"],
        ];
        for folder in folders {
            let mut folder_path = dir.path().to_path_buf();
            for part in folder {
                folder_path.push(part);
            }
            fs::create_dir_all(&folder_path).expect("create folder");
            for index in 0..20 {
                let name = format!("quarterly_financial_report_{index:02}.pdf");
                fs::write(folder_path.join(&name), b"x").expect("write file");
                relative_paths.push(folder_path.join(name));
            }
        }
        let index = FileIndex::scan(dir.path()).expect("scan");
        assert_eq!(index.len(), relative_paths.len());

        let stats = index.stats();
        let uncompressed_text: usize = relative_paths
            .iter()
            .map(|path| path.to_string_lossy().len())
            .sum();
        assert_eq!(stats.uncompressed_text_bytes, uncompressed_text);
        // Old layout: full path text + one 8-byte Entry per file.
        let old_baseline = uncompressed_text + relative_paths.len() * 8;
        let new_memory = index.estimated_memory_bytes();
        assert!(
            stats.arena_bytes * 2 < stats.uncompressed_text_bytes,
            "compressed text {} should be far smaller than uncompressed {}",
            stats.arena_bytes,
            stats.uncompressed_text_bytes
        );
        assert!(
            new_memory < old_baseline,
            "new index memory {new_memory} should be below old baseline {old_baseline}"
        );

        // Deterministic roundtrip after compression.
        let paths: BTreeSet<String> = index.paths().collect();
        let expected: BTreeSet<String> = relative_paths
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect();
        assert_eq!(paths, expected);
    }
}
