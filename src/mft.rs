//! NTFS MFT fast path using `FSCTL_ENUM_USN_DATA`.
//!
//! # Memory layout
//!
//! A directory-walk index stores every full path (prefix included) per file.
//! The MFT index instead keeps:
//! * a compact directory tree (`DirNode` parent/child links + one copy of each
//!   directory component name) — full directory prefixes are reconstructed on
//!   demand instead of being stored per file;
//! * per-file name offsets (`u32`) and lengths (`u16`) in parallel arrays
//!   (6 bytes/file) plus one shared file-name pool;
//! * a sorted `(FRN -> directory id)` table for USN journal path resolution.
//!
//! Files are grouped by directory; directories are laid out breadth-first with
//! each directory's children contiguous and sorted, so directory lookup uses a
//! binary search per path component without any extra maps.
//!
//! # Build strategy
//!
//! `MFT_ENUM_DATA_V0` enumeration returns USN records, not full paths. The
//! builder runs three streaming passes over the volume:
//! 1. collect directory records and build the directory tree (FRN -> node);
//! 2. count files per in-scope directory and total name bytes (progress here);
//! 3. fill preallocated file slots and the name pool.
//!
//! Only directory FRNs are held in a `HashMap`; file records are never stored
//! in a per-file map, keeping peak memory close to the final index size.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::os::windows::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};

use thiserror::Error;
use tracing::info;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, GetVolumeInformationW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_SYSTEM, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, SYNCHRONIZE,
};
use windows::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL, MFT_ENUM_DATA_V0,
};
use windows::Win32::System::IO::DeviceIoControl;

use crate::config::IndexerMode;
use crate::indexer::{
    cmp_path_ci, common_prefix_len, decode_front_code, encode_front_code, match_file_name,
    IndexBase, IndexStats, SearchResults,
};
use crate::proto::MatchMode;

/// NTFS root directory's MFT record number (normalized FRN).
pub const NTFS_ROOT_FRN: u64 = 5;

/// Mask selecting the 48-bit MFT record number from a 64-bit file reference
/// number (the high 16 bits are the sequence number).
pub const FRN_RECORD_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

/// Directory attribute bit in `USN_RECORD_Vx.FileAttributes`.
pub const FILE_ATTRIBUTE_DIRECTORY_U32: u32 = FILE_ATTRIBUTE_DIRECTORY.0;
/// System attribute bit in `USN_RECORD_Vx.FileAttributes`.
pub const FILE_ATTRIBUTE_SYSTEM_U32: u32 = FILE_ATTRIBUTE_SYSTEM.0;

const INITIAL_ENUM_BUFFER_BYTES: usize = 64 * 1024;
const MAX_ENUM_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MFT_PROGRESS_LOG_INTERVAL: u64 = 100_000;
const NO_INDEX: u32 = u32::MAX;

const ERROR_ACCESS_DENIED_CODE: u32 = 5;
const ERROR_HANDLE_EOF_CODE: u32 = 38;
const ERROR_INSUFFICIENT_BUFFER_CODE: u32 = 122;
const ERROR_MORE_DATA_CODE: u32 = 234;

/// Normalize a 64-bit file reference number to its 48-bit MFT record number.
pub fn normalize_frn(file_reference: u64) -> u64 {
    file_reference & FRN_RECORD_MASK
}

/// Errors from NTFS volume probing, MFT enumeration, and index building.
#[derive(Debug, Error)]
pub enum MftError {
    #[error("root '{0}' is not on a local drive with a drive letter")]
    UnsupportedRoot(PathBuf),

    #[error("failed to read volume information for '{path}': {source}")]
    VolumeInfo {
        path: String,
        #[source]
        source: windows::core::Error,
    },

    #[error("volume '{path}' is not NTFS (filesystem: {filesystem})")]
    NotNtfs { path: String, filesystem: String },

    #[error("cannot open volume '{volume}': {source}")]
    OpenVolume {
        volume: String,
        #[source]
        source: windows::core::Error,
    },

    #[error(
        "USN/MFT access denied while {operation} (Administrator or LocalSystem required): {source}"
    )]
    AccessDenied {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("volume IOCTL '{operation}' failed: {source}")]
    Ioctl {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("enumeration buffer of {size} bytes is too small for a record")]
    BufferTooSmall { size: usize },

    #[error("MFT index exceeds 32-bit offset limits")]
    TooLarge,

    #[error("MFT index build was cancelled")]
    Cancelled,

    #[error("USN journal is unavailable: {0}")]
    JournalUnavailable(String),
}

impl MftError {
    /// Raw Win32 error code when the error wraps a Win32 API failure.
    pub fn win32_code(&self) -> Option<u32> {
        match self {
            Self::VolumeInfo { source, .. }
            | Self::OpenVolume { source, .. }
            | Self::AccessDenied { source, .. }
            | Self::Ioctl { source, .. } => win32_error_code(source),
            _ => None,
        }
    }

    /// True when Windows reported access denied (normally missing elevation).
    pub fn is_access_denied(&self) -> bool {
        matches!(self, Self::AccessDenied { .. })
            || self.win32_code() == Some(ERROR_ACCESS_DENIED_CODE)
    }
}

/// Extract a Win32 error code from a `windows::core::Error` created by
/// `HRESULT_FROM_WIN32` (the bindings' `.ok()` conversion).
pub(crate) fn win32_error_code(err: &windows::core::Error) -> Option<u32> {
    let hr = err.code().0 as u32;
    if hr & 0xFFFF_0000 == 0x8007_0000 {
        Some(hr & 0xFFFF)
    } else if hr & 0xFFFF_0000 == 0 {
        Some(hr)
    } else {
        None
    }
}

fn map_ioctl_error(operation: &'static str, source: windows::core::Error) -> MftError {
    if win32_error_code(&source) == Some(ERROR_ACCESS_DENIED_CODE) {
        MftError::AccessDenied { operation, source }
    } else {
        MftError::Ioctl { operation, source }
    }
}

/// One parsed `USN_RECORD_V2` or `USN_RECORD_V3` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsnRecord {
    /// Raw 64-bit file reference (for V3, the low 64 bits of the 128-bit id).
    pub file_reference: u64,
    /// Raw parent file reference (for V3, the low 64 bits).
    pub parent_reference: u64,
    pub usn: i64,
    pub reason: u32,
    pub file_attributes: u32,
    /// File name decoded from UTF-16 with lossy replacement.
    pub file_name: String,
}

impl UsnRecord {
    /// Normalized 48-bit record number of this file.
    pub fn record_number(&self) -> u64 {
        normalize_frn(self.file_reference)
    }

    /// Normalized 48-bit record number of the parent directory.
    pub fn parent_record_number(&self) -> u64 {
        normalize_frn(self.parent_reference)
    }

    /// True when the directory attribute bit is set.
    pub fn is_directory(&self) -> bool {
        self.file_attributes & FILE_ATTRIBUTE_DIRECTORY_U32 != 0
    }

    /// True when the system attribute bit is set.
    pub fn is_system(&self) -> bool {
        self.file_attributes & FILE_ATTRIBUTE_SYSTEM_U32 != 0
    }
}

fn read_u16(buffer: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        buffer.get(offset..offset + 2)?.try_into().ok()?,
    ))
}

fn read_u32(buffer: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        buffer.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn read_u64(buffer: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        buffer.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn read_i64(buffer: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        buffer.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn decode_file_name(buffer: &[u8], offset: usize, byte_len: usize) -> Option<String> {
    if byte_len % 2 != 0 {
        return None;
    }
    let bytes = buffer.get(offset..offset + byte_len)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// Parse one USN record at `offset`. Returns `(record_or_none, record_length)`
/// where `None` means a well-formed but unsupported major version (for example
/// V4 range-tracking records) that should be skipped.
fn parse_record_at(buffer: &[u8], offset: usize) -> Result<(Option<UsnRecord>, usize), ()> {
    let header = buffer.get(offset..offset + 8).ok_or(())?;
    let record_length = read_u32(header, 0).ok_or(())? as usize;
    if record_length < 8
        || offset
            .checked_add(record_length)
            .is_none_or(|end| end > buffer.len())
    {
        return Err(());
    }
    let major = read_u16(header, 4).ok_or(())?;
    let record = &buffer[offset..offset + record_length];

    let (file_reference, parent_reference, usn, reason, attrs, name_len, name_offset) = match major
    {
        2 => {
            if record_length < 60 {
                return Err(());
            }
            (
                read_u64(record, 8).ok_or(())?,
                read_u64(record, 16).ok_or(())?,
                read_i64(record, 24).ok_or(())?,
                read_u32(record, 40).ok_or(())?,
                read_u32(record, 52).ok_or(())?,
                read_u16(record, 56).ok_or(())? as usize,
                read_u16(record, 58).ok_or(())? as usize,
            )
        }
        3 => {
            if record_length < 76 {
                return Err(());
            }
            // FILE_ID_128 on NTFS carries the 64-bit file reference in its
            // low 8 bytes; the upper 8 bytes are zero.
            (
                read_u64(record, 8).ok_or(())?,
                read_u64(record, 24).ok_or(())?,
                read_i64(record, 40).ok_or(())?,
                read_u32(record, 56).ok_or(())?,
                read_u32(record, 68).ok_or(())?,
                read_u16(record, 72).ok_or(())? as usize,
                read_u16(record, 74).ok_or(())? as usize,
            )
        }
        _ => return Ok((None, record_length)),
    };

    if name_offset < 60 || name_len == 0 {
        return Err(());
    }
    let file_name = decode_file_name(record, name_offset, name_len).ok_or(())?;
    Ok((
        Some(UsnRecord {
            file_reference,
            parent_reference,
            usn,
            reason,
            file_attributes: attrs,
            file_name,
        }),
        record_length,
    ))
}

/// Parse the first record from a standalone buffer (used by tests).
pub fn parse_usn_record_at(buffer: &[u8]) -> Option<(UsnRecord, usize)> {
    match parse_record_at(buffer, 0) {
        Ok((Some(record), length)) => Some((record, length)),
        _ => None,
    }
}

/// Parse a packed buffer of USN records. Returns the parsed records and the
/// number of malformed/truncated records encountered (parsing stops at the
/// first malformed record to avoid looping on corrupt data).
pub fn parse_usn_records(buffer: &[u8]) -> (Vec<UsnRecord>, u64) {
    let mut records = Vec::new();
    let mut errors = 0u64;
    let mut offset = 0usize;
    while offset + 8 <= buffer.len() {
        match parse_record_at(buffer, offset) {
            Ok((Some(record), length)) => {
                records.push(record);
                offset += length;
            }
            Ok((None, length)) => offset += length,
            Err(()) => {
                errors += 1;
                break;
            }
        }
    }
    (records, errors)
}

/// `USN_JOURNAL_DATA_V0` fields needed by MFT/USN tailing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct UsnJournalInfo {
    pub journal_id: u64,
    pub first_usn: i64,
    pub next_usn: i64,
    pub lowest_valid_usn: i64,
    pub max_usn: i64,
    pub maximum_size: u64,
    pub allocation_delta: u64,
}

/// Parse a `USN_JOURNAL_DATA_V0` structure from a byte buffer.
pub fn parse_usn_journal_data(buffer: &[u8]) -> Option<UsnJournalInfo> {
    if buffer.len() < 56 {
        return None;
    }
    Some(UsnJournalInfo {
        journal_id: read_u64(buffer, 0)?,
        first_usn: read_i64(buffer, 8)?,
        next_usn: read_i64(buffer, 16)?,
        lowest_valid_usn: read_i64(buffer, 24)?,
        max_usn: read_i64(buffer, 32)?,
        maximum_size: read_u64(buffer, 40)?,
        allocation_delta: read_u64(buffer, 48)?,
    })
}

fn drive_letter(drive_root: &Path) -> Option<char> {
    let text = drive_root.to_string_lossy();
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' && bytes[0].is_ascii_alphabetic() {
        Some((bytes[0] as char).to_ascii_uppercase())
    } else {
        None
    }
}

/// Extract the drive root (`C:\`) for a local path, or `None` for UNC/device
/// paths without a drive letter.
pub fn drive_root_for_path(path: &Path) -> Option<PathBuf> {
    let absolute = std::path::absolute(path).ok()?;
    match absolute.components().next()? {
        Component::Prefix(prefix) => match prefix.kind() {
            std::path::Prefix::Disk(letter) | std::path::Prefix::VerbatimDisk(letter) => Some(
                PathBuf::from(format!("{}:\\", (letter as char).to_ascii_uppercase())),
            ),
            _ => None,
        },
        _ => None,
    }
}

/// Common drive root for all `roots`, or `None` when a root lacks a drive
/// letter or the roots span multiple drives.
pub fn drive_root_for_roots(roots: &[PathBuf]) -> Option<PathBuf> {
    let mut common: Option<PathBuf> = None;
    for root in roots {
        let drive = drive_root_for_path(root)?;
        match &common {
            Some(existing) if !existing.as_os_str().eq_ignore_ascii_case(drive.as_os_str()) => {
                return None
            }
            Some(_) => {}
            None => common = Some(drive),
        }
    }
    common
}

/// Filesystem name for the volume containing `root` via `GetVolumeInformationW`.
pub fn filesystem_for_root(root: &Path) -> Result<String, MftError> {
    let drive =
        drive_root_for_path(root).ok_or_else(|| MftError::UnsupportedRoot(root.to_path_buf()))?;
    let wide: Vec<u16> = drive
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut fs_buffer = [0u16; 64];
    unsafe {
        GetVolumeInformationW(
            PCWSTR(wide.as_ptr()),
            None,
            None,
            None,
            None,
            Some(&mut fs_buffer),
        )
    }
    .map_err(|source| MftError::VolumeInfo {
        path: drive.to_string_lossy().into_owned(),
        source,
    })?;
    let len = fs_buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(fs_buffer.len());
    Ok(String::from_utf16_lossy(&fs_buffer[..len]))
}

/// Result of probing a volume for MFT/USN suitability. Constructible in tests
/// so auto-selection can be verified without real volumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeInfo {
    pub drive_root: Option<PathBuf>,
    pub file_system: String,
    pub usn_available: bool,
    pub detail: String,
}

impl VolumeInfo {
    /// True when the volume filesystem name is NTFS.
    pub fn is_ntfs(&self) -> bool {
        self.file_system.eq_ignore_ascii_case("NTFS")
    }

    /// True when MFT enumeration + USN tailing can be selected.
    pub fn mft_available(&self) -> bool {
        self.drive_root.is_some() && self.is_ntfs() && self.usn_available
    }
}

/// Actual indexer mode after resolving [`IndexerMode`] against a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedIndexerMode {
    Mft,
    Walk,
}

impl ResolvedIndexerMode {
    /// `"mft"` or `"walk"` (value exposed in protocol/log fields).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mft => "mft",
            Self::Walk => "walk",
        }
    }
}

impl fmt::Display for ResolvedIndexerMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Pure strategy selection against a probed volume.
///
/// `Auto` and `Mft` both require an NTFS volume with working USN access;
/// otherwise they fall back to `Walk` so a missing privilege never leaves the
/// service without an index.
pub fn select_indexer_mode(requested: IndexerMode, info: &VolumeInfo) -> ResolvedIndexerMode {
    match requested {
        IndexerMode::Walk => ResolvedIndexerMode::Walk,
        IndexerMode::Auto | IndexerMode::Mft => {
            if info.mft_available() {
                ResolvedIndexerMode::Mft
            } else {
                ResolvedIndexerMode::Walk
            }
        }
    }
}

/// Probe `root`'s volume: drive root, filesystem name, and whether a volume
/// handle + `FSCTL_QUERY_USN_JOURNAL` succeed (which requires elevation).
pub fn probe_volume(root: &Path) -> VolumeInfo {
    let Some(drive_root) = drive_root_for_path(root) else {
        return VolumeInfo {
            drive_root: None,
            file_system: String::new(),
            usn_available: false,
            detail: format!("root '{}' has no drive letter", root.display()),
        };
    };
    let file_system = match filesystem_for_root(&drive_root) {
        Ok(name) => name,
        Err(err) => {
            return VolumeInfo {
                drive_root: Some(drive_root),
                file_system: String::new(),
                usn_available: false,
                detail: err.to_string(),
            }
        }
    };
    if !file_system.eq_ignore_ascii_case("NTFS") {
        return VolumeInfo {
            drive_root: Some(drive_root),
            file_system: file_system.clone(),
            usn_available: false,
            detail: format!("filesystem {file_system} is not NTFS"),
        };
    }
    match VolumeHandle::open(&drive_root) {
        Ok(handle) => match handle.query_usn_journal() {
            Ok(journal) => VolumeInfo {
                drive_root: Some(drive_root.clone()),
                file_system,
                usn_available: true,
                detail: format!(
                    "NTFS volume {} with USN journal id={:#x} next_usn={}",
                    drive_root.display(),
                    journal.journal_id,
                    journal.next_usn
                ),
            },
            Err(err) => VolumeInfo {
                drive_root: Some(drive_root),
                file_system,
                usn_available: false,
                detail: err.to_string(),
            },
        },
        Err(err) => VolumeInfo {
            drive_root: Some(drive_root),
            file_system,
            usn_available: false,
            detail: err.to_string(),
        },
    }
}

/// Owned volume handle (`\\.\C:`) opened with `FILE_READ_ATTRIBUTES | SYNCHRONIZE`.
pub(crate) struct VolumeHandle {
    handle: HANDLE,
}

// SAFETY: the handle is owned exclusively; moving it to the USN tailer thread
// or a blocking scan task transfers that ownership and calls are serialized.
unsafe impl Send for VolumeHandle {}

impl VolumeHandle {
    pub(crate) fn open(drive_root: &Path) -> Result<Self, MftError> {
        let Some(letter) = drive_letter(drive_root) else {
            return Err(MftError::UnsupportedRoot(drive_root.to_path_buf()));
        };
        let volume = format!(r"\\.\{letter}:");
        let wide: Vec<u16> = volume.encode_utf16().chain(std::iter::once(0)).collect();
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                // FILE_READ_ATTRIBUTES | SYNCHRONIZE are the documented
                // minimums for the USN FSCTLs; GENERIC_READ is also requested
                // because some controls (notably QUERY/READ_USN_JOURNAL)
                // reject an attributes-only handle even for elevated callers.
                GENERIC_READ.0 | FILE_READ_ATTRIBUTES.0 | SYNCHRONIZE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                None,
            )
        }
        .map_err(|source| {
            if win32_error_code(&source) == Some(ERROR_ACCESS_DENIED_CODE) {
                MftError::AccessDenied {
                    operation: "open volume handle",
                    source,
                }
            } else {
                MftError::OpenVolume { volume, source }
            }
        })?;
        Ok(Self { handle })
    }

    pub(crate) fn ioctl(
        &self,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, windows::core::Error> {
        let mut returned = 0u32;
        // SAFETY: input/output slices remain valid for the synchronous call;
        // the handle is a valid volume handle owned by this value.
        unsafe {
            DeviceIoControl(
                self.handle,
                code,
                if input.is_empty() {
                    None
                } else {
                    Some(input.as_ptr() as *const core::ffi::c_void)
                },
                u32::try_from(input.len()).unwrap_or(u32::MAX),
                Some(output.as_mut_ptr() as *mut core::ffi::c_void),
                u32::try_from(output.len()).unwrap_or(u32::MAX),
                Some(&mut returned),
                None,
            )
        }
        .map(|_| returned as usize)
    }

    pub(crate) fn query_usn_journal(&self) -> Result<UsnJournalInfo, MftError> {
        let mut output = vec![0u8; 128];
        let returned = self
            .ioctl(FSCTL_QUERY_USN_JOURNAL, &[], &mut output)
            .map_err(|source| map_ioctl_error("FSCTL_QUERY_USN_JOURNAL", source))?;
        let end = returned.min(output.len());
        parse_usn_journal_data(&output[..end]).ok_or_else(|| {
            MftError::JournalUnavailable(format!(
                "FSCTL_QUERY_USN_JOURNAL returned only {returned} bytes"
            ))
        })
    }
}

impl Drop for VolumeHandle {
    fn drop(&mut self) {
        // SAFETY: handle is owned by this value and closed exactly once.
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

/// A directory-walk independent, prefix-interned MFT index with front-coded
/// per-directory filename pools.
///
/// Within each directory, names are sorted case-insensitively and stored as a
/// 4-byte front-coding code (`prefix_len << 16 | suffix_len`) plus the suffix
/// in `name_suffixes`. Reconstructing a name only requires the previous name
/// in the same directory, so search decompresses one directory chunk at a time
/// with a single rolling `String` buffer.
pub struct MftIndex {
    roots: Vec<PathBuf>,
    volume_root: String,
    dirs: Vec<DirNode>,
    dir_names: String,
    dir_frns: Vec<DirFrn>,
    /// Varint front-coding codes `(prefix_len, suffix_len)` per file slot in
    /// directory chunk order; `(0, 0)` marks an empty slot.
    file_codes: Vec<u8>,
    /// Front-coded filename suffixes, grouped by directory in slot order.
    name_suffixes: String,
    file_count: usize,
    scan_errors: u64,
    /// Logical uncompressed filename bytes before front-coding.
    uncompressed_name_bytes: usize,
}

#[derive(Debug, Clone, Copy)]
struct DirNode {
    parent: u32,
    name_offset: u32,
    name_len: u32,
    first_child: u32,
    child_count: u32,
    first_file: u32,
    file_count: u32,
    /// Start offset of this directory's file-name suffixes in `name_suffixes`.
    file_pool_offset: u32,
    /// Start offset of this directory's varint codes in `file_codes`.
    file_code_offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DirFrn {
    frn: u64,
    dir_id: u32,
}

#[derive(Debug, Clone, Copy)]
struct RawDir {
    parent_frn: u64,
    name_offset: u32,
    name_len: u32,
    first_child: u32,
    next_sibling: u32,
}

impl MftIndex {
    /// Build an index directly from synthetic records (tests and offline tools).
    /// `roots` restricts the file set; an empty slice means the whole volume.
    pub fn from_records(
        records: &[UsnRecord],
        volume_root: &str,
        roots: &[PathBuf],
    ) -> Result<Self, MftError> {
        let mut builder = MftBuilder::new(volume_root, roots);
        for record in records {
            if record.is_directory() {
                builder.add_directory_record(record);
            }
        }
        builder.finish_directories()?;
        for record in records {
            if !record.is_directory() {
                builder.count_file_record(record, None);
            }
        }
        builder.prepare_files()?;
        for record in records {
            if !record.is_directory() {
                builder.fill_file_record(record);
            }
        }
        builder.finish(0)
    }

    /// Enumerate the volume MFT and build a compact index for files under `roots`.
    ///
    /// Requires the volume handle and USN journal access (Administrator or
    /// LocalSystem). `cancel` is polled between enumeration buffers and allows
    /// the USN tailer or engine to abort a rebuild promptly on shutdown.
    pub fn scan_volume(
        drive_root: &Path,
        roots: &[PathBuf],
        progress: Option<&AtomicU64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<Self, MftError> {
        let filesystem = filesystem_for_root(drive_root)?;
        if !filesystem.eq_ignore_ascii_case("NTFS") {
            return Err(MftError::NotNtfs {
                path: drive_root.to_string_lossy().into_owned(),
                filesystem,
            });
        }
        let volume_root = format!("{}:\\", drive_letter(drive_root).unwrap_or('C'));
        let handle = VolumeHandle::open(drive_root)?;
        let mut builder = MftBuilder::new(&volume_root, roots);

        info!(volume = %drive_root.display(), "MFT enumeration pass 1/3: directories");
        let mut parse_errors = enumerate_volume(&handle, cancel, |record| {
            if record.is_directory() {
                builder.add_directory_record(record);
            }
        })?;
        builder.finish_directories()?;
        info!(
            directories = builder.dirs.len(),
            reachable_dirs = builder.frn_to_dir.len(),
            "MFT directory tree built"
        );

        info!(volume = %drive_root.display(), "MFT enumeration pass 2/3: count files");
        parse_errors = parse_errors.saturating_add(enumerate_volume(&handle, cancel, |record| {
            if !record.is_directory() {
                builder.count_file_record(record, progress);
            }
        })?);
        builder.prepare_files()?;

        info!(volume = %drive_root.display(), "MFT enumeration pass 3/3: fill files");
        parse_errors = parse_errors.saturating_add(enumerate_volume(&handle, cancel, |record| {
            if !record.is_directory() {
                builder.fill_file_record(record);
            }
        })?);
        builder.finish(parse_errors)
    }

    fn dir_name(&self, dir_id: u32) -> &str {
        let node = &self.dirs[dir_id as usize];
        let start = node.name_offset as usize;
        let end = start + node.name_len as usize;
        &self.dir_names[start..end]
    }

    /// Full path of a directory, always ending with a separator (`C:\dir\`).
    /// The volume root returns the volume prefix (`C:\`).
    fn dir_path_with_separator(&self, dir_id: u32) -> String {
        if dir_id == 0 {
            return self.volume_root.clone();
        }
        let mut components: Vec<&str> = Vec::new();
        let mut current = dir_id;
        let mut guard = 0usize;
        while current != 0 && guard < 4096 {
            let node = &self.dirs[current as usize];
            let name = self.dir_name(current);
            if !name.is_empty() {
                components.push(name);
            }
            current = node.parent;
            guard += 1;
        }
        let mut capacity =
            self.volume_root.len() + components.iter().map(|c| c.len() + 1).sum::<usize>();
        capacity = capacity.max(self.volume_root.len());
        let mut path = String::with_capacity(capacity);
        path.push_str(&self.volume_root);
        for component in components.iter().rev() {
            path.push_str(component);
            path.push('\\');
        }
        path
    }

    fn find_child_ci(&self, parent: u32, component: &str) -> Option<u32> {
        let node = &self.dirs[parent as usize];
        let mut low = node.first_child;
        let mut high = node.first_child + node.child_count;
        while low < high {
            let mid = low + (high - low) / 2;
            match cmp_path_ci(self.dir_name(mid), component) {
                Ordering::Less => low = mid + 1,
                Ordering::Greater => high = mid,
                Ordering::Equal => return Some(mid),
            }
        }
        if !component.is_ascii() {
            let target = component.to_lowercase();
            for child in node.first_child..node.first_child + node.child_count {
                if self.dir_name(child).to_lowercase() == target {
                    return Some(child);
                }
            }
        }
        None
    }

    /// Find a directory node by full path (case-insensitive).
    fn find_dir_ci(&self, dir_path: &str) -> Option<u32> {
        let trimmed = dir_path.trim_end_matches(['\\', '/']);
        let volume_trimmed = self.volume_root.trim_end_matches(['\\', '/']);
        if trimmed.eq_ignore_ascii_case(volume_trimmed) {
            return Some(0);
        }
        let relative_owned: String;
        let relative: &str = if dir_path.is_ascii() && self.volume_root.is_ascii() {
            if dir_path.len() < self.volume_root.len()
                || !dir_path.as_bytes()[..self.volume_root.len()]
                    .eq_ignore_ascii_case(self.volume_root.as_bytes())
            {
                return None;
            }
            &dir_path[self.volume_root.len()..]
        } else {
            let lower_path = dir_path.to_lowercase();
            let lower_root = self.volume_root.to_lowercase();
            if !lower_path.starts_with(&lower_root) {
                return None;
            }
            relative_owned = lower_path[lower_root.len()..].to_owned();
            &relative_owned
        };

        let mut current = 0u32;
        for component in relative
            .split(['\\', '/'])
            .filter(|component| !component.is_empty())
        {
            current = self.find_child_ci(current, component)?;
        }
        Some(current)
    }

    /// Decode the names of one directory lazily into one rolling buffer.
    /// The callback receives `(slot, reconstructed_name)` and returns `false`
    /// to stop iteration early.
    fn visit_dir_names(&self, dir_id: u32, mut visit: impl FnMut(usize, &str) -> bool) {
        let Some(node) = self.dirs.get(dir_id as usize) else {
            return;
        };
        let start = node.first_file as usize;
        let end = start.saturating_add(node.file_count as usize);
        let mut code_pos = node.file_code_offset as usize;
        let mut suffix_pos = node.file_pool_offset as usize;
        let mut name = String::new();
        for slot in start..end {
            if !decode_front_code(
                &mut name,
                &self.file_codes,
                &mut code_pos,
                &self.name_suffixes,
                &mut suffix_pos,
            ) {
                continue;
            }
            if !visit(slot, &name) {
                break;
            }
        }
    }

    /// Reconstruct the name at `slot` by decoding from the start of its
    /// directory chunk.
    fn name_at_slot(&self, slot: usize) -> Option<String> {
        if self.dirs.is_empty() || self.file_count == 0 {
            return None;
        }
        let after = self
            .dirs
            .partition_point(|dir| dir.first_file as usize <= slot);
        if after == 0 {
            return None;
        }
        let node = &self.dirs[after - 1];
        let offset = slot.checked_sub(node.first_file as usize)?;
        if offset >= node.file_count as usize {
            return None;
        }
        let mut name = String::new();
        let mut code_pos = node.file_code_offset as usize;
        let mut suffix_pos = node.file_pool_offset as usize;
        for index in 0..=offset {
            let decoded = decode_front_code(
                &mut name,
                &self.file_codes,
                &mut code_pos,
                &self.name_suffixes,
                &mut suffix_pos,
            );
            if index == offset {
                return decoded.then_some(name);
            }
        }
        None
    }

    fn file_path_at_slot(&self, dir_id: u32, slot: usize) -> Option<String> {
        let name = self.name_at_slot(slot)?;
        Some(format!("{}{}", self.dir_path_with_separator(dir_id), name))
    }

    fn contains_slot(&self, tombstone: &HashSet<usize>, slot: usize) -> bool {
        tombstone.contains(&slot)
    }
}

impl fmt::Debug for MftIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MftIndex")
            .field("roots", &self.roots)
            .field("volume_root", &self.volume_root)
            .field("directories", &self.dirs.len())
            .field("files", &self.file_count)
            .field("name_suffix_bytes", &self.name_suffixes.len())
            .field("uncompressed_name_bytes", &self.uncompressed_name_bytes)
            .field("scan_errors", &self.scan_errors)
            .finish()
    }
}

impl IndexBase for MftIndex {
    fn len(&self) -> usize {
        self.file_count
    }

    fn find_entry_ci(&self, path: &str) -> Option<usize> {
        let separator = path.rfind(['\\', '/'])?;
        let name = &path[separator + 1..];
        if name.is_empty() {
            return None;
        }
        let parent_text = if separator < self.volume_root.len() {
            &path[..self.volume_root.len().min(path.len())]
        } else {
            &path[..separator]
        };
        let dir_id = self.find_dir_ci(parent_text)?;
        let mut found = None;
        self.visit_dir_names(dir_id, |slot, candidate| {
            let equal = cmp_path_ci(candidate, name) == Ordering::Equal
                || (!name.is_ascii() && candidate.to_lowercase() == name.to_lowercase());
            if equal {
                found = Some(slot);
                return false;
            }
            true
        });
        found
    }

    fn search_with_tombstones(
        &self,
        query: &str,
        mode: MatchMode,
        limit: usize,
        tombstones: &HashSet<usize>,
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

        for dir_id in 0..self.dirs.len() as u32 {
            let mut dir_path: Option<String> = None;
            let mut full_matches = 0u64;
            let mut dir_matches: Vec<String> = Vec::new();
            let mut keep_collecting = |slot: usize, name: &str| -> bool {
                if self.contains_slot(tombstones, slot) {
                    return true;
                }
                if match_file_name(name, query, mode, ascii_query, &lowered_query) {
                    full_matches += 1;
                    if matches.len() + dir_matches.len() < limit {
                        let prefix =
                            dir_path.get_or_insert_with(|| self.dir_path_with_separator(dir_id));
                        dir_matches.push(format!("{prefix}{name}"));
                    }
                }
                true
            };
            self.visit_dir_names(dir_id, &mut keep_collecting);
            total_matches += full_matches;
            match matches.len() + dir_matches.len() {
                len if len <= limit => matches.extend(dir_matches),
                _ => {
                    let room = limit.saturating_sub(matches.len());
                    matches.extend(dir_matches.into_iter().take(room));
                }
            }
        }

        SearchResults {
            truncated: total_matches > matches.len() as u64,
            matches,
            total_matches,
        }
    }

    fn remove_tree_into(&self, dir_path: &str, tombstones: &mut HashSet<usize>) -> usize {
        let Some(root_dir) = self.find_dir_ci(dir_path) else {
            return 0;
        };
        let mut removed = 0usize;
        let mut stack = vec![root_dir];
        let mut guard = 0usize;
        while let Some(dir_id) = stack.pop() {
            guard += 1;
            if guard > self.dirs.len().saturating_add(1) {
                break;
            }
            let node = &self.dirs[dir_id as usize];
            self.visit_dir_names(dir_id, |slot, _| {
                if tombstones.insert(slot) {
                    removed += 1;
                }
                true
            });
            for child in node.first_child..node.first_child + node.child_count {
                stack.push(child);
            }
        }
        removed
    }

    fn first_path(&self) -> Option<String> {
        for (dir_id, node) in self.dirs.iter().enumerate() {
            let start = node.first_file as usize;
            let end = start + node.file_count as usize;
            for slot in start..end {
                if let Some(path) = self.file_path_at_slot(dir_id as u32, slot) {
                    return Some(path);
                }
            }
        }
        None
    }

    fn stats(&self) -> IndexStats {
        IndexStats {
            file_count: self.file_count,
            arena_bytes: self.name_suffixes.len() + self.dir_names.len(),
            entry_bytes: self.file_codes.len()
                + self.dirs.len() * std::mem::size_of::<DirNode>()
                + self.dir_frns.len() * std::mem::size_of::<DirFrn>(),
            dir_path_bytes: self.dir_names.len(),
            name_suffix_bytes: self.name_suffixes.len(),
            uncompressed_text_bytes: self.uncompressed_name_bytes + self.dir_names.len(),
            scan_errors: self.scan_errors,
        }
    }

    fn estimated_memory_bytes(&self) -> usize {
        self.name_suffixes.capacity()
            + self.dir_names.capacity()
            + self.file_codes.capacity()
            + self.dirs.capacity() * std::mem::size_of::<DirNode>()
            + self.dir_frns.capacity() * std::mem::size_of::<DirFrn>()
            + std::mem::size_of::<Self>()
            + self
                .roots
                .iter()
                .map(|root| root.as_os_str().len())
                .sum::<usize>()
    }

    fn is_mft(&self) -> bool {
        true
    }

    fn dir_path_by_frn(&self, frn: u64) -> Option<String> {
        let needle = normalize_frn(frn);
        let index = self
            .dir_frns
            .binary_search_by_key(&needle, |entry| entry.frn)
            .ok()?;
        Some(self.dir_path_with_separator(self.dir_frns[index].dir_id))
    }
}

fn enumerate_volume<F>(
    handle: &VolumeHandle,
    cancel: Option<&AtomicBool>,
    mut on_record: F,
) -> Result<u64, MftError>
where
    F: FnMut(&UsnRecord),
{
    let mut buffer_size = INITIAL_ENUM_BUFFER_BYTES;
    let mut start_frn = 0u64;
    let mut parse_errors = 0u64;

    loop {
        if cancel.is_some_and(|flag| flag.load(AtomicOrdering::Relaxed)) {
            return Err(MftError::Cancelled);
        }
        let input = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: start_frn,
            LowUsn: 0,
            HighUsn: i64::MAX,
        };
        // SAFETY: MFT_ENUM_DATA_V0 is repr(C) and the slice lives for the call.
        let input_bytes = unsafe {
            std::slice::from_raw_parts(
                &input as *const MFT_ENUM_DATA_V0 as *const u8,
                std::mem::size_of::<MFT_ENUM_DATA_V0>(),
            )
        };
        let mut output = vec![0u8; buffer_size];
        match handle.ioctl(FSCTL_ENUM_USN_DATA, input_bytes, &mut output) {
            Ok(returned) => {
                if returned < 8 {
                    break;
                }
                let returned = returned.min(output.len());
                let Some(next_frn) = read_u64(&output, 0) else {
                    break;
                };
                let (records, errors) = parse_usn_records(&output[8..returned]);
                parse_errors = parse_errors.saturating_add(errors);
                for record in &records {
                    on_record(record);
                }
                if next_frn == start_frn {
                    break;
                }
                start_frn = next_frn;
            }
            Err(source) => match win32_error_code(&source) {
                Some(ERROR_HANDLE_EOF_CODE) => break,
                Some(ERROR_INSUFFICIENT_BUFFER_CODE) | Some(ERROR_MORE_DATA_CODE) => {
                    if buffer_size >= MAX_ENUM_BUFFER_BYTES {
                        return Err(MftError::BufferTooSmall { size: buffer_size });
                    }
                    buffer_size = (buffer_size * 2).min(MAX_ENUM_BUFFER_BYTES);
                }
                _ => return Err(map_ioctl_error("FSCTL_ENUM_USN_DATA", source)),
            },
        }
    }
    Ok(parse_errors)
}

/// Streaming builder behind [`MftIndex::scan_volume`] and [`MftIndex::from_records`].
struct MftBuilder {
    volume_root: String,
    roots: Vec<PathBuf>,
    raw_dirs: Vec<RawDir>,
    raw_frns: Vec<u64>,
    raw_names: String,
    raw_frn_to_index: HashMap<u64, u32>,
    /// Reachable normalized directory FRN -> final directory id (after pass 1).
    frn_to_dir: HashMap<u64, u32>,
    dirs: Vec<DirNode>,
    dir_names: String,
    dir_frns: Vec<DirFrn>,
    in_scope: Vec<bool>,
    counts: Vec<u32>,
    total_files: usize,
    total_name_bytes: usize,
    cursor: Vec<u32>,
    offsets: Vec<u32>,
    lengths: Vec<u16>,
    file_names: String,
    filled_files: usize,
    directories_finalized: bool,
    files_prepared: bool,
    overflow: bool,
}

impl MftBuilder {
    fn new(volume_root: &str, roots: &[PathBuf]) -> Self {
        let mut volume_root = volume_root.to_owned();
        if !volume_root.ends_with(['\\', '/']) {
            volume_root.push('\\');
        }
        let mut raw_frn_to_index = HashMap::new();
        // Synthetic NTFS root directory (record 5); its name is the drive prefix.
        raw_frn_to_index.insert(NTFS_ROOT_FRN, 0u32);
        Self {
            volume_root,
            roots: roots.to_vec(),
            raw_dirs: vec![RawDir {
                parent_frn: NTFS_ROOT_FRN,
                name_offset: 0,
                name_len: 0,
                first_child: NO_INDEX,
                next_sibling: NO_INDEX,
            }],
            raw_frns: vec![NTFS_ROOT_FRN],
            raw_names: String::new(),
            raw_frn_to_index,
            frn_to_dir: HashMap::new(),
            dirs: Vec::new(),
            dir_names: String::new(),
            dir_frns: Vec::new(),
            in_scope: Vec::new(),
            counts: Vec::new(),
            total_files: 0,
            total_name_bytes: 0,
            cursor: Vec::new(),
            offsets: Vec::new(),
            lengths: Vec::new(),
            file_names: String::new(),
            filled_files: 0,
            directories_finalized: false,
            files_prepared: false,
            overflow: false,
        }
    }

    fn add_directory_record(&mut self, record: &UsnRecord) {
        if self.overflow || record.file_name.is_empty() {
            return;
        }
        let frn = record.record_number();
        if frn == NTFS_ROOT_FRN {
            return;
        }
        let parent_frn = record.parent_record_number();
        let Ok(name_offset) = u32::try_from(self.raw_names.len()) else {
            self.overflow = true;
            return;
        };
        let Ok(name_len) = u32::try_from(record.file_name.len()) else {
            self.overflow = true;
            return;
        };
        if (name_offset as u64) + (name_len as u64) > u32::MAX as u64 {
            self.overflow = true;
            return;
        }
        if let Some(&existing) = self.raw_frn_to_index.get(&frn) {
            if existing != 0 {
                self.raw_names.push_str(&record.file_name);
                let raw = &mut self.raw_dirs[existing as usize];
                raw.parent_frn = parent_frn;
                raw.name_offset = name_offset;
                raw.name_len = name_len;
            }
            return;
        }
        let Ok(raw_index) = u32::try_from(self.raw_dirs.len()) else {
            self.overflow = true;
            return;
        };
        self.raw_names.push_str(&record.file_name);
        self.raw_dirs.push(RawDir {
            parent_frn,
            name_offset,
            name_len,
            first_child: NO_INDEX,
            next_sibling: NO_INDEX,
        });
        self.raw_frns.push(frn);
        self.raw_frn_to_index.insert(frn, raw_index);
    }

    fn finish_directories(&mut self) -> Result<(), MftError> {
        if self.directories_finalized {
            return Ok(());
        }
        if self.overflow {
            return Err(MftError::TooLarge);
        }

        // Link raw children into parent sibling lists. Nodes whose parent FRN
        // is missing, or which form a cycle disconnected from the root, simply
        // remain unreachable from raw node 0 and are dropped by the BFS below.
        for raw_index in 1..self.raw_dirs.len() {
            let parent_frn = self.raw_dirs[raw_index].parent_frn;
            if let Some(&parent_raw) = self.raw_frn_to_index.get(&parent_frn) {
                if parent_raw as usize != raw_index {
                    let previous_first = self.raw_dirs[parent_raw as usize].first_child;
                    self.raw_dirs[raw_index].next_sibling = previous_first;
                    self.raw_dirs[parent_raw as usize].first_child = raw_index as u32;
                }
            }
        }

        let raw_count = self.raw_dirs.len();
        let mut raw_to_final = vec![NO_INDEX; raw_count];
        raw_to_final[0] = 0;

        let mut dirs = Vec::with_capacity(raw_count.min(1 << 20));
        dirs.push(DirNode {
            parent: 0,
            name_offset: 0,
            name_len: 0,
            first_child: 0,
            child_count: 0,
            first_file: 0,
            file_count: 0,
            file_pool_offset: 0,
            file_code_offset: 0,
        });
        let mut dir_names = String::with_capacity(self.raw_names.len());
        let mut dir_frns = Vec::with_capacity(raw_count.min(1 << 20));
        dir_frns.push(DirFrn {
            frn: NTFS_ROOT_FRN,
            dir_id: 0,
        });

        let mut queue: VecDeque<u32> = VecDeque::new();
        queue.push_back(0);
        let mut children: Vec<u32> = Vec::new();

        while let Some(parent_raw) = queue.pop_front() {
            children.clear();
            let mut next = self.raw_dirs[parent_raw as usize].first_child;
            let mut link_guard = 0usize;
            while next != NO_INDEX && link_guard <= self.raw_dirs.len() {
                children.push(next);
                next = self.raw_dirs[next as usize].next_sibling;
                link_guard += 1;
            }
            {
                let raw_dirs = &self.raw_dirs;
                let raw_names = &self.raw_names;
                children.sort_unstable_by(|&left, &right| {
                    let left_dir = &raw_dirs[left as usize];
                    let right_dir = &raw_dirs[right as usize];
                    let left_name = &raw_names[left_dir.name_offset as usize
                        ..(left_dir.name_offset + left_dir.name_len) as usize];
                    let right_name = &raw_names[right_dir.name_offset as usize
                        ..(right_dir.name_offset + right_dir.name_len) as usize];
                    cmp_path_ci(left_name, right_name)
                });
            }

            let parent_final = raw_to_final[parent_raw as usize];
            let first_child = u32::try_from(dirs.len()).map_err(|_| MftError::TooLarge)?;
            let child_count = u32::try_from(children.len()).map_err(|_| MftError::TooLarge)?;
            for &child_raw in &children {
                let raw = &self.raw_dirs[child_raw as usize];
                let name = &self.raw_names
                    [raw.name_offset as usize..(raw.name_offset + raw.name_len) as usize];
                let name_offset = u32::try_from(dir_names.len()).map_err(|_| MftError::TooLarge)?;
                dir_names.push_str(name);
                let new_id = u32::try_from(dirs.len()).map_err(|_| MftError::TooLarge)?;
                raw_to_final[child_raw as usize] = new_id;
                dirs.push(DirNode {
                    parent: parent_final,
                    name_offset,
                    name_len: raw.name_len,
                    first_child: 0,
                    child_count: 0,
                    first_file: 0,
                    file_count: 0,
                    file_pool_offset: 0,
                    file_code_offset: 0,
                });
                dir_frns.push(DirFrn {
                    frn: self.raw_frns[child_raw as usize],
                    dir_id: new_id,
                });
            }
            let parent_node = &mut dirs[parent_final as usize];
            parent_node.first_child = first_child;
            parent_node.child_count = child_count;
            queue.extend(children.iter().copied());
        }

        dir_frns.sort_unstable_by_key(|entry| entry.frn);

        // Compute which reachable directories are under the configured roots.
        let mut in_scope = vec![false; dirs.len()];
        if self.roots.is_empty() {
            in_scope.fill(true);
        } else {
            for root in &self.roots {
                let root_text = root.to_string_lossy();
                if let Some(root_id) = find_dir_in(&dirs, &dir_names, &self.volume_root, &root_text)
                {
                    let mut stack = vec![root_id];
                    while let Some(dir_id) = stack.pop() {
                        if !in_scope[dir_id as usize] {
                            in_scope[dir_id as usize] = true;
                            let node = &dirs[dir_id as usize];
                            for child in node.first_child..node.first_child + node.child_count {
                                stack.push(child);
                            }
                        }
                    }
                }
            }
        }

        // Convert FRN -> raw index into FRN -> final directory id, dropping
        // unreachable/orphan/cyclic directories and freeing pass-1 buffers.
        let mut frn_to_dir = HashMap::with_capacity(self.raw_frn_to_index.len());
        for (frn, raw_index) in self.raw_frn_to_index.drain() {
            let final_id = raw_to_final[raw_index as usize];
            if final_id != NO_INDEX {
                frn_to_dir.insert(frn, final_id);
            }
        }
        self.raw_frn_to_index = HashMap::new();
        self.raw_dirs = Vec::new();
        self.raw_frns = Vec::new();
        self.raw_names = String::new();
        self.frn_to_dir = frn_to_dir;
        self.counts = vec![0u32; dirs.len()];
        self.dirs = dirs;
        self.dir_names = dir_names;
        self.dir_frns = dir_frns;
        self.in_scope = in_scope;
        self.directories_finalized = true;
        Ok(())
    }

    fn count_file_record(&mut self, record: &UsnRecord, progress: Option<&AtomicU64>) -> bool {
        if self.overflow || !self.directories_finalized {
            return false;
        }
        if record.file_attributes & (FILE_ATTRIBUTE_DIRECTORY_U32 | FILE_ATTRIBUTE_SYSTEM_U32) != 0
            || record.file_name.is_empty()
        {
            return false;
        }
        let Some(&dir_id) = self.frn_to_dir.get(&record.parent_record_number()) else {
            return false;
        };
        if !self.in_scope[dir_id as usize] {
            return false;
        }
        let Some(count) = self.counts[dir_id as usize].checked_add(1) else {
            self.overflow = true;
            return false;
        };
        let Some(total_files) = self.total_files.checked_add(1) else {
            self.overflow = true;
            return false;
        };
        let Some(total_bytes) = self.total_name_bytes.checked_add(record.file_name.len()) else {
            self.overflow = true;
            return false;
        };
        if total_files > u32::MAX as usize || total_bytes > u32::MAX as usize {
            self.overflow = true;
            return false;
        }
        self.counts[dir_id as usize] = count;
        self.total_files = total_files;
        self.total_name_bytes = total_bytes;
        if let Some(progress) = progress {
            progress.fetch_add(1, AtomicOrdering::Relaxed);
        }
        if total_files as u64 % MFT_PROGRESS_LOG_INTERVAL == 0 {
            info!(files = total_files, "MFT enumeration progress");
        }
        true
    }

    fn prepare_files(&mut self) -> Result<(), MftError> {
        if self.overflow {
            return Err(MftError::TooLarge);
        }
        if !self.directories_finalized {
            return Err(MftError::JournalUnavailable(
                "file preparation before directory finalization".to_owned(),
            ));
        }
        if self.files_prepared {
            return Ok(());
        }
        let mut cursor = vec![0u32; self.dirs.len()];
        let mut position = 0usize;
        for (index, node) in self.dirs.iter_mut().enumerate() {
            let first = u32::try_from(position).map_err(|_| MftError::TooLarge)?;
            node.first_file = first;
            node.file_count = self.counts[index];
            cursor[index] = first;
            position = position
                .checked_add(self.counts[index] as usize)
                .ok_or(MftError::TooLarge)?;
        }
        if position != self.total_files
            || self.total_files > u32::MAX as usize
            || self.total_name_bytes > u32::MAX as usize
        {
            return Err(MftError::TooLarge);
        }
        self.offsets = vec![0u32; self.total_files];
        self.lengths = vec![0u16; self.total_files];
        self.file_names = String::with_capacity(self.total_name_bytes);
        self.cursor = cursor;
        self.filled_files = 0;
        self.files_prepared = true;
        Ok(())
    }

    fn fill_file_record(&mut self, record: &UsnRecord) -> bool {
        if self.overflow
            || !self.files_prepared
            || record.file_attributes & (FILE_ATTRIBUTE_DIRECTORY_U32 | FILE_ATTRIBUTE_SYSTEM_U32)
                != 0
            || record.file_name.is_empty()
        {
            return false;
        }
        let Some(&dir_id) = self.frn_to_dir.get(&record.parent_record_number()) else {
            return false;
        };
        if !self.in_scope[dir_id as usize] {
            return false;
        }
        let node = &self.dirs[dir_id as usize];
        let slot = self.cursor[dir_id as usize];
        if slot < node.first_file || slot >= node.first_file.saturating_add(node.file_count) {
            return false;
        }
        let Ok(name_len) = u16::try_from(record.file_name.len()) else {
            return false;
        };
        let Ok(name_offset) = u32::try_from(self.file_names.len()) else {
            self.overflow = true;
            return false;
        };
        if (name_offset as u64) + (name_len as u64) > u32::MAX as u64 {
            self.overflow = true;
            return false;
        }
        self.file_names.push_str(&record.file_name);
        self.offsets[slot as usize] = name_offset;
        self.lengths[slot as usize] = name_len;
        self.cursor[dir_id as usize] = slot + 1;
        self.filled_files += 1;
        true
    }

    fn finish(self, scan_errors: u64) -> Result<MftIndex, MftError> {
        if self.overflow {
            return Err(MftError::TooLarge);
        }
        if !self.directories_finalized || !self.files_prepared {
            return Err(MftError::JournalUnavailable(
                "MFT index finished before build passes completed".to_owned(),
            ));
        }
        let Self {
            roots,
            volume_root,
            mut dirs,
            mut dir_names,
            mut dir_frns,
            offsets,
            lengths,
            file_names,
            filled_files,
            total_name_bytes,
            ..
        } = self;

        // Rewrite the raw per-slot names into front-coded directory chunks:
        // sort names within each directory (case-insensitive), then store
        // varint (prefix_len, suffix_len) codes and only the suffix bytes.
        // Remaining empty slots in a directory receive a single (0, 0) byte.
        let mut file_codes: Vec<u8> = Vec::with_capacity(offsets.len().saturating_mul(2));
        let mut name_suffixes = String::with_capacity(file_names.len());
        let mut scratch: Vec<(usize, &str)> = Vec::new();
        for node in &mut dirs {
            node.file_pool_offset =
                u32::try_from(name_suffixes.len()).map_err(|_| MftError::TooLarge)?;
            node.file_code_offset =
                u32::try_from(file_codes.len()).map_err(|_| MftError::TooLarge)?;
            let start = node.first_file as usize;
            let end = start.saturating_add(node.file_count as usize);
            scratch.clear();
            for slot in start..end {
                let len = lengths.get(slot).copied().unwrap_or(0) as usize;
                if len == 0 {
                    continue;
                }
                let offset = offsets.get(slot).copied().unwrap_or(0) as usize;
                if let Some(name) = file_names.get(offset..offset.saturating_add(len)) {
                    scratch.push((slot, name));
                }
            }
            scratch.sort_unstable_by(|left, right| {
                cmp_path_ci(left.1, right.1).then_with(|| left.1.cmp(right.1))
            });
            let mut previous = "";
            for (_, name) in &scratch {
                let prefix_len = common_prefix_len(previous, name);
                let suffix = &name[prefix_len..];
                if !encode_front_code(prefix_len, suffix.len(), &mut file_codes) {
                    return Err(MftError::TooLarge);
                }
                name_suffixes.push_str(suffix);
                previous = name;
            }
            // Empty slots (missing records) are encoded as the two-byte varint
            // pair (0, 0) so slot indices remain stable for tombstones.
            for _ in scratch.len()..(end - start) {
                file_codes.extend_from_slice(&[0, 0]);
            }
        }
        drop(scratch);
        drop(offsets);
        drop(lengths);
        drop(file_names);

        // Trim geometric growth from the builder so idle memory tracks the
        // compact layout closely.
        dirs.shrink_to_fit();
        dir_names.shrink_to_fit();
        dir_frns.shrink_to_fit();
        file_codes.shrink_to_fit();
        name_suffixes.shrink_to_fit();
        Ok(MftIndex {
            roots,
            volume_root,
            dirs,
            dir_names,
            dir_frns,
            file_codes,
            name_suffixes,
            file_count: filled_files,
            scan_errors,
            uncompressed_name_bytes: total_name_bytes,
        })
    }
}

/// Find a directory node in a finalized directory tree.
fn find_dir_in(
    dirs: &[DirNode],
    dir_names: &str,
    volume_root: &str,
    dir_path: &str,
) -> Option<u32> {
    let trimmed = dir_path.trim_end_matches(['\\', '/']);
    let volume_trimmed = volume_root.trim_end_matches(['\\', '/']);
    if trimmed.eq_ignore_ascii_case(volume_trimmed) {
        return Some(0);
    }
    let relative_owned: String;
    let relative: &str = if dir_path.is_ascii() && volume_root.is_ascii() {
        if dir_path.len() < volume_root.len()
            || !dir_path.as_bytes()[..volume_root.len()]
                .eq_ignore_ascii_case(volume_root.as_bytes())
        {
            return None;
        }
        &dir_path[volume_root.len()..]
    } else {
        let lower_path = dir_path.to_lowercase();
        let lower_root = volume_root.to_lowercase();
        if !lower_path.starts_with(&lower_root) {
            return None;
        }
        relative_owned = lower_path[lower_root.len()..].to_owned();
        &relative_owned
    };

    let name_of = |dir_id: u32| -> &str {
        let node = &dirs[dir_id as usize];
        let start = node.name_offset as usize;
        let end = start + node.name_len as usize;
        &dir_names[start..end]
    };
    let mut current = 0u32;
    for component in relative
        .split(['\\', '/'])
        .filter(|component| !component.is_empty())
    {
        let node = &dirs[current as usize];
        let mut low = node.first_child;
        let mut high = node.first_child + node.child_count;
        let mut found = None;
        while low < high {
            let mid = low + (high - low) / 2;
            match cmp_path_ci(name_of(mid), component) {
                Ordering::Less => low = mid + 1,
                Ordering::Greater => high = mid,
                Ordering::Equal => {
                    found = Some(mid);
                    break;
                }
            }
        }
        if found.is_none() && !component.is_ascii() {
            let target = component.to_lowercase();
            for child in node.first_child..node.first_child + node.child_count {
                if name_of(child).to_lowercase() == target {
                    found = Some(child);
                    break;
                }
            }
        }
        current = found?;
    }
    Some(current)
}

/// Resolved output from [`reconstruct_paths`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReconstructedPaths {
    /// Deduplicated full paths of non-directory, non-system files in record order.
    pub paths: Vec<String>,
    /// File FRNs skipped because their parent chain was missing, cyclic, or
    /// otherwise unresolved.
    pub orphans: Vec<u64>,
    /// Number of duplicate paths removed.
    pub duplicate_paths: u64,
}

struct DirRef {
    parent: u64,
    name: String,
}

fn resolve_dir_path(
    frn: u64,
    dirs: &HashMap<u64, DirRef>,
    memo: &mut HashMap<u64, Option<String>>,
    visiting: &mut HashSet<u64>,
) -> Option<String> {
    if let Some(cached) = memo.get(&frn) {
        return cached.clone();
    }
    if !visiting.insert(frn) {
        return None;
    }
    let resolved = match dirs.get(&frn) {
        Some(dir) if dir.parent == frn => None,
        Some(dir) => resolve_dir_path(dir.parent, dirs, memo, visiting)
            .map(|prefix| format!("{prefix}{}\\", dir.name)),
        None => None,
    };
    visiting.remove(&frn);
    memo.insert(frn, resolved.clone());
    resolved
}

/// Reconstruct full paths from USN records by walking parent chains with
/// memoized directory prefixes. Directories are resolved once; orphaned or
/// cyclic parent chains are skipped and reported in `orphans`. Duplicate file
/// paths are removed. This pure helper is used by tests and documents the
/// parent-chain algorithm; the production builder uses the equivalent
/// compact breadth-first directory tree (`MftBuilder`).
pub fn reconstruct_paths(records: &[UsnRecord], volume_prefix: &str) -> ReconstructedPaths {
    let mut prefix = volume_prefix.to_owned();
    if !prefix.ends_with(['\\', '/']) {
        prefix.push('\\');
    }
    let mut dirs: HashMap<u64, DirRef> = HashMap::new();
    for record in records {
        if record.is_directory() {
            let frn = record.record_number();
            if frn != NTFS_ROOT_FRN {
                dirs.insert(
                    frn,
                    DirRef {
                        parent: record.parent_record_number(),
                        name: record.file_name.clone(),
                    },
                );
            }
        }
    }

    let mut memo: HashMap<u64, Option<String>> = HashMap::new();
    memo.insert(NTFS_ROOT_FRN, Some(prefix));
    let mut visiting = HashSet::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut result = ReconstructedPaths::default();

    for record in records {
        if record.is_directory() || record.is_system() || record.file_name.is_empty() {
            continue;
        }
        let parent = record.parent_record_number();
        let resolved = resolve_dir_path(parent, &dirs, &mut memo, &mut visiting);
        match resolved {
            Some(parent_prefix) => {
                let path = format!("{parent_prefix}{}", record.file_name);
                if seen.insert(path.clone()) {
                    result.paths.push(path);
                } else {
                    result.duplicate_paths += 1;
                }
            }
            None => result.orphans.push(record.record_number()),
        }
    }
    result
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    const FILE_ATTRIBUTE_NORMAL_U32: u32 = 0x80;

    pub fn usn_record_v2(
        file_reference: u64,
        parent_reference: u64,
        name: &str,
        attributes: u32,
        reason: u32,
        usn: i64,
    ) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_units.len() * 2;
        let raw_len = 60 + name_bytes;
        let record_len = (raw_len + 7) & !7;
        let mut buffer = vec![0u8; record_len];
        buffer[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buffer[4..6].copy_from_slice(&2u16.to_le_bytes());
        buffer[6..8].copy_from_slice(&0u16.to_le_bytes());
        buffer[8..16].copy_from_slice(&file_reference.to_le_bytes());
        buffer[16..24].copy_from_slice(&parent_reference.to_le_bytes());
        buffer[24..32].copy_from_slice(&usn.to_le_bytes());
        buffer[40..44].copy_from_slice(&reason.to_le_bytes());
        buffer[52..56].copy_from_slice(&attributes.to_le_bytes());
        buffer[56..58].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        buffer[58..60].copy_from_slice(&60u16.to_le_bytes());
        for (index, unit) in name_units.iter().enumerate() {
            buffer[60 + index * 2..62 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        buffer
    }

    pub fn usn_record_v3(
        file_reference: u64,
        parent_reference: u64,
        name: &str,
        attributes: u32,
        reason: u32,
        usn: i64,
    ) -> Vec<u8> {
        let name_units: Vec<u16> = name.encode_utf16().collect();
        let name_bytes = name_units.len() * 2;
        let raw_len = 76 + name_bytes;
        let record_len = (raw_len + 7) & !7;
        let mut buffer = vec![0u8; record_len];
        buffer[0..4].copy_from_slice(&(record_len as u32).to_le_bytes());
        buffer[4..6].copy_from_slice(&3u16.to_le_bytes());
        buffer[6..8].copy_from_slice(&0u16.to_le_bytes());
        buffer[8..16].copy_from_slice(&file_reference.to_le_bytes());
        buffer[24..32].copy_from_slice(&parent_reference.to_le_bytes());
        buffer[40..48].copy_from_slice(&usn.to_le_bytes());
        buffer[56..60].copy_from_slice(&reason.to_le_bytes());
        buffer[68..72].copy_from_slice(&attributes.to_le_bytes());
        buffer[72..74].copy_from_slice(&(name_bytes as u16).to_le_bytes());
        buffer[74..76].copy_from_slice(&76u16.to_le_bytes());
        for (index, unit) in name_units.iter().enumerate() {
            buffer[76 + index * 2..78 + index * 2].copy_from_slice(&unit.to_le_bytes());
        }
        buffer
    }

    pub fn record(
        file_reference: u64,
        parent_reference: u64,
        name: &str,
        attributes: u32,
        reason: u32,
    ) -> UsnRecord {
        UsnRecord {
            file_reference,
            parent_reference,
            usn: 0,
            reason,
            file_attributes: attributes,
            file_name: name.to_owned(),
        }
    }

    pub fn dir_record(frn: u64, parent: u64, name: &str) -> UsnRecord {
        record(frn, parent, name, FILE_ATTRIBUTE_DIRECTORY_U32, 0)
    }

    pub fn file_record(frn: u64, parent: u64, name: &str) -> UsnRecord {
        record(frn, parent, name, FILE_ATTRIBUTE_NORMAL_U32, 0)
    }

    pub fn system_file_record(frn: u64, parent: u64, name: &str) -> UsnRecord {
        record(
            frn,
            parent,
            name,
            FILE_ATTRIBUTE_NORMAL_U32 | FILE_ATTRIBUTE_SYSTEM_U32,
            0,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;

    const FILE_ATTRIBUTE_NORMAL_BIT: u32 = 0x80;

    fn reconstruct_fixture() -> Vec<UsnRecord> {
        vec![
            dir_record(10, 5, "Users"),
            dir_record(11, 10, "me"),
            dir_record(12, 11, "Documents"),
            dir_record(13, 5, "Windows"),
            file_record(100, 5, "root-file.txt"),
            file_record(101, 12, "report.pdf"),
            file_record(102, 13, "win.ini"),
            system_file_record(103, 12, "desktop.ini"),
            file_record(104, 12, "report.pdf"), // duplicate path
        ]
    }

    /// Fixture without the artificial duplicate path (NTFS cannot contain two
    /// directory entries with the same name in one directory).
    fn mft_fixture() -> Vec<UsnRecord> {
        let mut records = reconstruct_fixture();
        records.pop();
        records
    }

    #[test]
    fn parses_usn_record_v2_fields_and_name() {
        let bytes = usn_record_v2(
            0x0002_0000_0000_0064,
            0x0001_0000_0000_000A,
            "Report 2026.txt",
            FILE_ATTRIBUTE_NORMAL_BIT,
            0x100,
            42,
        );
        let (record, length) = parse_usn_record_at(&bytes).expect("parse V2");
        assert_eq!(length, bytes.len());
        assert_eq!(record.file_reference, 0x0002_0000_0000_0064);
        assert_eq!(record.parent_reference, 0x0001_0000_0000_000A);
        assert_eq!(record.record_number(), 0x64);
        assert_eq!(record.parent_record_number(), 0x0A);
        assert_eq!(record.usn, 42);
        assert_eq!(record.reason, 0x100);
        assert_eq!(record.file_attributes, FILE_ATTRIBUTE_NORMAL_BIT);
        assert_eq!(record.file_name, "Report 2026.txt");
        assert!(!record.is_directory());
    }

    #[test]
    fn parses_usn_record_v3_fields_and_name() {
        let bytes = usn_record_v3(11, 10, "café.txt", FILE_ATTRIBUTE_DIRECTORY_U32, 512, 7);
        let (record, length) = parse_usn_record_at(&bytes).expect("parse V3");
        assert_eq!(length, bytes.len());
        assert_eq!(record.file_reference, 11);
        assert_eq!(record.parent_reference, 10);
        assert_eq!(record.usn, 7);
        assert_eq!(record.reason, 512);
        assert!(record.is_directory());
        assert_eq!(record.file_name, "café.txt");
    }

    #[test]
    fn parses_mixed_v2_v3_batch_and_reports_malformed_tail() {
        let mut buffer = usn_record_v2(100, 10, "a.txt", 0, 256, 1);
        buffer.extend_from_slice(&usn_record_v3(101, 10, "b.txt", 0, 256, 2));
        buffer.extend_from_slice(&[0xFF; 10]); // truncated record

        let (records, errors) = parse_usn_records(&buffer);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].file_name, "a.txt");
        assert_eq!(records[1].file_name, "b.txt");
        assert_eq!(errors, 1);
    }

    #[test]
    fn ignores_unsupported_record_major_version() {
        let mut bytes = usn_record_v2(1, 5, "x", 0, 0, 0);
        bytes[4..6].copy_from_slice(&4u16.to_le_bytes());
        let (records, errors) = parse_usn_records(&bytes);
        assert!(records.is_empty());
        assert_eq!(errors, 0);
    }

    #[test]
    fn parses_usn_journal_data_v0() {
        let mut raw = vec![0u8; 56];
        raw[0..8].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        raw[8..16].copy_from_slice(&100i64.to_le_bytes());
        raw[16..24].copy_from_slice(&500i64.to_le_bytes());
        raw[24..32].copy_from_slice(&90i64.to_le_bytes());
        raw[32..40].copy_from_slice(&10_000i64.to_le_bytes());
        raw[40..48].copy_from_slice(&4096u64.to_le_bytes());
        raw[48..56].copy_from_slice(&512u64.to_le_bytes());
        let info = parse_usn_journal_data(&raw).expect("journal data");
        assert_eq!(info.journal_id, 0x1122_3344_5566_7788);
        assert_eq!(info.first_usn, 100);
        assert_eq!(info.next_usn, 500);
        assert_eq!(info.lowest_valid_usn, 90);
        assert_eq!(info.max_usn, 10_000);
        assert_eq!(info.maximum_size, 4096);
        assert_eq!(info.allocation_delta, 512);
        assert!(parse_usn_journal_data(&raw[..40]).is_none());
    }

    #[test]
    fn reconstructs_paths_from_parent_chains_and_deduplicates() {
        let records = reconstruct_fixture();
        let result = reconstruct_paths(&records, r"C:\");
        assert_eq!(
            result.paths,
            vec![
                r"C:\root-file.txt".to_owned(),
                r"C:\Users\me\Documents\report.pdf".to_owned(),
                r"C:\Windows\win.ini".to_owned(),
            ]
        );
        assert!(result.orphans.is_empty());
        assert_eq!(result.duplicate_paths, 1);
    }

    #[test]
    fn reconstruction_detects_orphans_cycles_and_unresolved_roots() {
        let records = vec![
            dir_record(20, 999, "OrphanDir"),        // parent FRN missing
            file_record(200, 20, "orphan-file.txt"), // parent exists but unresolved
            dir_record(30, 31, "LoopA"),             // cycle: A -> B -> A
            dir_record(31, 30, "LoopB"),
            file_record(300, 30, "loop-file.txt"), // parent in cycle
            file_record(400, 12345, "missing-parent.txt"), // parent not found at all
            file_record(500, 5, "root-ok.txt"),    // directly under root
        ];
        let result = reconstruct_paths(&records, r"D:\");
        assert_eq!(result.paths, vec![r"D:\root-ok.txt".to_owned()]);
        assert_eq!(result.orphans, vec![200, 300, 400]);
    }

    #[test]
    fn mft_index_filters_scope_system_entries_and_searches_names() {
        let records = mft_fixture();
        let roots = vec![PathBuf::from(r"C:\Users\me")];
        let index = MftIndex::from_records(&records, r"C:\", &roots).expect("build index");
        assert_eq!(index.len(), 1); // only report.pdf is under the root and not system

        let empty = HashSet::new();
        let results = index.search_with_tombstones("REPORT", MatchMode::Substring, 10, &empty);
        assert_eq!(results.total_matches, 1);
        assert_eq!(
            results.matches,
            vec![r"C:\Users\me\Documents\report.pdf".to_owned()]
        );
        let prefix = index.search_with_tombstones("rep", MatchMode::Prefix, 10, &empty);
        assert_eq!(prefix.matches.len(), 1);
        let miss = index.search_with_tombstones("win.ini", MatchMode::Substring, 10, &empty);
        assert_eq!(miss.total_matches, 0);

        // Directory FRN lookup, case-insensitive path lookup and tree removal.
        assert_eq!(
            index.dir_path_by_frn(12),
            Some(r"C:\Users\me\Documents\".to_owned())
        );
        assert_eq!(index.dir_path_by_frn(5), Some(r"C:\".to_owned()));
        let slot = index
            .find_entry_ci(r"c:\USERS\ME\documents\REPORT.PDF")
            .expect("case-insensitive entry lookup");
        let mut tombstones = HashSet::new();
        assert_eq!(index.remove_tree_into(r"C:\Users\Me", &mut tombstones), 1);
        assert!(tombstones.contains(&slot));
        let after = index.search_with_tombstones("report", MatchMode::Substring, 10, &tombstones);
        assert_eq!(after.total_matches, 0);
        assert_eq!(
            index.first_path(),
            Some(r"C:\Users\me\Documents\report.pdf".to_owned())
        );
    }

    #[test]
    fn mft_index_includes_all_roots_when_scope_is_empty() {
        let records = mft_fixture();
        let index = MftIndex::from_records(&records, r"C:\", &[]).expect("build index");
        // root-file, report.pdf, win.ini (system desktop.ini skipped)
        assert_eq!(index.len(), 3);
        let empty = HashSet::new();
        let results = index.search_with_tombstones("i", MatchMode::Substring, 10, &empty);
        // root-file.txt and win.ini contain "i"; report.pdf does not.
        assert_eq!(results.total_matches, 2);
    }

    #[test]
    fn mft_builder_handles_orphan_and_cyclic_directories() {
        let records = vec![
            dir_record(20, 999, "OrphanDir"),
            file_record(200, 20, "orphan.txt"),
            dir_record(30, 31, "LoopA"),
            dir_record(31, 30, "LoopB"),
            file_record(300, 30, "loop.txt"),
            dir_record(10, 5, "Good"),
            file_record(100, 10, "good.txt"),
        ];
        let index = MftIndex::from_records(&records, r"C:\", &[]).expect("build index");
        assert_eq!(index.len(), 1);
        let empty = HashSet::new();
        let results = index.search_with_tombstones("txt", MatchMode::Substring, 10, &empty);
        assert_eq!(results.matches, vec![r"C:\Good\good.txt".to_owned()]);
        assert!(index.dir_path_by_frn(20).is_none());
        assert!(index.dir_path_by_frn(30).is_none());
    }

    fn ntfs_ok() -> VolumeInfo {
        VolumeInfo {
            drive_root: Some(PathBuf::from(r"C:\")),
            file_system: "NTFS".to_owned(),
            usn_available: true,
            detail: "mock NTFS with USN".to_owned(),
        }
    }

    #[test]
    fn auto_selection_prefers_mft_on_ntfs_and_walk_on_other_filesystems() {
        assert_eq!(
            select_indexer_mode(IndexerMode::Auto, &ntfs_ok()),
            ResolvedIndexerMode::Mft
        );

        for filesystem in ["FAT32", "exFAT", "ReFS"] {
            let info = VolumeInfo {
                file_system: filesystem.to_owned(),
                ..ntfs_ok()
            };
            assert_eq!(
                select_indexer_mode(IndexerMode::Auto, &info),
                ResolvedIndexerMode::Walk,
                "filesystem {filesystem}"
            );
            assert!(!info.mft_available());
        }
    }

    #[test]
    fn auto_selection_falls_back_without_usn_privileges() {
        let info = VolumeInfo {
            usn_available: false,
            detail: "access denied".to_owned(),
            ..ntfs_ok()
        };
        assert_eq!(
            select_indexer_mode(IndexerMode::Auto, &info),
            ResolvedIndexerMode::Walk
        );
        // A forced MFT request still degrades cleanly when unavailable.
        assert_eq!(
            select_indexer_mode(IndexerMode::Mft, &info),
            ResolvedIndexerMode::Walk
        );
        assert_eq!(
            select_indexer_mode(IndexerMode::Mft, &ntfs_ok()),
            ResolvedIndexerMode::Mft
        );
        assert_eq!(
            select_indexer_mode(IndexerMode::Walk, &ntfs_ok()),
            ResolvedIndexerMode::Walk
        );
    }

    #[test]
    fn drive_root_extraction_handles_local_and_unc_paths() {
        assert_eq!(
            drive_root_for_path(Path::new(r"c:\Users\me\Documents")),
            Some(PathBuf::from(r"C:\"))
        );
        assert_eq!(drive_root_for_path(Path::new(r"\\server\share\dir")), None);
        assert_eq!(
            drive_root_for_roots(&[PathBuf::from(r"C:\one"), PathBuf::from(r"c:\two"),]),
            Some(PathBuf::from(r"C:\"))
        );
        assert_eq!(
            drive_root_for_roots(&[PathBuf::from(r"C:\one"), PathBuf::from(r"D:\two")]),
            None
        );
    }

    fn compressed_fixture() -> Vec<UsnRecord> {
        vec![
            dir_record(10, 5, "Users"),
            dir_record(11, 10, "me"),
            dir_record(12, 11, "Docs"),
            dir_record(13, 11, "Photos"),
            file_record(100, 12, "quarterly_report_2026_01.pdf"),
            file_record(101, 12, "quarterly_report_2026_02.pdf"),
            file_record(102, 12, "quarterly_report_2025_01.pdf"),
            file_record(103, 12, "Résumé_2026.pdf"),
            file_record(104, 12, "résumé_2026.txt"),
            file_record(105, 13, "IMG_2026_001.jpg"),
            file_record(106, 13, "IMG_2026_002.jpg"),
            file_record(107, 11, "notes.txt"),
        ]
    }

    #[test]
    fn mft_front_coding_roundtrips_names_and_compresses_memory() {
        let records = compressed_fixture();
        let roots = vec![PathBuf::from(r"C:\Users\me")];
        let index = MftIndex::from_records(&records, r"C:\", &roots).expect("build index");
        assert_eq!(
            index.len(),
            records.iter().filter(|r| !r.is_directory()).count()
        );

        let stats = index.stats();
        let raw_name_bytes: usize = records
            .iter()
            .filter(|record| !record.is_directory())
            .map(|record| record.file_name.len())
            .sum();
        assert_eq!(
            stats.uncompressed_text_bytes,
            raw_name_bytes + index.dir_names.len()
        );
        assert_eq!(
            stats.arena_bytes,
            index.name_suffixes.len() + index.dir_names.len()
        );
        assert!(
            index.name_suffixes.len() * 4 < raw_name_bytes * 3,
            "front-coded names {} should be at least 25% smaller than raw {}",
            index.name_suffixes.len(),
            raw_name_bytes
        );
        assert!(stats.arena_bytes < stats.uncompressed_text_bytes);
        // Varint codes are far smaller than the old 4 bytes per file.
        assert!(index.file_codes.len() < index.len() * 4);
        assert_eq!(stats.dir_path_bytes, index.dir_names.len());
        assert_eq!(stats.name_suffix_bytes, index.name_suffixes.len());

        // Every slot reconstructs the same name both via the lazy per-directory
        // visitor and via random-access name_at_slot; names are sorted within
        // each directory (case-insensitive).
        let mut seen: Vec<String> = Vec::new();
        for dir_id in 0..index.dirs.len() as u32 {
            let mut dir_names = Vec::new();
            index.visit_dir_names(dir_id, |slot, name| {
                assert_eq!(index.name_at_slot(slot).as_deref(), Some(name));
                dir_names.push(name.to_owned());
                true
            });
            assert!(dir_names
                .windows(2)
                .all(|pair| cmp_path_ci(&pair[0], &pair[1]) != Ordering::Greater));
            seen.extend(dir_names);
        }
        let mut expected: Vec<String> = records
            .iter()
            .filter(|record| !record.is_directory())
            .map(|record| record.file_name.clone())
            .collect();
        seen.sort();
        expected.sort();
        assert_eq!(seen, expected);

        // Reconstructed full paths and case-insensitive lookup.
        assert_eq!(
            index.first_path(),
            Some(r"C:\Users\me\notes.txt".to_owned())
        );
        for record in records.iter().filter(|record| !record.is_directory()) {
            let parent = if record.parent_record_number() == 12 {
                r"C:\Users\me\Docs"
            } else if record.parent_record_number() == 13 {
                r"C:\Users\me\Photos"
            } else {
                r"C:\Users\me"
            };
            let full = format!("{parent}\\{}", record.file_name);
            let slot = index
                .find_entry_ci(&full.to_uppercase())
                .unwrap_or_else(|| panic!("missing {full}"));
            assert_eq!(
                index.name_at_slot(slot).as_deref(),
                Some(record.file_name.as_str())
            );
            let dir_id = match record.parent_record_number() {
                12 => 3,
                13 => 4,
                _ => 2,
            };
            assert_eq!(
                index.file_path_at_slot(dir_id, slot).as_deref(),
                Some(full.as_str())
            );
        }
    }

    #[test]
    fn mft_compressed_search_is_case_insensitive_and_lazy_after_tombstones() {
        let records = compressed_fixture();
        let roots = vec![PathBuf::from(r"C:\Users\me")];
        let index = MftIndex::from_records(&records, r"C:\", &roots).expect("build index");
        let empty = HashSet::new();

        let substring =
            index.search_with_tombstones("QUARTERLY_REPORT_2026", MatchMode::Substring, 10, &empty);
        assert_eq!(substring.total_matches, 2);
        let prefix = index.search_with_tombstones("quarterly", MatchMode::Prefix, 10, &empty);
        assert_eq!(prefix.total_matches, 3);
        let images = index.search_with_tombstones("IMG_2026", MatchMode::Substring, 10, &empty);
        assert_eq!(images.total_matches, 2);
        assert!(images
            .matches
            .iter()
            .all(|path| path.starts_with(r"C:\Users\me\Photos\")));
        let unicode = index.search_with_tombstones("RÉSUMÉ", MatchMode::Prefix, 10, &empty);
        assert_eq!(unicode.total_matches, 2);
        let ascii_inside_unicode =
            index.search_with_tombstones("sum", MatchMode::Substring, 10, &empty);
        assert_eq!(ascii_inside_unicode.total_matches, 2);

        // Tombstone the first slot of the Docs directory: later front-coded
        // names in that same chunk must still decode correctly.
        let mut first_docs = None;
        for dir_id in 0..index.dirs.len() as u32 {
            index.visit_dir_names(dir_id, |slot, name| {
                if first_docs.is_none() && name.starts_with("quarterly_report_2025") {
                    first_docs = Some(slot);
                }
                true
            });
        }
        let first_docs = first_docs.expect("2025 report slot");
        let mut tombstones = HashSet::new();
        tombstones.insert(first_docs);
        let after =
            index.search_with_tombstones("quarterly_report", MatchMode::Substring, 10, &tombstones);
        assert_eq!(after.total_matches, 2);
        assert!(after.matches.iter().all(|path| path.contains("2026")));

        // Tree removal still enumerates all non-empty slots by code.
        let mut removed = HashSet::new();
        assert_eq!(
            index.remove_tree_into(r"C:\Users\Me", &mut removed),
            index.len()
        );
        let none = index.search_with_tombstones("a", MatchMode::Substring, 10, &removed);
        assert_eq!(none.total_matches, 0);
    }
}
