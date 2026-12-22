//! UI-independent search popup state, IPC client adapter, and result rendering
//! model. The raw Win32 window in `src/bin/rse-search-popup.rs` is a thin shell
//! over this module, which keeps keyboard navigation, debounced-request
//! bookkeeping, error/readiness handling, and result-row construction unit
//! testable without a desktop.

use std::collections::HashMap;
use std::fmt;
use std::hash::Hash;
use std::path::Path;

use crate::config::Config;
use crate::ipc::{self, IpcError};
use crate::proto::{MatchMode, SearchRequest, SearchResponse, PROTOCOL_VERSION};

/// Window class name shared by the popup binary and the hotkey daemon (which
/// uses it to activate an already-open popup instead of spawning another).
pub const POPUP_WINDOW_CLASS: &str = "RustSearchPopup";
/// Private message: reset the popup and bring it to the foreground.
pub const WM_APP_REACTIVATE: u32 = 0x8000 + 1;
/// Private message: an asynchronous search result is ready in the channel.
pub const WM_APP_SEARCH_RESULT: u32 = 0x8000 + 2;
/// Private message: reset the popup and pre-fill the query with one typed
/// character (sent when typing while the Start menu is open). `wparam` is the
/// Unicode scalar value (0 resets with an empty query).
pub const WM_APP_TRIGGER_CHAR: u32 = 0x8000 + 3;
/// Maximum number of results requested from the server per query.
pub const POPUP_RESULT_LIMIT: u32 = 100;
/// Maximum number of results displayed after client-side grouping/ranking.
pub const POPUP_DISPLAY_LIMIT: usize = 100;
/// First-pass per-section quota so every non-empty category is represented
/// before remaining slots are backfilled in category order.
pub const SECTION_BASE_QUOTA: usize = 16;
/// Debounce interval between the last keystroke and the pipe query.
pub const SEARCH_DEBOUNCE_MS: u32 = 100;
/// Ignore window deactivation for this long after the popup is shown/activated
/// so the startup refocus cycle cannot close the popup immediately.
pub const OUTSIDE_CLOSE_GRACE_MS: u64 = 250;

/// Processes that host the Start menu / Start search surface. Used to detect
/// typing while Start is open in the foreground.
pub const START_MENU_PROCESSES: &[&str] = &[
    "startmenuexperiencehost.exe",
    "searchapp.exe",
    "searchhost.exe",
    "searchui.exe",
];

/// Case-insensitive check for a process image name that hosts the Start menu.
pub fn is_start_menu_process_name(process_name: &str) -> bool {
    let base = process_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(process_name);
    START_MENU_PROCESSES
        .iter()
        .any(|candidate| base.eq_ignore_ascii_case(candidate))
}

/// True only when a window class + host process pair is the foreground Start
/// menu surface. Requiring both the Start host process and its CoreWindow/
/// ImmersiveStart window class prevents the background StartMenuExperienceHost
/// process from causing printable keys in other windows to be intercepted.
pub fn is_start_menu_window(class_name: &str, process_name: &str) -> bool {
    is_start_menu_process_name(process_name)
        && (class_name.eq_ignore_ascii_case("Windows.UI.Core.CoreWindow")
            || class_name.eq_ignore_ascii_case("ImmersiveStart"))
}

/// Shell processes that can briefly show Start/Search UI when the Windows key
/// is released after a Win+S chord. Used for foreground checks and for
/// pre-emptive dismissal of their CoreWindow surfaces.
pub const SHELL_SEARCH_PROCESSES: &[&str] = &[
    "searchapp.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "shellexperiencehost.exe",
];

/// Case-insensitive check for a process image name that hosts the shell
/// Start/Search surface.
pub fn is_shell_search_process_name(process_name: &str) -> bool {
    let base = process_name
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(process_name);
    SHELL_SEARCH_PROCESSES
        .iter()
        .any(|candidate| base.eq_ignore_ascii_case(candidate))
}

/// Decide whether a top-level window should be hidden to prevent the brief
/// Start/Search flash after Win+S. Only visible `Windows.UI.Core.CoreWindow`
/// surfaces owned by known shell search/Start processes match, so the taskbar
/// (`Shell_TrayWnd`), normal application windows, and hidden windows are left
/// untouched.
pub fn should_dismiss_shell_window(class_name: &str, process_name: &str, visible: bool) -> bool {
    visible
        && class_name.eq_ignore_ascii_case("Windows.UI.Core.CoreWindow")
        && is_shell_search_process_name(process_name)
}

/// Error categories surfaced by a [`SearchClient`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopupSearchError {
    /// The named pipe server is not running / not installed.
    ServiceUnavailable(String),
    /// The request timed out.
    Timeout(String),
    /// Protocol decode/version problem.
    Protocol(String),
    /// Any other transport or I/O failure.
    Other(String),
}

impl fmt::Display for PopupSearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ServiceUnavailable(message) => f.write_str(message),
            Self::Timeout(message) => f.write_str(message),
            Self::Protocol(message) => f.write_str(message),
            Self::Other(message) => f.write_str(message),
        }
    }
}

impl PopupSearchError {
    pub fn is_service_unavailable(&self) -> bool {
        matches!(self, Self::ServiceUnavailable(_))
    }
}

/// Convert an [`IpcError`] from the existing named-pipe client into the
/// popup's error categories.
pub fn map_ipc_error(error: IpcError) -> PopupSearchError {
    match error {
        IpcError::ServerUnavailable { source, .. } => {
            PopupSearchError::ServiceUnavailable(source.to_string())
        }
        IpcError::Timeout(duration) => {
            PopupSearchError::Timeout(format!("search request timed out after {duration:?}"))
        }
        IpcError::Proto(error) => PopupSearchError::Protocol(error.to_string()),
        other => PopupSearchError::Other(other.to_string()),
    }
}

/// Blocking/client abstraction used by the popup worker thread. Tests provide
/// an in-memory mock; production uses [`IpcSearchClient`].
pub trait SearchClient {
    fn search(
        &mut self,
        pipe_name: &str,
        request: &SearchRequest,
    ) -> Result<SearchResponse, PopupSearchError>;
}

/// Real IPC client reusing `ipc::query_on` on a current-thread Tokio runtime.
pub struct IpcSearchClient {
    runtime: tokio::runtime::Runtime,
}

impl IpcSearchClient {
    pub fn new() -> Result<Self, PopupSearchError> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                PopupSearchError::Other(format!("failed to build IPC runtime: {err}"))
            })?;
        Ok(Self { runtime })
    }
}

impl SearchClient for IpcSearchClient {
    fn search(
        &mut self,
        pipe_name: &str,
        request: &SearchRequest,
    ) -> Result<SearchResponse, PopupSearchError> {
        match self.runtime.block_on(ipc::query_on(pipe_name, request)) {
            Ok(response) => Ok(response),
            Err(error) => Err(map_ipc_error(error)),
        }
    }
}

/// Resolve the pipe name from `RSE_PIPE_NAME`, then `config.toml`, then default.
pub fn configured_pipe_name() -> String {
    if let Some(value) = std::env::var_os("RSE_PIPE_NAME").filter(|value| !value.is_empty()) {
        return value.to_string_lossy().into_owned();
    }
    Config::load_or_default(&crate::config::config_path()).pipe_name
}

/// One search job handed to the worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchJob {
    pub generation: u64,
    pub request: SearchRequest,
}

/// Completed search job, applied only if its generation is still current.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchOutcome {
    pub generation: u64,
    pub request: SearchRequest,
    pub result: Result<SearchResponse, PopupSearchError>,
}

/// Execute one request through `client` and tag the result with `generation`.
pub fn perform_search(
    client: &mut dyn SearchClient,
    pipe_name: &str,
    generation: u64,
    request: &SearchRequest,
) -> SearchOutcome {
    let result = client.search(pipe_name, request);
    SearchOutcome {
        generation,
        request: request.clone(),
        result,
    }
}

/// Current popup status / footer message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PopupStatus {
    #[default]
    Idle,
    Searching,
    Results {
        total_matches: u64,
        truncated: bool,
        indexer_mode: String,
        files_indexed: u64,
    },
    NotReady {
        files_indexed: u64,
        indexer_mode: String,
        last_error: Option<String>,
    },
    NoResults {
        indexer_mode: String,
        files_indexed: u64,
    },
    ServiceUnavailable {
        message: String,
    },
    Error {
        message: String,
    },
}

impl PopupStatus {
    /// One-line footer/status text for the popup.
    pub fn summary(&self) -> String {
        match self {
            Self::Idle => {
                "Type to search files  •  ↑↓ navigate  •  Enter open  •  Shift+Enter folder  •  Esc close"
                    .to_owned()
            }
            Self::Searching => "Searching…".to_owned(),
            Self::Results {
                total_matches,
                truncated,
                indexer_mode,
                files_indexed,
            } => {
                let shown = if *truncated {
                    format!("showing first results of {total_matches}")
                } else {
                    format!("{total_matches} result(s)")
                };
                format!(
                    "{shown}  •  indexer: {indexer_mode}  •  {files_indexed} files indexed  •  Enter open  •  Shift+Enter folder"
                )
            }
            Self::NotReady {
                files_indexed,
                indexer_mode,
                last_error,
            } => {
                let mut text = format!(
                    "Index is still building ({indexer_mode}) — {files_indexed} files indexed so far"
                );
                if let Some(error) = last_error {
                    text.push_str("  •  last error: ");
                    text.push_str(error);
                }
                text
            }
            Self::NoResults {
                indexer_mode,
                files_indexed,
            } => format!("No matching files  •  indexer: {indexer_mode}  •  {files_indexed} files indexed"),
            Self::ServiceUnavailable { .. } => {
                "Search service is not running. Start it with: rust-search-engine start-service".to_owned()
            }
            Self::Error { message } => message.clone(),
        }
    }
}

/// Result grouping shown as section headers in the popup. The declaration
/// order is the display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ResultCategory {
    Applications,
    Documents,
    Media,
    Archives,
    System,
    Other,
}

impl ResultCategory {
    pub const ALL: [Self; 6] = [
        Self::Applications,
        Self::Documents,
        Self::Media,
        Self::Archives,
        Self::System,
        Self::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Applications => "Applications",
            Self::Documents => "Documents",
            Self::Media => "Media",
            Self::Archives => "Archives",
            Self::System => "System files",
            Self::Other => "Other",
        }
    }
}

const APPLICATION_EXTENSIONS: &[&str] =
    &["exe", "lnk", "msi", "bat", "cmd", "com", "ps1", "appref-ms"];
const DOCUMENT_EXTENSIONS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "md", "rtf", "odt", "ods", "odp",
    "csv", "json", "xml", "html", "htm",
];
const MEDIA_EXTENSIONS: &[&str] = &[
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "svg", "mp3", "wav", "flac", "aac", "ogg", "mp4",
    "mkv", "avi", "mov", "wmv", "webm",
];
const ARCHIVE_EXTENSIONS: &[&str] = &["zip", "rar", "7z", "tar", "gz", "bz2", "xz", "iso"];
const SYSTEM_EXTENSIONS: &[&str] = &["dll", "sys", "drv", "ocx"];

/// Lowercase file extension without the leading dot (empty when none).
pub fn result_extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .map(|extension| extension.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
}

fn is_windows_system_path(path: &str) -> bool {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    lower.starts_with("c:\\windows\\")
}

/// Classify a result path (Applications → Documents → Media → Archives →
/// System → Other). Applications take precedence by extension even under
/// Windows; other files under `C:\Windows` and system extensions are System.
/// Classification is done client-side so protocol v3 is unchanged.
pub fn classify_result(path: &str) -> ResultCategory {
    let extension = result_extension(path);
    if APPLICATION_EXTENSIONS.contains(&extension.as_str()) {
        ResultCategory::Applications
    } else if is_windows_system_path(path) {
        ResultCategory::System
    } else if DOCUMENT_EXTENSIONS.contains(&extension.as_str()) {
        ResultCategory::Documents
    } else if MEDIA_EXTENSIONS.contains(&extension.as_str()) {
        ResultCategory::Media
    } else if ARCHIVE_EXTENSIONS.contains(&extension.as_str()) {
        ResultCategory::Archives
    } else if SYSTEM_EXTENSIONS.contains(&extension.as_str()) {
        ResultCategory::System
    } else {
        ResultCategory::Other
    }
}

/// True for program/shortcut types that should use their own embedded icon
/// looked up by full path rather than a shared extension icon.
pub fn uses_full_path_icon(path: &str) -> bool {
    APPLICATION_EXTENSIONS.contains(&result_extension(path).as_str())
}

fn expand_percent_vars(input: &str) -> String {
    let mut output = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        output.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('%') else {
            output.push_str(&rest[start..]);
            return output;
        };
        let name = &after[..end];
        if !name.is_empty() {
            if let Ok(value) = std::env::var(name) {
                output.push_str(&value);
                rest = &after[end + 1..];
                continue;
            }
        }
        output.push('%');
        output.push_str(name);
        output.push('%');
        rest = &after[end + 1..];
    }
    output.push_str(rest);
    output
}

/// Parse a registry `DefaultIcon` value such as `"C:\App\app.exe",11`,
/// `%SystemRoot%\system32\imageres.dll,-102`, or a plain icon path.
/// Indirect/AppX resource strings (`@{Package?ms-resource://...}`) cannot be
/// extracted directly and return `None`.
pub fn parse_icon_location(raw: &str) -> Option<(String, i32)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('@') {
        return None;
    }
    let mut in_quotes = false;
    let mut comma = None;
    for (index, ch) in trimmed.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => comma = Some(index),
            _ => {}
        }
    }
    let (path_part, icon_index) = match comma {
        Some(position) => {
            let index = trimmed[position + 1..].trim().parse::<i32>().ok()?;
            (&trimmed[..position], index)
        }
        None => (trimmed, 0),
    };
    let path = path_part.trim().trim_matches('"').trim();
    if path.is_empty() || path.starts_with('@') || path == "%1" {
        return None;
    }
    Some((expand_percent_vars(path), icon_index))
}

/// Cache key for a result icon: unique full path for applications/shortcuts,
/// shared extension key for everything else.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum IconCacheKey {
    FullPath(String),
    Extension(String),
}

pub fn icon_cache_key(path: &str) -> IconCacheKey {
    if uses_full_path_icon(path) {
        IconCacheKey::FullPath(path.to_owned())
    } else {
        IconCacheKey::Extension(result_extension(path))
    }
}

/// Small lazily-filled cache that stores both successful and negative icon
/// lookups. Values are generic so tests can use mock icon handles.
#[derive(Debug)]
pub struct IconCache<K, V> {
    entries: HashMap<K, Option<V>>,
}

impl<K, V> Default for IconCache<K, V> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }
}

impl<K: Eq + Hash, V> IconCache<K, V> {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `Some(Some(icon))` for a cached icon, `Some(None)` for a cached
    /// negative lookup, and `None` when the key has not been loaded yet.
    pub fn get(&self, key: &K) -> Option<Option<&V>> {
        self.entries.get(key).map(Option::as_ref)
    }

    pub fn insert(&mut self, key: K, value: Option<V>) {
        self.entries.insert(key, value);
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One rendered result row: bold title, dim path subtitle, selection state,
/// and the category used for its icon/section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultRow {
    pub path: String,
    pub title: String,
    pub subtitle: String,
    pub selected: bool,
    pub category: ResultCategory,
}

/// Rows belonging to one non-empty category section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultSection {
    pub category: ResultCategory,
    pub title: &'static str,
    pub rows: Vec<ResultRow>,
}

/// Activation / outside-click state for the popup window.
///
/// The popup ignores deactivation for a short grace window after it is shown
/// (the startup refocus cycle can briefly lose foreground). After the grace
/// window, deactivation (clicking another window) closes the popup. Inside
/// clicks never close it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PopupActivation {
    active_since_ms: Option<u64>,
    suppress_close_until_ms: u64,
}

impl PopupActivation {
    pub const fn new() -> Self {
        Self {
            active_since_ms: None,
            suppress_close_until_ms: 0,
        }
    }

    /// Record that the popup became active/shown at `now_ms`, starting a new
    /// close-suppression grace window.
    pub fn activate(&mut self, now_ms: u64, grace_ms: u64) {
        self.active_since_ms = Some(now_ms);
        self.suppress_close_until_ms = now_ms.saturating_add(grace_ms);
    }

    pub fn is_active(&self) -> bool {
        self.active_since_ms.is_some()
    }

    pub fn suppress_close_until_ms(&self) -> u64 {
        self.suppress_close_until_ms
    }

    /// Handle deactivation (`WM_ACTIVATE(WA_INACTIVE)`). Returns `true` when
    /// the popup should close; `false` while inside the startup grace window.
    pub fn deactivate(&mut self, now_ms: u64) -> bool {
        self.active_since_ms = None;
        now_ms >= self.suppress_close_until_ms
    }

    /// Model a mouse click: inside clicks never close; outside clicks close
    /// only after the startup grace window.
    pub fn on_mouse_click(&mut self, now_ms: u64, inside: bool) -> bool {
        if inside {
            false
        } else {
            self.deactivate(now_ms)
        }
    }
}

/// Selected result + how it should be opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedAction {
    pub path: String,
    pub open_folder: bool,
}

/// Keyboard/mouse-independent popup state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopupState {
    query: String,
    results: Vec<String>,
    selected: usize,
    status: PopupStatus,
    generation: u64,
}

impl Default for PopupState {
    fn default() -> Self {
        Self::new()
    }
}

impl PopupState {
    pub fn new() -> Self {
        Self {
            query: String::new(),
            results: Vec::new(),
            selected: 0,
            status: PopupStatus::Idle,
            generation: 0,
        }
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn results(&self) -> &[String] {
        &self.results
    }

    pub fn selected_index(&self) -> usize {
        self.selected
    }

    pub fn selected_path(&self) -> Option<&str> {
        self.results.get(self.selected).map(String::as_str)
    }

    pub fn status(&self) -> &PopupStatus {
        &self.status
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Append a typed character; returns true when the query changed.
    pub fn push_char(&mut self, ch: char) -> bool {
        if ch.is_control() {
            return false;
        }
        self.query.push(ch);
        true
    }

    /// Remove the last character; returns true when the query changed.
    pub fn backspace(&mut self) -> bool {
        self.query.pop().is_some()
    }

    /// Reset everything (used when Win+S re-activates an already-open popup).
    pub fn reset(&mut self) {
        self.query.clear();
        self.results.clear();
        self.selected = 0;
        self.status = PopupStatus::Idle;
        self.generation = self.generation.wrapping_add(1);
    }

    /// Reset the popup and pre-fill one typed character (typing while the
    /// Start menu was open).
    pub fn reset_with_char(&mut self, ch: Option<char>) {
        self.reset();
        if let Some(ch) = ch.filter(|ch| !ch.is_control()) {
            self.query.push(ch);
        }
    }

    /// Begin a new search after the debounce timer fires. Increments the
    /// generation (invalidating in-flight results), clears stale results, and
    /// returns the request to send, or `None` for an empty query.
    pub fn begin_search(&mut self) -> Option<SearchRequest> {
        self.generation = self.generation.wrapping_add(1);
        self.results.clear();
        self.selected = 0;
        if self.query.trim().is_empty() {
            self.status = PopupStatus::Idle;
            return None;
        }
        self.status = PopupStatus::Searching;
        Some(SearchRequest::new(self.query.clone()).with_limit(POPUP_RESULT_LIMIT))
    }

    /// Apply a completed search. Returns false for stale generations.
    pub fn apply_outcome(&mut self, outcome: SearchOutcome) -> bool {
        if outcome.generation != self.generation {
            return false;
        }
        self.results.clear();
        self.selected = 0;
        match outcome.result {
            Err(error) => {
                self.status = match error {
                    PopupSearchError::ServiceUnavailable(message) => {
                        PopupStatus::ServiceUnavailable { message }
                    }
                    other => PopupStatus::Error {
                        message: other.to_string(),
                    },
                };
                true
            }
            Ok(response) => {
                if let Some(error) = response.error {
                    self.status = PopupStatus::Error { message: error };
                    return true;
                }
                if response.protocol_version != PROTOCOL_VERSION {
                    self.status = PopupStatus::Error {
                        message: format!(
                            "protocol mismatch: server speaks v{}, popup requires v{PROTOCOL_VERSION}",
                            response.protocol_version
                        ),
                    };
                    return true;
                }
                if !response.index_ready {
                    self.status = PopupStatus::NotReady {
                        files_indexed: response.files_indexed_so_far,
                        indexer_mode: response.indexer_mode,
                        last_error: response.last_error,
                    };
                    return true;
                }
                if response.matches.is_empty() {
                    self.status = PopupStatus::NoResults {
                        indexer_mode: response.indexer_mode,
                        files_indexed: response.files_indexed_so_far,
                    };
                    return true;
                }
                self.results = arrange_results(response.matches, &self.query);
                self.selected = 0;
                self.status = PopupStatus::Results {
                    total_matches: response.total_matches,
                    truncated: response.truncated,
                    indexer_mode: response.indexer_mode,
                    files_indexed: response.files_indexed_so_far,
                };
                true
            }
        }
    }

    /// Move the selection down (+1) or up (-1), wrapping around the result list.
    pub fn move_selection(&mut self, delta: i32) -> bool {
        let len = self.results.len();
        if len == 0 || delta == 0 {
            return false;
        }
        let current = self.selected.min(len - 1) as i64;
        let next = (current + delta as i64).rem_euclid(len as i64) as usize;
        if next == self.selected {
            return false;
        }
        self.selected = next;
        true
    }

    pub fn select_next(&mut self) -> bool {
        self.move_selection(1)
    }

    pub fn select_previous(&mut self) -> bool {
        self.move_selection(-1)
    }

    /// Select a row directly (mouse click / context menu targeting).
    pub fn select_index(&mut self, index: usize) -> bool {
        if index < self.results.len() && index != self.selected {
            self.selected = index;
            true
        } else {
            false
        }
    }

    /// Action for Enter (file) or Shift+Enter (folder) on the selected row.
    pub fn selected_action(&self, open_folder: bool) -> Option<SelectedAction> {
        self.selected_path().map(|path| SelectedAction {
            path: path.to_owned(),
            open_folder,
        })
    }

    /// Build rows for rendering: title = file name, subtitle = parent directory.
    pub fn rows(&self) -> Vec<ResultRow> {
        self.results
            .iter()
            .enumerate()
            .map(|(index, path)| {
                let (title, subtitle) = split_display_path(path);
                ResultRow {
                    path: path.clone(),
                    title,
                    subtitle,
                    selected: index == self.selected,
                    category: classify_result(path),
                }
            })
            .collect()
    }

    /// Build non-empty category sections in display order with their header
    /// labels and rows. Rows remain globally indexed by `results()` order.
    pub fn sections(&self) -> Vec<ResultSection> {
        let mut sections: Vec<ResultSection> = Vec::new();
        for row in self.rows() {
            if let Some(last) = sections.last_mut() {
                if last.category == row.category {
                    last.rows.push(row);
                    continue;
                }
            }
            sections.push(ResultSection {
                category: row.category,
                title: row.category.label(),
                rows: vec![row],
            });
        }
        sections
    }
}

fn file_name_lower(path: &str) -> String {
    Path::new(path)
        .file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
        .unwrap_or_default()
}

fn relevance_rank(name_lower: &str, needle: &str) -> (u8, usize) {
    let tier = if !needle.is_empty() && name_lower.starts_with(needle) {
        0
    } else {
        1
    };
    (tier, name_lower.chars().count())
}

/// Bucket all server matches by category, rank each bucket by prefix match
/// first then shorter names (ties keep server order), then select up to
/// [`POPUP_DISPLAY_LIMIT`] results: first reserve up to [`SECTION_BASE_QUOTA`]
/// per non-empty section so every category appears, then backfill remaining
/// slots in category order (Applications first). Display order is always
/// category order, so results are grouped into contiguous sections.
pub fn arrange_results(matches: Vec<String>, query: &str) -> Vec<String> {
    let needle = query.trim().to_lowercase();
    let mut buckets: Vec<Vec<(usize, String)>> =
        (0..ResultCategory::ALL.len()).map(|_| Vec::new()).collect();
    for (order, path) in matches.into_iter().enumerate() {
        let category = classify_result(&path);
        buckets[category as usize].push((order, path));
    }
    for bucket in &mut buckets {
        bucket.sort_by(|(order_a, path_a), (order_b, path_b)| {
            let name_a = file_name_lower(path_a);
            let name_b = file_name_lower(path_b);
            relevance_rank(&name_a, &needle)
                .cmp(&relevance_rank(&name_b, &needle))
                .then_with(|| order_a.cmp(order_b))
        });
    }

    let mut selected: Vec<Vec<String>> = vec![Vec::new(); buckets.len()];
    let mut total = 0usize;
    for (index, bucket) in buckets.iter().enumerate() {
        let room = POPUP_DISPLAY_LIMIT.saturating_sub(total);
        let take = bucket.len().min(SECTION_BASE_QUOTA).min(room);
        selected[index].extend(bucket.iter().take(take).map(|(_, path)| path.clone()));
        total += take;
    }
    for (index, bucket) in buckets.iter().enumerate() {
        if total >= POPUP_DISPLAY_LIMIT {
            break;
        }
        let already = selected[index].len();
        let room = POPUP_DISPLAY_LIMIT - total;
        let take = bucket.len().saturating_sub(already).min(room);
        selected[index].extend(
            bucket
                .iter()
                .skip(already)
                .take(take)
                .map(|(_, path)| path.clone()),
        );
        total += take;
    }
    selected.into_iter().flatten().collect()
}

/// Split a full path into (file name, parent directory) for the two-line row.
pub fn split_display_path(path: &str) -> (String, String) {
    let path_ref = Path::new(path);
    let title = path_ref
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| path.to_owned());
    let subtitle = path_ref
        .parent()
        .map(|parent| parent.to_string_lossy().into_owned())
        .filter(|parent| !parent.is_empty())
        .unwrap_or_else(|| path.to_owned());
    (title, subtitle)
}

/// Default query mode for the popup is case-insensitive substring matching.
pub const POPUP_MATCH_MODE: MatchMode = MatchMode::Substring;

#[cfg(test)]
mod tests {
    use super::*;

    struct MockClient {
        response: Result<SearchResponse, PopupSearchError>,
        requests: Vec<(String, SearchRequest)>,
    }

    impl MockClient {
        fn ok(response: SearchResponse) -> Self {
            Self {
                response: Ok(response),
                requests: Vec::new(),
            }
        }

        fn err(error: PopupSearchError) -> Self {
            Self {
                response: Err(error),
                requests: Vec::new(),
            }
        }
    }

    impl SearchClient for MockClient {
        fn search(
            &mut self,
            pipe_name: &str,
            request: &SearchRequest,
        ) -> Result<SearchResponse, PopupSearchError> {
            self.requests.push((pipe_name.to_owned(), request.clone()));
            self.response.clone()
        }
    }

    fn ready_response(matches: &[&str]) -> SearchResponse {
        SearchResponse {
            protocol_version: PROTOCOL_VERSION,
            matches: matches.iter().map(|path| (*path).to_owned()).collect(),
            total_matches: matches.len() as u64,
            truncated: false,
            elapsed_us: 500,
            index_ready: true,
            files_indexed_so_far: 100,
            indexer_mode: "mft".to_owned(),
            last_error: None,
            error: None,
        }
    }

    #[test]
    fn typing_builds_debounced_request_and_empty_query_is_idle() {
        let mut state = PopupState::new();
        assert_eq!(state.begin_search(), None);
        assert_eq!(state.status(), &PopupStatus::Idle);

        for ch in "report ".chars() {
            assert!(state.push_char(ch));
        }
        assert_eq!(state.query(), "report ");
        let request = state.begin_search().expect("request");
        assert_eq!(request.protocol_version, PROTOCOL_VERSION);
        assert_eq!(request.query, "report ");
        assert_eq!(request.mode, MatchMode::Substring);
        assert_eq!(request.limit, POPUP_RESULT_LIMIT);
        assert_eq!(state.status(), &PopupStatus::Searching);

        // Whitespace-only queries are treated as empty.
        let mut blank = PopupState::new();
        blank.push_char(' ');
        assert_eq!(blank.begin_search(), None);
        assert_eq!(blank.status(), &PopupStatus::Idle);
    }

    #[test]
    fn mock_ipc_results_populate_rows_and_rendering_data() {
        let mut state = PopupState::new();
        for ch in "report".chars() {
            state.push_char(ch);
        }
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::ok(ready_response(&[
            r"C:\Users\me\Documents\report.pdf",
            r"D:\Archive\2026\report.txt",
        ]));
        let outcome = perform_search(&mut client, r"\\.\pipe\test", generation, &request);
        assert_eq!(client.requests.len(), 1);
        assert_eq!(client.requests[0].0, r"\\.\pipe\test");
        assert_eq!(client.requests[0].1, request);
        assert!(state.apply_outcome(outcome));

        assert_eq!(state.results().len(), 2);
        assert_eq!(state.selected_index(), 0);
        assert!(matches!(
            state.status(),
            PopupStatus::Results {
                total_matches: 2,
                indexer_mode,
                files_indexed: 100,
                truncated: false,
            } if indexer_mode == "mft"
        ));
        let rows = state.rows();
        assert_eq!(rows[0].title, "report.pdf");
        assert_eq!(rows[0].subtitle, r"C:\Users\me\Documents");
        assert!(rows[0].selected);
        assert_eq!(rows[1].title, "report.txt");
        assert_eq!(rows[1].subtitle, r"D:\Archive\2026");
        assert!(!rows[1].selected);
        assert!(state.status().summary().contains("2 result(s)"));
        assert!(state.status().summary().contains("indexer: mft"));
    }

    #[test]
    fn keyboard_navigation_wraps_and_produces_selected_actions() {
        let mut state = PopupState::new();
        for ch in "a".chars() {
            state.push_char(ch);
        }
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::ok(ready_response(&[
            r"C:\one\a.txt",
            r"C:\two\a.txt",
            r"C:\three\a.txt",
        ]));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert_eq!(state.selected_index(), 0);

        assert!(state.select_next());
        assert_eq!(state.selected_index(), 1);
        assert!(state.select_next());
        assert_eq!(state.selected_index(), 2);
        assert!(state.select_next());
        assert_eq!(state.selected_index(), 0); // wraps down
        assert!(state.select_previous());
        assert_eq!(state.selected_index(), 2); // wraps up

        let action = state.selected_action(false).expect("Enter action");
        assert_eq!(action.path, r"C:\three\a.txt");
        assert!(!action.open_folder);
        let folder = state.selected_action(true).expect("Shift+Enter action");
        assert_eq!(folder.path, r"C:\three\a.txt");
        assert!(folder.open_folder);
        assert!(state
            .rows()
            .iter()
            .any(|row| row.selected && row.title == "a.txt"));

        let mut empty = PopupState::new();
        assert!(!empty.select_next());
        assert!(!empty.select_previous());
        assert_eq!(empty.selected_action(false), None);
    }

    #[test]
    fn stale_search_outcomes_are_ignored() {
        let mut state = PopupState::new();
        state.push_char('a');
        let first_request = state.begin_search().expect("first");
        let first_generation = state.generation();

        // User types again before the first result arrives.
        state.push_char('b');
        let _second_request = state.begin_search().expect("second");
        let mut client = MockClient::ok(ready_response(&[r"C:\old\ab.txt"]));
        let stale = perform_search(&mut client, "pipe", first_generation, &first_request);
        assert!(!state.apply_outcome(stale));
        assert!(state.results().is_empty());
        assert_eq!(state.status(), &PopupStatus::Searching);
    }

    #[test]
    fn not_ready_response_shows_progress_and_last_error() {
        let mut state = PopupState::new();
        state.push_char('x');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let response = SearchResponse {
            protocol_version: PROTOCOL_VERSION,
            index_ready: false,
            files_indexed_so_far: 1234,
            indexer_mode: "mft".to_owned(),
            last_error: Some("access denied while opening volume".to_owned()),
            ..SearchResponse::default()
        };
        let mut client = MockClient::ok(response);
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert_eq!(
            state.status(),
            &PopupStatus::NotReady {
                files_indexed: 1234,
                indexer_mode: "mft".to_owned(),
                last_error: Some("access denied while opening volume".to_owned()),
            }
        );
        let summary = state.status().summary();
        assert!(summary.contains("1234 files indexed"));
        assert!(summary.contains("access denied"));
        assert!(state.results().is_empty());
    }

    #[test]
    fn empty_results_error_and_protocol_mismatch_statuses() {
        let mut state = PopupState::new();
        state.push_char('z');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::ok(ready_response(&[]));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert!(matches!(state.status(), PopupStatus::NoResults { .. }));

        let mut state = PopupState::new();
        state.push_char('z');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut response = ready_response(&[r"C:\a\z.txt"]);
        response.protocol_version = PROTOCOL_VERSION - 1;
        let mut client = MockClient::ok(response);
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert!(
            matches!(state.status(), PopupStatus::Error { message } if message.contains("protocol mismatch"))
        );

        let mut state = PopupState::new();
        state.push_char('z');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::ok(SearchResponse::error("protocol version mismatch: v2"));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert!(
            matches!(state.status(), PopupStatus::Error { message } if message.contains("protocol version mismatch"))
        );
    }

    #[test]
    fn service_unavailable_and_timeout_statuses() {
        let mut state = PopupState::new();
        state.push_char('x');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::err(PopupSearchError::ServiceUnavailable(
            "The system cannot find the file specified.".to_owned(),
        ));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert!(matches!(
            state.status(),
            PopupStatus::ServiceUnavailable { .. }
        ));
        let summary = state.status().summary();
        assert!(summary.contains("Search service is not running"));
        assert!(summary.contains("start-service"));

        let mut state = PopupState::new();
        state.push_char('x');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let mut client = MockClient::err(PopupSearchError::Timeout("timed out".to_owned()));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));
        assert!(
            matches!(state.status(), PopupStatus::Error { message } if message.contains("timed out"))
        );
    }

    #[test]
    fn reset_clears_query_results_and_invalidates_inflight_searches() {
        let mut state = PopupState::new();
        state.push_char('a');
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        state.reset();
        assert_eq!(state.query(), "");
        assert!(state.results().is_empty());
        assert_eq!(state.status(), &PopupStatus::Idle);
        let mut client = MockClient::ok(ready_response(&[r"C:\a\a.txt"]));
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(!state.apply_outcome(outcome));
        assert!(state.results().is_empty());
    }

    #[test]
    fn ipc_errors_map_to_popup_categories() {
        assert!(matches!(
            map_ipc_error(IpcError::ServerUnavailable {
                pipe: "p".to_owned(),
                source: std::io::Error::from_raw_os_error(2),
            }),
            PopupSearchError::ServiceUnavailable(_)
        ));
        assert!(matches!(
            map_ipc_error(IpcError::Timeout(std::time::Duration::from_secs(5))),
            PopupSearchError::Timeout(_)
        ));
    }

    #[test]
    fn display_path_split_handles_windows_paths() {
        assert_eq!(
            split_display_path(r"C:\Users\me\Documents\report.pdf"),
            ("report.pdf".to_owned(), r"C:\Users\me\Documents".to_owned())
        );
        assert_eq!(
            split_display_path("plain.txt"),
            ("plain.txt".to_owned(), "plain.txt".to_owned())
        );
    }

    #[test]
    fn shell_surface_dismissal_only_targets_visible_shell_core_windows() {
        // Visible Start/Search CoreWindow surfaces match, including full paths.
        assert!(should_dismiss_shell_window(
            "Windows.UI.Core.CoreWindow",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search_cw5n1h2txyewy\SearchApp.exe",
            true
        ));
        assert!(should_dismiss_shell_window(
            "windows.ui.core.corewindow",
            "StartMenuExperienceHost.exe",
            true
        ));
        assert!(should_dismiss_shell_window(
            "Windows.UI.Core.CoreWindow",
            "SearchHost.exe",
            true
        ));
        // Invisible windows, the taskbar, explorer, and other apps are untouched.
        assert!(!should_dismiss_shell_window(
            "Windows.UI.Core.CoreWindow",
            "SearchApp.exe",
            false
        ));
        assert!(!should_dismiss_shell_window(
            "Shell_TrayWnd",
            "explorer.exe",
            true
        ));
        assert!(!should_dismiss_shell_window(
            "Windows.UI.Core.CoreWindow",
            "explorer.exe",
            true
        ));
        assert!(!should_dismiss_shell_window(
            "ApplicationFrameWindow",
            "SearchApp.exe",
            true
        ));
        assert!(!should_dismiss_shell_window(
            "Windows.UI.Core.CoreWindow",
            "notepad.exe",
            true
        ));
        assert!(is_shell_search_process_name("searchapp.exe"));
        assert!(is_shell_search_process_name(
            r"C:\Windows\SystemApps\x\StartMenuExperienceHost.exe"
        ));
        assert!(!is_shell_search_process_name("SearchIndexer.exe"));
    }

    #[test]
    fn start_menu_process_detection_is_case_insensitive_and_specific() {
        assert!(is_start_menu_process_name("StartMenuExperienceHost.exe"));
        assert!(is_start_menu_process_name(
            r"C:\Windows\SystemApps\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy\StartMenuExperienceHost.exe"
        ));
        assert!(is_start_menu_process_name("SearchApp.exe"));
        assert!(is_start_menu_process_name("searchhost.exe"));
        assert!(!is_start_menu_process_name("explorer.exe"));
        assert!(!is_start_menu_process_name("ShellExperienceHost.exe"));
        assert!(!is_start_menu_process_name("SearchIndexer.exe"));

        // A background StartMenuExperienceHost window that is not the Start
        // CoreWindow must not be treated as the open Start menu.
        assert!(is_start_menu_window(
            "Windows.UI.Core.CoreWindow",
            "StartMenuExperienceHost.exe"
        ));
        assert!(is_start_menu_window(
            "ImmersiveStart",
            "StartMenuExperienceHost.exe"
        ));
        assert!(is_start_menu_window(
            "Windows.UI.Core.CoreWindow",
            "SearchApp.exe"
        ));
        assert!(!is_start_menu_window(
            "ApplicationFrameWindow",
            "StartMenuExperienceHost.exe"
        ));
        assert!(!is_start_menu_window(
            "Windows.UI.Core.CoreWindow",
            "explorer.exe"
        ));
        assert!(!is_start_menu_window(
            "Windows.UI.Core.CoreWindow",
            "notepad.exe"
        ));
    }

    #[test]
    fn category_mapping_covers_required_extensions_and_display_order() {
        for path in [
            r"C:\Apps\chrome.exe",
            r"C:\Start Menu\Chrome.lnk",
            r"C:\Apps\installer.msi",
            r"C:\Scripts\run.bat",
            r"C:\Scripts\run.cmd",
            r"C:\Scripts\run.ps1",
            r"C:\Apps\app.appref-ms",
            r"C:\Apps\legacy.com",
        ] {
            assert_eq!(
                classify_result(path),
                ResultCategory::Applications,
                "{path}"
            );
        }
        for path in [
            r"C:\Docs\report.pdf",
            r"C:\Docs\report.docx",
            r"C:\Docs\old.doc",
            r"C:\Docs\budget.xlsx",
            r"C:\Docs\old.xls",
            r"C:\Docs\slides.pptx",
            r"C:\Docs\slides.ppt",
            r"C:\Docs\notes.txt",
            r"C:\Docs\readme.md",
            r"C:\Docs\data.csv",
            r"C:\Docs\page.html",
        ] {
            assert_eq!(classify_result(path), ResultCategory::Documents, "{path}");
        }
        for path in [
            r"C:\Pics\photo.jpg",
            r"C:\Pics\photo.JPEG",
            r"C:\Pics\image.png",
            r"C:\Pics\anim.gif",
            r"C:\Videos\clip.mp4",
            r"C:\Videos\clip.mkv",
            r"C:\Music\song.mp3",
        ] {
            assert_eq!(classify_result(path), ResultCategory::Media, "{path}");
        }
        for path in [
            r"C:\Downloads\archive.zip",
            r"C:\Downloads\archive.rar",
            r"C:\Downloads\archive.7z",
            r"C:\Downloads\image.iso",
            r"C:\Downloads\backup.tar.gz",
        ] {
            assert_eq!(classify_result(path), ResultCategory::Archives, "{path}");
        }
        // System: Windows-path files (even with document extensions) and
        // system extensions anywhere.
        assert_eq!(
            classify_result(r"C:\Windows\System32\drivers\etc\hosts.txt"),
            ResultCategory::System
        );
        assert_eq!(
            classify_result(r"C:\Windows\explorer.exe"),
            ResultCategory::Applications
        );
        assert_eq!(
            classify_result(r"C:\Data\module.dll"),
            ResultCategory::System
        );
        assert_eq!(
            classify_result(r"C:\Data\driver.sys"),
            ResultCategory::System
        );
        assert_eq!(classify_result(r"C:\Data\blob.bin"), ResultCategory::Other);

        let labels: Vec<&str> = ResultCategory::ALL
            .iter()
            .map(|category| category.label())
            .collect();
        assert_eq!(
            labels,
            [
                "Applications",
                "Documents",
                "Media",
                "Archives",
                "System files",
                "Other"
            ]
        );
    }

    #[test]
    fn results_group_by_category_and_rank_applications_first() {
        let mut state = PopupState::new();
        for ch in "rep".chars() {
            state.push_char(ch);
        }
        let request = state.begin_search().expect("request");
        let generation = state.generation();
        let response = ready_response(&[
            r"C:\Docs\myreport.pdf",
            r"C:\Apps\myreport.exe",
            r"C:\Docs\report.pdf",
            r"C:\Apps\report.exe",
            r"C:\Downloads\report.zip",
            r"C:\Windows\System32\report.dll",
            r"C:\Apps\rep.exe",
        ]);
        let mut client = MockClient::ok(response);
        let outcome = perform_search(&mut client, "pipe", generation, &request);
        assert!(state.apply_outcome(outcome));

        let rows = state.rows();
        assert_eq!(rows.len(), 7);
        assert_eq!(rows[0].title, "rep.exe");
        assert_eq!(rows[0].category, ResultCategory::Applications);
        assert!(rows[0].selected);
        let app_titles: Vec<&str> = rows
            .iter()
            .filter(|row| row.category == ResultCategory::Applications)
            .map(|row| row.title.as_str())
            .collect();
        // Prefix matches before substring matches; shorter name first.
        assert_eq!(app_titles, ["rep.exe", "report.exe", "myreport.exe"]);
        let doc_titles: Vec<&str> = rows
            .iter()
            .filter(|row| row.category == ResultCategory::Documents)
            .map(|row| row.title.as_str())
            .collect();
        assert_eq!(doc_titles, ["report.pdf", "myreport.pdf"]);

        let sections = state.sections();
        let titles: Vec<&str> = sections.iter().map(|section| section.title).collect();
        assert_eq!(
            titles,
            ["Applications", "Documents", "Archives", "System files"]
        );
        assert_eq!(sections[0].rows.len(), 3);
        assert_eq!(sections[1].rows.len(), 2);
        assert_eq!(sections[2].category, ResultCategory::Archives);
        assert_eq!(sections[3].category, ResultCategory::System);
    }

    #[test]
    fn result_limit_reserves_section_quota_then_backfills_applications_first() {
        // 120 applications + 1 document: overall display limit is 100, the
        // document section is still represented, and the remaining slots are
        // backfilled with applications first.
        let mut matches: Vec<String> = (0..120)
            .map(|index| format!(r"C:\Apps\a_app_{index:03}.exe"))
            .collect();
        matches.push(r"C:\Docs\a_report.pdf".to_owned());
        let arranged = arrange_results(matches, "a");
        assert_eq!(arranged.len(), POPUP_DISPLAY_LIMIT);
        assert_eq!(
            arranged
                .iter()
                .filter(|path| path.ends_with(".exe"))
                .count(),
            POPUP_DISPLAY_LIMIT - 1
        );
        assert_eq!(
            arranged
                .iter()
                .filter(|path| path.ends_with(".pdf"))
                .count(),
            1
        );
        assert!(arranged[0].ends_with(".exe"));
        assert!(arranged[POPUP_DISPLAY_LIMIT - 1].ends_with(".pdf"));

        // 60 applications + 60 documents: first pass reserves 16 per section,
        // then backfills applications to 60 and documents to the limit (40).
        let mut mixed: Vec<String> = (0..60)
            .map(|index| format!(r"C:\Apps\a_app_{index:03}.exe"))
            .collect();
        mixed.extend((0..60).map(|index| format!(r"C:\Docs\a_doc_{index:03}.pdf")));
        let arranged = arrange_results(mixed, "a");
        assert_eq!(arranged.len(), POPUP_DISPLAY_LIMIT);
        assert_eq!(
            arranged
                .iter()
                .filter(|path| path.ends_with(".exe"))
                .count(),
            60
        );
        assert_eq!(
            arranged
                .iter()
                .filter(|path| path.ends_with(".pdf"))
                .count(),
            40
        );
        assert!(arranged[..60].iter().all(|path| path.ends_with(".exe")));
        assert!(arranged[60..].iter().all(|path| path.ends_with(".pdf")));

        assert_eq!(POPUP_DISPLAY_LIMIT, 100);
        assert_eq!(SECTION_BASE_QUOTA, 16);
    }

    #[test]
    fn reset_with_char_prefills_one_character_for_start_typing() {
        let mut state = PopupState::new();
        state.push_char('o');
        state.push_char('l');
        state.push_char('d');
        state.reset_with_char(Some('r'));
        assert_eq!(state.query(), "r");
        assert!(state.results().is_empty());
        assert_eq!(state.status(), &PopupStatus::Idle);
        state.reset_with_char(Some('\n'));
        assert_eq!(state.query(), "");
    }

    #[test]
    fn activation_state_ignores_startup_refocus_and_closes_on_outside_click() {
        let mut activation = PopupActivation::new();
        activation.activate(0, OUTSIDE_CLOSE_GRACE_MS);
        assert!(activation.is_active());
        // Startup refocus loss at 100 ms is ignored (within the 250 ms grace),
        // even though the window is now technically inactive.
        assert!(!activation.deactivate(100));
        assert!(!activation.is_active());
        // Re-activation from the refocus timer grants a fresh grace window.
        activation.activate(150, OUTSIDE_CLOSE_GRACE_MS);
        assert!(activation.is_active());
        assert!(!activation.on_mouse_click(300, false));
        assert!(!activation.is_active());
        activation.activate(500, OUTSIDE_CLOSE_GRACE_MS);
        // Inside click after the grace window never closes and keeps active.
        assert!(!activation.on_mouse_click(600, true));
        assert!(activation.is_active());
        // Outside click after the grace window closes the popup.
        assert!(activation.on_mouse_click(800, false));
        assert!(!activation.is_active());
        // Immediate outside deactivations after fresh activations are ignored.
        activation.activate(1000, OUTSIDE_CLOSE_GRACE_MS);
        assert!(!activation.on_mouse_click(1100, false));
        activation.activate(1150, OUTSIDE_CLOSE_GRACE_MS);
        assert!(!activation.on_mouse_click(1300, false));
        activation.activate(1400, OUTSIDE_CLOSE_GRACE_MS);
        assert!(activation.on_mouse_click(1700, false));
    }

    #[test]
    fn registry_icon_locations_parse_quoted_paths_indices_and_reject_indirect() {
        assert_eq!(
            parse_icon_location(r#""C:\Program Files\App\app.exe",11"#),
            Some((r"C:\Program Files\App\app.exe".to_owned(), 11))
        );
        assert_eq!(
            parse_icon_location(r"C:\Windows\system32\wmploc.dll,-730"),
            Some((r"C:\Windows\system32\wmploc.dll".to_owned(), -730))
        );
        assert_eq!(
            parse_icon_location(r"C:\Windows\system32\zipfldr.dll"),
            Some((r"C:\Windows\system32\zipfldr.dll".to_owned(), 0))
        );
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        assert_eq!(
            parse_icon_location(r"%SystemRoot%\system32\imageres.dll,-102"),
            Some((format!(r"{system_root}\system32\imageres.dll"), -102))
        );
        assert_eq!(
            parse_icon_location(r"%RSE_DEFINITELY_UNSET_VAR%\icon.ico,2"),
            Some((r"%RSE_DEFINITELY_UNSET_VAR%\icon.ico".to_owned(), 2))
        );
        assert_eq!(parse_icon_location("%1"), None);
        assert_eq!(parse_icon_location(""), None);
        assert_eq!(
            parse_icon_location(
                "@{Microsoft.Windows.Photos_2026?ms-resource://Microsoft.Windows.Photos/Files/Assets/Retail/PhotosLogoExtensions.png}"
            ),
            None
        );
        assert_eq!(parse_icon_location(r"C:\App\app.exe,notanindex"), None);
    }

    #[test]
    fn icon_cache_keys_use_full_path_for_apps_and_extension_for_other_files() {
        assert_eq!(
            icon_cache_key(r"C:\Apps\chrome.exe"),
            IconCacheKey::FullPath(r"C:\Apps\chrome.exe".to_owned())
        );
        assert_eq!(
            icon_cache_key(r"C:\Start Menu\Chrome.lnk"),
            IconCacheKey::FullPath(r"C:\Start Menu\Chrome.lnk".to_owned())
        );
        assert_ne!(
            icon_cache_key(r"C:\A\chrome.exe"),
            icon_cache_key(r"C:\B\chrome.exe")
        );
        assert_eq!(
            icon_cache_key(r"C:\Docs\report.pdf"),
            IconCacheKey::Extension("pdf".to_owned())
        );
        assert_eq!(
            icon_cache_key(r"D:\Other\REPORT.PDF"),
            IconCacheKey::Extension("pdf".to_owned())
        );
        assert_eq!(
            icon_cache_key(r"C:\Docs\no_extension"),
            IconCacheKey::Extension(String::new())
        );

        // Mock icon provider: repeated keys hit the cache (including negative
        // lookups), distinct app paths load separately, pdf paths share one key.
        let mut cache: IconCache<IconCacheKey, &'static str> = IconCache::new();
        let mut loads = 0usize;
        let mut load = |key: &IconCacheKey, value: Option<&'static str>| {
            if let Some(cached) = cache.get(key) {
                assert_eq!(cached, value.as_ref());
                return;
            }
            loads += 1;
            cache.insert(key.clone(), value);
        };
        let chrome_a = icon_cache_key(r"C:\A\chrome.exe");
        let chrome_b = icon_cache_key(r"C:\B\chrome.exe");
        let pdf_a = icon_cache_key(r"C:\Docs\a.pdf");
        let pdf_b = icon_cache_key(r"D:\Docs\b.PDF");
        load(&chrome_a, Some("chrome-icon"));
        load(&chrome_a, Some("chrome-icon"));
        load(&chrome_b, Some("other-chrome-icon"));
        load(&pdf_a, Some("pdf-icon"));
        load(&pdf_b, Some("pdf-icon"));
        load(&IconCacheKey::Extension("bin".to_owned()), None);
        load(&IconCacheKey::Extension("bin".to_owned()), None);
        assert_eq!(loads, 4); // chrome_a, chrome_b, pdf ext, bin ext
        assert_eq!(cache.len(), 4);
        assert_eq!(cache.get(&chrome_a), Some(Some(&"chrome-icon")));
        assert_eq!(
            cache.get(&IconCacheKey::Extension("bin".to_owned())),
            Some(None)
        );
    }
}
