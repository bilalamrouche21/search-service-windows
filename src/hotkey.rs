//! Global Win+S interception, popup launching, and per-user autostart.
//!
//! # Interception method
//!
//! Windows' shell already owns the Win+S hotkey (`RegisterHotKey` returns
//! `ERROR_HOTKEY_ALREADY_REGISTERED`, 1409, on a stock Windows 10/11 desktop).
//! [`run_hotkey_daemon`] therefore tries `RegisterHotKey` first and falls back
//! to a `WH_KEYBOARD_LL` low-level keyboard hook. The hook lets the Windows key
//! press and release through so the OS asynchronous key state never sticks
//! (swallowing the Win key-up would leave Win logically held and turn later
//! letters into Win shortcuts), and swallows the `S` press, auto-repeat, and
//! release for the Win+S chord. The shell may briefly open SearchApp/Start on
//! the Win release; the popup's refocus timer dismisses that shell surface with
//! Escape and takes foreground. Pressing Win alone still opens Start normally.
//!
//! The hook callback never launches a process directly: it posts a private
//! thread message to the daemon's message loop, which then activates an
//! existing popup window or spawns `rse-search-popup.exe`.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use thiserror::Error;
use tracing::info;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HINSTANCE, LPARAM, WPARAM,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{
    GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    keybd_event, GetAsyncKeyState, GetKeyState, GetKeyboardLayout, GetKeyboardState,
    RegisterHotKey, ToUnicodeEx, UnregisterHotKey, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP,
    MOD_NOREPEAT, MOD_WIN, VK_CAPITAL, VK_CONTROL, VK_ESCAPE, VK_LWIN, VK_MENU, VK_RWIN, VK_S,
    VK_SHIFT,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, DispatchMessageW, FindWindowW, GetClassNameW, GetForegroundWindow, GetMessageW,
    GetWindowThreadProcessId, PostMessageW, PostThreadMessageW, SetForegroundWindow,
    SetWindowsHookExW, ShowWindow, TranslateMessage, UnhookWindowsHookEx, KBDLLHOOKSTRUCT,
    LLKHF_INJECTED, MSG, SW_SHOW, WH_KEYBOARD_LL, WM_HOTKEY, WM_KEYDOWN, WM_KEYUP, WM_SYSKEYDOWN,
    WM_SYSKEYUP,
};

use crate::popup::{
    is_shell_search_process_name, is_start_menu_window, POPUP_WINDOW_CLASS, WM_APP_REACTIVATE,
    WM_APP_TRIGGER_CHAR,
};

/// HKCU Run value name used for per-user autostart.
pub const HOTKEY_AUTOSTART_NAME: &str = "RustSearchEngineHotkey";
/// HKCU Run subkey.
pub const RUN_KEY_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
/// Hotkey id passed to `RegisterHotKey`.
const HOTKEY_ID: i32 = 0x5253;
/// Private thread message posted by the hook callback to trigger the popup.
const HOTKEY_THREAD_MSG: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 0x53;
/// Private thread message posted when the Win key that completed a Win+S chord
/// is released, so the daemon can immediately dismiss any shell Start/Search
/// surface Explorer opens on that release.
const HOTKEY_THREAD_DISMISS_MSG: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 0x54;

// ---------------------------------------------------------------------------
// Pure hotkey state machine
// ---------------------------------------------------------------------------

/// Press or release transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyTransition {
    Down,
    Up,
}

/// Minimal key event consumed by [`HotkeyState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HookKeyEvent {
    pub vk: u32,
    pub transition: KeyTransition,
    /// Printable character produced by this keydown, when known.
    pub ch: Option<char>,
    /// True when the foreground window belongs to the Start menu host.
    pub start_menu_open: bool,
}

impl HookKeyEvent {
    pub const fn down(vk: u32) -> Self {
        Self {
            vk,
            transition: KeyTransition::Down,
            ch: None,
            start_menu_open: false,
        }
    }

    pub const fn up(vk: u32) -> Self {
        Self {
            vk,
            transition: KeyTransition::Up,
            ch: None,
            start_menu_open: false,
        }
    }

    /// Attach the printable character this keydown produces.
    pub const fn with_char(mut self, ch: char) -> Self {
        self.ch = Some(ch);
        self
    }

    /// Mark the event as occurring while the Start menu is open/foreground.
    pub const fn with_start_menu(mut self, open: bool) -> Self {
        self.start_menu_open = open;
        self
    }
}

/// What the hook should do with a key event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookDecision {
    /// Let Windows/Explorer handle the key.
    PassThrough,
    /// Swallow the key (return non-zero from the hook).
    Swallow,
    /// Swallow the key and activate the search popup.
    Trigger,
    /// Swallow the key and activate the search popup pre-filled with `char`
    /// (typing a printable character while the Start menu is open).
    TriggerWithChar(char),
}

/// Backend chosen for Win+S capture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyBackend {
    /// `RegisterHotKey(MOD_WIN | MOD_NOREPEAT, 'S')` succeeded.
    RegisterHotKey,
    /// Windows already owns Win+S; use a low-level keyboard hook.
    KeyboardHook,
}

/// Choose the interception backend from the `RegisterHotKey` result.
pub fn choose_backend(register_hotkey_succeeded: bool) -> HotkeyBackend {
    if register_hotkey_succeeded {
        HotkeyBackend::RegisterHotKey
    } else {
        HotkeyBackend::KeyboardHook
    }
}

/// State machine for the Win+S chord.
///
/// Rules:
/// * Win key down/up always pass through so the OS key state never sticks and
///   Win-alone/Win+other chords keep working.
/// * S down while a Win key is held is swallowed and triggers the popup once;
///   S auto-repeat is swallowed without retriggering.
/// * S up and auto-repeat S events remain swallowed until S is released, even
///   if Win is released first.
/// * The popup dismisses any shell Start/Search surface opened by the Win
///   release and takes foreground.
/// * Every other key passes through unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyState {
    win_mask: u8,
    chord_active: bool,
    s_suppressed: bool,
    /// Set when the Windows-key release of a Win+S chord passes through so the
    /// daemon can immediately dismiss any shell Start/Search surface it opens.
    release_dismiss_pending: bool,
    /// Windows-key virtual key (VK_LWIN/VK_RWIN) whose physical release was
    /// swallowed for a Win+S chord and must be reset synthetically.
    pending_reset_vk: Option<u32>,
}

impl HotkeyState {
    pub const fn new() -> Self {
        Self {
            win_mask: 0,
            chord_active: false,
            s_suppressed: false,
            release_dismiss_pending: false,
            pending_reset_vk: None,
        }
    }

    /// Consume a pending "dismiss shell surfaces" request raised when the
    /// Windows key of a Win+S chord was released.
    pub fn take_release_dismiss(&mut self) -> bool {
        let pending = self.release_dismiss_pending;
        self.release_dismiss_pending = false;
        pending
    }

    /// Consume the pending synthetic Windows-key release for a swallowed
    /// Win+S chord release.
    pub fn take_release_reset(&mut self) -> Option<u32> {
        self.pending_reset_vk.take()
    }

    fn win_bit(vk: u32) -> Option<u8> {
        if vk == VK_LWIN.0 as u32 {
            Some(1)
        } else if vk == VK_RWIN.0 as u32 {
            Some(2)
        } else {
            None
        }
    }

    /// Process one key event and decide whether to pass, swallow, or trigger.
    pub fn handle(&mut self, event: HookKeyEvent) -> HookDecision {
        let is_s = event.vk == VK_S.0 as u32;
        match event.transition {
            KeyTransition::Down => {
                if let Some(bit) = Self::win_bit(event.vk) {
                    self.win_mask |= bit;
                    return HookDecision::PassThrough;
                }
                // Typing a printable character while the Start menu is in the
                // foreground opens our popup with that character pre-filled.
                // Non-printable keys pass through to Start, and Win+key chords
                // (including Win+S) take precedence when a Win key is held.
                if event.start_menu_open && self.win_mask == 0 {
                    if let Some(ch) = event.ch.filter(|ch| !ch.is_control()) {
                        return HookDecision::TriggerWithChar(ch);
                    }
                    return HookDecision::PassThrough;
                }
                if is_s {
                    if self.chord_active {
                        return HookDecision::Swallow; // auto-repeat
                    }
                    if self.win_mask != 0 {
                        self.chord_active = true;
                        self.s_suppressed = true;
                        return HookDecision::Trigger;
                    }
                    if self.s_suppressed {
                        return HookDecision::Swallow; // Win released before S
                    }
                }
                HookDecision::PassThrough
            }
            KeyTransition::Up => {
                if is_s {
                    if self.s_suppressed {
                        self.s_suppressed = false;
                        return HookDecision::Swallow;
                    }
                    return HookDecision::PassThrough;
                }
                if let Some(bit) = Self::win_bit(event.vk) {
                    self.win_mask &= !bit;
                    let chord_win_release =
                        (self.chord_active || self.s_suppressed) && self.win_mask == 0;
                    if self.chord_active && self.win_mask == 0 {
                        self.chord_active = false;
                    }
                    if chord_win_release {
                        // Swallow the physical Win-up so the shell does not
                        // open Start/Search, and reset the OS async Win state
                        // with a synthetic Win-up from the hook callback.
                        self.release_dismiss_pending = true;
                        self.pending_reset_vk = Some(event.vk);
                        return HookDecision::Swallow;
                    }
                    return HookDecision::PassThrough;
                }
                HookDecision::PassThrough
            }
        }
    }
}

impl Default for HotkeyState {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Per-user autostart (HKCU Run)
// ---------------------------------------------------------------------------

/// Errors from autostart and hotkey operations.
#[derive(Debug, Error)]
pub enum HotkeyError {
    #[error("registry {action} failed with Win32 error {code}")]
    Registry { action: &'static str, code: u32 },

    #[error("Windows API '{operation}' failed: {source}")]
    Windows {
        operation: &'static str,
        #[source]
        source: windows::core::Error,
    },

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("popup executable not found at '{0}'")]
    PopupNotFound(PathBuf),

    #[error("current executable path is unavailable")]
    CurrentExeUnavailable,
}

impl HotkeyError {
    /// True when the failure was caused by missing elevation/access.
    pub fn is_access_denied(&self) -> bool {
        match self {
            Self::Registry { code, .. } => *code == 5,
            Self::Windows { source, .. } => crate::mft::win32_error_code(source) == Some(5),
            _ => false,
        }
    }
}

/// Read/write abstraction for the HKCU Run key so tests can use an in-memory map.
pub trait AutostartStore {
    fn read(&self, name: &str) -> Result<Option<String>, HotkeyError>;
    fn write(&self, name: &str, value: &str) -> Result<(), HotkeyError>;
    fn delete(&self, name: &str) -> Result<(), HotkeyError>;
}

/// Production `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` store.
pub struct RegistryRunStore;

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn registry_error(
    action: &'static str,
    status: windows::Win32::Foundation::WIN32_ERROR,
) -> HotkeyError {
    HotkeyError::Registry {
        action,
        code: status.0,
    }
}

impl AutostartStore for RegistryRunStore {
    fn read(&self, name: &str) -> Result<Option<String>, HotkeyError> {
        let subkey = wide_null(RUN_KEY_SUBKEY);
        let mut key = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_QUERY_VALUE,
                &mut key,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if status != ERROR_SUCCESS {
            return Err(registry_error("open HKCU Run key", status));
        }

        let value_name = wide_null(name);
        let result = (|| -> Result<Option<String>, HotkeyError> {
            let mut value_type = REG_VALUE_TYPE::default();
            let mut size = 0u32;
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    PCWSTR(value_name.as_ptr()),
                    None,
                    Some(&mut value_type),
                    None,
                    Some(&mut size),
                )
            };
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            if status != ERROR_SUCCESS {
                return Err(registry_error("query HKCU Run value", status));
            }
            let mut buffer = vec![0u8; size as usize];
            let status = unsafe {
                RegQueryValueExW(
                    key,
                    PCWSTR(value_name.as_ptr()),
                    None,
                    Some(&mut value_type),
                    Some(buffer.as_mut_ptr()),
                    Some(&mut size),
                )
            };
            if status != ERROR_SUCCESS {
                return Err(registry_error("read HKCU Run value", status));
            }
            if value_type != REG_SZ && value_type != windows::Win32::System::Registry::REG_EXPAND_SZ
            {
                return Ok(None);
            }
            let units: Vec<u16> = buffer
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .take_while(|&unit| unit != 0)
                .collect();
            Ok(Some(String::from_utf16_lossy(&units)))
        })();
        unsafe {
            let _ = RegCloseKey(key);
        }
        result
    }

    fn write(&self, name: &str, value: &str) -> Result<(), HotkeyError> {
        let subkey = wide_null(RUN_KEY_SUBKEY);
        let mut key = HKEY::default();
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                None,
                &mut key,
                None,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(registry_error("open/create HKCU Run key", status));
        }
        let result = (|| -> Result<(), HotkeyError> {
            let value_name = wide_null(name);
            let data: Vec<u8> = value
                .encode_utf16()
                .chain(std::iter::once(0))
                .flat_map(u16::to_le_bytes)
                .collect();
            let status = unsafe {
                RegSetValueExW(key, PCWSTR(value_name.as_ptr()), None, REG_SZ, Some(&data))
            };
            if status != ERROR_SUCCESS {
                return Err(registry_error("set HKCU Run value", status));
            }
            Ok(())
        })();
        unsafe {
            let _ = RegCloseKey(key);
        }
        result
    }

    fn delete(&self, name: &str) -> Result<(), HotkeyError> {
        let subkey = wide_null(RUN_KEY_SUBKEY);
        let mut key = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                PCWSTR(subkey.as_ptr()),
                Some(0),
                KEY_SET_VALUE,
                &mut key,
            )
        };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if status != ERROR_SUCCESS {
            return Err(registry_error("open HKCU Run key for delete", status));
        }
        let value_name = wide_null(name);
        let status = unsafe { RegDeleteValueW(key, PCWSTR(value_name.as_ptr())) };
        unsafe {
            let _ = RegCloseKey(key);
        }
        if status == ERROR_SUCCESS || status == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(registry_error("delete HKCU Run value", status))
        }
    }
}

/// Quoted command stored in the Run value.
pub fn autostart_command(executable: &Path) -> String {
    format!("\"{}\"", executable.display())
}

/// Result of installing/removing autostart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutostartOutcome {
    Installed,
    Updated { previous: String },
    Unchanged,
    Removed,
    NotInstalled,
}

/// Report returned by [`install_autostart`] / [`uninstall_autostart`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutostartReport {
    pub outcome: AutostartOutcome,
    pub value_name: &'static str,
    pub command: Option<String>,
    pub dry_run: bool,
    pub actions: Vec<String>,
}

/// Register `rse-hotkey.exe` under `HKCU\...\Run`. With `dry_run`, reads the
/// current value and prints planned actions without writing the registry.
pub fn install_autostart(
    store: &dyn AutostartStore,
    hotkey_exe: &Path,
    dry_run: bool,
) -> Result<AutostartReport, HotkeyError> {
    let command = autostart_command(hotkey_exe);
    let current = store.read(HOTKEY_AUTOSTART_NAME)?;
    let outcome = match current {
        Some(existing) if existing == command => AutostartOutcome::Unchanged,
        Some(existing) => AutostartOutcome::Updated { previous: existing },
        None => AutostartOutcome::Installed,
    };
    let mut actions = Vec::new();
    let prefix = if dry_run { "Would set" } else { "Set" };
    match &outcome {
        AutostartOutcome::Installed => actions.push(format!(
            "{prefix} HKCU\\{RUN_KEY_SUBKEY}\\{HOTKEY_AUTOSTART_NAME} = {command}"
        )),
        AutostartOutcome::Updated { .. } => actions.push(format!(
            "{prefix} HKCU\\{RUN_KEY_SUBKEY}\\{HOTKEY_AUTOSTART_NAME} = {command} (replacing existing autostart entry)"
        )),
        AutostartOutcome::Unchanged => actions.push(format!(
            "HKCU\\{RUN_KEY_SUBKEY}\\{HOTKEY_AUTOSTART_NAME} already points to {command}"
        )),
        _ => {}
    }
    if !dry_run && !matches!(outcome, AutostartOutcome::Unchanged) {
        store.write(HOTKEY_AUTOSTART_NAME, &command)?;
        info!(value = HOTKEY_AUTOSTART_NAME, command = %command, "hotkey autostart registered");
    }
    Ok(AutostartReport {
        outcome,
        value_name: HOTKEY_AUTOSTART_NAME,
        command: Some(command),
        dry_run,
        actions,
    })
}

/// Remove the `rse-hotkey.exe` Run value. Idempotent when absent; dry-run
/// reports the planned deletion without modifying the registry.
pub fn uninstall_autostart(
    store: &dyn AutostartStore,
    dry_run: bool,
) -> Result<AutostartReport, HotkeyError> {
    let current = store.read(HOTKEY_AUTOSTART_NAME)?;
    let outcome = if current.is_some() {
        AutostartOutcome::Removed
    } else {
        AutostartOutcome::NotInstalled
    };
    let mut actions = Vec::new();
    match &current {
        Some(_) => {
            let prefix = if dry_run { "Would remove" } else { "Remove" };
            actions.push(format!(
                "{prefix} HKCU\\{RUN_KEY_SUBKEY}\\{HOTKEY_AUTOSTART_NAME}"
            ));
            if !dry_run {
                store.delete(HOTKEY_AUTOSTART_NAME)?;
                info!(value = HOTKEY_AUTOSTART_NAME, "hotkey autostart removed");
            }
        }
        None => actions.push(format!(
            "HKCU\\{RUN_KEY_SUBKEY}\\{HOTKEY_AUTOSTART_NAME} is not present"
        )),
    }
    Ok(AutostartReport {
        outcome,
        value_name: HOTKEY_AUTOSTART_NAME,
        command: None,
        dry_run,
        actions,
    })
}

// ---------------------------------------------------------------------------
// Lightweight user log (LocalAppData)
// ---------------------------------------------------------------------------

/// Append a line to `%LOCALAPPDATA%\RustSearchEngine\logs\<component>.log`.
/// Best-effort only; used by the low-memory GUI binaries which do not pull in
/// the tracing stack. Truncates the log when it exceeds 512 KiB.
pub fn append_user_log(component: &str, message: &str) {
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let dir = PathBuf::from(local).join("RustSearchEngine").join("logs");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(format!("{component}.log"));
    if std::fs::metadata(&path).is_ok_and(|meta| meta.len() > 512 * 1024) {
        let _ = std::fs::write(&path, b"");
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        use std::io::Write;
        let _ = writeln!(file, "{stamp} {message}");
    }
}

// ---------------------------------------------------------------------------
// Win32 hook / hotkey daemon
// ---------------------------------------------------------------------------

static HOOK_STATE: Mutex<HotkeyState> = Mutex::new(HotkeyState::new());
static HOTKEY_THREAD_ID: AtomicU32 = AtomicU32::new(0);
/// True while the hook is replaying a swallowed chord Win-up (preceded by a
/// neutral Shift tap) so those synthetic events pass through untouched.
static SYNTHETIC_WINUP_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Popup executable path: sibling `rse-search-popup.exe` of this binary, or
/// `RSE_POPUP_EXE` when set (handy for tests).
pub fn popup_exe_path() -> Result<PathBuf, HotkeyError> {
    if let Some(override_path) = std::env::var_os("RSE_POPUP_EXE") {
        return Ok(PathBuf::from(override_path));
    }
    let exe = std::env::current_exe()?;
    let parent = exe.parent().ok_or(HotkeyError::CurrentExeUnavailable)?;
    let popup = parent.join("rse-search-popup.exe");
    if popup.is_file() {
        Ok(popup)
    } else {
        Err(HotkeyError::PopupNotFound(popup))
    }
}

fn process_image_name_for_pid(pid: u32) -> Option<String> {
    if pid == 0 {
        return None;
    }
    // SAFETY: OpenProcess returns a handle we close exactly once; the buffer is
    // sized for a full Win32 image path and QueryFullProcessImageNameW writes
    // at most `size` UTF-16 units.
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 1024];
        let mut size = buffer.len() as u32;
        let queried = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(process);
        queried.ok()?;
        if size == 0 {
            return None;
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    }
}

/// Returns the foreground Start menu window's thread id when the foreground
/// window is the actual Start menu surface: a CoreWindow/ImmersiveStart-class
/// window owned by a Start host process (`StartMenuExperienceHost.exe`,
/// `SearchApp.exe`, `SearchHost.exe`, `SearchUI.exe`). The class check is a
/// cheap early-out for normal apps and prevents the background
/// StartMenuExperienceHost process from matching.
fn foreground_start_menu_thread() -> Option<u32> {
    // SAFETY: GetForegroundWindow returns a borrowed window handle; class,
    // thread id, and pid are read synchronously and the pid is only used for a
    // read-only process query.
    unsafe {
        let foreground = GetForegroundWindow();
        if foreground.0.is_null() {
            return None;
        }
        let mut class_buffer = [0u16; 256];
        let class_len = GetClassNameW(foreground, &mut class_buffer);
        if class_len <= 0 {
            return None;
        }
        let class_name = String::from_utf16_lossy(&class_buffer[..(class_len as usize).min(256)]);
        if !class_name.eq_ignore_ascii_case("Windows.UI.Core.CoreWindow")
            && !class_name.eq_ignore_ascii_case("ImmersiveStart")
        {
            return None;
        }
        let mut pid = 0u32;
        let thread_id = GetWindowThreadProcessId(foreground, Some(&mut pid));
        if thread_id == 0 {
            return None;
        }
        let process_name = process_image_name_for_pid(pid)?;
        is_start_menu_window(&class_name, &process_name).then_some(thread_id)
    }
}

fn is_printable_char(ch: char) -> bool {
    !ch.is_control() && ch != '\u{7f}'
}

/// Fallback US-layout printable mapping used when `ToUnicodeEx` is unavailable
/// or returns nothing. Also directly unit-tested for shift/caps behavior.
fn printable_ascii_char(vk: u32, shift: bool, caps: bool) -> Option<char> {
    match vk {
        0x41..=0x5A => {
            let upper = shift ^ caps;
            char::from_u32(if upper { vk } else { vk + 32 })
        }
        0x30..=0x39 => {
            const SHIFTED: [char; 10] = [')', '!', '@', '#', '$', '%', '^', '&', '*', '('];
            let index = (vk - 0x30) as usize;
            if shift {
                Some(SHIFTED[index])
            } else {
                char::from_u32(vk)
            }
        }
        0x20 => Some(' '),
        0xBA => Some(if shift { ':' } else { ';' }),
        0xBB => Some(if shift { '+' } else { '=' }),
        0xBC => Some(if shift { '<' } else { ',' }),
        0xBD => Some(if shift { '_' } else { '-' }),
        0xBE => Some(if shift { '>' } else { '.' }),
        0xBF => Some(if shift { '?' } else { '/' }),
        0xC0 => Some(if shift { '~' } else { '`' }),
        0xDB => Some(if shift { '{' } else { '[' }),
        0xDC => Some(if shift { '|' } else { '\\' }),
        0xDD => Some(if shift { '}' } else { ']' }),
        0xDE => Some(if shift { '"' } else { '\'' }),
        _ => None,
    }
}

/// Synthetic event sequence that clears the OS Win state after a swallowed
/// Win+S chord Win-up without opening Start: neutral Shift down, paired Shift
/// up, then the matching Win key-up. All three events are always emitted
/// together so Shift can never be left down and the Win key can never stick,
/// even if the daemon later fails to launch the popup.
fn chord_reset_events(win_vk: u32) -> [(u8, KEYBD_EVENT_FLAGS); 3] {
    [
        (VK_SHIFT.0 as u8, KEYBD_EVENT_FLAGS(0)),
        (VK_SHIFT.0 as u8, KEYEVENTF_KEYUP),
        (win_vk as u8, KEYEVENTF_KEYUP),
    ]
}

/// Translate a keydown into the printable character the foreground Start
/// window would receive, using the foreground thread's active keyboard layout
/// and global modifier key state. Falls back to the US-layout table if
/// `ToUnicodeEx` fails. Returns `None` for Ctrl/Alt shortcuts, modifiers,
/// navigation keys, F-keys, Enter/Tab/Esc, and other non-printable keys.
fn printable_char_for_event(keyboard: &KBDLLHOOKSTRUCT, foreground_thread: u32) -> Option<char> {
    let vk = keyboard.vkCode;
    // SAFETY: all pointers reference stack buffers valid for the calls; the
    // foreground thread's HKL is borrowed from the OS.
    unsafe {
        let control_down = GetAsyncKeyState(VK_CONTROL.0 as i32) < 0;
        let alt_down = GetAsyncKeyState(VK_MENU.0 as i32) < 0;
        if control_down || alt_down {
            return None;
        }
        let shift = GetAsyncKeyState(VK_SHIFT.0 as i32) < 0;
        let caps = (GetKeyState(VK_CAPITAL.0 as i32) & 1) != 0;
        let mut state = [0u8; 256];
        let _ = GetKeyboardState(&mut state);
        state[VK_SHIFT.0 as usize] = if shift { 0x80 } else { 0 };
        state[VK_CAPITAL.0 as usize] = if caps { 0x01 } else { 0 };
        let mut buffer = [0u16; 8];
        let count = ToUnicodeEx(
            vk,
            keyboard.scanCode,
            &state,
            &mut buffer,
            0,
            Some(GetKeyboardLayout(foreground_thread)),
        );
        if count >= 1 {
            if let Some(ch) = char::from_u32(buffer[0] as u32) {
                if is_printable_char(ch) {
                    return Some(ch);
                }
            }
        }
        printable_ascii_char(vk, shift, caps)
    }
}

/// Dismiss a foreground shell Start/Search surface cleanly with Escape.
///
/// IMPORTANT: never call `ShowWindow(SW_HIDE)` on StartMenuExperienceHost's
/// CoreWindow. Hiding the window behind the shell's back leaves the Start host
/// in a hidden/open state where subsequent Win-key taps and Start-button
/// clicks only toggle the hidden surface and Start appears permanently broken.
/// Escape is the same signal a user gives, so the Start host closes its own UI
/// and state cleanly. Returns 1 when a foreground shell surface was dismissed.
pub fn dismiss_visible_shell_surfaces() -> usize {
    // SAFETY: all handles are read synchronously; keybd_event injects a normal
    // Escape press/release that passes through our own hook unchanged.
    unsafe {
        let foreground = GetForegroundWindow();
        if foreground.0.is_null() {
            return 0;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(foreground, Some(&mut pid));
        let Some(process_name) = process_image_name_for_pid(pid) else {
            return 0;
        };
        if !is_shell_search_process_name(&process_name) {
            return 0;
        }
        keybd_event(VK_ESCAPE.0 as u8, 0, KEYBD_EVENT_FLAGS(0), 0);
        keybd_event(VK_ESCAPE.0 as u8, 0, KEYEVENTF_KEYUP, 0);
        // Give the shell a moment to process Escape before our popup takes
        // foreground (callers are daemon/popup threads, never the LL hook).
        std::thread::sleep(Duration::from_millis(60));
        1
    }
}

/// Bring an already-open popup window to the foreground without resetting it.
fn focus_existing_popup() -> bool {
    let class_name = wide_null(POPUP_WINDOW_CLASS);
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) } {
        if !hwnd.0.is_null() {
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = SetForegroundWindow(hwnd);
            }
            return true;
        }
    }
    false
}

/// Bring an existing popup window forward (reset with an optional initial
/// character), or spawn a new one.
pub fn launch_or_activate_popup_with_char(initial_char: Option<char>) -> Result<(), HotkeyError> {
    // Dismiss any Start/Search surface that is already visible before bringing
    // our popup forward.
    let _ = dismiss_visible_shell_surfaces();
    let class_name = wide_null(POPUP_WINDOW_CLASS);
    if let Ok(hwnd) = unsafe { FindWindowW(PCWSTR(class_name.as_ptr()), PCWSTR::null()) } {
        if !hwnd.0.is_null() {
            unsafe {
                let _ = ShowWindow(hwnd, SW_SHOW);
                let _ = SetForegroundWindow(hwnd);
                if let Some(ch) = initial_char {
                    let _ = PostMessageW(
                        Some(hwnd),
                        WM_APP_TRIGGER_CHAR,
                        WPARAM(ch as u32 as usize),
                        LPARAM(0),
                    );
                } else {
                    let _ = PostMessageW(Some(hwnd), WM_APP_REACTIVATE, WPARAM(0), LPARAM(0));
                }
            }
            return Ok(());
        }
    }
    let popup = popup_exe_path()?;
    let mut command = Command::new(&popup);
    if let Some(ch) = initial_char {
        command.arg("--initial-query").arg(ch.to_string());
    }
    command.spawn()?;
    Ok(())
}

/// Bring an existing popup window forward (and reset it), or spawn a new one.
pub fn launch_or_activate_popup() -> Result<(), HotkeyError> {
    launch_or_activate_popup_with_char(None)
}

unsafe extern "system" fn low_level_keyboard_proc(
    code: i32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> windows::Win32::Foundation::LRESULT {
    if code >= 0 {
        // SAFETY: for WH_KEYBOARD_LL with code >= 0, lparam points to a valid
        // KBDLLHOOKSTRUCT for the duration of the callback.
        let keyboard = unsafe { &*(lparam.0 as *const KBDLLHOOKSTRUCT) };
        let message = wparam.0 as u32;
        let transition = match message {
            WM_KEYDOWN | WM_SYSKEYDOWN => Some(KeyTransition::Down),
            WM_KEYUP | WM_SYSKEYUP => Some(KeyTransition::Up),
            _ => None,
        };
        if let Some(transition) = transition {
            let injected = keyboard.flags.0 & LLKHF_INJECTED.0 != 0;
            if injected && SYNTHETIC_WINUP_IN_PROGRESS.load(Ordering::SeqCst) {
                let is_win_release = transition == KeyTransition::Up
                    && (keyboard.vkCode == VK_LWIN.0 as u32 || keyboard.vkCode == VK_RWIN.0 as u32);
                if is_win_release {
                    SYNTHETIC_WINUP_IN_PROGRESS.store(false, Ordering::SeqCst);
                }
                return unsafe { CallNextHookEx(None, code, wparam, lparam) };
            }
            // Only query the foreground Start surface and translate the
            // character when this is a keydown; ToUnicodeEx is never called for
            // normal typing in other applications (no dead-key/IME side
            // effects), and the class/process check prevents the background
            // StartMenuExperienceHost from being mistaken for an open Start.
            let start_menu_thread = if transition == KeyTransition::Down {
                foreground_start_menu_thread()
            } else {
                None
            };
            let start_menu_open = start_menu_thread.is_some();
            let ch = start_menu_thread
                .and_then(|thread_id| printable_char_for_event(keyboard, thread_id));
            let (decision, dismiss, reset_vk) = {
                let mut state = HOOK_STATE.lock();
                let decision = state.handle(HookKeyEvent {
                    vk: keyboard.vkCode,
                    transition,
                    ch,
                    start_menu_open,
                });
                let dismiss = state.take_release_dismiss();
                let reset_vk = state.take_release_reset();
                (decision, dismiss, reset_vk)
            };
            let thread_id = HOTKEY_THREAD_ID.load(Ordering::Relaxed);
            if dismiss && thread_id != 0 {
                // SAFETY: posts to this daemon's message queue; no blocking work
                // is done inside the hook callback. The daemon dismisses any
                // shell Start/Search surface the Win release opens.
                let _ = unsafe {
                    PostThreadMessageW(thread_id, HOTKEY_THREAD_DISMISS_MSG, WPARAM(0), LPARAM(0))
                };
            }
            if let Some(win_vk) = reset_vk {
                // Always inject the complete reset sequence here, before any
                // daemon/popup work can fail: swallow the physical Win-up (so
                // Explorer does not open Start), tap neutral Shift (cancels the
                // shell Win-tap), then send the matching Win-up (clears
                // GetAsyncKeyState). Shift is always paired down/up and Win is
                // always released, so neither can remain stuck.
                SYNTHETIC_WINUP_IN_PROGRESS.store(true, Ordering::SeqCst);
                unsafe {
                    for (vk, flags) in chord_reset_events(win_vk) {
                        keybd_event(vk, 0, flags, 0);
                    }
                }
            }
            match decision {
                HookDecision::PassThrough => {}
                HookDecision::Swallow => return windows::Win32::Foundation::LRESULT(1),
                HookDecision::Trigger => {
                    if thread_id != 0 {
                        // SAFETY: posts to this daemon's message queue; no blocking
                        // work is done inside the hook callback.
                        let _ = unsafe {
                            PostThreadMessageW(thread_id, HOTKEY_THREAD_MSG, WPARAM(0), LPARAM(0))
                        };
                    }
                    return windows::Win32::Foundation::LRESULT(1);
                }
                HookDecision::TriggerWithChar(ch) => {
                    if thread_id != 0 {
                        let _ = unsafe {
                            PostThreadMessageW(
                                thread_id,
                                HOTKEY_THREAD_MSG,
                                WPARAM(ch as u32 as usize),
                                LPARAM(0),
                            )
                        };
                    }
                    return windows::Win32::Foundation::LRESULT(1);
                }
            }
        }
    }
    // SAFETY: forwards the unmodified hook arguments to the next hook.
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}

/// Run the hotkey daemon on the current thread until the message loop exits.
///
/// Tries `RegisterHotKey(MOD_WIN | MOD_NOREPEAT, 'S')`; if Windows rejects it
/// (expected: shell already owns Win+S), installs a `WH_KEYBOARD_LL` hook.
pub fn run_hotkey_daemon() -> Result<(), HotkeyError> {
    let register_ok =
        unsafe { RegisterHotKey(None, HOTKEY_ID, MOD_WIN | MOD_NOREPEAT, VK_S.0 as u32) }.is_ok();
    let backend = choose_backend(register_ok);
    append_user_log(
        "hotkey",
        &format!("starting Win+S interception backend={backend:?} register_ok={register_ok}"),
    );
    match backend {
        HotkeyBackend::RegisterHotKey => run_register_hotkey_loop(),
        HotkeyBackend::KeyboardHook => run_hook_loop(),
    }
}

fn run_register_hotkey_loop() -> Result<(), HotkeyError> {
    let mut message = MSG::default();
    loop {
        // SAFETY: standard thread message loop; MSG is initialized by GetMessageW.
        let result = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if result.0 <= 0 {
            break;
        }
        if message.message == WM_HOTKEY {
            let dismissed = dismiss_visible_shell_surfaces();
            if dismissed > 0 {
                append_user_log(
                    "hotkey",
                    &format!("dismissed {dismissed} shell search/start window(s) before popup"),
                );
            }
            if let Err(err) = launch_or_activate_popup() {
                append_user_log("hotkey", &format!("popup launch failed: {err}"));
            }
            continue;
        }
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    unsafe {
        let _ = UnregisterHotKey(None, HOTKEY_ID);
    }
    Ok(())
}

fn run_hook_loop() -> Result<(), HotkeyError> {
    *HOOK_STATE.lock() = HotkeyState::new();
    // SAFETY: returns the current thread id for PostThreadMessageW.
    HOTKEY_THREAD_ID.store(unsafe { GetCurrentThreadId() }, Ordering::Relaxed);
    let module = unsafe { GetModuleHandleW(None) }.map_err(|source| HotkeyError::Windows {
        operation: "GetModuleHandleW",
        source,
    })?;
    let hook = unsafe {
        SetWindowsHookExW(
            WH_KEYBOARD_LL,
            Some(low_level_keyboard_proc),
            Some(HINSTANCE(module.0)),
            0,
        )
    }
    .map_err(|source| HotkeyError::Windows {
        operation: "SetWindowsHookExW(WH_KEYBOARD_LL)",
        source,
    })?;
    append_user_log("hotkey", "low-level keyboard hook installed for Win+S");

    let mut message = MSG::default();
    loop {
        // SAFETY: standard thread message loop.
        let result = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if result.0 <= 0 {
            break;
        }
        if message.message == HOTKEY_THREAD_MSG {
            // Either Win+S (wparam = 0) or a printable character typed while
            // the Start menu was open (wparam = Unicode scalar value). Hide any
            // visible Start/Search surface, then launch/activate the popup with
            // the optional pre-filled character.
            let initial_char =
                char::from_u32(message.wParam.0 as u32).filter(|ch| !ch.is_control());
            let dismissed = dismiss_visible_shell_surfaces();
            if dismissed > 0 {
                append_user_log(
                    "hotkey",
                    &format!(
                        "dismissed {dismissed} shell search/start window(s) before popup (initial_char={:?})",
                        initial_char
                    ),
                );
            }
            if let Err(err) = launch_or_activate_popup_with_char(initial_char) {
                append_user_log("hotkey", &format!("popup launch failed: {err}"));
            }
            continue;
        }
        if message.message == HOTKEY_THREAD_DISMISS_MSG {
            // Win-up is passing through to avoid a stuck Win key; Explorer may
            // open Start/Search on that release. Hide it immediately and keep
            // our popup in the foreground (the popup's refocus timer is the
            // second line of defence for surfaces that appear slightly later).
            let dismissed = dismiss_visible_shell_surfaces();
            let focused = focus_existing_popup();
            if dismissed > 0 || focused {
                append_user_log(
                    "hotkey",
                    &format!(
                        "Win-up of Win+S: dismissed {dismissed} shell surface(s), popup_focused={focused}"
                    ),
                );
            }
            continue;
        }
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
    HOTKEY_THREAD_ID.store(0, Ordering::Relaxed);
    unsafe {
        let _ = UnhookWindowsHookEx(hook);
    }
    append_user_log("hotkey", "low-level keyboard hook removed");
    Ok(())
}

impl HotkeyError {
    /// Convenience for callers needing the last Win32 error code.
    pub fn last_os_error_code() -> u32 {
        unsafe { GetLastError().0 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    const LWIN: u32 = VK_LWIN.0 as u32;
    const RWIN: u32 = VK_RWIN.0 as u32;
    const S: u32 = VK_S.0 as u32;
    const E: u32 = b'E' as u32;

    #[test]
    fn backend_prefers_register_hotkey_and_falls_back_to_hook() {
        assert_eq!(choose_backend(true), HotkeyBackend::RegisterHotKey);
        assert_eq!(choose_backend(false), HotkeyBackend::KeyboardHook);
    }

    #[test]
    fn win_s_is_swallowed_and_triggers_once_with_repeat_suppressed() {
        let mut state = HotkeyState::new();
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Swallow); // auto-repeat
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        // Chord Win-up is swallowed so Start does not open; a synthetic Win-up
        // reset is requested for the same Win key.
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), Some(LWIN));
        assert_eq!(state.take_release_reset(), None);
        // Next Win-alone tap still opens Start normally.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.take_release_reset(), None);
    }

    #[test]
    fn win_alone_and_other_win_chords_pass_through() {
        let mut state = HotkeyState::new();
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(E)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::up(E)), HookDecision::PassThrough);
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );

        assert_eq!(
            state.handle(HookKeyEvent::down(S)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::PassThrough);
    }

    #[test]
    fn win_released_before_s_keeps_s_suppressed_until_release() {
        let mut state = HotkeyState::new();
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        // Win released before S is still the chord's Win release: swallow and
        // request the synthetic reset so Start stays closed.
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), Some(LWIN));
        // S auto-repeat and S-up after Win release must still be swallowed.
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Swallow);
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.take_release_reset(), None);
    }

    #[test]
    fn both_win_keys_require_both_releases_before_chord_ends() {
        let mut state = HotkeyState::new();
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(RWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        // RWin still held: S released then RWin released.
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert_eq!(state.handle(HookKeyEvent::up(RWIN)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), Some(RWIN));
        assert_eq!(
            state.handle(HookKeyEvent::up(RWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.take_release_reset(), None);
    }

    struct MemoryStore {
        values: RefCell<HashMap<String, String>>,
        writes: RefCell<Vec<String>>,
    }

    impl MemoryStore {
        fn new(initial: &[(&str, &str)]) -> Self {
            Self {
                values: RefCell::new(
                    initial
                        .iter()
                        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                        .collect(),
                ),
                writes: RefCell::new(Vec::new()),
            }
        }
    }

    impl AutostartStore for MemoryStore {
        fn read(&self, name: &str) -> Result<Option<String>, HotkeyError> {
            Ok(self.values.borrow().get(name).cloned())
        }

        fn write(&self, name: &str, value: &str) -> Result<(), HotkeyError> {
            self.writes
                .borrow_mut()
                .push(format!("write:{name}={value}"));
            self.values
                .borrow_mut()
                .insert(name.to_owned(), value.to_owned());
            Ok(())
        }

        fn delete(&self, name: &str) -> Result<(), HotkeyError> {
            self.writes.borrow_mut().push(format!("delete:{name}"));
            self.values.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[test]
    fn autostart_install_update_uninstall_and_idempotency() {
        let store = MemoryStore::new(&[("OtherApp", "keep-me")]);
        let exe = Path::new(r"C:\Program Files\Rust Search\rse-hotkey.exe");

        let report = install_autostart(&store, exe, false).expect("install");
        assert_eq!(report.outcome, AutostartOutcome::Installed);
        assert_eq!(
            store.read(HOTKEY_AUTOSTART_NAME).expect("read"),
            Some(r#""C:\Program Files\Rust Search\rse-hotkey.exe""#.to_owned())
        );
        assert_eq!(
            store.read("OtherApp").expect("read"),
            Some("keep-me".to_owned())
        );

        let again = install_autostart(&store, exe, false).expect("idempotent install");
        assert_eq!(again.outcome, AutostartOutcome::Unchanged);
        assert_eq!(store.writes.borrow().len(), 1);

        let updated =
            install_autostart(&store, Path::new(r"D:\new\rse-hotkey.exe"), false).expect("update");
        assert!(matches!(updated.outcome, AutostartOutcome::Updated { .. }));

        let removed = uninstall_autostart(&store, false).expect("uninstall");
        assert_eq!(removed.outcome, AutostartOutcome::Removed);
        assert_eq!(store.read(HOTKEY_AUTOSTART_NAME).expect("read"), None);
        assert_eq!(
            store.read("OtherApp").expect("read"),
            Some("keep-me".to_owned())
        );

        let missing = uninstall_autostart(&store, false).expect("uninstall missing");
        assert_eq!(missing.outcome, AutostartOutcome::NotInstalled);
        assert_eq!(store.writes.borrow().len(), 3); // write, write, delete
    }

    #[test]
    fn autostart_dry_run_never_mutates_registry() {
        let store = MemoryStore::new(&[]);
        let report = install_autostart(&store, Path::new(r"C:\x\rse-hotkey.exe"), true)
            .expect("dry run install");
        assert!(report.dry_run);
        assert_eq!(report.outcome, AutostartOutcome::Installed);
        assert!(report.actions[0].starts_with("Would set "));
        assert!(store.writes.borrow().is_empty());
        assert_eq!(store.read(HOTKEY_AUTOSTART_NAME).expect("read"), None);

        let store = MemoryStore::new(&[(HOTKEY_AUTOSTART_NAME, r#""C:\old\rse-hotkey.exe""#)]);
        let report = uninstall_autostart(&store, true).expect("dry run uninstall");
        assert!(report.dry_run);
        assert_eq!(report.outcome, AutostartOutcome::Removed);
        assert!(report.actions[0].starts_with("Would remove "));
        assert!(store.writes.borrow().is_empty());
        assert!(store.read(HOTKEY_AUTOSTART_NAME).expect("read").is_some());
    }

    #[test]
    fn chord_release_swallows_win_up_and_requests_one_reset_only_for_win_s() {
        let mut state = HotkeyState::new();
        // Win alone never swallows Win-up and never requests dismissal/reset.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), None);

        // Win+S, S released before Win: Win-up is swallowed, dismissal and
        // synthetic reset are requested once.
        state.handle(HookKeyEvent::down(LWIN));
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), None);
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert!(state.take_release_dismiss());
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), Some(LWIN));
        assert_eq!(state.take_release_reset(), None);

        // Win released before S: Win-up swallowed/reset once; S-up is still
        // swallowed without a second reset request.
        state.handle(HookKeyEvent::down(LWIN));
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert!(state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), Some(LWIN));
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), None);

        // Both Win keys held: first release passes through; final release is
        // swallowed and resets that Win key.
        state.handle(HookKeyEvent::down(LWIN));
        state.handle(HookKeyEvent::down(RWIN));
        assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), None);
        assert_eq!(state.handle(HookKeyEvent::up(RWIN)), HookDecision::Swallow);
        assert!(state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), Some(RWIN));
        state.handle(HookKeyEvent::up(S));
        assert!(!state.take_release_dismiss());
        assert_eq!(state.take_release_reset(), None);
    }

    #[test]
    fn printable_char_while_start_open_triggers_popup_with_that_char() {
        let mut state = HotkeyState::new();
        let event = HookKeyEvent::down(0x41)
            .with_char('a')
            .with_start_menu(true);
        assert_eq!(state.handle(event), HookDecision::TriggerWithChar('a'));
        // Subsequent letters while Start is still reported foreground also
        // trigger with their own pre-filled character.
        assert_eq!(
            state.handle(
                HookKeyEvent::down(0x20)
                    .with_char(' ')
                    .with_start_menu(true)
            ),
            HookDecision::TriggerWithChar(' ')
        );
        assert_eq!(
            state.handle(
                HookKeyEvent::down(0x31)
                    .with_char('!')
                    .with_start_menu(true)
            ),
            HookDecision::TriggerWithChar('!')
        );
    }

    #[test]
    fn non_printable_keys_in_start_and_typing_outside_start_pass_through() {
        let mut state = HotkeyState::new();
        // Non-printable keys (arrows, Enter, Esc, Tab, F-keys, modifiers) while
        // Start is open must pass through to Start.
        for vk in [0x25u32, 0x26, 0x27, 0x28, 0x0D, 0x1B, 0x09, 0x70] {
            assert_eq!(
                state.handle(HookKeyEvent::down(vk).with_start_menu(true)),
                HookDecision::PassThrough,
                "vk {vk:#x} must pass through while Start is open"
            );
        }
        // Printable characters outside Start pass through to the focused app.
        assert_eq!(
            state.handle(HookKeyEvent::down(0x41).with_char('a')),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(0x20).with_char(' ')),
            HookDecision::PassThrough
        );
    }

    #[test]
    fn start_open_still_allows_win_s_chord_and_win_other_chords() {
        let mut state = HotkeyState::new();
        // With Start open, Win+S still triggers the Win chord (not a typed 's').
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN).with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(S).with_char('s').with_start_menu(true)),
            HookDecision::Trigger
        );
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), Some(LWIN));

        // Win+E similarly passes through even if Start was foreground.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN).with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(E).with_char('e').with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::up(E)), HookDecision::PassThrough);
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        // Win+R behavior uses the same pass-through path as Win+E.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(0x52).with_char('r')),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(0x52)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
    }

    #[test]
    fn chord_reset_sequence_always_pairs_shift_and_releases_matching_win() {
        for win_vk in [LWIN, RWIN] {
            let events = chord_reset_events(win_vk);
            assert_eq!(events.len(), 3);
            // Neutral Shift down then paired Shift up.
            assert_eq!(events[0].0, VK_SHIFT.0 as u8);
            assert_ne!(events[0].1, KEYEVENTF_KEYUP);
            assert_eq!(events[1].0, VK_SHIFT.0 as u8);
            assert_eq!(events[1].1, KEYEVENTF_KEYUP);
            // Matching Win key released last.
            assert_eq!(events[2].0, win_vk as u8);
            assert_eq!(events[2].1, KEYEVENTF_KEYUP);
        }
        assert_ne!(chord_reset_events(LWIN)[2].0, chord_reset_events(RWIN)[2].0);
    }

    #[test]
    fn rapid_repeated_win_s_chords_each_reset_and_leave_win_alone_working() {
        let mut state = HotkeyState::new();
        for _ in 0..5 {
            assert_eq!(
                state.handle(HookKeyEvent::down(LWIN)),
                HookDecision::PassThrough
            );
            assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Trigger);
            // Auto-repeat while held must not retrigger or break state.
            assert_eq!(state.handle(HookKeyEvent::down(S)), HookDecision::Swallow);
            assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
            assert_eq!(state.take_release_reset(), Some(LWIN));
            assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
            assert_eq!(state.take_release_reset(), None);
            // Win alone immediately afterwards still passes through (opens Start).
            assert_eq!(
                state.handle(HookKeyEvent::down(LWIN)),
                HookDecision::PassThrough
            );
            assert_eq!(
                state.handle(HookKeyEvent::up(LWIN)),
                HookDecision::PassThrough
            );
            assert_eq!(state.take_release_reset(), None);
        }
    }

    #[test]
    fn win_s_while_start_open_still_resets_and_nonchord_keys_pass_through() {
        let mut state = HotkeyState::new();
        // Start open: Win+non-S chords still pass through without reset.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN).with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(E).with_char('e').with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(state.handle(HookKeyEvent::up(E)), HookDecision::PassThrough);
        assert_eq!(
            state.handle(HookKeyEvent::up(LWIN)),
            HookDecision::PassThrough
        );
        assert_eq!(state.take_release_reset(), None);

        // Start open: Win+S triggers the chord and resets the Win key once.
        assert_eq!(
            state.handle(HookKeyEvent::down(LWIN).with_start_menu(true)),
            HookDecision::PassThrough
        );
        assert_eq!(
            state.handle(HookKeyEvent::down(S).with_char('s').with_start_menu(true)),
            HookDecision::Trigger
        );
        assert_eq!(state.handle(HookKeyEvent::up(LWIN)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), Some(LWIN));
        assert_eq!(state.handle(HookKeyEvent::up(S)), HookDecision::Swallow);
        assert_eq!(state.take_release_reset(), None);
    }

    #[test]
    fn printable_ascii_fallback_maps_letters_digits_punctuation_and_modifiers() {
        assert_eq!(printable_ascii_char(0x41, false, false), Some('a'));
        assert_eq!(printable_ascii_char(0x41, true, false), Some('A'));
        assert_eq!(printable_ascii_char(0x41, false, true), Some('A'));
        assert_eq!(printable_ascii_char(0x41, true, true), Some('a'));
        assert_eq!(printable_ascii_char(0x31, false, false), Some('1'));
        assert_eq!(printable_ascii_char(0x31, true, false), Some('!'));
        assert_eq!(printable_ascii_char(0x20, false, false), Some(' '));
        assert_eq!(printable_ascii_char(0xBA, false, false), Some(';'));
        assert_eq!(printable_ascii_char(0xBA, true, false), Some(':'));
        assert_eq!(printable_ascii_char(0xBF, true, false), Some('?'));
        assert_eq!(printable_ascii_char(0xDE, true, false), Some('"'));
        for non_printable in [0x0D, 0x1B, 0x09, 0x25, 0x26, 0x27, 0x28, 0x70, 0x5B, 0xA0] {
            assert_eq!(
                printable_ascii_char(non_printable, false, false),
                None,
                "vk {non_printable:#x}"
            );
        }
    }
}
