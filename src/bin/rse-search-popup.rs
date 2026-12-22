//! Lightweight Win+S replacement search popup (raw Win32 + GDI).
//!
//! Chosen over egui/eframe to keep binary size and idle working set low: no
//! GPU/winit runtime is linked. The window is frameless, dark themed, placed at
//! the bottom-left of the work area, and exits on Esc/blur-free close; the
//! hotkey daemon relaunches it on the next Win+S.

#![windows_subsystem = "windows"]

use std::ffi::c_void;
use std::path::Path;
use std::ptr;
use std::sync::atomic::{AtomicIsize, AtomicPtr, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::Once;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use rust_search_engine::hotkey::{append_user_log, dismiss_visible_shell_surfaces};
use rust_search_engine::popup::{
    configured_pipe_name, icon_cache_key, is_shell_search_process_name, parse_icon_location,
    perform_search, result_extension, uses_full_path_icon, IconCache, IconCacheKey,
    IpcSearchClient, PopupActivation, PopupState, PopupStatus, ResultCategory, ResultRow,
    SearchJob, SearchOutcome, OUTSIDE_CLOSE_GRACE_MS, POPUP_WINDOW_CLASS, SEARCH_DEBOUNCE_MS,
    WM_APP_REACTIVATE, WM_APP_SEARCH_RESULT, WM_APP_TRIGGER_CHAR,
};
use windows::core::{Interface, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, GlobalFree, COLORREF, ERROR_SUCCESS, HANDLE, HINSTANCE, HWND,
    LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM,
};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, CreateFontW, CreatePen, CreateRoundRectRgn, CreateSolidBrush, DeleteObject,
    DrawTextW, Ellipse, EndPaint, FillRect, GetTextExtentPoint32W, InvalidateRect, LineTo,
    MoveToEx, RoundRect, SelectObject, SetBkMode, SetTextColor, SetWindowRgn, UpdateWindow,
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER,
    DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, FF_DONTCARE, FW_NORMAL,
    FW_SEMIBOLD, HBRUSH, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, PAINTSTRUCT, PS_SOLID,
    TRANSPARENT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED,
    STGM_READ,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Ole::CF_UNICODETEXT;
use windows::Win32::System::Registry::{
    RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER,
    KEY_QUERY_VALUE, REG_EXPAND_SZ, REG_SZ, REG_VALUE_TYPE,
};
use windows::Win32::System::Threading::{
    AttachThreadInput, GetCurrentThreadId, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    keybd_event, GetKeyState, SetFocus, KEYBD_EVENT_FLAGS, KEYEVENTF_KEYUP, VK_BACK, VK_DOWN,
    VK_ESCAPE, VK_F5, VK_RETURN, VK_SHIFT, VK_UP,
};
use windows::Win32::UI::Shell::{IShellLinkW, SHDefExtractIconW, ShellExecuteW, ShellLink};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyIcon,
    DestroyMenu, DestroyWindow, DispatchMessageW, DrawIconEx, GetClientRect, GetCursorPos,
    GetForegroundWindow, GetMessageW, GetWindowThreadProcessId, KillTimer, LoadCursorW,
    PostMessageW, PostQuitMessage, RegisterClassExW, SetForegroundWindow, SetProcessDPIAware,
    SetTimer, ShowWindow, SystemParametersInfoW, TrackPopupMenu, TranslateMessage, CS_HREDRAW,
    CS_VREDRAW, DI_NORMAL, HICON, IDC_ARROW, MF_STRING, MSG, SPI_GETWORKAREA, SW_SHOW,
    SW_SHOWNORMAL, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, TPM_RETURNCMD, TPM_RIGHTBUTTON,
    WA_INACTIVE, WM_ACTIVATE, WM_CHAR, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN,
    WM_LBUTTONDOWN, WM_MOUSEWHEEL, WM_PAINT, WM_RBUTTONUP, WM_TIMER, WNDCLASSEXW, WS_EX_TOOLWINDOW,
    WS_EX_TOPMOST, WS_POPUP,
};

const POPUP_WIDTH: i32 = 680;
const POPUP_HEIGHT: i32 = 560;
const PAD: i32 = 16;
const SEARCH_TOP: i32 = 14;
const SEARCH_HEIGHT: i32 = 50;
const RESULTS_TOP: i32 = 80;
const ROW_HEIGHT: i32 = 50;
const HEADER_HEIGHT: i32 = 24;
const FOOTER_HEIGHT: i32 = 34;
const TIMER_DEBOUNCE: usize = 1;
const TIMER_CARET: usize = 2;
const TIMER_REFOCUS: usize = 3;
const MENU_OPEN_FOLDER: usize = 1;
const MENU_COPY_PATH: usize = 2;

const BG: COLORREF = COLORREF(0x0020_2020);
const FIELD: COLORREF = COLORREF(0x002B_2B2B);
const FIELD_BORDER: COLORREF = COLORREF(0x0048_4848);
const BORDER: COLORREF = COLORREF(0x0038_3838);
const SELECTED_BG: COLORREF = COLORREF(0x0038_3838);
const ACCENT: COLORREF = COLORREF(0x00FF_CD60);
const TEXT: COLORREF = COLORREF(0x00F5_F5F5);
const MUTED: COLORREF = COLORREF(0x009E_9E9E);
const DIM: COLORREF = COLORREF(0x007A_7A7A);
const ICON_FILL: COLORREF = COLORREF(0x0030_3030);
const FOOTER_BG: COLORREF = COLORREF(0x001B_1B1B);

static UI_HWND: AtomicIsize = AtomicIsize::new(0);
static UI_PTR: AtomicPtr<UiState> = AtomicPtr::new(ptr::null_mut());

struct Fonts {
    input: HFONT,
    title: HFONT,
    subtitle: HFONT,
    footer: HFONT,
    section: HFONT,
}

impl Fonts {
    fn create() -> Self {
        Self {
            input: make_font(21, FW_NORMAL.0 as i32),
            title: make_font(17, FW_SEMIBOLD.0 as i32),
            subtitle: make_font(13, FW_NORMAL.0 as i32),
            footer: make_font(13, FW_NORMAL.0 as i32),
            section: make_font(13, FW_SEMIBOLD.0 as i32),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        unsafe {
            let _ = DeleteObject(HGDIOBJ(self.input.0));
            let _ = DeleteObject(HGDIOBJ(self.title.0));
            let _ = DeleteObject(HGDIOBJ(self.subtitle.0));
            let _ = DeleteObject(HGDIOBJ(self.footer.0));
            let _ = DeleteObject(HGDIOBJ(self.section.0));
        }
    }
}

/// Owned shell icon handle; destroyed when evicted/on popup exit.
struct IconHandle(HICON);

impl Drop for IconHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = DestroyIcon(self.0);
        }
    }
}

#[derive(Debug, Clone)]
enum DisplayItem {
    Header {
        category: ResultCategory,
        title: &'static str,
        count: usize,
    },
    Row {
        result_index: usize,
        row: ResultRow,
    },
}

impl DisplayItem {
    fn height(&self) -> i32 {
        match self {
            Self::Header { .. } => HEADER_HEIGHT,
            Self::Row { .. } => ROW_HEIGHT,
        }
    }
}

fn results_area_height() -> i32 {
    (POPUP_HEIGHT - FOOTER_HEIGHT - 4 - RESULTS_TOP).max(1)
}

fn build_display_items(state: &PopupState) -> Vec<DisplayItem> {
    let rows = state.rows();
    let mut items = Vec::new();
    let mut last_category: Option<ResultCategory> = None;
    for (result_index, row) in rows.iter().enumerate() {
        if last_category != Some(row.category) {
            let count = rows
                .iter()
                .filter(|candidate| candidate.category == row.category)
                .count();
            items.push(DisplayItem::Header {
                category: row.category,
                title: row.category.label(),
                count,
            });
            last_category = Some(row.category);
        }
        items.push(DisplayItem::Row {
            result_index,
            row: row.clone(),
        });
    }
    items
}

struct UiState {
    state: PopupState,
    fonts: Fonts,
    job_tx: Sender<SearchJob>,
    outcome_rx: Receiver<SearchOutcome>,
    scroll_top: usize,
    caret_on: bool,
    refocus_retry_used: bool,
    icons: IconCache<IconCacheKey, IconHandle>,
    activation: PopupActivation,
    started: Instant,
}

impl UiState {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn icon_for(&mut self, path: &str) -> Option<HICON> {
        let key = icon_cache_key(path);
        if let Some(cached) = self.icons.get(&key) {
            return cached.map(|handle| handle.0);
        }
        let loaded = load_shell_icon(path).map(IconHandle);
        let icon = loaded.as_ref().map(|handle| handle.0);
        self.icons.insert(key, loaded);
        icon
    }

    fn align_scroll(&mut self) {
        let items = build_display_items(&self.state);
        if items.is_empty() {
            self.scroll_top = 0;
            return;
        }
        let selected = self.state.selected_index();
        let Some(selected_pos) = items.iter().position(|item| {
            matches!(item, DisplayItem::Row { result_index, .. } if *result_index == selected)
        }) else {
            self.scroll_top = 0;
            return;
        };
        let max_scroll = items.len().saturating_sub(1);
        if selected_pos < self.scroll_top {
            self.scroll_top = selected_pos;
        }
        self.scroll_top = self.scroll_top.min(max_scroll);

        let area_height = results_area_height();
        loop {
            let mut y = 0;
            let mut visible = false;
            for (index, item) in items.iter().enumerate().skip(self.scroll_top) {
                let height = item.height();
                if y + height > area_height {
                    break;
                }
                y += height;
                if index == selected_pos {
                    visible = true;
                    break;
                }
            }
            if visible || self.scroll_top >= max_scroll {
                break;
            }
            self.scroll_top += 1;
        }
    }
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn make_font(pixel_height: i32, weight: i32) -> HFONT {
    let face = wide_null("Segoe UI");
    unsafe {
        CreateFontW(
            -pixel_height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            OUT_DEFAULT_PRECIS,
            CLIP_DEFAULT_PRECIS,
            CLEARTYPE_QUALITY,
            (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
            PCWSTR(face.as_ptr()),
        )
    }
}

fn invalidate(hwnd: HWND) {
    unsafe {
        let _ = InvalidateRect(Some(hwnd), None, false);
    }
}

#[allow(clippy::too_many_arguments)]
fn fill_rounded(
    hdc: HDC,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    radius: i32,
    fill: COLORREF,
    border: Option<COLORREF>,
) {
    unsafe {
        let brush = CreateSolidBrush(fill);
        let pen = CreatePen(PS_SOLID, 1, border.unwrap_or(fill));
        let old_brush = SelectObject(hdc, HGDIOBJ(brush.0));
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0));
        let _ = RoundRect(hdc, left, top, right, bottom, radius, radius);
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        let _ = DeleteObject(HGDIOBJ(brush.0));
        let _ = DeleteObject(HGDIOBJ(pen.0));
    }
}

fn fill_rect(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32, fill: COLORREF) {
    let rect = RECT {
        left,
        top,
        right,
        bottom,
    };
    unsafe {
        let brush = CreateSolidBrush(fill);
        FillRect(hdc, &rect, brush);
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

fn draw_text(
    hdc: HDC,
    text: &str,
    mut rect: RECT,
    text_color: COLORREF,
    font: &HFONT,
    flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
) {
    if text.is_empty() {
        return;
    }
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    unsafe {
        let old = SelectObject(hdc, HGDIOBJ(font.0));
        SetTextColor(hdc, text_color);
        SetBkMode(hdc, TRANSPARENT);
        DrawTextW(
            hdc,
            &mut wide,
            &mut rect,
            flags | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
        );
        SelectObject(hdc, old);
    }
}

fn draw_magnifier(hdc: HDC, x: i32, y: i32) {
    unsafe {
        let pen = CreatePen(PS_SOLID, 2, MUTED);
        let brush = CreateSolidBrush(FIELD);
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0));
        let old_brush = SelectObject(hdc, HGDIOBJ(brush.0));
        let _ = Ellipse(hdc, x, y, x + 13, y + 13);
        let _ = MoveToEx(hdc, x + 11, y + 11, None);
        let _ = LineTo(hdc, x + 19, y + 19);
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
        let _ = DeleteObject(HGDIOBJ(pen.0));
        let _ = DeleteObject(HGDIOBJ(brush.0));
    }
}

fn read_registry_string(root: HKEY, subkey: &str, value_name: Option<&str>) -> Option<String> {
    let subkey_wide = wide_null(subkey);
    let mut key = HKEY::default();
    let opened = unsafe {
        RegOpenKeyExW(
            root,
            PCWSTR(subkey_wide.as_ptr()),
            Some(0),
            KEY_QUERY_VALUE,
            &mut key,
        )
    };
    if opened != ERROR_SUCCESS {
        return None;
    }
    let result = (|| -> Option<String> {
        let name_wide = value_name.map(wide_null);
        let name_ptr = name_wide
            .as_ref()
            .map_or(PCWSTR::null(), |wide| PCWSTR(wide.as_ptr()));
        let mut value_type = REG_VALUE_TYPE::default();
        let mut size = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                key,
                name_ptr,
                None,
                Some(&mut value_type),
                None,
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS || size == 0 {
            return None;
        }
        if value_type != REG_SZ && value_type != REG_EXPAND_SZ {
            return None;
        }
        let mut buffer = vec![0u8; size as usize];
        let status = unsafe {
            RegQueryValueExW(
                key,
                name_ptr,
                None,
                Some(&mut value_type),
                Some(buffer.as_mut_ptr()),
                Some(&mut size),
            )
        };
        if status != ERROR_SUCCESS {
            return None;
        }
        let units: Vec<u16> = buffer
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .take_while(|&unit| unit != 0)
            .collect();
        Some(String::from_utf16_lossy(&units))
    })();
    unsafe {
        let _ = RegCloseKey(key);
    }
    result
}

/// Resolve a registered file-type icon through `DefaultIcon` registry data
/// instead of `SHGetFileInfoW` (which loads ~7–12 MB of shell DLLs into the
/// popup process). Returns `(icon_file, icon_index)`.
fn registry_icon_location_for_extension(extension: &str) -> Option<(String, i32)> {
    if extension.is_empty() {
        return None;
    }
    let extension_key = format!(".{extension}");
    let user_choice_key = format!(
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\{extension_key}\UserChoice"
    );
    let mut prog_ids = Vec::new();
    if let Some(user_choice) =
        read_registry_string(HKEY_CURRENT_USER, &user_choice_key, Some("ProgId"))
    {
        prog_ids.push(user_choice);
    }
    if let Some(prog_id) = read_registry_string(HKEY_CLASSES_ROOT, &extension_key, None) {
        if !prog_ids
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(&prog_id))
        {
            prog_ids.push(prog_id);
        }
    }
    for prog_id in prog_ids {
        let icon_key = format!(r"{prog_id}\DefaultIcon");
        if let Some(raw) = read_registry_string(HKEY_CLASSES_ROOT, &icon_key, None) {
            if let Some(location) = parse_icon_location(&raw) {
                return Some(location);
            }
        }
    }
    let association_key = format!(r"SystemFileAssociations\{extension_key}\DefaultIcon");
    read_registry_string(HKEY_CLASSES_ROOT, &association_key, None)
        .and_then(|raw| parse_icon_location(&raw))
}

fn extract_icon_file_index(file: &str, index: i32) -> Option<HICON> {
    let wide = wide_null(file);
    let mut large = HICON::default();
    let result = unsafe {
        SHDefExtractIconW(
            PCWSTR(wide.as_ptr()),
            index,
            0,
            Some(&mut large),
            None,
            0x0020_0020,
        )
    };
    if result.is_ok() && !large.0.is_null() {
        Some(large)
    } else {
        None
    }
}

static COM_INIT: Once = Once::new();

/// Resolve a `.lnk` shortcut's icon location or target executable using
/// `IShellLinkW`, so the shortcut shows the target's real embedded icon.
fn resolve_shortcut_icon(path: &str) -> Option<(String, i32)> {
    COM_INIT.call_once(|| unsafe {
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
    });
    let wide = wide_null(path);
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let persist: IPersistFile = link.cast().ok()?;
        persist.Load(PCWSTR(wide.as_ptr()), STGM_READ).ok()?;

        let mut icon_path = [0u16; 1024];
        let mut icon_index = 0i32;
        if link
            .GetIconLocation(&mut icon_path, &mut icon_index)
            .is_ok()
        {
            let len = icon_path
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(icon_path.len());
            if len > 0 {
                let text = String::from_utf16_lossy(&icon_path[..len]);
                if !text.starts_with('@') {
                    if let Some(location) = parse_icon_location(&format!("{text},{icon_index}")) {
                        return Some(location);
                    }
                }
            }
        }

        let mut target = [0u16; 1024];
        if link.GetPath(&mut target, ptr::null_mut(), 0).is_ok() {
            let len = target
                .iter()
                .position(|&unit| unit == 0)
                .unwrap_or(target.len());
            if len > 0 {
                let text = String::from_utf16_lossy(&target[..len]);
                if !text.is_empty() {
                    return Some((text, 0));
                }
            }
        }
        None
    }
}

/// Load a real icon without `SHGetFileInfoW`:
/// * `.exe`/`.com`/`.msi`: embedded icon from the full path;
/// * `.lnk`: resolved shortcut icon/target via `IShellLinkW`;
/// * other files: registered `DefaultIcon` for the extension, extracted with
///   `SHDefExtractIconW` (supports DLL icon-resource IDs).
fn load_shell_icon(path: &str) -> Option<HICON> {
    let extension = result_extension(path);
    if uses_full_path_icon(path) {
        if extension == "lnk" {
            if let Some((file, index)) = resolve_shortcut_icon(path) {
                if let Some(icon) = extract_icon_file_index(&file, index) {
                    return Some(icon);
                }
            }
        } else if matches!(extension.as_str(), "exe" | "com" | "msi" | "ico") {
            if let Some(icon) = extract_icon_file_index(path, 0) {
                return Some(icon);
            }
        }
        if let Some((file, index)) = registry_icon_location_for_extension(&extension) {
            if let Some(icon) = extract_icon_file_index(&file, index) {
                return Some(icon);
            }
        }
        return None;
    }
    if let Some((file, index)) = registry_icon_location_for_extension(&extension) {
        if let Some(icon) = extract_icon_file_index(&file, index) {
            return Some(icon);
        }
    }
    None
}

/// Category-specific GDI fallback used only when no real shell icon could be
/// loaded from the executable/shortcut/registered DefaultIcon.
fn draw_fallback_icon(hdc: HDC, category: ResultCategory, x: i32, y: i32, selected: bool) {
    fill_rounded(
        hdc,
        x,
        y,
        x + 28,
        y + 34,
        5,
        ICON_FILL,
        Some(if selected { ACCENT } else { FIELD_BORDER }),
    );
    let line_color = if selected { ACCENT } else { MUTED };
    match category {
        ResultCategory::Documents | ResultCategory::Other => {
            fill_rect(hdc, x + 7, y + 10, x + 21, y + 12, line_color);
            fill_rect(hdc, x + 7, y + 16, x + 21, y + 18, line_color);
            fill_rect(hdc, x + 7, y + 22, x + 16, y + 24, line_color);
        }
        ResultCategory::Applications => {
            fill_rect(hdc, x + 6, y + 8, x + 22, y + 10, line_color);
            fill_rect(hdc, x + 6, y + 10, x + 8, y + 26, line_color);
            fill_rect(hdc, x + 20, y + 10, x + 22, y + 26, line_color);
            fill_rect(hdc, x + 6, y + 24, x + 22, y + 26, line_color);
            fill_rect(hdc, x + 12, y + 14, x + 16, y + 18, line_color);
        }
        ResultCategory::Media => unsafe {
            let pen = CreatePen(PS_SOLID, 2, line_color);
            let old = SelectObject(hdc, HGDIOBJ(pen.0));
            let _ = RoundRect(hdc, x + 6, y + 8, x + 22, y + 26, 3, 3);
            let _ = Ellipse(hdc, x + 9, y + 11, x + 13, y + 15);
            let _ = MoveToEx(hdc, x + 8, y + 23, None);
            let _ = LineTo(hdc, x + 13, y + 17);
            let _ = LineTo(hdc, x + 17, y + 21);
            let _ = LineTo(hdc, x + 20, y + 18);
            SelectObject(hdc, old);
            let _ = DeleteObject(HGDIOBJ(pen.0));
        },
        ResultCategory::Archives => {
            fill_rect(hdc, x + 6, y + 9, x + 22, y + 11, line_color);
            fill_rect(hdc, x + 6, y + 11, x + 8, y + 25, line_color);
            fill_rect(hdc, x + 20, y + 11, x + 22, y + 25, line_color);
            fill_rect(hdc, x + 6, y + 23, x + 22, y + 25, line_color);
            fill_rect(hdc, x + 13, y + 12, x + 15, y + 22, line_color);
        }
        ResultCategory::System => unsafe {
            let pen = CreatePen(PS_SOLID, 2, line_color);
            let old = SelectObject(hdc, HGDIOBJ(pen.0));
            let _ = RoundRect(hdc, x + 8, y + 9, x + 20, y + 25, 4, 4);
            let _ = Ellipse(hdc, x + 11, y + 13, x + 17, y + 19);
            SelectObject(hdc, old);
            let _ = DeleteObject(HGDIOBJ(pen.0));
        },
    }
}

fn draw_centered_message(hdc: HDC, width: i32, title: &str, lines: &[String], fonts: &Fonts) {
    let area_top = RESULTS_TOP;
    let area_bottom = POPUP_HEIGHT - FOOTER_HEIGHT;
    let line_height = 24;
    let title_height = 32;
    let total = title_height + lines.len() as i32 * line_height;
    let start = area_top + ((area_bottom - area_top - total) / 2).max(8);
    let title_rect = RECT {
        left: PAD + 12,
        top: start,
        right: width - PAD - 12,
        bottom: start + title_height,
    };
    draw_text(
        hdc,
        title,
        title_rect,
        TEXT,
        &fonts.title,
        DT_CENTER | DT_VCENTER,
    );
    for (index, line) in lines.iter().enumerate() {
        let top = start + title_height + index as i32 * line_height;
        let rect = RECT {
            left: PAD + 12,
            top,
            right: width - PAD - 12,
            bottom: top + line_height,
        };
        draw_text(
            hdc,
            line,
            rect,
            MUTED,
            &fonts.subtitle,
            DT_CENTER | DT_VCENTER,
        );
    }
}

fn paint_window(hwnd: HWND, ui: &mut UiState) {
    unsafe {
        let mut paint = PAINTSTRUCT::default();
        let hdc = BeginPaint(hwnd, &mut paint);
        let mut client = RECT::default();
        let _ = GetClientRect(hwnd, &mut client);
        let width = client.right.max(POPUP_WIDTH);
        let height = client.bottom.max(POPUP_HEIGHT);

        let background = CreateSolidBrush(BG);
        FillRect(hdc, &client, background);
        let _ = DeleteObject(HGDIOBJ(background.0));
        fill_rounded(hdc, 0, 0, width, height, 18, BG, Some(BORDER));

        // Search input field.
        fill_rounded(
            hdc,
            PAD,
            SEARCH_TOP,
            width - PAD,
            SEARCH_TOP + SEARCH_HEIGHT,
            10,
            FIELD,
            Some(FIELD_BORDER),
        );
        draw_magnifier(hdc, PAD + 14, SEARCH_TOP + 16);
        let text_left = PAD + 46;
        let text_right = width - PAD - 14;
        let text_rect = RECT {
            left: text_left,
            top: SEARCH_TOP,
            right: text_right,
            bottom: SEARCH_TOP + SEARCH_HEIGHT,
        };
        if ui.state.query().is_empty() {
            draw_text(
                hdc,
                "Search files and folders",
                text_rect,
                DIM,
                &ui.fonts.input,
                DT_LEFT | DT_VCENTER,
            );
        } else {
            draw_text(
                hdc,
                ui.state.query(),
                text_rect,
                TEXT,
                &ui.fonts.input,
                DT_LEFT | DT_VCENTER,
            );
        }
        if ui.caret_on {
            let mut prefix_wide: Vec<u16> = ui.state.query().encode_utf16().collect();
            let mut size = SIZE::default();
            let old = SelectObject(hdc, HGDIOBJ(ui.fonts.input.0));
            let measured = if prefix_wide.is_empty() {
                false
            } else {
                GetTextExtentPoint32W(hdc, &prefix_wide, &mut size).as_bool()
            };
            SelectObject(hdc, old);
            let caret_x = text_left + if measured { size.cx + 2 } else { 1 };
            let caret_x = caret_x.min(text_right - 2);
            fill_rect(
                hdc,
                caret_x,
                SEARCH_TOP + 14,
                caret_x + 2,
                SEARCH_TOP + SEARCH_HEIGHT - 14,
                ACCENT,
            );
            prefix_wide.clear();
        }

        // Results or status message.
        let results_bottom = height - FOOTER_HEIGHT - 4;
        if ui.state.results().is_empty() {
            let (title, lines): (String, Vec<String>) = match ui.state.status() {
                PopupStatus::Idle => (
                    "Search your files".to_owned(),
                    vec![
                        "Type a file name to search with the local Rust search engine.".to_owned(),
                        "Results come from the named-pipe service, not Windows Search.".to_owned(),
                    ],
                ),
                PopupStatus::Searching => ("Searching…".to_owned(), Vec::new()),
                PopupStatus::NotReady {
                    files_indexed,
                    indexer_mode,
                    last_error,
                } => {
                    let mut lines = vec![format!(
                        "{files_indexed} files indexed so far  •  indexer: {indexer_mode}"
                    )];
                    if let Some(error) = last_error {
                        lines.push(format!("Last error: {error}"));
                    }
                    lines.push("Press F5 to retry  •  Esc to close".to_owned());
                    ("Building search index…".to_owned(), lines)
                }
                PopupStatus::NoResults { .. } => (
                    format!("No results for \"{}\"", ui.state.query()),
                    vec!["Try a different file name.".to_owned()],
                ),
                PopupStatus::ServiceUnavailable { .. } => (
                    "Search service is not running".to_owned(),
                    vec![
                        "Start it with:  rust-search-engine start-service".to_owned(),
                        "or run:  rust-search-engine run-server [PATH]".to_owned(),
                        "Press F5 to retry  •  Esc to close".to_owned(),
                    ],
                ),
                PopupStatus::Error { message } => (
                    "Search failed".to_owned(),
                    vec![
                        message.clone(),
                        "Press F5 to retry  •  Esc to close".to_owned(),
                    ],
                ),
                PopupStatus::Results { .. } => (String::new(), Vec::new()),
            };
            if !title.is_empty() {
                draw_centered_message(hdc, width, &title, &lines, &ui.fonts);
            }
        } else {
            let items = build_display_items(&ui.state);
            let mut y = RESULTS_TOP;
            for item in items.iter().skip(ui.scroll_top) {
                let height = item.height();
                if y + height > results_bottom {
                    break;
                }
                match item {
                    DisplayItem::Header {
                        category,
                        title,
                        count,
                    } => {
                        let _ = category;
                        let label = format!("{title} ({count})");
                        let header_rect = RECT {
                            left: PAD + 4,
                            top: y + 4,
                            right: width - PAD - 4,
                            bottom: y + HEADER_HEIGHT,
                        };
                        draw_text(
                            hdc,
                            &label,
                            header_rect,
                            ACCENT,
                            &ui.fonts.section,
                            DT_LEFT | DT_VCENTER,
                        );
                    }
                    DisplayItem::Row { result_index, row } => {
                        let selected = *result_index == ui.state.selected_index();
                        if selected {
                            fill_rounded(
                                hdc,
                                PAD - 4,
                                y + 3,
                                width - PAD + 4,
                                y + ROW_HEIGHT - 3,
                                9,
                                SELECTED_BG,
                                Some(FIELD_BORDER),
                            );
                            fill_rounded(
                                hdc,
                                PAD - 4,
                                y + 9,
                                PAD - 1,
                                y + ROW_HEIGHT - 9,
                                2,
                                ACCENT,
                                None,
                            );
                        }
                        match ui.icon_for(&row.path) {
                            Some(icon) => {
                                let _ = DrawIconEx(
                                    hdc,
                                    PAD + 8,
                                    y + 9,
                                    icon,
                                    32,
                                    32,
                                    0,
                                    None,
                                    DI_NORMAL,
                                );
                            }
                            None => {
                                draw_fallback_icon(hdc, row.category, PAD + 10, y + 8, selected)
                            }
                        }
                        let title_rect = RECT {
                            left: PAD + 50,
                            top: y + 4,
                            right: width - PAD - 8,
                            bottom: y + 24,
                        };
                        draw_text(
                            hdc,
                            &row.title,
                            title_rect,
                            TEXT,
                            &ui.fonts.title,
                            DT_LEFT | DT_VCENTER,
                        );
                        let subtitle_rect = RECT {
                            left: PAD + 50,
                            top: y + 23,
                            right: width - PAD - 8,
                            bottom: y + 44,
                        };
                        draw_text(
                            hdc,
                            &row.subtitle,
                            subtitle_rect,
                            if selected { MUTED } else { DIM },
                            &ui.fonts.subtitle,
                            DT_LEFT | DT_VCENTER,
                        );
                    }
                }
                y += height;
            }
        }

        // Footer with status summary.
        let footer_top = height - FOOTER_HEIGHT;
        fill_rect(hdc, 1, footer_top, width - 1, height - 18, FOOTER_BG);
        fill_rect(hdc, PAD, footer_top, width - PAD, footer_top + 1, BORDER);
        let footer_rect = RECT {
            left: PAD,
            top: footer_top + 2,
            right: width - PAD,
            bottom: height - 18,
        };
        draw_text(
            hdc,
            &ui.state.status().summary(),
            footer_rect,
            MUTED,
            &ui.fonts.footer,
            DT_LEFT | DT_VCENTER,
        );

        let _ = EndPaint(hwnd, &paint);
    }
}

fn schedule_search(hwnd: HWND, ui: &mut UiState) {
    ui.caret_on = true;
    unsafe {
        let _ = KillTimer(Some(hwnd), TIMER_DEBOUNCE);
        SetTimer(Some(hwnd), TIMER_DEBOUNCE, SEARCH_DEBOUNCE_MS, None);
    }
    invalidate(hwnd);
}

fn run_search_now(hwnd: HWND, ui: &mut UiState) {
    unsafe {
        let _ = KillTimer(Some(hwnd), TIMER_DEBOUNCE);
    }
    ui.caret_on = true;
    if let Some(request) = ui.state.begin_search() {
        let job = SearchJob {
            generation: ui.state.generation(),
            request,
        };
        ui.scroll_top = 0;
        if let Err(err) = ui.job_tx.send(job) {
            append_user_log("popup", &format!("failed to dispatch search job: {err}"));
        }
    }
    ui.align_scroll();
    invalidate(hwnd);
}

fn foreground_is_shell_search() -> bool {
    unsafe {
        let foreground = GetForegroundWindow();
        if foreground.0.is_null() {
            return false;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(foreground, Some(&mut pid));
        if pid == 0 {
            return false;
        }
        let Ok(process) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) else {
            return false;
        };
        let mut buffer = [0u16; 512];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(process);
        if !ok || size == 0 {
            return false;
        }
        let path = String::from_utf16_lossy(&buffer[..size as usize]);
        let name = Path::new(&path)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        is_shell_search_process_name(&name)
    }
}

/// A low-level Win+S hook must let the Windows-key release through so the OS
/// key state does not stick (otherwise later letters become Win shortcuts).
/// That release can make Explorer open SearchApp/Start briefly; dismiss the
/// shell surface with Escape and take foreground for our popup.
fn ensure_popup_focus(hwnd: HWND) {
    // First hide any visible shell Start/Search CoreWindow directly. This works
    // even when the shell surface is not foreground yet (the pre-emptive case).
    let _ = dismiss_visible_shell_surfaces();
    unsafe {
        if GetForegroundWindow() == hwnd {
            let _ = SetFocus(Some(hwnd));
            return;
        }
    }
    if foreground_is_shell_search() {
        // Fallback for a shell surface that is foreground but was not matched
        // by the window enum: send Escape to dismiss it.
        unsafe {
            keybd_event(VK_ESCAPE.0 as u8, 0, KEYBD_EVENT_FLAGS(0), 0);
            keybd_event(VK_ESCAPE.0 as u8, 0, KEYEVENTF_KEYUP, 0);
        }
        thread::sleep(Duration::from_millis(60));
        let _ = dismiss_visible_shell_surfaces();
    }
    force_foreground(hwnd);
}

fn force_foreground(hwnd: HWND) {
    unsafe {
        let foreground = GetForegroundWindow();
        let foreground_thread = GetWindowThreadProcessId(foreground, None);
        let current_thread = GetCurrentThreadId();
        if foreground_thread != 0 && foreground_thread != current_thread {
            let _ = AttachThreadInput(current_thread, foreground_thread, true);
        }
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = BringWindowToTop(hwnd);
        let _ = SetForegroundWindow(hwnd);
        let _ = SetFocus(Some(hwnd));
        if foreground_thread != 0 && foreground_thread != current_thread {
            let _ = AttachThreadInput(current_thread, foreground_thread, false);
        }
    }
}

fn open_in_explorer(path: &str) -> Result<()> {
    std::process::Command::new("explorer.exe")
        .arg(format!("/select,\"{path}\""))
        .spawn()
        .with_context(|| format!("failed to launch explorer for '{path}'"))?;
    Ok(())
}

fn shell_open(path: &str) -> Result<()> {
    let operation = wide_null("open");
    let file = wide_null(path);
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(operation.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (result.0 as isize) <= 32 {
        return Err(anyhow!("ShellExecuteW failed for '{path}'"));
    }
    Ok(())
}

fn activate(ui: &mut UiState, hwnd: HWND, open_folder: bool) {
    let Some(action) = ui.state.selected_action(open_folder) else {
        return;
    };
    let outcome = if action.open_folder {
        open_in_explorer(&action.path)
    } else {
        shell_open(&action.path)
    };
    match outcome {
        Ok(()) => unsafe {
            let _ = PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0));
        },
        Err(err) => {
            append_user_log("popup", &format!("open failed: {err}"));
        }
    }
}

fn copy_path_to_clipboard(hwnd: HWND, path: &str) -> bool {
    let wide = wide_null(path);
    let bytes = wide.len() * std::mem::size_of::<u16>();
    unsafe {
        if OpenClipboard(Some(hwnd)).is_err() {
            return false;
        }
        let _ = EmptyClipboard();
        let Ok(handle) = GlobalAlloc(GMEM_MOVEABLE, bytes) else {
            let _ = CloseClipboard();
            return false;
        };
        let pointer = GlobalLock(handle) as *mut u16;
        if pointer.is_null() {
            let _ = GlobalFree(Some(handle));
            let _ = CloseClipboard();
            return false;
        }
        ptr::copy_nonoverlapping(wide.as_ptr(), pointer, wide.len());
        let _ = GlobalUnlock(handle);
        let stored = SetClipboardData(CF_UNICODETEXT.0 as u32, Some(HANDLE(handle.0))).is_ok();
        if !stored {
            let _ = GlobalFree(Some(handle));
        }
        let _ = CloseClipboard();
        stored
    }
}

fn loword(lparam: LPARAM) -> i32 {
    (lparam.0 & 0xFFFF) as i16 as i32
}

fn hiword(lparam: LPARAM) -> i32 {
    ((lparam.0 >> 16) & 0xFFFF) as i16 as i32
}

fn row_at(ui: &UiState, y: i32) -> Option<usize> {
    if y < RESULTS_TOP {
        return None;
    }
    let results_bottom = POPUP_HEIGHT - FOOTER_HEIGHT - 4;
    let items = build_display_items(&ui.state);
    let mut cursor = RESULTS_TOP;
    for item in items.iter().skip(ui.scroll_top) {
        let height = item.height();
        if cursor + height > results_bottom {
            break;
        }
        if y >= cursor && y < cursor + height {
            return match item {
                DisplayItem::Row { result_index, .. } => Some(*result_index),
                DisplayItem::Header { .. } => None,
            };
        }
        cursor += height;
    }
    None
}

fn show_context_menu(hwnd: HWND, ui: &mut UiState, y: i32) {
    let Some(row_index) = row_at(ui, y) else {
        return;
    };
    if ui.state.select_index(row_index) {
        ui.align_scroll();
        invalidate(hwnd);
    }
    let Some(path) = ui.state.selected_path().map(str::to_owned) else {
        return;
    };
    let open_label = wide_null("Open folder");
    let copy_label = wide_null("Copy path");
    unsafe {
        let Ok(menu) = CreatePopupMenu() else {
            return;
        };
        let _ = AppendMenuW(
            menu,
            MF_STRING,
            MENU_OPEN_FOLDER,
            PCWSTR(open_label.as_ptr()),
        );
        let _ = AppendMenuW(menu, MF_STRING, MENU_COPY_PATH, PCWSTR(copy_label.as_ptr()));
        let mut point = POINT::default();
        let _ = GetCursorPos(&mut point);
        let command = TrackPopupMenu(
            menu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD,
            point.x,
            point.y,
            None,
            hwnd,
            None,
        );
        let _ = DestroyMenu(menu);
        let command = command.0 as usize;
        if command == MENU_OPEN_FOLDER {
            if let Err(err) = open_in_explorer(&path) {
                append_user_log("popup", &format!("open folder failed: {err}"));
            }
        } else if command == MENU_COPY_PATH && !copy_path_to_clipboard(hwnd, &path) {
            append_user_log("popup", "failed to copy path to clipboard");
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_ERASEBKGND => return LRESULT(1),
        WM_PAINT => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                // SAFETY: UI_PTR is the live Box<UiState> owned by the UI thread.
                let ui = unsafe { &mut *pointer };
                paint_window(hwnd, ui);
                return LRESULT(0);
            }
        }
        WM_TIMER => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                match wparam.0 {
                    TIMER_DEBOUNCE => run_search_now(hwnd, ui),
                    TIMER_CARET => {
                        ui.caret_on = !ui.caret_on;
                        invalidate(hwnd);
                    }
                    TIMER_REFOCUS => {
                        ensure_popup_focus(hwnd);
                        unsafe {
                            let _ = KillTimer(Some(hwnd), TIMER_REFOCUS);
                        }
                        if !ui.refocus_retry_used {
                            ui.refocus_retry_used = true;
                            unsafe {
                                let _ = SetTimer(Some(hwnd), TIMER_REFOCUS, 220, None);
                            }
                        }
                    }
                    _ => {}
                }
                return LRESULT(0);
            }
        }
        WM_KEYDOWN => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let vk = wparam.0 as u16;
                match vk {
                    v if v == VK_ESCAPE.0 => {
                        let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
                    }
                    v if v == VK_UP.0 => {
                        if ui.state.select_previous() {
                            ui.align_scroll();
                            ui.caret_on = true;
                            invalidate(hwnd);
                        }
                    }
                    v if v == VK_DOWN.0 => {
                        if ui.state.select_next() {
                            ui.align_scroll();
                            ui.caret_on = true;
                            invalidate(hwnd);
                        }
                    }
                    v if v == VK_RETURN.0 => {
                        let shift = unsafe { GetKeyState(VK_SHIFT.0 as i32) } < 0;
                        activate(ui, hwnd, shift);
                    }
                    v if v == VK_BACK.0 => {
                        if ui.state.backspace() {
                            schedule_search(hwnd, ui);
                        }
                    }
                    v if v == VK_F5.0 => {
                        run_search_now(hwnd, ui);
                    }
                    _ => {}
                }
                return LRESULT(0);
            }
        }
        WM_CHAR => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let code = wparam.0 as u32;
                if (0x20..0x7F).contains(&code) || code >= 0xA0 {
                    if let Some(character) = char::from_u32(code) {
                        if ui.state.push_char(character) {
                            ui.scroll_top = 0;
                            schedule_search(hwnd, ui);
                        }
                    }
                }
                return LRESULT(0);
            }
        }
        WM_LBUTTONDOWN => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let y = hiword(lparam);
                if let Some(row_index) = row_at(ui, y) {
                    ui.state.select_index(row_index);
                    ui.align_scroll();
                    invalidate(hwnd);
                    activate(ui, hwnd, false);
                } else {
                    unsafe {
                        let _ = SetFocus(Some(hwnd));
                    }
                }
                return LRESULT(0);
            }
        }
        WM_RBUTTONUP => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let y = hiword(lparam);
                let _ = loword(lparam);
                show_context_menu(hwnd, ui, y);
                return LRESULT(0);
            }
        }
        WM_MOUSEWHEEL => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let delta = ((wparam.0 >> 16) & 0xFFFF) as i16;
                let items = build_display_items(&ui.state);
                let max_scroll = items.len().saturating_sub(1);
                if delta > 0 {
                    ui.scroll_top = ui.scroll_top.saturating_sub(1);
                } else if delta < 0 {
                    ui.scroll_top = (ui.scroll_top + 1).min(max_scroll);
                }
                invalidate(hwnd);
                return LRESULT(0);
            }
        }
        WM_ACTIVATE => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let active = (wparam.0 & 0xFFFF) as u32 != WA_INACTIVE;
                let now_ms = ui.now_ms();
                if active {
                    ui.activation.activate(now_ms, OUTSIDE_CLOSE_GRACE_MS);
                } else if ui.activation.deactivate(now_ms) {
                    let _ = unsafe { PostMessageW(Some(hwnd), WM_CLOSE, WPARAM(0), LPARAM(0)) };
                }
                return LRESULT(0);
            }
        }
        WM_APP_REACTIVATE => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                ui.state.reset();
                ui.scroll_top = 0;
                ui.caret_on = true;
                ui.refocus_retry_used = false;
                ui.activation.activate(ui.now_ms(), OUTSIDE_CLOSE_GRACE_MS);
                invalidate(hwnd);
                ensure_popup_focus(hwnd);
                unsafe {
                    let _ = KillTimer(Some(hwnd), TIMER_REFOCUS);
                    let _ = SetTimer(Some(hwnd), TIMER_REFOCUS, 150, None);
                }
                return LRESULT(0);
            }
        }
        WM_APP_TRIGGER_CHAR => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let ch = char::from_u32(wparam.0 as u32);
                ui.state.reset_with_char(ch);
                ui.scroll_top = 0;
                ui.caret_on = true;
                ui.refocus_retry_used = false;
                ui.activation.activate(ui.now_ms(), OUTSIDE_CLOSE_GRACE_MS);
                invalidate(hwnd);
                ensure_popup_focus(hwnd);
                schedule_search(hwnd, ui);
                unsafe {
                    let _ = KillTimer(Some(hwnd), TIMER_REFOCUS);
                    let _ = SetTimer(Some(hwnd), TIMER_REFOCUS, 150, None);
                }
                return LRESULT(0);
            }
        }
        WM_APP_SEARCH_RESULT => {
            let pointer = UI_PTR.load(Ordering::Acquire);
            if !pointer.is_null() {
                let ui = unsafe { &mut *pointer };
                let mut changed = false;
                while let Ok(outcome) = ui.outcome_rx.try_recv() {
                    if ui.state.apply_outcome(outcome) {
                        changed = true;
                    }
                }
                if changed {
                    ui.align_scroll();
                    invalidate(hwnd);
                }
                return LRESULT(0);
            }
        }
        WM_CLOSE => {
            let _ = unsafe { DestroyWindow(hwnd) };
            return LRESULT(0);
        }
        WM_DESTROY => {
            unsafe {
                let _ = KillTimer(Some(hwnd), TIMER_DEBOUNCE);
                let _ = KillTimer(Some(hwnd), TIMER_CARET);
            }
            UI_HWND.store(0, Ordering::Release);
            unsafe { PostQuitMessage(0) };
            return LRESULT(0);
        }
        _ => {}
    }
    unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
}

fn spawn_worker(pipe_name: String, job_rx: Receiver<SearchJob>, outcome_tx: Sender<SearchOutcome>) {
    let spawned = thread::Builder::new()
        .name("rse-popup-ipc".to_owned())
        .spawn(move || {
            let mut client = IpcSearchClient::new();
            while let Ok(job) = job_rx.recv() {
                let outcome = match &mut client {
                    Ok(client) => perform_search(client, &pipe_name, job.generation, &job.request),
                    Err(error) => SearchOutcome {
                        generation: job.generation,
                        request: job.request.clone(),
                        result: Err(error.clone()),
                    },
                };
                if outcome_tx.send(outcome).is_err() {
                    break;
                }
                let raw = UI_HWND.load(Ordering::Acquire);
                if raw != 0 {
                    unsafe {
                        let _ = PostMessageW(
                            Some(HWND(raw as *mut c_void)),
                            WM_APP_SEARCH_RESULT,
                            WPARAM(0),
                            LPARAM(0),
                        );
                    }
                }
            }
        });
    if let Err(err) = spawned {
        append_user_log("popup", &format!("failed to spawn IPC worker: {err}"));
    }
}

fn initial_query_from_args() -> Option<String> {
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--initial-query" {
            return args.next().filter(|value| !value.is_empty());
        }
    }
    None
}

fn run() -> Result<()> {
    let pipe_name = configured_pipe_name();
    let (job_tx, job_rx) = mpsc::channel::<SearchJob>();
    let (outcome_tx, outcome_rx) = mpsc::channel::<SearchOutcome>();
    spawn_worker(pipe_name, job_rx, outcome_tx);
    let initial_char = initial_query_from_args().and_then(|value| value.chars().next());
    let mut initial_state = PopupState::new();
    if let Some(ch) = initial_char {
        initial_state.push_char(ch);
    }

    unsafe {
        let _ = SetProcessDPIAware();
    }
    let instance = unsafe { GetModuleHandleW(None) }.context("GetModuleHandleW failed")?;
    let hinstance = HINSTANCE(instance.0);
    let class_name = wide_null(POPUP_WINDOW_CLASS);
    let title = wide_null("Rust Search");
    let cursor = unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default();
    let window_class = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(window_proc),
        hInstance: hinstance,
        hCursor: cursor,
        hbrBackground: HBRUSH::default(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    let atom = unsafe { RegisterClassExW(&window_class) };
    if atom == 0 {
        return Err(anyhow!("RegisterClassExW failed: {:?}", unsafe {
            GetLastError()
        }));
    }

    let mut work_area = RECT::default();
    let work_area_ok = unsafe {
        SystemParametersInfoW(
            SPI_GETWORKAREA,
            0,
            Some(&mut work_area as *mut _ as *mut c_void),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .is_ok()
    };
    let (x, y) = if work_area_ok && work_area.right > work_area.left {
        (
            work_area.left + 12,
            (work_area.bottom - POPUP_HEIGHT - 10).max(work_area.top),
        )
    } else {
        (16, 200)
    };

    let ui_pointer = Box::into_raw(Box::new(UiState {
        state: initial_state,
        fonts: Fonts::create(),
        job_tx,
        outcome_rx,
        scroll_top: 0,
        caret_on: true,
        refocus_retry_used: false,
        icons: IconCache::new(),
        activation: PopupActivation::new(),
        started: Instant::now(),
    }));
    UI_PTR.store(ui_pointer, Ordering::Release);

    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW,
            PCWSTR(class_name.as_ptr()),
            PCWSTR(title.as_ptr()),
            WS_POPUP,
            x,
            y,
            POPUP_WIDTH,
            POPUP_HEIGHT,
            None,
            None,
            Some(hinstance),
            None,
        )
    };
    let hwnd = match hwnd {
        Ok(hwnd) => hwnd,
        Err(err) => {
            UI_PTR.store(ptr::null_mut(), Ordering::Release);
            // SAFETY: ui_pointer came from Box::into_raw above and is not shared.
            drop(unsafe { Box::from_raw(ui_pointer) });
            return Err(anyhow!("CreateWindowExW failed: {err}"));
        }
    };
    UI_HWND.store(hwnd.0 as isize, Ordering::Release);

    unsafe {
        let region = CreateRoundRectRgn(0, 0, POPUP_WIDTH + 1, POPUP_HEIGHT + 1, 18, 18);
        if !region.is_invalid() {
            let _ = SetWindowRgn(hwnd, Some(region), true);
        }
        let _ = SetTimer(Some(hwnd), TIMER_CARET, 530, None);
        // Explorer may briefly open a shell surface; check shortly after
        // showing and dismiss it, then keep our popup focused.
        let _ = SetTimer(Some(hwnd), TIMER_REFOCUS, 150, None);
    }
    unsafe {
        let ui = &mut *ui_pointer;
        ui.activation.activate(ui.now_ms(), OUTSIDE_CLOSE_GRACE_MS);
    }
    force_foreground(hwnd);
    unsafe {
        let _ = UpdateWindow(hwnd);
    }
    if initial_char.is_some() {
        unsafe {
            schedule_search(hwnd, &mut *ui_pointer);
        }
    }
    append_user_log("popup", "popup window opened");

    let mut message = MSG::default();
    loop {
        let result = unsafe { GetMessageW(&mut message, None, 0, 0) };
        if result.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    UI_HWND.store(0, Ordering::Release);
    UI_PTR.store(ptr::null_mut(), Ordering::Release);
    // SAFETY: the window is destroyed and UI_PTR is cleared, so this is the
    // only remaining owner of the Box allocated before CreateWindowExW.
    drop(unsafe { Box::from_raw(ui_pointer) });
    append_user_log("popup", "popup window closed");
    Ok(())
}

fn main() {
    if let Err(err) = run() {
        append_user_log("popup", &format!("fatal: {err:#}"));
    }
}
