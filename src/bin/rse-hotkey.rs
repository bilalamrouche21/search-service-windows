//! Lightweight Win+S helper daemon.
//!
//! Tries `RegisterHotKey` for Win+S, then falls back to a low-level keyboard
//! hook when Windows refuses (the normal case on a stock desktop). On trigger,
//! activates or spawns `rse-search-popup.exe`.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Err(err) = rust_search_engine::hotkey::run_hotkey_daemon() {
        rust_search_engine::hotkey::append_user_log("hotkey", &format!("fatal: {err}"));
    }
}
