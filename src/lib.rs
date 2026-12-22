//! Lightweight Windows background file-search engine.
//!
//! Milestone 1 provides the functional core: a compact in-memory file index,
//! bincode-framed Named Pipe IPC, a foreground test server, a CLI client, and a
//! Windows Service skeleton. The service is not installed by this crate.

#[cfg(not(windows))]
compile_error!(
    "rust-search-engine currently targets Windows only (Named Pipes + Windows Service)."
);

pub mod compare;
pub mod config;
pub mod engine;
pub mod hotkey;
pub mod indexer;
pub mod install;
pub mod ipc;
pub mod live;
pub mod logging;
pub mod memory;
pub mod metrics;
pub mod mft;
pub mod popup;
pub mod proto;
pub mod searchapp;
pub mod security;
pub mod service;
pub mod setup;
pub mod usn;
pub mod watcher;
pub mod wsearch;
