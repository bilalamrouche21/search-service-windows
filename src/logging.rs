//! Lightweight rotating file logging built on `tracing` + `tracing-subscriber`.
//!
//! Logs are written non-blockingly (via `tracing-appender`) to
//! `%PROGRAMDATA%\RustSearchEngine\logs\rust-search-engine.log` and rotate by
//! size: a new file starts once the current one would exceed 5 MiB, keeping at
//! most three files total (`rust-search-engine.log`, `.log.1`, `.log.2`).
//!
//! `tracing-appender`'s built-in rolling appender only rotates by time, so a
//! small purpose-built [`RotatingFileWriter`] handles the size policy while
//! `tracing-appender` provides the non-blocking writer and flush guard.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

use crate::config;

/// Rotate when the active log would exceed this size (5 MiB).
pub const MAX_LOG_FILE_BYTES: u64 = 5 * 1024 * 1024;
/// Maximum number of log files kept, including the active one.
pub const MAX_LOG_FILES: usize = 3;
/// Active log file name inside the logs directory.
pub const LOG_FILE_NAME: &str = "rust-search-engine.log";

/// Normalize a user/config log level to a `tracing` filter directive.
pub fn normalize_log_level(level: &str) -> Option<&'static str> {
    match level.trim().to_ascii_lowercase().as_str() {
        "trace" => Some("trace"),
        "debug" => Some("debug"),
        "info" => Some("info"),
        "warn" | "warning" => Some("warn"),
        "error" => Some("error"),
        "off" => Some("off"),
        _ => None,
    }
}

struct RotatingState {
    file: Option<File>,
    size: u64,
    current_path: PathBuf,
}

/// Cloneable size-rotating file writer implementing `tracing`'s `MakeWriter`.
#[derive(Clone)]
pub struct RotatingFileWriter {
    inner: Arc<Mutex<RotatingState>>,
    dir: PathBuf,
    file_name: String,
    max_bytes: u64,
    max_files: usize,
}

impl RotatingFileWriter {
    /// Open (or create) `<dir>/<file_name>` for appending. Rotation keeps the
    /// active file plus `max_files - 1` numbered backups (`.1` newest).
    pub fn new(
        dir: impl AsRef<Path>,
        file_name: impl Into<String>,
        max_bytes: u64,
        max_files: usize,
    ) -> io::Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let file_name = file_name.into();
        let max_bytes = max_bytes.max(1);
        let max_files = max_files.max(1);
        let current_path = dir.join(&file_name);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&current_path)?;
        let size = file.metadata()?.len();
        Ok(Self {
            inner: Arc::new(Mutex::new(RotatingState {
                file: Some(file),
                size,
                current_path,
            })),
            dir,
            file_name,
            max_bytes,
            max_files,
        })
    }

    fn rotated_path(&self, index: usize) -> PathBuf {
        self.dir.join(format!("{}.{}", self.file_name, index))
    }

    fn write_locked(&self, buf: &[u8]) -> io::Result<()> {
        let mut state = self.inner.lock();
        if state.size > 0 && state.size.saturating_add(buf.len() as u64) > self.max_bytes {
            self.rotate(&mut state)?;
        }
        let file = state
            .file
            .as_mut()
            .ok_or_else(|| io::Error::other("log file handle is not open"))?;
        file.write_all(buf)?;
        state.size = state.size.saturating_add(buf.len() as u64);
        Ok(())
    }

    fn rotate(&self, state: &mut RotatingState) -> io::Result<()> {
        // Close the active handle before renaming; this keeps rotation reliable
        // on Windows regardless of share-delete flags.
        if let Some(mut file) = state.file.take() {
            let _ = file.flush();
            drop(file);
        }

        if self.max_files > 1 {
            let oldest = self.rotated_path(self.max_files - 1);
            if oldest.exists() {
                fs::remove_file(&oldest)?;
            }
            for index in (1..self.max_files - 1).rev() {
                let from = self.rotated_path(index);
                if from.exists() {
                    fs::rename(from, self.rotated_path(index + 1))?;
                }
            }
            let first = self.rotated_path(1);
            if first.exists() {
                fs::remove_file(&first)?;
            }
            fs::rename(&state.current_path, &first)?;
            state.file = Some(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&state.current_path)?,
            );
        } else {
            // Single-file mode: truncate in place.
            state.file = Some(
                OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(true)
                    .open(&state.current_path)?,
            );
        }
        state.size = 0;
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for RotatingFileWriter {
    type Writer = RotatingFileWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

impl Write for RotatingFileWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.write_locked(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut state = self.inner.lock();
        match state.file.as_mut() {
            Some(file) => file.flush(),
            None => Ok(()),
        }
    }
}

/// Keeps the non-blocking logging worker alive until dropped (flushing on exit).
pub struct LogGuard {
    _worker: Option<WorkerGuard>,
}

/// Initialize the global tracing subscriber.
///
/// `stderr` adds a console layer (used by CLI commands and `run-server`). When
/// `stderr` is false (Windows service), logs go only to the rotating file. If
/// the log directory cannot be created (for example a non-admin CLI run),
/// logging falls back to stderr when enabled, otherwise it is disabled.
pub fn init(level: &str, stderr: bool) -> LogGuard {
    let normalized = normalize_log_level(level);
    if normalized.is_none() && stderr {
        eprintln!("Unknown log level '{level}'; falling back to 'info'.");
    }
    let directive = normalized.unwrap_or("info");
    let filter = EnvFilter::try_new(directive).unwrap_or_else(|_| EnvFilter::new("info"));

    let logs_dir = config::logs_dir();
    let (file_writer, worker_guard): (Option<NonBlocking>, Option<WorkerGuard>) =
        match RotatingFileWriter::new(&logs_dir, LOG_FILE_NAME, MAX_LOG_FILE_BYTES, MAX_LOG_FILES) {
            Ok(writer) => {
                let (non_blocking, guard) = tracing_appender::non_blocking(writer);
                (Some(non_blocking), Some(guard))
            }
            Err(err) => {
                if !stderr {
                    eprintln!(
                        "File logging unavailable in '{}': {err}",
                        logs_dir.display()
                    );
                }
                (None, None)
            }
        };

    let file_layer = file_writer.map(|writer| {
        tracing_subscriber::fmt::layer()
            .with_writer(writer)
            .with_ansi(false)
            .with_target(false)
    });
    let stderr_layer = stderr.then(|| {
        tracing_subscriber::fmt::layer()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_target(false)
    });

    let init_result = tracing_subscriber::registry()
        .with(filter)
        .with(file_layer)
        .with(stderr_layer)
        .try_init();
    if let Err(err) = init_result {
        if stderr {
            eprintln!("Logging subscriber was already initialized: {err}");
        }
    }

    LogGuard {
        _worker: worker_guard,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_known_log_levels() {
        assert_eq!(normalize_log_level("INFO"), Some("info"));
        assert_eq!(normalize_log_level(" debug "), Some("debug"));
        assert_eq!(normalize_log_level("warning"), Some("warn"));
        assert_eq!(normalize_log_level("off"), Some("off"));
        assert_eq!(normalize_log_level("verbose"), None);
    }

    #[test]
    fn rotates_by_size_and_keeps_three_files() {
        let dir = tempfile::tempdir().expect("temp dir");
        let writer = RotatingFileWriter::new(dir.path(), "test.log", 20, 3).expect("writer");
        let mut handle = writer.clone();
        // Each line is 15 bytes; a 20-byte cap forces a rotation on every
        // second line and then on every line.
        for index in 0..5 {
            handle
                .write_all(format!("line-{index:02}-abcdef\n").as_bytes())
                .expect("write log line");
        }
        handle.flush().expect("flush");

        assert!(dir.path().join("test.log").exists());
        assert!(dir.path().join("test.log.1").exists());
        assert!(dir.path().join("test.log.2").exists());
        assert!(!dir.path().join("test.log.3").exists());

        let files: Vec<PathBuf> = fs::read_dir(dir.path())
            .expect("read dir")
            .map(|entry| entry.expect("entry").path())
            .collect();
        assert_eq!(files.len(), 3);

        let current = fs::read_to_string(dir.path().join("test.log")).expect("current");
        let first = fs::read_to_string(dir.path().join("test.log.1")).expect("first backup");
        let second = fs::read_to_string(dir.path().join("test.log.2")).expect("second backup");
        assert!(current.contains("line-04"));
        assert!(first.contains("line-03"));
        assert!(second.contains("line-02"));
        assert!(!current.contains("line-00"));
        assert!(!first.contains("line-00"));
        assert!(!second.contains("line-00"));
    }

    #[test]
    fn single_file_mode_truncates_in_place() {
        let dir = tempfile::tempdir().expect("temp dir");
        let writer = RotatingFileWriter::new(dir.path(), "single.log", 10, 1).expect("writer");
        let mut handle = writer.clone();
        handle.write_all(b"12345678").expect("write");
        handle.write_all(b"abcdefgh").expect("rotate/truncate");
        handle.flush().expect("flush");

        let text = fs::read_to_string(dir.path().join("single.log")).expect("read");
        assert_eq!(text, "abcdefgh");
        assert!(!dir.path().join("single.log.1").exists());
    }

    #[test]
    fn appends_to_existing_log_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        fs::write(dir.path().join("append.log"), b"old\n").expect("seed");
        let writer = RotatingFileWriter::new(dir.path(), "append.log", 100, 3).expect("writer");
        let mut handle = writer.clone();
        handle.write_all(b"new\n").expect("write");
        handle.flush().expect("flush");
        assert_eq!(
            fs::read_to_string(dir.path().join("append.log")).expect("read"),
            "old\nnew\n"
        );
    }
}
