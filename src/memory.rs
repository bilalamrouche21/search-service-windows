//! Process memory reporting via the Win32 `GetProcessMemoryInfo` API.
//!
//! Used by the CLI to print working-set, peak working-set, and private bytes so
//! Milestone 1 memory behavior can be measured against the < 25 MB idle target.

/// Snapshot of the current process's memory usage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MemoryStats {
    /// Current working set size in bytes.
    pub working_set_bytes: usize,
    /// Peak working set size in bytes since process start.
    pub peak_working_set_bytes: usize,
    /// Commit charge ("private bytes" / pagefile usage) in bytes.
    pub private_bytes: usize,
}

/// Read memory counters for the current process. Returns `None` if the Win32
/// call fails.
pub fn process_memory() -> Option<MemoryStats> {
    #[cfg(windows)]
    {
        use windows::Win32::System::ProcessStatus::{
            GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows::Win32::System::Threading::GetCurrentProcess;

        let mut counters = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        // SAFETY: `counters` is a valid, initialized PROCESS_MEMORY_COUNTERS
        // with `cb` set to its size; GetCurrentProcess returns a pseudo-handle
        // that does not need to be closed.
        unsafe {
            GetProcessMemoryInfo(GetCurrentProcess(), &mut counters, counters.cb).ok()?;
        }
        Some(MemoryStats {
            working_set_bytes: counters.WorkingSetSize,
            peak_working_set_bytes: counters.PeakWorkingSetSize,
            private_bytes: counters.PagefileUsage,
        })
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Format a byte count using binary units, for example `12.50 MB`.
pub fn format_bytes(bytes: usize) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_bytes_in_binary_units() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(1023), "1023 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.00 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
    }

    #[cfg(windows)]
    #[test]
    fn process_memory_is_available() {
        let stats = process_memory().expect("GetProcessMemoryInfo should succeed");
        assert!(stats.working_set_bytes > 0);
        assert!(stats.peak_working_set_bytes >= stats.working_set_bytes);
    }
}
