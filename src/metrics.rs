//! Lightweight loop-rate instrumentation for long-running service loops.
//!
//! Each service loop owns relaxed atomic counters for iterations and events
//! (journal reads, watcher events, accepted pipe connections). A
//! [`LoopRateLogger`] logs the per-second rates at debug level at most once per
//! [`METRICS_LOG_INTERVAL`] (60 seconds) so an idle or busy loop is easy to
//! diagnose from the service log without changing the IPC protocol.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::debug;

/// How often loop-rate metrics are emitted at debug level.
pub const METRICS_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Relaxed atomic counter for loop iterations or events.
#[derive(Debug, Default)]
pub struct LoopCounter(AtomicU64);

impl LoopCounter {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn incr(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn load(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// Tracks deltas of an iteration counter and an event counter and logs their
/// per-second rates at debug level once per interval.
#[derive(Debug)]
pub struct LoopRateLogger {
    name: &'static str,
    interval: Duration,
    window_start: Instant,
    prev_iterations: u64,
    prev_events: u64,
}

impl LoopRateLogger {
    pub fn new(name: &'static str) -> Self {
        Self::with_interval(name, METRICS_LOG_INTERVAL)
    }

    pub fn with_interval(name: &'static str, interval: Duration) -> Self {
        Self {
            name,
            interval,
            window_start: Instant::now(),
            prev_iterations: 0,
            prev_events: 0,
        }
    }

    /// Emit a debug log line when the reporting interval has elapsed. Returns
    /// `true` when a line was logged.
    pub fn log_if_due(&mut self, iterations: &LoopCounter, events: &LoopCounter) -> bool {
        let elapsed = self.window_start.elapsed();
        if elapsed < self.interval {
            return false;
        }
        let total_iterations = iterations.load();
        let total_events = events.load();
        let seconds = elapsed.as_secs_f64().max(f64::EPSILON);
        let iterations_per_sec =
            total_iterations.saturating_sub(self.prev_iterations) as f64 / seconds;
        let events_per_sec = total_events.saturating_sub(self.prev_events) as f64 / seconds;
        debug!(
            loop_name = self.name,
            iterations_per_sec, events_per_sec, total_iterations, total_events, "loop rate metrics"
        );
        self.prev_iterations = total_iterations;
        self.prev_events = total_events;
        self.window_start = Instant::now();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loop_rate_logger_respects_interval_and_tracks_deltas() {
        let iterations = LoopCounter::new();
        let events = LoopCounter::new();
        for _ in 0..5 {
            iterations.incr();
        }
        events.incr();
        assert_eq!(iterations.load(), 5);
        assert_eq!(events.load(), 1);

        let mut never = LoopRateLogger::with_interval("test-never", Duration::from_secs(3600));
        assert!(!never.log_if_due(&iterations, &events));

        let mut always = LoopRateLogger::with_interval("test-always", Duration::ZERO);
        assert!(always.log_if_due(&iterations, &events));
        iterations.incr();
        assert!(always.log_if_due(&iterations, &events));
        assert_eq!(iterations.load(), 6);
    }
}
