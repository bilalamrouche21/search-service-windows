//! Reproducible efficiency comparison: the compressed Rust index versus a
//! simulated legacy Windows Search-style in-memory index.
//!
//! The legacy model stores one full path `String` and one lowercased file-name
//! `String` per file (an uncompressed flat search cache), then matches with a
//! plain lowercase `contains`/`starts_with` scan. It is built from the exact
//! same paths as the new index so memory and query latency are directly
//! comparable. The old `WSearch` service is intentionally not re-enabled on
//! the benchmark machine because it is suppressed by `setup-replace`; the
//! observed Windows Search UI process footprint is reported separately in the
//! README.

use std::collections::HashSet;
use std::time::{Duration, Instant};

use crate::indexer::{file_name_of, IndexBase};
use crate::proto::MatchMode;

/// Simulated legacy full-path / lower-name in-memory index.
#[derive(Debug, Clone)]
pub struct LegacyIndex {
    paths: Vec<String>,
    names_lower: Vec<String>,
    full_path_logical_bytes: usize,
    lower_name_logical_bytes: usize,
    full_path_allocated_bytes: usize,
    lower_name_allocated_bytes: usize,
}

impl LegacyIndex {
    /// Build the legacy simulation from the same full paths as the new index.
    pub fn from_paths<I: IntoIterator<Item = String>>(paths: I) -> Self {
        let mut path_vec = Vec::new();
        let mut name_vec = Vec::new();
        let mut full_path_logical_bytes = 0usize;
        let mut lower_name_logical_bytes = 0usize;
        let mut full_path_allocated_bytes = 0usize;
        let mut lower_name_allocated_bytes = 0usize;
        for path in paths {
            full_path_logical_bytes = full_path_logical_bytes.saturating_add(path.len());
            full_path_allocated_bytes = full_path_allocated_bytes.saturating_add(path.capacity());
            let lower = file_name_of(&path).to_lowercase();
            lower_name_logical_bytes = lower_name_logical_bytes.saturating_add(lower.len());
            lower_name_allocated_bytes =
                lower_name_allocated_bytes.saturating_add(lower.capacity());
            path_vec.push(path);
            name_vec.push(lower);
        }
        Self {
            paths: path_vec,
            names_lower: name_vec,
            full_path_logical_bytes,
            lower_name_logical_bytes,
            full_path_allocated_bytes,
            lower_name_allocated_bytes,
        }
    }

    pub fn len(&self) -> usize {
        self.paths.len()
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    /// Estimated heap footprint: allocated String buffers plus the two
    /// `Vec<String>` element arrays and the struct itself.
    pub fn estimated_memory_bytes(&self) -> usize {
        self.full_path_allocated_bytes
            + self.lower_name_allocated_bytes
            + self.paths.capacity() * std::mem::size_of::<String>()
            + self.names_lower.capacity() * std::mem::size_of::<String>()
            + std::mem::size_of::<Self>()
    }

    /// Logical text bytes stored by the legacy model (full path + lower name).
    pub fn text_bytes(&self) -> usize {
        self.full_path_logical_bytes + self.lower_name_logical_bytes
    }

    /// Case-insensitive substring/prefix search with the legacy flat scan.
    pub fn search(&self, query: &str, mode: MatchMode, limit: usize) -> (u64, Vec<String>) {
        if query.is_empty() {
            return (0, Vec::new());
        }
        let needle = query.to_lowercase();
        let mut matches = Vec::new();
        let mut total_matches = 0u64;
        for (name, path) in self.names_lower.iter().zip(self.paths.iter()) {
            let hit = match mode {
                MatchMode::Substring => name.contains(&needle),
                MatchMode::Prefix => name.starts_with(&needle),
            };
            if hit {
                total_matches += 1;
                if matches.len() < limit {
                    matches.push(path.clone());
                }
            }
        }
        (total_matches, matches)
    }
}

/// Query latency comparison for one query against both indexes.
#[derive(Debug, Clone, PartialEq)]
pub struct QueryComparison {
    pub query: String,
    pub mode: MatchMode,
    pub new_total_matches: u64,
    pub legacy_total_matches: u64,
    pub new_median_us: f64,
    pub legacy_median_us: f64,
}

impl QueryComparison {
    pub fn results_agree(&self) -> bool {
        self.new_total_matches == self.legacy_total_matches
    }

    /// Legacy / new latency ratio (> 1 means the new engine is faster).
    pub fn speedup(&self) -> f64 {
        if self.new_median_us <= 0.0 {
            0.0
        } else {
            self.legacy_median_us / self.new_median_us
        }
    }
}

fn median_duration(samples: &mut [Duration]) -> Duration {
    samples.sort_unstable();
    let mid = samples.len() / 2;
    if samples.len() % 2 == 1 {
        samples[mid]
    } else if mid == 0 {
        samples[0]
    } else {
        (samples[mid - 1] + samples[mid]) / 2
    }
}

/// Measure one query with the new index (`iterations` timed runs after one
/// warm-up run). Returns `(total_matches, median_duration)`.
pub fn measure_new_search(
    index: &dyn IndexBase,
    query: &str,
    mode: MatchMode,
    limit: usize,
    iterations: usize,
) -> (u64, Duration) {
    let tombstones = HashSet::new();
    let warm = index.search_with_tombstones(query, mode, limit, &tombstones);
    let runs = iterations.max(1);
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        let result = index.search_with_tombstones(query, mode, limit, &tombstones);
        samples.push(started.elapsed());
        debug_assert_eq!(result.total_matches, warm.total_matches);
    }
    (warm.total_matches, median_duration(&mut samples))
}

/// Measure one query with the simulated legacy index.
pub fn measure_legacy_search(
    legacy: &LegacyIndex,
    query: &str,
    mode: MatchMode,
    limit: usize,
    iterations: usize,
) -> (u64, Duration) {
    let (warm_total, _) = legacy.search(query, mode, limit);
    let runs = iterations.max(1);
    let mut samples = Vec::with_capacity(runs);
    for _ in 0..runs {
        let started = Instant::now();
        let (total, _) = legacy.search(query, mode, limit);
        samples.push(started.elapsed());
        debug_assert_eq!(total, warm_total);
    }
    (warm_total, median_duration(&mut samples))
}

/// Compare a set of queries across the new index and the legacy simulation.
pub fn compare_queries(
    index: &dyn IndexBase,
    legacy: &LegacyIndex,
    queries: &[(String, MatchMode)],
    limit: usize,
    iterations: usize,
) -> Vec<QueryComparison> {
    queries
        .iter()
        .map(|(query, mode)| {
            let (new_total_matches, new_duration) =
                measure_new_search(index, query, *mode, limit, iterations);
            let (legacy_total_matches, legacy_duration) =
                measure_legacy_search(legacy, query, *mode, limit, iterations);
            QueryComparison {
                query: query.clone(),
                mode: *mode,
                new_total_matches,
                legacy_total_matches,
                new_median_us: new_duration.as_secs_f64() * 1_000_000.0,
                legacy_median_us: legacy_duration.as_secs_f64() * 1_000_000.0,
            }
        })
        .collect()
}

/// Percentage reduction from `old` to `new` (0 when old is zero).
pub fn reduction_percent(old: usize, new: usize) -> f64 {
    if old == 0 {
        0.0
    } else {
        (1.0 - (new as f64 / old as f64)) * 100.0
    }
}

/// Percentage saved by the new median latency versus legacy median latency.
pub fn latency_reduction_percent(legacy_us: f64, new_us: f64) -> f64 {
    if legacy_us <= 0.0 {
        0.0
    } else {
        (1.0 - new_us / legacy_us) * 100.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indexer::FileIndex;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, FileIndex) {
        let dir = tempfile::tempdir().expect("temp dir");
        for relative in [
            "report_2026.pdf",
            "report_summary.docx",
            "my_report_final.txt",
            "budget.xlsx",
            "photos/holiday.jpg",
            "photos/report_photo.png",
            "Résumé_2026.PDF",
            "sub/report_note.md",
        ] {
            let path = dir.path().join(relative);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(path, b"x").expect("write file");
        }
        let index = FileIndex::scan(dir.path()).expect("scan");
        (dir, index)
    }

    #[test]
    fn legacy_simulation_matches_new_index_results_and_memory_is_larger() {
        let (_dir, index) = fixture();
        let legacy = LegacyIndex::from_paths(index.paths());
        assert_eq!(legacy.len(), index.len());
        assert!(!legacy.is_empty());
        assert_eq!(legacy.search("", MatchMode::Substring, 50), (0, Vec::new()));

        for (query, mode) in [
            ("report", MatchMode::Substring),
            ("REPORT", MatchMode::Prefix),
            ("pdf", MatchMode::Substring),
            ("Résumé", MatchMode::Prefix),
            ("RÉSUMÉ", MatchMode::Substring),
            ("zzzz-no-match", MatchMode::Substring),
            ("jpg", MatchMode::Substring),
        ] {
            let tombstones = HashSet::new();
            let new = index.search_with_tombstones(query, mode, 50, &tombstones);
            let (legacy_total, mut legacy_matches) = legacy.search(query, mode, 50);
            assert_eq!(new.total_matches, legacy_total, "query {query:?}");
            let mut new_matches = new.matches.clone();
            new_matches.sort();
            legacy_matches.sort();
            assert_eq!(new_matches, legacy_matches, "query {query:?}");
        }

        let new_memory = index.estimated_memory_bytes();
        let legacy_memory = legacy.estimated_memory_bytes();
        assert!(
            new_memory < legacy_memory,
            "new index {new_memory} should use less memory than legacy simulation {legacy_memory}"
        );
        assert!(reduction_percent(legacy_memory, new_memory) > 0.0);
        assert!(legacy.text_bytes() > 0);
    }

    #[test]
    fn query_benchmark_reports_matching_totals_and_positive_timings() {
        let (_dir, index) = fixture();
        let legacy = LegacyIndex::from_paths(index.paths());
        let queries = vec![
            ("report".to_owned(), MatchMode::Substring),
            ("report".to_owned(), MatchMode::Prefix),
            ("zzzz-no-match".to_owned(), MatchMode::Substring),
        ];
        let comparison = compare_queries(&index, &legacy, &queries, 50, 3);
        assert_eq!(comparison.len(), queries.len());
        for item in &comparison {
            assert!(item.results_agree(), "query {:?}", item.query);
            assert!(item.new_median_us >= 0.0);
            assert!(item.legacy_median_us >= 0.0);
            assert!(item.speedup() >= 0.0);
        }
        assert_eq!(
            comparison[0].new_total_matches,
            index
                .search("report", MatchMode::Substring, 50)
                .total_matches
        );
        assert!(latency_reduction_percent(100.0, 50.0) > 49.9);
        assert!(latency_reduction_percent(0.0, 50.0) == 0.0);
    }
}
