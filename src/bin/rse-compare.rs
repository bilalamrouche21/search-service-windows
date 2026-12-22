//! Efficiency benchmark: compressed Rust index vs simulated legacy Windows
//! Search-style full-path index over the same files.

use std::collections::HashSet;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use rust_search_engine::compare::{
    compare_queries, latency_reduction_percent, reduction_percent, LegacyIndex,
};
use rust_search_engine::indexer::{FileIndex, IndexBase};
use rust_search_engine::memory::format_bytes;
use rust_search_engine::proto::MatchMode;

struct Args {
    root: PathBuf,
    queries: Vec<(String, MatchMode)>,
    limit: usize,
    iterations: usize,
}

fn default_queries() -> Vec<(String, MatchMode)> {
    ["report", "chrome", "pdf", "config", "setup", "notes"]
        .iter()
        .map(|query| ((*query).to_owned(), MatchMode::Substring))
        .collect()
}

fn parse_args() -> Result<Args, String> {
    let mut root = env::var_os("USERPROFILE")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\"));
    let mut queries = None;
    let mut limit = 50usize;
    let mut iterations = 5usize;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => {
                let value = args.next().ok_or("--root requires a path")?;
                root = PathBuf::from(value);
            }
            "--queries" => {
                let value = args
                    .next()
                    .ok_or("--queries requires a comma-separated list")?;
                let parsed: Vec<(String, MatchMode)> = value
                    .split(',')
                    .map(str::trim)
                    .filter(|query| !query.is_empty())
                    .map(|query| (query.to_owned(), MatchMode::Substring))
                    .collect();
                if parsed.is_empty() {
                    return Err("--queries must contain at least one non-empty query".to_owned());
                }
                queries = Some(parsed);
            }
            "--limit" => {
                let value = args.next().ok_or("--limit requires a number")?;
                limit = value
                    .parse::<usize>()
                    .map_err(|_| "--limit must be a positive integer".to_owned())?;
                if limit == 0 {
                    return Err("--limit must be a positive integer".to_owned());
                }
            }
            "--iterations" => {
                let value = args.next().ok_or("--iterations requires a number")?;
                iterations = value
                    .parse::<usize>()
                    .map_err(|_| "--iterations must be a positive integer".to_owned())?;
                if iterations == 0 {
                    return Err("--iterations must be a positive integer".to_owned());
                }
            }
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Args {
        root,
        queries: queries.unwrap_or_else(default_queries),
        limit,
        iterations,
    })
}

fn print_help() {
    println!(
        "rse-compare - efficiency benchmark: Rust search vs simulated legacy Windows Search index

Usage:
  rse-compare [--root PATH] [--queries q1,q2,...] [--limit N] [--iterations N]

Options:
  --root PATH        Directory to scan (default: USERPROFILE)
  --queries LIST     Comma-separated substring queries (default: report,chrome,pdf,config,setup,notes)
  --limit N          Result limit per query (default: 50)
  --iterations N     Timed runs per query after warm-up (default: 5)

The legacy simulation stores full paths and lowercased file names per file
(uncompressed flat cache) and matches with a lowercase contains scan. Both
indexes are built from the exact same files."
    );
}

fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(err) => {
            eprintln!("Error: {err}");
            print_help();
            return ExitCode::from(2);
        }
    };
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &Args) -> Result<(), String> {
    let root = rust_search_engine::config::normalize_root(&args.root)
        .map_err(|err| format!("failed to resolve root '{}': {err}", args.root.display()))?;
    if !root.is_dir() {
        return Err(format!("root is not a directory: {}", root.display()));
    }
    println!("== Rust Search Engine vs legacy Windows Search simulation ==");
    println!("Root: {}", root.display());
    println!();

    let scan_started = Instant::now();
    let index = FileIndex::scan(&root).map_err(|err| format!("scan failed: {err}"))?;
    let scan_elapsed = scan_started.elapsed();
    let stats = index.stats();
    let new_index_bytes = index.estimated_memory_bytes();
    println!(
        "New Rust index (walk, front-coded): {} files, scan {:.2} s",
        index.len(),
        scan_elapsed.as_secs_f64()
    );
    println!(
        "  index memory: {} ({} bytes/file)",
        format_bytes(new_index_bytes),
        if index.is_empty() {
            0
        } else {
            new_index_bytes / index.len()
        }
    );
    println!(
        "  stored text pools: {} (from {} raw full-path bytes, {:.1}% smaller); entry tables: {}",
        format_bytes(stats.arena_bytes),
        format_bytes(stats.uncompressed_text_bytes),
        reduction_percent(stats.uncompressed_text_bytes, stats.arena_bytes),
        format_bytes(stats.entry_bytes)
    );

    let legacy_started = Instant::now();
    let legacy = LegacyIndex::from_paths(index.paths());
    let legacy_elapsed = legacy_started.elapsed();
    let legacy_bytes = legacy.estimated_memory_bytes();
    println!(
        "Legacy Windows Search simulation (full paths + lowercased file names): {} files, build {:.2} s",
        legacy.len(),
        legacy_elapsed.as_secs_f64()
    );
    println!(
        "  model memory: {} ({} bytes/file); logical text {}",
        format_bytes(legacy_bytes),
        if legacy.is_empty() {
            0
        } else {
            legacy_bytes / legacy.len()
        },
        format_bytes(legacy.text_bytes())
    );
    let saved = reduction_percent(legacy_bytes, new_index_bytes);
    let ratio = if new_index_bytes == 0 {
        0.0
    } else {
        legacy_bytes as f64 / new_index_bytes as f64
    };
    println!(
        "Memory efficiency: new index is {:.1}% smaller ({:.2}x less memory than the legacy model)",
        saved, ratio
    );
    println!();

    let comparisons = compare_queries(&index, &legacy, &args.queries, args.limit, args.iterations);
    println!(
        "Search latency (limit {}, median of {} runs after warm-up):",
        args.limit, args.iterations
    );
    println!(
        "{:<16} {:>10} {:>10} {:>7} {:>12} {:>12} {:>9}",
        "query", "new hits", "old hits", "agree", "new ms", "legacy ms", "speedup"
    );
    for item in &comparisons {
        let mode = match item.mode {
            MatchMode::Substring => "",
            MatchMode::Prefix => " (prefix)",
        };
        println!(
            "{:<16} {:>10} {:>10} {:>7} {:>12.3} {:>12.3} {:>8.2}x",
            format!("{}{}", item.query, mode),
            item.new_total_matches,
            item.legacy_total_matches,
            if item.results_agree() { "yes" } else { "NO" },
            item.new_median_us / 1000.0,
            item.legacy_median_us / 1000.0,
            item.speedup()
        );
    }
    let new_total_us: f64 = comparisons.iter().map(|item| item.new_median_us).sum();
    let legacy_total_us: f64 = comparisons.iter().map(|item| item.legacy_median_us).sum();
    println!();
    println!(
        "Aggregate query latency: new {:.2} ms vs legacy {:.2} ms ({:.1}% reduction, {:.2}x speedup)",
        new_total_us / 1000.0,
        legacy_total_us / 1000.0,
        latency_reduction_percent(legacy_total_us, new_total_us),
        if new_total_us > 0.0 {
            legacy_total_us / new_total_us
        } else {
            0.0
        }
    );
    println!(
        "Index build time: new scan {:.2} s vs legacy simulation build {:.2} s (legacy builds from already-known paths)",
        scan_elapsed.as_secs_f64(),
        legacy_elapsed.as_secs_f64()
    );
    // Sanity check: queries must return the same totals in both indexes.
    if comparisons.iter().any(|item| !item.results_agree()) {
        return Err("result mismatch between the new index and the legacy simulation".to_owned());
    }
    let empty = HashSet::new();
    if index
        .search_with_tombstones("zzzz-no-match", MatchMode::Substring, 10, &empty)
        .total_matches
        != 0
    {
        return Err("non-empty result for the unmatched control query".to_owned());
    }
    Ok(())
}
