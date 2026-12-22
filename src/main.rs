//! Command-line entry point for the Rust Search Engine.
//!
//! With no arguments, the binary registers with the Windows Service Control
//! Manager (service name `RustSearchService`). Subcommands cover local index
//! testing, the foreground server, client queries, and service installation /
//! control through the SCM.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use tracing::info;
use windows_service::service::ServiceState;

use rust_search_engine::config::{self, Config, IndexerMode};
use rust_search_engine::engine;
use rust_search_engine::hotkey::{self, AutostartOutcome, HotkeyError};
use rust_search_engine::indexer::{default_root, FileIndex, IndexBase};
use rust_search_engine::install::{
    self, InstallError, InstallOptions, StartOutcome, StopOutcome, UninstallOutcome,
};
use rust_search_engine::ipc::{self, IpcError, IpcServer};
use rust_search_engine::live::LiveIndex;
use rust_search_engine::logging;
use rust_search_engine::memory::{self, format_bytes};
use rust_search_engine::mft::{MftIndex, ResolvedIndexerMode};
use rust_search_engine::proto::{
    MatchMode, SearchRequest, SearchResponse, DEFAULT_LIMIT, MAX_LIMIT, PROTOCOL_VERSION,
};
use rust_search_engine::searchapp::{self, SearchAppError, SearchAppReport};
use rust_search_engine::service::{self, SERVICE_DISPLAY_NAME, SERVICE_NAME};
use rust_search_engine::setup::{self, SetupError};
use rust_search_engine::wsearch::{
    self, WSearchBackend, WSearchError, WSearchReport, WindowsWSearchBackend, WSEARCH_SERVICE_NAME,
};

const RUNTIME_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);

#[derive(Debug, Parser)]
#[command(
    name = "rust-search-engine",
    version,
    about = "Lightweight Windows background file-search engine",
    after_help = "With no subcommand, the process registers with the Windows Service Control Manager\n\
                  as 'RustSearchService'. Use `run-server` for foreground testing without installing it."
)]
struct Cli {
    /// Log level override (trace, debug, info, warn, error, off); otherwise the
    /// configured log level from %PROGRAMDATA%\RustSearchEngine\config.toml is used
    #[arg(long, global = true, value_name = "LEVEL", value_parser = parse_log_level)]
    log_level: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan a directory locally (MFT or walk) and print match/memory/time stats
    IndexScan {
        /// Root directory to index (defaults to USERPROFILE, or C:\ if unset)
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,

        /// Term to test against the freshly built index (defaults to a sample
        /// search for the first indexed file name)
        #[arg(long, value_name = "TERM")]
        query: Option<String>,

        /// Case-insensitive file-name matching mode for the test search
        #[arg(long, value_enum, default_value_t = ModeArg::Substring)]
        match_mode: ModeArg,

        /// Indexer override: auto, mft, or walk (defaults to config indexer_mode)
        #[arg(long, value_enum, value_name = "INDEXER_MODE")]
        mode: Option<IndexerModeArg>,

        /// Maximum number of matches to print
        #[arg(long, default_value_t = DEFAULT_LIMIT, value_parser = parse_limit)]
        limit: u32,
    },

    /// Send a search request to the running Named Pipe server
    Query {
        /// Term to search for in file names
        #[arg(value_name = "TERM")]
        term: String,

        /// Case-insensitive matching mode (also accepted as --match-mode)
        #[arg(long, visible_alias = "match-mode", value_enum, default_value_t = ModeArg::Substring)]
        mode: ModeArg,

        /// Maximum number of matches to return
        #[arg(long, default_value_t = DEFAULT_LIMIT, value_parser = parse_limit)]
        limit: u32,
    },

    /// Build the index and run the Named Pipe IPC server + live updater in the foreground
    RunServer {
        /// Root directory to index (defaults to the configured roots, then
        /// USERPROFILE, or C:\ if unset)
        #[arg(value_name = "PATH")]
        path: Option<PathBuf>,

        /// Indexer override: auto, mft, or walk (defaults to config indexer_mode)
        #[arg(long, value_enum, value_name = "INDEXER_MODE")]
        mode: Option<IndexerModeArg>,
    },

    /// Install the Windows service (Automatic start + recovery; requires Administrator)
    InstallService {
        /// Root directory to write to the config file (defaults to USERPROFILE,
        /// or C:\ if unset)
        #[arg(long, value_name = "PATH")]
        root: Option<PathBuf>,

        /// Install with Manual start instead of Automatic
        #[arg(long)]
        manual: bool,

        /// Also suppress SearchApp.exe and disable WSearch (requires Administrator)
        #[arg(long)]
        replace_search: bool,
    },

    /// Stop (if running) and uninstall the Windows service (requires Administrator)
    UninstallService {
        /// Also remove %PROGRAMDATA%\RustSearchEngine (config + logs)
        #[arg(long)]
        purge: bool,

        /// Also restore WSearch and SearchApp.exe before uninstalling (requires Administrator)
        #[arg(long)]
        restore_search: bool,
    },

    /// Start the installed Windows service and wait for Running (requires Administrator)
    StartService,

    /// Stop the installed Windows service and wait for Stopped (requires Administrator)
    StopService,

    /// Show SCM state and, when Running, query the pipe for indexer status
    ServiceStatus,

    /// Register the Win+S helper (rse-hotkey.exe) to auto-start at login (HKCU Run)
    InstallHotkey {
        /// Also suppress SearchApp.exe so it does not compete (requires Administrator)
        #[arg(long)]
        replace_search: bool,

        /// Show what would change without modifying the registry or SearchApp
        #[arg(long)]
        dry_run: bool,
    },

    /// Remove the Win+S helper from login auto-start
    UninstallHotkey {
        /// Also restore SearchApp.exe if it was suppressed (requires Administrator)
        #[arg(long)]
        restore_search: bool,

        /// Show what would change without modifying the registry or SearchApp
        #[arg(long)]
        dry_run: bool,
    },

    /// Reversibly suppress SearchApp.exe (rename + record exact owner/DACL; requires Administrator)
    DisableSearchapp {
        /// Show the planned steps without changing files, ACLs, or state
        #[arg(long)]
        dry_run: bool,
    },

    /// Restore SearchApp.exe exactly from the recorded suppression state (requires Administrator)
    EnableSearchapp {
        /// Show the planned steps without changing files, ACLs, or state
        #[arg(long)]
        dry_run: bool,
    },

    /// Reversibly stop and disable the WSearch service, recording prior state (requires Administrator)
    DisableWsearch {
        /// Show the planned steps without stopping or reconfiguring WSearch
        #[arg(long)]
        dry_run: bool,
    },

    /// Restore WSearch to the start type/running state recorded by disable-wsearch (requires Administrator)
    EnableWsearch {
        /// Show the planned steps without changing WSearch or state
        #[arg(long)]
        dry_run: bool,
    },

    /// Recover SearchApp suppression from the newest valid state backup (requires Administrator)
    RecoverSearchapp {
        /// Use an explicit state file instead of scanning %PROGRAMDATA%\RustSearchEngine\backups
        #[arg(long, value_name = "PATH")]
        from: Option<PathBuf>,

        /// Show the planned recovery without changing files, ACLs, or state
        #[arg(long)]
        dry_run: bool,
    },

    /// One-shot replacement: install service + suppress SearchApp + disable WSearch + hotkey autostart (requires Administrator)
    SetupReplace {
        /// Root directory to index (defaults to USERPROFILE, or C:\ if unset)
        #[arg(long, value_name = "PATH")]
        root: Option<PathBuf>,

        /// Show the full plan without changing services, files, ACLs, or the registry
        #[arg(long)]
        dry_run: bool,
    },

    /// Reverse setup-replace: hotkey autostart + WSearch + SearchApp + service (requires Administrator)
    UninstallReplace {
        /// Show the full reversal plan without changing anything
        #[arg(long)]
        dry_run: bool,
    },

    /// Read-only checklist for the complete replacement; prints PASS/FAIL per item
    VerifySetup {
        /// Output machine-readable JSON instead of text
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ModeArg {
    Substring,
    Prefix,
}

impl From<ModeArg> for MatchMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Substring => MatchMode::Substring,
            ModeArg::Prefix => MatchMode::Prefix,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum IndexerModeArg {
    Auto,
    Mft,
    Walk,
}

impl From<IndexerModeArg> for IndexerMode {
    fn from(value: IndexerModeArg) -> Self {
        match value {
            IndexerModeArg::Auto => IndexerMode::Auto,
            IndexerModeArg::Mft => IndexerMode::Mft,
            IndexerModeArg::Walk => IndexerMode::Walk,
        }
    }
}

fn parse_limit(value: &str) -> Result<u32, String> {
    let limit: u32 = value
        .parse()
        .map_err(|_| "limit must be a positive integer".to_owned())?;
    if (1..=MAX_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err(format!("limit must be between 1 and {MAX_LIMIT}"))
    }
}

fn parse_log_level(value: &str) -> Result<String, String> {
    logging::normalize_log_level(value)
        .map(str::to_owned)
        .ok_or_else(|| "log level must be one of: trace, debug, info, warn, error, off".to_owned())
}

fn main() -> anyhow::Result<()> {
    let Cli { log_level, command } = Cli::parse();

    // No subcommand: let the Windows Service Control Manager drive the process.
    // `service::run` initializes its own file-only logger.
    let Some(command) = command else {
        return run_service_mode();
    };

    let config_for_logs = Config::load_or_default(&config::config_path());
    let effective_level = log_level.unwrap_or(config_for_logs.log_level);
    let _log_guard = logging::init(&effective_level, true);

    match command {
        Command::IndexScan {
            path,
            query,
            match_mode,
            mode,
            limit,
        } => index_scan(path, query, match_mode.into(), mode.map(Into::into), limit),
        Command::Query { term, mode, limit } => query_server(term, mode.into(), limit),
        Command::RunServer { path, mode } => run_server(path, mode.map(Into::into)),
        Command::InstallService {
            root,
            manual,
            replace_search,
        } => run_install_service(root, manual, replace_search),
        Command::UninstallService {
            purge,
            restore_search,
        } => run_uninstall_service(purge, restore_search),
        Command::StartService => run_start_service(),
        Command::StopService => run_stop_service(),
        Command::ServiceStatus => run_service_status(),
        Command::InstallHotkey {
            replace_search,
            dry_run,
        } => run_install_hotkey(replace_search, dry_run),
        Command::UninstallHotkey {
            restore_search,
            dry_run,
        } => run_uninstall_hotkey(restore_search, dry_run),
        Command::DisableSearchapp { dry_run } => run_disable_searchapp(dry_run),
        Command::EnableSearchapp { dry_run } => run_enable_searchapp(dry_run),
        Command::DisableWsearch { dry_run } => run_disable_wsearch(dry_run),
        Command::EnableWsearch { dry_run } => run_enable_wsearch(dry_run),
        Command::RecoverSearchapp { from, dry_run } => run_recover_searchapp(from, dry_run),
        Command::SetupReplace { root, dry_run } => run_setup_replace(root, dry_run),
        Command::UninstallReplace { dry_run } => run_uninstall_replace(dry_run),
        Command::VerifySetup { json } => run_verify_setup(json),
    }
}

fn resolve_root(path: Option<PathBuf>) -> PathBuf {
    path.unwrap_or_else(default_root)
}

fn index_scan(
    path: Option<PathBuf>,
    query: Option<String>,
    match_mode: MatchMode,
    mode_override: Option<IndexerMode>,
    limit: u32,
) -> anyhow::Result<()> {
    let config = Config::load_or_default(&config::config_path());
    let requested = mode_override.unwrap_or(config.indexer_mode);
    let raw_root = resolve_root(path);
    let root = config::normalize_root(&raw_root)
        .with_context(|| format!("failed to resolve root '{}'", raw_root.display()))?;
    if !root.is_dir() {
        anyhow::bail!("root is not a directory: {}", root.display());
    }
    let roots = vec![root];
    println!("Indexing {} ...", roots[0].display());

    let decision = engine::select_strategy(requested, &roots);
    engine::log_strategy(&decision);
    let progress = AtomicU64::new(0);
    let scan_started = Instant::now();
    let index: Box<dyn IndexBase> = match decision.mode {
        ResolvedIndexerMode::Mft => {
            let drive_root = decision
                .drive_root
                .clone()
                .ok_or_else(|| anyhow::anyhow!("MFT mode selected without a drive root"))?;
            Box::new(
                MftIndex::scan_volume(&drive_root, &roots, Some(&progress), None)
                    .context("MFT index scan failed")?,
            )
        }
        ResolvedIndexerMode::Walk => Box::new(
            FileIndex::scan_roots_with_progress(&roots, Some(&progress))
                .with_context(|| format!("failed to index '{}'", roots[0].display()))?,
        ),
    };
    let scan_elapsed = scan_started.elapsed();

    print_index_summary(index.as_ref(), decision.mode, &roots, scan_elapsed);

    let (query, is_sample) = match query {
        Some(query) => {
            if query.is_empty() {
                anyhow::bail!("--query must not be empty");
            }
            (query, false)
        }
        None => match index.first_path() {
            Some(first_path) => {
                let sample = Path::new(&first_path)
                    .file_name()
                    .map(|name| name.to_string_lossy().into_owned())
                    .unwrap_or(first_path);
                (sample, true)
            }
            None => {
                println!();
                println!("Index is empty; no sample search to run.");
                println!();
                print_memory("Process memory");
                return Ok(());
            }
        },
    };

    let search_started = Instant::now();
    let empty = HashSet::new();
    let results = index.search_with_tombstones(&query, match_mode, limit as usize, &empty);
    let search_elapsed = search_started.elapsed();

    println!();
    if is_sample {
        println!("No --query supplied; running a sample search for the first indexed file name.");
    }
    println!("Search: query={query:?} mode={match_mode} limit={limit}");
    println!(
        "Matches: {} total, showing {}, truncated={}",
        results.total_matches,
        results.matches.len(),
        results.truncated
    );
    for path in &results.matches {
        println!("  {path}");
    }
    println!("Search time: {:.3} ms", elapsed_ms(search_elapsed));

    println!();
    print_memory("Process memory");
    Ok(())
}

fn query_server(term: String, mode: MatchMode, limit: u32) -> anyhow::Result<()> {
    if term.is_empty() {
        anyhow::bail!("search term must not be empty");
    }

    let request = SearchRequest::new(term).with_mode(mode).with_limit(limit);
    // Honor a custom pipe name from config.toml; missing/invalid config falls
    // back to the default pipe.
    let config = Config::load_or_default(&config::config_path());
    let pipe_name = config.pipe_name;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to build the Tokio runtime")?;

    match runtime.block_on(ipc::query_on(&pipe_name, &request)) {
        Ok(response) => {
            print_search_response(&request, &response)?;
            Ok(())
        }
        Err(IpcError::ServerUnavailable { pipe, source }) => {
            eprintln!("Search server is not running (could not open {pipe}: {source}).");
            eprintln!("Start it in the foreground with: rust-search-engine run-server [PATH]");
            std::process::exit(1);
        }
        Err(err) => Err(err).context("search request failed"),
    }
}

fn run_server(path: Option<PathBuf>, mode_override: Option<IndexerMode>) -> anyhow::Result<()> {
    let config_file = config::config_path();
    let config = Config::load_from(&config_file)
        .with_context(|| format!("failed to load configuration '{}'", config_file.display()))?;

    let roots = match path {
        Some(path) => {
            let normalized = config::normalize_root(&path)
                .with_context(|| format!("failed to resolve root '{}'", path.display()))?;
            if !normalized.is_dir() {
                anyhow::bail!("root is not a directory: {}", normalized.display());
            }
            vec![normalized]
        }
        None => config
            .resolved_roots()
            .context("failed to resolve configured index roots")?,
    };
    let requested = mode_override.unwrap_or(config.indexer_mode);
    let decision = engine::select_strategy(requested, &roots);
    let pipe_name = config.pipe_name.clone();
    info!(?roots, pipe_name = %pipe_name, requested_mode = %requested, "starting foreground server");

    let live = Arc::new(LiveIndex::building_with_mode(
        roots.clone(),
        decision.mode.as_str(),
    ));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("rse-server")
        .enable_all()
        .build()
        .context("failed to build the Tokio runtime")?;

    let result = runtime.block_on(async move {
        let server = IpcServer::bind(&pipe_name).with_context(|| {
            format!(
                "failed to bind named pipe '{}' (is another instance already running?)",
                pipe_name
            )
        })?;
        info!(
            pipe_name = %pipe_name,
            dacl = rust_search_engine::security::PIPE_SDDL,
            "named pipe bound"
        );

        println!();
        println!("Listening on {pipe_name}");
        println!(
            "Indexer mode: {} (requested: {}, {})",
            decision.mode, requested, decision.reason
        );
        println!("Initial indexing runs in the background; queries answer index_ready=false until it completes.");
        println!("Press Ctrl+C to stop.");
        print_memory("Idle server memory (before indexing)");

        let shutdown = async {
            if let Err(err) = tokio::signal::ctrl_c().await {
                eprintln!("Failed to listen for Ctrl+C: {err}");
                std::future::pending::<()>().await;
            }
        };
        engine::run_engine(decision, roots, live, server, shutdown).await
    });

    // Bound shutdown time if a blocking initial scan is still in flight.
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_GRACE);
    result?;
    println!("Server stopped.");
    Ok(())
}

fn run_install_service(
    root: Option<PathBuf>,
    manual: bool,
    replace_search: bool,
) -> anyhow::Result<()> {
    let options = InstallOptions {
        manual_start: manual,
    };
    if replace_search {
        // Fail before touching the SCM/config/SearchApp if this process cannot
        // complete the whole chain.
        if let Err(err) = searchapp::preflight_disable("install-service --replace-search") {
            exit_searchapp_error(err);
        }
        match WindowsWSearchBackend.query(WSEARCH_SERVICE_NAME) {
            Ok(Some(_)) => {}
            Ok(None) => {
                eprintln!("Error: Windows Search service '{WSEARCH_SERVICE_NAME}' is not installed; cannot disable it.");
                std::process::exit(1);
            }
            Err(err) => exit_wsearch_error(err),
        }
    }
    let config_file = match install::install_service(root.as_deref(), &options) {
        Ok(config_file) => config_file,
        Err(err) => exit_install_error(err),
    };
    let start_label = if manual { "Manual" } else { "Automatic" };
    info!(
        service = SERVICE_NAME,
        start_mode = start_label,
        config = %config_file.display(),
        "service installed"
    );
    println!(
        "Installed service '{SERVICE_NAME}' (display name '{SERVICE_DISPLAY_NAME}', start type: {start_label})."
    );
    println!(
        "Recovery actions registered: restart after {}s, {}s, then {}s; reset failure counter after 24h.",
        install::RECOVERY_RESTART_DELAYS_SECS[0],
        install::RECOVERY_RESTART_DELAYS_SECS[1],
        install::RECOVERY_RESTART_DELAYS_SECS[2]
    );
    println!("Configuration written to {}", config_file.display());
    if !replace_search {
        println!("Start it with: rust-search-engine start-service");
        return Ok(());
    }

    let searchapp_changed = match searchapp::disable_searchapp(false) {
        Ok(report) => {
            print_searchapp_report(&report);
            report.changed
        }
        Err(err) => {
            if let Err(rollback) = install::uninstall_service(false) {
                eprintln!("Rollback: failed to uninstall service '{SERVICE_NAME}': {rollback}");
            } else {
                eprintln!(
                    "Rolled back the service installation because SearchApp suppression failed."
                );
            }
            exit_searchapp_error(err);
        }
    };
    match wsearch::disable_wsearch(false) {
        Ok(report) => {
            print_wsearch_report(&report);
            println!("Replacement service installation complete: service installed, SearchApp.exe suppressed, WSearch disabled.");
            println!("Start the service with: rust-search-engine start-service");
            Ok(())
        }
        Err(err) => {
            eprintln!("Error: {err}");
            eprintln!("Rolling back SearchApp/service changes from this command...");
            if searchapp_changed {
                match searchapp::enable_searchapp(false) {
                    Ok(report) => print_searchapp_report(&report),
                    Err(rollback) => {
                        eprintln!("Rollback: failed to restore SearchApp.exe: {rollback}")
                    }
                }
            }
            match install::uninstall_service(false) {
                Ok(_) => eprintln!("Rolled back service '{SERVICE_NAME}'."),
                Err(rollback) => eprintln!("Rollback: failed to uninstall service: {rollback}"),
            }
            exit_wsearch_error(err);
        }
    }
}

fn run_uninstall_service(purge: bool, restore_search: bool) -> anyhow::Result<()> {
    if restore_search {
        match wsearch::enable_wsearch(false) {
            Ok(report) => print_wsearch_report(&report),
            Err(err) => exit_wsearch_error(err),
        }
        match searchapp::enable_searchapp(false) {
            Ok(report) => print_searchapp_report(&report),
            Err(err) => exit_searchapp_error(err),
        }
    }
    match install::uninstall_service(purge) {
        Ok(result) => {
            match result.outcome {
                UninstallOutcome::Removed => {
                    info!(service = SERVICE_NAME, "service uninstalled");
                    println!("Stopped (if running) and uninstalled service '{SERVICE_NAME}'.");
                }
                UninstallOutcome::NotInstalled => {
                    println!("Service '{SERVICE_NAME}' is not installed; nothing to uninstall.");
                }
            }
            if purge {
                if result.purged_data_dir {
                    println!(
                        "Purged application data directory {}.",
                        config::app_data_dir().display()
                    );
                } else {
                    println!(
                        "Application data directory {} was not present.",
                        config::app_data_dir().display()
                    );
                }
            } else {
                println!("Configuration and logs were kept (use --purge to remove them).");
            }
            Ok(())
        }
        Err(err) => exit_install_error(err),
    }
}

fn run_start_service() -> anyhow::Result<()> {
    match install::start_service() {
        Ok(StartOutcome::Started) => {
            info!(service = SERVICE_NAME, "service started");
            println!("Service '{SERVICE_NAME}' is running.");
            Ok(())
        }
        Ok(StartOutcome::AlreadyRunning) => {
            println!("Service '{SERVICE_NAME}' is already running.");
            Ok(())
        }
        Err(err) => exit_install_error(err),
    }
}

fn run_stop_service() -> anyhow::Result<()> {
    match install::stop_service() {
        Ok(StopOutcome::Stopped) => {
            info!(service = SERVICE_NAME, "service stopped");
            println!("Service '{SERVICE_NAME}' is stopped.");
            Ok(())
        }
        Ok(StopOutcome::AlreadyStopped) => {
            println!("Service '{SERVICE_NAME}' is already stopped.");
            Ok(())
        }
        Err(err) => exit_install_error(err),
    }
}

fn run_service_status() -> anyhow::Result<()> {
    match install::query_service_status() {
        Ok(None) => {
            println!("Service '{SERVICE_NAME}' is not installed.");
            std::process::exit(1);
        }
        Ok(Some(state)) => {
            println!("Service '{SERVICE_NAME}' state: {}", state_name(state));
            if state == ServiceState::Running {
                let config = Config::load_or_default(&config::config_path());
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .context("failed to build the Tokio runtime")?;
                match runtime.block_on(ipc::status_on(&config.pipe_name)) {
                    Ok(response) => print_pipe_health(&config.pipe_name, &response),
                    Err(err) => {
                        println!("Pipe health on {}: unavailable ({err})", config.pipe_name)
                    }
                }
            }
            Ok(())
        }
        Err(err) => exit_install_error(err),
    }
}

fn hotkey_exe_path() -> anyhow::Result<PathBuf> {
    let exe = std::env::current_exe().context("failed to resolve current executable")?;
    let parent = exe
        .parent()
        .ok_or_else(|| anyhow::anyhow!("current executable has no parent directory"))?;
    let hotkey = parent.join("rse-hotkey.exe");
    if !hotkey.is_file() {
        anyhow::bail!(
            "hotkey helper not found at '{}'; build all binaries (cargo build --release) first",
            hotkey.display()
        );
    }
    Ok(hotkey)
}

fn run_install_hotkey(replace_search: bool, dry_run: bool) -> anyhow::Result<()> {
    let hotkey_exe = hotkey_exe_path()?;
    // Fail before touching HKCU if the combined operation cannot restore/suppress.
    if replace_search && !dry_run {
        if let Err(err) = searchapp::preflight_disable("install-hotkey --replace-search") {
            exit_searchapp_error(err);
        }
    }

    let store = hotkey::RegistryRunStore;
    let autostart = match hotkey::install_autostart(&store, &hotkey_exe, dry_run) {
        Ok(report) => report,
        Err(err) => exit_hotkey_error(err),
    };
    print_autostart_report(&autostart);

    if replace_search {
        match searchapp::disable_searchapp(dry_run) {
            Ok(report) => print_searchapp_report(&report),
            Err(err) => {
                if !dry_run && !matches!(autostart.outcome, AutostartOutcome::Unchanged) {
                    let _ = hotkey::uninstall_autostart(&store, false);
                    eprintln!("Rolled back the hotkey autostart entry because SearchApp suppression failed.");
                }
                exit_searchapp_error(err);
            }
        }
    }
    Ok(())
}

fn run_uninstall_hotkey(restore_search: bool, dry_run: bool) -> anyhow::Result<()> {
    if restore_search && !dry_run {
        if let Err(err) =
            searchapp::preflight_restore_if_disabled("uninstall-hotkey --restore-search")
        {
            exit_searchapp_error(err);
        }
    }
    if restore_search {
        // Restore SearchApp first: if this fails, keep the hotkey autostart intact.
        match searchapp::enable_searchapp(dry_run) {
            Ok(report) => print_searchapp_report(&report),
            Err(err) => exit_searchapp_error(err),
        }
    }
    let store = hotkey::RegistryRunStore;
    match hotkey::uninstall_autostart(&store, dry_run) {
        Ok(report) => print_autostart_report(&report),
        Err(err) => exit_hotkey_error(err),
    }
    Ok(())
}

fn run_disable_searchapp(dry_run: bool) -> anyhow::Result<()> {
    match searchapp::disable_searchapp(dry_run) {
        Ok(report) => {
            print_searchapp_report(&report);
            Ok(())
        }
        Err(err) => exit_searchapp_error(err),
    }
}

fn run_enable_searchapp(dry_run: bool) -> anyhow::Result<()> {
    match searchapp::enable_searchapp(dry_run) {
        Ok(report) => {
            print_searchapp_report(&report);
            Ok(())
        }
        Err(err) => exit_searchapp_error(err),
    }
}

fn run_recover_searchapp(from: Option<PathBuf>, dry_run: bool) -> anyhow::Result<()> {
    match searchapp::recover_searchapp(from.as_deref(), dry_run) {
        Ok(report) => {
            print_searchapp_report(&report);
            Ok(())
        }
        Err(err) => exit_searchapp_error(err),
    }
}

fn run_disable_wsearch(dry_run: bool) -> anyhow::Result<()> {
    match wsearch::disable_wsearch(dry_run) {
        Ok(report) => {
            print_wsearch_report(&report);
            Ok(())
        }
        Err(err) => exit_wsearch_error(err),
    }
}

fn run_enable_wsearch(dry_run: bool) -> anyhow::Result<()> {
    match wsearch::enable_wsearch(dry_run) {
        Ok(report) => {
            print_wsearch_report(&report);
            Ok(())
        }
        Err(err) => exit_wsearch_error(err),
    }
}

fn run_setup_replace(root: Option<PathBuf>, dry_run: bool) -> anyhow::Result<()> {
    match setup::setup_replace(root.as_deref(), dry_run) {
        Ok(report) => {
            print!("{}", report.render_text());
            if !report.success {
                std::process::exit(1);
            }
            Ok(())
        }
        Err(err) => exit_setup_error(err),
    }
}

fn run_uninstall_replace(dry_run: bool) -> anyhow::Result<()> {
    match setup::uninstall_replace(dry_run) {
        Ok(report) => {
            print!("{}", report.render_text());
            if !report.success {
                std::process::exit(1);
            }
            Ok(())
        }
        Err(err) => exit_setup_error(err),
    }
}

fn run_verify_setup(json: bool) -> anyhow::Result<()> {
    let report = setup::verify_setup(json);
    if !report.all_passed {
        std::process::exit(1);
    }
    Ok(())
}

fn print_wsearch_report(report: &WSearchReport) {
    let label = if report.dry_run {
        "Dry run:"
    } else {
        "WSearch:"
    };
    println!(
        "{label} {} ({})",
        report.operation,
        if report.already_in_desired_state {
            "no changes needed"
        } else if report.dry_run {
            "no changes made"
        } else {
            "completed"
        }
    );
    for action in &report.actions {
        println!("  - {action}");
    }
}

fn exit_wsearch_error(err: WSearchError) -> ! {
    eprintln!("Error: {err}");
    if err.is_admin_required() {
        eprintln!("Hint: Run this command from an elevated (Administrator) prompt.");
    }
    std::process::exit(1);
}

fn exit_setup_error(err: SetupError) -> ! {
    eprintln!("Error: {err}");
    if err.is_admin_required() {
        eprintln!("Hint: Run this command from an elevated (Administrator) prompt.");
    }
    std::process::exit(1);
}

fn print_autostart_report(report: &hotkey::AutostartReport) {
    let label = if report.dry_run {
        "Dry run:"
    } else {
        "Hotkey autostart:"
    };
    println!("{label}");
    for action in &report.actions {
        println!("  - {action}");
    }
}

fn print_searchapp_report(report: &SearchAppReport) {
    let label = if report.dry_run {
        "Dry run:"
    } else {
        "SearchApp:"
    };
    println!(
        "{label} {} ({})",
        report.operation,
        if report.already_in_desired_state {
            "no changes needed"
        } else if report.dry_run {
            "no changes made"
        } else {
            "completed"
        }
    );
    for action in &report.actions {
        println!("  - {action}");
    }
}

fn exit_hotkey_error(err: HotkeyError) -> ! {
    eprintln!("Error: {err}");
    if err.is_access_denied() {
        eprintln!("Hint: Run this command from an elevated (Administrator) prompt.");
    }
    std::process::exit(1);
}

fn exit_searchapp_error(err: SearchAppError) -> ! {
    eprintln!("Error: {err}");
    if matches!(err, SearchAppError::NotElevated(_)) || err.is_access_denied() {
        eprintln!("Hint: Run this command from an elevated (Administrator) prompt.");
    }
    std::process::exit(1);
}

fn exit_install_error(err: InstallError) -> ! {
    eprintln!("Error: {err}");
    if let Some(hint) = err.hint() {
        eprintln!("Hint: {hint}");
    }
    std::process::exit(1);
}

fn state_name(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Stopped => "Stopped",
        ServiceState::StartPending => "StartPending",
        ServiceState::StopPending => "StopPending",
        ServiceState::Running => "Running",
        ServiceState::ContinuePending => "ContinuePending",
        ServiceState::PausePending => "PausePending",
        ServiceState::Paused => "Paused",
    }
}

fn print_pipe_health(pipe_name: &str, response: &SearchResponse) {
    if let Some(err) = &response.error {
        println!("Pipe health on {pipe_name}: server error: {err}");
    } else if response.protocol_version != PROTOCOL_VERSION {
        println!(
            "Pipe health on {pipe_name}: protocol mismatch (server v{}, client v{PROTOCOL_VERSION})",
            response.protocol_version
        );
    } else {
        let mode = if response.indexer_mode.is_empty() {
            "unknown"
        } else {
            response.indexer_mode.as_str()
        };
        println!(
            "Pipe health on {pipe_name}: OK (protocol v{}, indexer_mode={mode}, index_ready={}, files_indexed={})",
            response.protocol_version,
            response.index_ready,
            response.files_indexed_so_far
        );
        if let Some(err) = &response.last_error {
            println!("  last_error: {err}");
        }
    }
}

fn run_service_mode() -> anyhow::Result<()> {
    match service::run() {
        Ok(()) => Ok(()),
        // ERROR_FAILED_SERVICE_CONTROLLER_CONNECT (1063): started from a console
        // instead of by the Service Control Manager.
        Err(windows_service::Error::Winapi(err)) if err.raw_os_error() == Some(1063) => {
            eprintln!(
                "No subcommand given, and this process was not started by the Windows Service Control Manager."
            );
            eprintln!("Run `rust-search-engine --help` for foreground commands (for example, `run-server`).");
            std::process::exit(1);
        }
        Err(err) => {
            Err(anyhow::Error::new(err).context("failed to start the Windows service dispatcher"))
        }
    }
}

fn print_index_summary(
    index: &dyn IndexBase,
    mode: ResolvedIndexerMode,
    roots: &[PathBuf],
    elapsed: Duration,
) {
    let stats = index.stats();
    println!("Indexer mode: {mode}");
    println!("Roots: {}", format_roots(roots));
    println!("Files indexed: {}", stats.file_count);
    println!("Scan errors (skipped entries): {}", stats.scan_errors);
    println!(
        "Index memory (approx): {} (compressed text pools {} = directory paths {} + filename suffixes {}; front-coded from {} raw full-path bytes; entry tables {})",
        format_bytes(index.estimated_memory_bytes()),
        format_bytes(stats.arena_bytes),
        format_bytes(stats.dir_path_bytes),
        format_bytes(stats.name_suffix_bytes),
        format_bytes(stats.uncompressed_text_bytes),
        format_bytes(stats.entry_bytes)
    );
    println!("Scan time: {:.1} ms", elapsed_ms(elapsed));
}

fn format_roots(roots: &[PathBuf]) -> String {
    roots
        .iter()
        .map(|root| root.display().to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

fn print_search_response(request: &SearchRequest, response: &SearchResponse) -> anyhow::Result<()> {
    if let Some(err) = &response.error {
        anyhow::bail!("server rejected request: {err}");
    }
    if response.protocol_version != PROTOCOL_VERSION {
        anyhow::bail!(
            "protocol version mismatch: server speaks v{}, client requires v{PROTOCOL_VERSION}",
            response.protocol_version
        );
    }

    let server_ms = response.elapsed_us as f64 / 1000.0;
    let mode = if response.indexer_mode.is_empty() {
        "unknown"
    } else {
        response.indexer_mode.as_str()
    };
    if !response.index_ready {
        println!(
            "Index is not ready yet (indexer_mode={mode}, {} files indexed so far; query {:?}, mode={}, server {:.3} ms).",
            response.files_indexed_so_far, request.query, request.mode, server_ms
        );
        if let Some(err) = &response.last_error {
            println!("Last error: {err}");
        }
        return Ok(());
    }

    if response.matches.is_empty() {
        println!(
            "No matches for {:?} (mode={}, server {:.3} ms, {} total, {} files indexed, indexer_mode={mode}).",
            request.query,
            request.mode,
            server_ms,
            response.total_matches,
            response.files_indexed_so_far
        );
        return Ok(());
    }

    println!(
        "{} match(es) for {:?} (mode={}, server {:.3} ms, showing {}, truncated={}, {} files indexed, indexer_mode={mode}):",
        response.total_matches,
        request.query,
        request.mode,
        server_ms,
        response.matches.len(),
        response.truncated,
        response.files_indexed_so_far
    );
    for path in &response.matches {
        println!("{path}");
    }
    Ok(())
}

fn print_memory(label: &str) {
    match memory::process_memory() {
        Some(stats) => println!(
            "{label}: working set {}, peak working set {}, private bytes {}",
            format_bytes(stats.working_set_bytes),
            format_bytes(stats.peak_working_set_bytes),
            format_bytes(stats.private_bytes)
        ),
        None => println!("{label}: unavailable"),
    }
}

fn elapsed_ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
