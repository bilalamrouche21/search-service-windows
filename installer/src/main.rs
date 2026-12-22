//! Self-contained installer for Rust Search Engine.
//!
//! The installer embeds the three release binaries
//! (`rust-search-engine.exe`, `rse-hotkey.exe`, `rse-search-popup.exe`),
//! elevates itself through UAC (`ShellExecuteW("runas")`), copies the binaries
//! to `%ProgramFiles%\RustSearchEngine`, runs the existing
//! `rust-search-engine.exe setup-replace` flow (service Automatic + recovery,
//! SearchApp suppression with exact ACL/state backups, WSearch disable, HKCU
//! Run hotkey autostart), starts the hotkey helper for the current session,
//! and waits for `verify-setup` to report all automated checks PASS.

use std::env;
use std::ffi::c_void;
use std::fs;
use std::io::{self, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const VERSION: &str = "1.0.0";

const RUST_SEARCH_ENGINE: &[u8] = include_bytes!("../payload/rust-search-engine.exe");
const RSE_HOTKEY: &[u8] = include_bytes!("../payload/rse-hotkey.exe");
const RSE_SEARCH_POPUP: &[u8] = include_bytes!("../payload/rse-search-popup.exe");

const PAYLOAD: [(&str, &[u8]); 3] = [
    ("rust-search-engine.exe", RUST_SEARCH_ENGINE),
    ("rse-hotkey.exe", RSE_HOTKEY),
    ("rse-search-popup.exe", RSE_SEARCH_POPUP),
];

struct Options {
    root: Option<PathBuf>,
    install_dir: PathBuf,
    uninstall: bool,
    extract_dir: Option<PathBuf>,
    no_pause: bool,
}

impl Options {
    fn parse() -> Result<Self, String> {
        let mut root = None;
        let mut install_dir = default_install_dir();
        let mut uninstall = false;
        let mut extract_dir = None;
        let mut no_pause = false;
        let mut args = env::args().skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--root" => {
                    let value = args.next().ok_or("--root requires a directory path")?;
                    root = Some(PathBuf::from(value));
                }
                "--install-dir" => {
                    let value = args.next().ok_or("--install-dir requires a path")?;
                    install_dir = PathBuf::from(value);
                }
                "--uninstall" => uninstall = true,
                "--extract" => {
                    let value = args.next().ok_or("--extract requires a directory path")?;
                    extract_dir = Some(PathBuf::from(value));
                }
                "--no-pause" => no_pause = true,
                "--help" | "-h" => {
                    print_help();
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Self {
            root,
            install_dir,
            uninstall,
            extract_dir,
            no_pause,
        })
    }
}

fn print_help() {
    println!(
        "Rust Search Engine installer v{VERSION}

Usage:
  RustSearchEngine-Setup.exe [options]

Options:
  --root <PATH>         Directory to index (default: current user's profile)
  --install-dir <PATH>  Installation directory (default: %ProgramFiles%\\RustSearchEngine)
  --uninstall           Reverse setup-replace and remove the installed files
  --extract <PATH>      Extract the embedded payload binaries to PATH and exit
  --no-pause            Do not wait for Enter before exiting
  --help, -h            Show this help

The installer requests Administrator privileges (UAC) and performs:
  install service (Automatic + recovery, started)
  -> suppress SearchApp.exe (rename + exact ACL/state backups)
  -> disable WSearch (stop + Disabled, prior state recorded)
  -> install HKCU Run hotkey autostart
  -> start rse-hotkey.exe for the current session
  -> wait for verify-setup to pass all automated checks"
    );
}

fn default_install_dir() -> PathBuf {
    env::var_os("ProgramW6432")
        .or_else(|| env::var_os("ProgramFiles"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
        .join("RustSearchEngine")
}

fn wide_null(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn is_elevated() -> bool {
    let mut token = windows::Win32::Foundation::HANDLE::default();
    // SAFETY: OpenProcessToken writes a valid handle that is closed below;
    // token elevation is read from a stack buffer of the exact size.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut returned = 0u32;
        let result = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        );
        let _ = CloseHandle(token);
        result.is_ok() && elevation.TokenIsElevated != 0
    }
}

fn quote_argument(arg: &str) -> String {
    if arg.contains([' ', '\t', '"']) {
        format!("\"{}\"", arg.replace('"', "\\\""))
    } else {
        arg.to_owned()
    }
}

fn elevate_self() -> Result<(), String> {
    let exe = env::current_exe().map_err(|err| format!("cannot resolve installer path: {err}"))?;
    let params = env::args()
        .skip(1)
        .map(|arg| quote_argument(&arg))
        .collect::<Vec<_>>()
        .join(" ");
    let verb = wide_null("runas");
    let file = wide_null(&exe.to_string_lossy());
    let params_wide = wide_null(&params);
    // SAFETY: all strings are NUL-terminated UTF-16 buffers alive for the call.
    let result = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR(params_wide.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    let code = result.0 as isize;
    if code > 32 {
        Ok(())
    } else {
        Err(format!(
            "Administrator elevation was cancelled or failed (ShellExecuteW returned {code})"
        ))
    }
}

fn run_quiet(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn process_running(name: &str) -> bool {
    let filter = format!("IMAGENAME eq {name}");
    Command::new("tasklist.exe")
        .args(["/FI", &filter, "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|output| {
            String::from_utf8_lossy(&output.stdout)
                .to_ascii_lowercase()
                .contains(&name.to_ascii_lowercase())
        })
        .unwrap_or(false)
}

fn kill_helpers() {
    let _ = run_quiet("taskkill.exe", &["/F", "/IM", "rse-search-popup.exe"]);
    let _ = run_quiet("taskkill.exe", &["/F", "/IM", "rse-hotkey.exe"]);
}

fn stop_existing_install(install_dir: &Path) {
    // Stop helpers first, then the old service (if installed) so its binary is
    // unlocked before we overwrite files during an upgrade.
    kill_helpers();
    let old_exe = install_dir.join("rust-search-engine.exe");
    if old_exe.is_file() {
        let _ = Command::new(&old_exe)
            .arg("stop-service")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let service_exists = Command::new("sc.exe")
        .args(["query", "RustSearchService"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false);
    if service_exists {
        let _ = run_quiet("sc.exe", &["stop", "RustSearchService"]);
        thread::sleep(Duration::from_secs(2));
    }
}

fn write_payload(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("exe.new");
    fs::write(&temp, bytes).map_err(|err| format!("failed to write '{}': {err}", temp.display()))?;
    if fs::rename(&temp, path).is_ok() {
        return Ok(());
    }
    // Windows can refuse rename over an existing file; remove and retry.
    let _ = fs::remove_file(path);
    fs::rename(&temp, path).map_err(|err| {
        let _ = fs::remove_file(&temp);
        format!("failed to replace '{}': {err}", path.display())
    })
}

fn install_payload(install_dir: &Path) -> Result<(), String> {
    fs::create_dir_all(install_dir).map_err(|err| {
        format!(
            "failed to create install directory '{}': {err}",
            install_dir.display()
        )
    })?;
    for (name, bytes) in PAYLOAD {
        let path = install_dir.join(name);
        let mut last_error = String::new();
        let mut installed = false;
        for _ in 0..5 {
            match write_payload(&path, bytes) {
                Ok(()) => {
                    installed = true;
                    break;
                }
                Err(err) => {
                    last_error = err;
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
        if !installed {
            return Err(format!(
                "failed to install '{name}' into '{}': {last_error}",
                install_dir.display()
            ));
        }
        println!("  extracted {name} ({} bytes)", bytes.len());
    }
    Ok(())
}

fn start_hotkey(install_dir: &Path) -> Result<(), String> {
    let hotkey = install_dir.join("rse-hotkey.exe");
    if process_running("rse-hotkey.exe") {
        return Ok(());
    }
    // Launching via explorer's shell asks the non-elevated desktop shell to
    // start the helper with the interactive user's normal token instead of the
    // elevated installer token. Fall back to a direct spawn if it does not
    // start (e.g., no interactive shell available).
    let _ = Command::new("explorer.exe").arg(&hotkey).spawn();
    thread::sleep(Duration::from_millis(1200));
    if process_running("rse-hotkey.exe") {
        return Ok(());
    }
    Command::new(&hotkey)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|err| format!("failed to start '{}': {err}", hotkey.display()))?;
    thread::sleep(Duration::from_millis(800));
    if process_running("rse-hotkey.exe") {
        Ok(())
    } else {
        Err("rse-hotkey.exe did not stay running after launch".to_owned())
    }
}

fn wait_for_verification(install_dir: &Path) -> Result<(), String> {
    let exe = install_dir.join("rust-search-engine.exe");
    println!("Waiting for service/index readiness and verification checks...");
    let deadline = Instant::now() + Duration::from_secs(240);
    let mut automated_pass = false;
    while Instant::now() < deadline {
        let output = Command::new(&exe)
            .args(["verify-setup", "--json"])
            .creation_flags(CREATE_NO_WINDOW)
            .output();
        if let Ok(output) = output {
            if output.status.success() {
                automated_pass = true;
                break;
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    println!();
    println!("================ verify-setup ================");
    let status = Command::new(&exe)
        .arg("verify-setup")
        .status()
        .map_err(|err| format!("failed to run verify-setup: {err}"))?;
    println!("==============================================");
    if status.success() && automated_pass {
        println!("Verification: all automated checks PASSED.");
        Ok(())
    } else {
        Err(
            "verify-setup reported failures or the index did not become ready within 240 s. \
             Run 'rust-search-engine.exe verify-setup' again shortly to see current status."
                .to_owned(),
        )
    }
}

fn install(opts: &Options) -> Result<(), String> {
    println!("Rust Search Engine installer v{VERSION}");
    println!("Install directory: {}", opts.install_dir.display());
    match &opts.root {
        Some(root) => println!("Index root: {}", root.display()),
        None => println!("Index root: current user profile (setup-replace default)"),
    }
    println!("Stopping any existing Rust Search Engine processes/service...");
    stop_existing_install(&opts.install_dir);

    println!("Installing files...");
    install_payload(&opts.install_dir)?;

    let exe = opts.install_dir.join("rust-search-engine.exe");
    println!("Running setup-replace (service + SearchApp suppression + WSearch disable + hotkey autostart)...");
    let mut setup = Command::new(&exe);
    setup.arg("setup-replace");
    if let Some(root) = &opts.root {
        setup.arg("--root").arg(root);
    }
    setup.current_dir(&opts.install_dir);
    let status = setup
        .status()
        .map_err(|err| format!("failed to start setup-replace: {err}"))?;
    if !status.success() {
        return Err(format!(
            "setup-replace failed with exit code {:?}; previous steps were rolled back where possible",
            status.code()
        ));
    }

    println!("Starting rse-hotkey.exe for the current session...");
    start_hotkey(&opts.install_dir)?;
    wait_for_verification(&opts.install_dir)?;

    println!();
    println!("Rust Search Engine is installed and replacing Windows Search.");
    println!("  Win+S opens the Rust search popup (Start stays closed).");
    println!("  Typing a printable character while Start is open opens the popup pre-filled.");
    println!("  Verify manually: press Win+S, type a filename, Enter to open, Esc to close.");
    println!("  Uninstall: run this installer with --uninstall, or");
    println!("             \"{}\" uninstall-replace", exe.display());
    Ok(())
}

fn uninstall(opts: &Options) -> Result<(), String> {
    println!("Rust Search Engine uninstaller v{VERSION}");
    println!("Install directory: {}", opts.install_dir.display());
    let exe = opts.install_dir.join("rust-search-engine.exe");
    if exe.is_file() {
        println!("Running uninstall-replace (hotkey -> WSearch -> SearchApp -> service)...");
        let status = Command::new(&exe)
            .arg("uninstall-replace")
            .current_dir(&opts.install_dir)
            .status()
            .map_err(|err| format!("failed to run uninstall-replace: {err}"))?;
        if !status.success() {
            return Err(format!(
                "uninstall-replace failed with exit code {:?}",
                status.code()
            ));
        }
    } else {
        println!("rust-search-engine.exe is not present at the install directory; skipping reverse setup.");
    }
    kill_helpers();
    thread::sleep(Duration::from_millis(800));
    if opts.install_dir.exists() {
        let mut removed = false;
        let mut last_error = String::new();
        for _ in 0..5 {
            match fs::remove_dir_all(&opts.install_dir) {
                Ok(()) => {
                    removed = true;
                    break;
                }
                Err(err) => {
                    last_error = err.to_string();
                    thread::sleep(Duration::from_millis(500));
                }
            }
        }
        if !removed && opts.install_dir.exists() {
            return Err(format!(
                "could not remove '{}': {last_error}",
                opts.install_dir.display()
            ));
        }
    }
    println!("Rust Search Engine has been uninstalled and Windows Search was restored.");
    println!("Configuration/logs/backups under %PROGRAMDATA%\\RustSearchEngine were kept.");
    Ok(())
}

fn extract_payload(dir: &Path) -> Result<(), String> {
    fs::create_dir_all(dir)
        .map_err(|err| format!("failed to create '{}': {err}", dir.display()))?;
    for (name, bytes) in PAYLOAD {
        let path = dir.join(name);
        fs::write(&path, bytes)
            .map_err(|err| format!("failed to write '{}': {err}", path.display()))?;
        println!("extracted {} ({} bytes) -> {}", name, bytes.len(), path.display());
    }
    Ok(())
}

fn pause_if_needed(no_pause: bool) {
    if no_pause {
        return;
    }
    println!();
    print!("Press Enter to close...");
    let _ = io::stdout().flush();
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);
}

fn main() {
    let opts = match Options::parse() {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("Error: {err}");
            print_help();
            std::process::exit(2);
        }
    };

    if let Some(dir) = &opts.extract_dir {
        match extract_payload(dir) {
            Ok(()) => {
                pause_if_needed(opts.no_pause);
                std::process::exit(0);
            }
            Err(err) => {
                eprintln!("Error: {err}");
                pause_if_needed(opts.no_pause);
                std::process::exit(1);
            }
        }
    }

    if !is_elevated() {
        match elevate_self() {
            Ok(()) => std::process::exit(0),
            Err(err) => {
                eprintln!("Error: {err}");
                pause_if_needed(opts.no_pause);
                std::process::exit(1);
            }
        }
    }

    let result = if opts.uninstall {
        uninstall(&opts)
    } else {
        install(&opts)
    };

    match result {
        Ok(()) => {
            pause_if_needed(opts.no_pause);
            std::process::exit(0);
        }
        Err(err) => {
            eprintln!();
            eprintln!("Error: {err}");
            pause_if_needed(opts.no_pause);
            std::process::exit(1);
        }
    }
}
