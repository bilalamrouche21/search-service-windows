# rust-search-engine

A lightweight Windows 10/11 background file-search engine in Rust. Milestone 5
completes the replacement of the Windows Search experience: Win+S opens a
low-memory Rust popup, `SearchApp.exe` is reversibly suppressed, the `WSearch`
backend service is reversibly disabled, and a one-shot elevated setup command
installs/verifies/removes the whole stack.

**Status: Milestone 5 — Complete replacement + front-coded memory compression +
one-shot setup.** Existing service/indexer behavior from Milestones 1–4 is
preserved; protocol v3 is unchanged.

## One-File Windows Installer

`dist\RustSearchEngine-Setup.exe` is a self-contained Windows 10/11 x64
installer (also attached to the GitHub release). It embeds
`rust-search-engine.exe`, `rse-hotkey.exe`, and `rse-search-popup.exe` built
with statically linked MSVC CRT (`+crt-static`), so it does not require the
VC++ Redistributable on a clean computer.

```powershell
# Normal install: right-click -> Run as administrator, or:
.\dist\RustSearchEngine-Setup.exe

# Optional arguments
.\dist\RustSearchEngine-Setup.exe --root "C:\Users\me"   # index root (default: current profile)
.\dist\RustSearchEngine-Setup.exe --install-dir "D:\Apps\RustSearchEngine"
.\dist\RustSearchEngine-Setup.exe --no-pause              # unattended-friendly
.\dist\RustSearchEngine-Setup.exe --uninstall             # reverse setup-replace + remove files
.\dist\RustSearchEngine-Setup.exe --extract <dir>         # extract payload only (no elevation)
```

What the installer does:

1. Requests Administrator rights via UAC (`ShellExecuteW("runas")`); use an
   account that is a member of Administrators (the HKCU Run entry and index
   root belong to the account that approves UAC).
2. Stops any existing Rust Search Engine service/helpers so an upgrade can
   replace the binaries, then copies all three executables to
   `%ProgramFiles%\RustSearchEngine`.
3. Runs `rust-search-engine.exe setup-replace` from the installed directory:
   install service (Automatic + recovery, started) → suppress `SearchApp.exe`
   (rename + exact ACL/state backup) → disable `WSearch` (recorded state) →
   register `RustSearchEngineHotkey` in HKCU Run.
4. Launches `rse-hotkey.exe` for the current session (through the desktop
   shell so it runs with the normal user token) and starts `verify-setup` once
   all automated checks pass (waits up to 240 s for the initial index).
5. Prints the verification checklist and manual Win+S check instructions.

`--uninstall` runs `uninstall-replace` (restores WSearch and `SearchApp.exe`,
removes the service and hotkey autostart) and removes the install directory;
`%PROGRAMDATA%\RustSearchEngine` logs/config/backups are kept for safety.

**Build the installer from source:**

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\build-installer.ps1
# Output: dist\RustSearchEngine-Setup.exe
```

The script builds the three release payload binaries, copies them to
`installer\payload`, builds `installer\Cargo.toml` (standalone Rust installer
crate), and writes `dist\RustSearchEngine-Setup.exe`.

## Quick Start (run once, elevated)

Open **PowerShell as Administrator** in the repository root after
`cargo build --release`:

```powershell
# 1. Preview everything (no changes; works non-elevated too)
.\target\release\rust-search-engine.exe setup-replace --dry-run

# 2. One-shot replacement:
#    install-service (Automatic + recovery, started)
#      -> disable-searchapp (rename + exact ACL capture + state backup)
#      -> disable-wsearch (stop + Disabled, prior state recorded)
#      -> install-hotkey (HKCU Run)
.\target\release\rust-search-engine.exe setup-replace

# 3. Verify the checklist (PASS/FAIL per item, working sets, remaining processes)
.\target\release\rust-search-engine.exe verify-setup
.\target\release\rust-search-engine.exe verify-setup --json

# 4. Complete the manual check printed by verify-setup:
#    press Win+S, type part of a file name, use Up/Down, Enter to open,
#    Shift+Enter for the folder, Esc to close.
```

If you need to start the hotkey helper immediately instead of signing out/in:

```powershell
Start-Process ".\target\release\rse-hotkey.exe" -WindowStyle Hidden
```

To reverse everything:

```powershell
.\target\release\rust-search-engine.exe uninstall-replace
```

`uninstall-replace` reverses the stack in this order: `uninstall-hotkey` →
`enable-wsearch` → `enable-searchapp` → `uninstall-service` (config/logs kept).
`setup-replace` starts the service automatically; if you install pieces
manually, run `start-service` (or reboot) before `verify-setup`.

## Complete Replacement

### What Win+S does now

- `rse-hotkey.exe` (started at login via
  `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\RustSearchEngineHotkey`)
  intercepts Win+S with a `WH_KEYBOARD_LL` hook (the shell already owns the
  Win+S `RegisterHotKey`, which returns error 1409).
- Win key down and normal Win-up events pass through so Win-alone and
  Win+E/R chords keep working. For the Win+S chord the `S` key and the chord's
  Windows-key release are swallowed and the OS async Win state is reset with a
  neutral synthetic Shift tap followed by a synthetic Win-up, so the shell does
  not open the Start menu on the release.
- `rse-search-popup.exe` (raw Win32 + GDI, ~0.73 MB binary, ~10–13.5 MB working
  set) appears bottom-left above the taskbar, auto-focused, with a dark rounded
  panel. Typing debounces 100 ms, queries the Named Pipe (protocol v3), shows
  up to 100 grouped/ranked results in category sections (Applications,
  Documents, Media, Archives, System files, Other) with real shell icons;
  Up/Down navigate, Enter opens, Shift+Enter opens the folder with the file
  selected, right-click offers Open folder / Copy path, Esc or clicking outside
  closes. The popup exits on close; the hotkey daemon relaunches it. Typing any
  printable character while the Start menu is foreground opens the popup with
  that character pre-filled and hides Start.

### What happens to Start Menu search

`SearchApp.exe` is renamed to `SearchApp.exe.bak` (owner/DACL recorded exactly)
and `WSearch` is disabled. Pressing **Win alone** still opens the Start menu,
but Start's built-in web/file search UI is gone because it is hosted by
`SearchApp.exe`. Win+S is handled by the Rust popup instead. Typing a printable
character directly into the Start menu is intercepted by the hook and opens the
Rust popup with that character pre-filled (non-printable keys still reach the
Start menu).

### What happens to File Explorer search

Explorer's search box/F3 relies on the Windows Search indexer (`WSearch`). With
`WSearch` disabled, File Explorer search returns no indexed results (and shows
the usual "search is unavailable/disabled" behavior). The Rust index is used by
the popup, not by Explorer's search box.

### What happens to Outlook search

Outlook versions that delegate search to the Windows Search indexer (classic
desktop Outlook with Windows Search enabled) will lose indexed search results
while `WSearch` is disabled; Outlook's own local cache search modes may still
work depending on version/configuration. Re-enable WSearch with
`enable-wsearch` (or `uninstall-replace`) if you rely on it.

### What happens to libraries indexing

Windows Libraries and any third-party app using the Windows Search OLE DB
provider stop receiving new indexed results while `WSearch` is disabled. The
indexer service (`SearchIndexer.exe`) and its helper processes
(`SearchProtocolHost.exe`, `SearchFilterHost.exe`) are stopped and will not
start at boot.

### Exact recovery

```powershell
# Reverse the entire replacement (hotkey -> WSearch -> SearchApp -> service)
.\target\release\rust-search-engine.exe uninstall-replace

# Or restore individual pieces:
.\target\release\rust-search-engine.exe enable-wsearch       # restore start type/running state
.\target\release\rust-search-engine.exe enable-searchapp     # rename back + restore exact owner/DACL
.\target\release\rust-search-engine.exe uninstall-hotkey     # remove HKCU Run entry
.\target\release\rust-search-engine.exe uninstall-service    # stop + delete the service
```

If the primary SearchApp state file is lost or corrupt while SearchApp is
suppressed, restore it from the newest valid timestamped backup:

```powershell
.\target\release\rust-search-engine.exe recover-searchapp
.\target\release\rust-search-engine.exe recover-searchapp --from C:\path\to\searchapp_state.toml
```

`enable-searchapp` / `enable-wsearch` are idempotent and keep their state file
when a partial restore fails so they can be retried.

## Layout

```text
rust-search-engine/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── .gitignore
└── src/
    ├── lib.rs
    ├── main.rs                 # CLI + service dispatch + setup/verify/hotkey/SearchApp/WSearch commands
    ├── proto.rs                # Protocol v3 (unchanged)
    ├── indexer.rs              # Walk index: front-coded directories + names, varint codes
    ├── mft.rs                  # NTFS MFT fast path: front-coded per-directory filename pools
    ├── usn.rs                  # USN journal tailing
    ├── live.rs                 # Live base + overlay index
    ├── watcher.rs              # notify watcher
    ├── engine.rs               # Strategy selection + runtime
    ├── ipc.rs                  # Named Pipe server/client
    ├── security.rs             # Pipe DACL
    ├── config.rs               # %PROGRAMDATA%\RustSearchEngine\config.toml
    ├── logging.rs              # Rotating file logger
    ├── install.rs              # SCM install/recovery/control
    ├── service.rs              # RustSearchService host
    ├── memory.rs
    ├── metrics.rs              # Loop-rate counters (USN/watcher/IPC)
    ├── compare.rs              # Efficiency comparison vs simulated legacy Windows Search index + tests
    ├── hotkey.rs               # Win+S state machine, WH_KEYBOARD_LL hook, shell-surface dismissal, HKCU autostart
    ├── popup.rs                # Popup model, keyboard/result rendering, IPC client, dismissal predicates
    ├── searchapp.rs            # Reversible SearchApp suppression + state backups + recovery
    ├── wsearch.rs              # Reversible WSearch disable/enable
    ├── setup.rs                # setup-replace / uninstall-replace / verify-setup orchestration + tests
    ├── installer/              # Self-contained Rust installer crate + build-installer.ps1
    └── bin/
        ├── rse-hotkey.rs       # Win+S interception daemon
        ├── rse-search-popup.rs # Raw Win32/GDI search popup
        └── rse-compare.rs      # Efficiency benchmark CLI (new engine vs legacy simulation)
```

## Binaries and CLI

```powershell
cargo build --release
# target\release\rust-search-engine.exe   (~2.9 MB)
# target\release\rse-hotkey.exe           (~0.36 MB)
# target\release\rse-search-popup.exe     (~0.84 MB)
# target\release\rse-compare.exe          (~0.49 MB)
# dist\RustSearchEngine-Setup.exe         (~4.3 MB, self-contained installer)
```

### Replacement and setup commands

```powershell
# One-shot replacement / reversal / verification
rust-search-engine.exe setup-replace [--root PATH] [--dry-run]
rust-search-engine.exe uninstall-replace [--dry-run]
rust-search-engine.exe verify-setup [--json]

# Individual pieces
rust-search-engine.exe install-service [--root PATH] [--manual] [--replace-search]
rust-search-engine.exe uninstall-service [--purge] [--restore-search]
rust-search-engine.exe disable-searchapp [--dry-run]
rust-search-engine.exe enable-searchapp [--dry-run]
rust-search-engine.exe recover-searchapp [--from PATH] [--dry-run]
rust-search-engine.exe disable-wsearch [--dry-run]
rust-search-engine.exe enable-wsearch [--dry-run]
rust-search-engine.exe install-hotkey [--replace-search] [--dry-run]
rust-search-engine.exe uninstall-hotkey [--restore-search] [--dry-run]
```

`install-service --replace-search` chains `install-service` → `disable-searchapp`
→ `disable-wsearch` (with rollback on failure). `uninstall-service
--restore-search` restores `WSearch` and `SearchApp.exe` before uninstalling the
service. `setup-replace` is the full one-shot flow including the hotkey
autostart and starts the service.

## `WSearch` control (`src/wsearch.rs`)

`disable-wsearch`:

1. Reads the current `WSearch` state and start type (for example Automatic,
   Running) and writes `%PROGRAMDATA%\RustSearchEngine\wsearch_state.toml`
   (`service_name`, `previous_start_type`, `was_running`).
2. Stops `WSearch` and waits for `Stopped`.
3. Sets its start type to `Disabled` using `ChangeServiceConfigW` with
   `SERVICE_NO_CHANGE` for every other field (binary path/arguments are never
   rewritten).

`enable-wsearch` restores the recorded start type, starts the service again
only if it was running before, verifies the result, and removes the state file.
Both are idempotent; a partial disable can be resumed from the state file, and
a failure while changing the start type restarts the service and drops the
state file. `--dry-run` reads state and prints the plan without mutating
anything. Non-elevated real calls fail with an "Administrator privileges"
message.

## SearchApp state backups and recovery (`src/searchapp.rs`)

When `searchapp_state.toml` is written, a timestamped copy is also written to
`%PROGRAMDATA%\RustSearchEngine\backups\searchapp_state.<unix_seconds>.toml`
(zero-padded so lexical order is chronological). Only the newest 5 backups are
kept. If the backup write fails, the suppression is rolled back (rename, ACL,
primary state).

`recover-searchapp` scans the backups newest-first, skips corrupt/unparseable
files, and restores the newest valid one. `--from <path>` uses an explicit
state file instead. Recovery overwrites a missing/corrupt primary state file
with the chosen backup, then performs the normal exact restore (rename
`SearchApp.exe.bak` back, restore owner/DACL/protection, remove the primary
state file). It is idempotent when SearchApp is already restored.

## Memory compression (`src/indexer.rs`, `src/mft.rs`)

- **MFT (`MftIndex`)**: within each directory, filenames are sorted
  case-insensitively and front-coded. Each file stores varint `(shared prefix
  length, suffix length)` codes in `file_codes` (usually 2 bytes per file) and
  only the suffix in `name_suffixes`; directory chunks are decoded lazily with
  one rolling `String` during search. Directory path offsets are not stored per
  file (a per-directory code/suffix offset replaces them).
- **Walk (`FileIndex`)**: raw scan shards are sorted by (parent directory, file
  name) and compressed into a front-coded directory table (with a full-path
  checkpoint every 32 directories for fast random access), varint filename
  codes, and filename suffix pools. Search reconstructs directory and file
  names lazily in rolling buffers and materializes a full path only for a
  match. Common prefixes are boundary-safe for UTF-8 (never split a code point).

Measured on this machine with release binaries:

| Metric | Milestone 4 (before) | Milestone 5 (after) |
| --- | ---: | ---: |
| Files (`C:\Users\soumia`, walk) | 592,771 | 595,503 |
| Index memory (approx) | 78.94 MB working set (prior measurement) | **11.82 MB** index (directory paths 1.13 MB + filename suffixes 7.61 MB + entry tables 3.08 MB) |
| Process working set | 78.94 MB | **21.77 MB** (private 17.80 MB, peak 148.16 MB during raw scan) |
| Raw full-path text before compression | — | 74.80 MB → 8.74 MB text pools (~88% smaller) |
| Search time (no-match query) | — | ~45 ms |

Projection (linear model from the measured 595k point: ~13.4 B/file filename
suffix + ~2 B varint code + ~4.5 B amortized directory metadata/paths ≈
20.8 B per additional file; ~10 MB process/runtime overhead):

| Files | Projected index memory | Projected working set |
| ---: | ---: | ---: |
| 595k (measured) | 11.8 MB | 21.8 MB |
| 1.0M | ~20.2 MB | **~29.8 MB** (target < 35 MB) |
| 1.5M | ~30.7 MB | **~39.7 MB** (target < 50 MB) |
| 2.0M | ~41.2 MB | ~49.6 MB |

## Efficiency comparison vs legacy Windows Search (simulation benchmark)

`rse-compare` builds the real compressed Rust index and a **simulated legacy
Windows Search-style in-memory index** from the exact same files: the legacy
model stores one full-path `String` and one lowercased file-name `String` per
file (flat uncompressed cache) and matches with a lowercase `contains` scan.
The old `WSearch` service is intentionally kept disabled by `setup-replace`
and protected Windows Search processes could not be measured non-elevated, so
this is a reproducible **simulation/test** comparison rather than a live
SearchIndexer benchmark. The observed old `SearchApp.exe` UI working set
(104.56 MB before suppression on this machine) is included separately below.

**Run it:**

```powershell
cargo build --release --bin rse-compare
.\target\release\rse-compare.exe --root "C:\Users\soumia" --iterations 5
```

**Measured on Windows 10 19045 x64, release build, root `C:\Users\soumia`,
590,208 files (warm cache second run; cold first scan was 56.94 s):**

| Metric | Legacy Windows Search simulation | New Rust engine | Efficiency achieved |
| --- | ---: | ---: | ---: |
| Files indexed | 590,208 | 590,208 | same corpus |
| Index memory | **132.17 MB** (234 B/file) | **11.68 MB** (20 B/file) | **91.2% less**, **11.32× smaller** |
| Text stored | 84.17 MB (full path + lower name per file) | 8.62 MB pools from 74.01 MB raw full paths | **88.3% smaller** than raw full paths |
| Index build | 2.17 s model build from already-known paths (no disk traversal) | **16.81 s** full directory walk scan | legacy excludes disk scan; not directly comparable |
| Search results | matches all counts on all 6 queries | matches all counts on all 6 queries | **100% agreement** (540, 131, 2,067, 8,657, 744, 60 hits) |
| Query latency (6 queries, limit 50, median of 5 runs) | 20.6 ms/query (123.43 ms total) | 45.7 ms/query (273.90 ms total) | legacy flat-string scan ~2.2× faster; new stays **< 49 ms/query** at 11.3× less memory |

Per-query latency (new / legacy, ms):

| Query | Hits | New | Legacy |
| --- | ---: | ---: | ---: |
| `report` | 540 | 44.10 | 20.77 |
| `chrome` | 131 | 44.56 | 20.58 |
| `pdf` | 2,067 | 48.18 | 20.11 |
| `config` | 8,657 | 44.68 | 20.15 |
| `setup` | 744 | 46.91 | 20.97 |
| `notes` | 60 | 45.48 | 20.85 |

Interpretation: the new engine trades ~2.2× query latency (still under 50 ms
for ~590k files) for **~11.3× lower index memory** and roughly **9× smaller
raw text storage** through front-coding; results are identical. The legacy
simulation is an in-memory flat string scan, which is a best case for legacy
speed and a deliberate upper-bound comparison for our lazy front-coded decode.

**Comparison with the old Windows Search UI (observed, not simulated):**

| Component | Old Windows Search (this machine before replacement) | New Rust stack (measured) | Efficiency |
| --- | ---: | ---: | ---: |
| Search UI process | `SearchApp.exe` **104.56 MB** working set (observed via `verify-setup` before suppression) | `rse-search-popup.exe` **10.2–13.6 MB** (idle/results) | **~7.7–10.3× smaller** (~87–90% less) |
| Search backend index | Legacy model **132.17 MB** for 590k files | Rust index **11.68 MB** (service WS ~26–32 MB) | **~11.3× smaller index** (~91% less) |
| Full-stack memory (model) | ~236.7 MB (104.56 MB UI + 132.17 MB simulated backend) | ~40–51 MB (service 26–32 + popup 10.2–13.6 + hotkey 4.3–5.0) | **~4.7–5.8× smaller** (~79–83% less) |
| Idle CPU | not measured live (WSearch kept disabled) | **near 0%** (<1% of one core; USN read blocks in kernel) | — |
| Installer/dependencies | Windows Search built into Windows | self-contained installer, static CRT, no VC++ redistributable needed | — |

The full-stack row is a model (observed Windows Search UI + simulated legacy
backend) because `SearchIndexer.exe` memory is inaccessible without elevation
and `Windows.edb` is ACL-protected; it is not a claim of a live Windows Search
lab benchmark. Unit tests in `src/compare.rs` verify that the legacy simulation
and the new index return identical results on substring/prefix/case-insensitive
queries and that the compressed index uses less memory.

## Win+S without the Start menu

Swallowing only the Windows-key release prevents Start but leaves the OS
asynchronous Win state stuck down (later letters become Win shortcuts).
Sending an unmodified synthetic Win-up clears the state but lets Explorer open
Start. The final hook therefore swallows the chord Win-up and injects a neutral
Shift tap followed by a synthetic Win-up for the held Win key. The intervening
key cancels the shell's Win-tap activation while the Win-up clears
`GetAsyncKeyState(VK_WIN)`.

On Windows 10 19045 this was verified live: Win+S opens only `RustSearchPopup`,
no Start/Search surface appears, `GetAsyncKeyState(VK_LWIN)` returns to `0x0000`,
Win alone still opens Start, and Win+R/Win+E pass through unchanged. Shell
Start/Search dismissal and the popup refocus timer remain as defensive
fallbacks for Start-typing activation and unusual shell timing.

## Troubleshooting

- **Win key appears stuck / letters become Win shortcuts**: this happens if a
  low-level hook swallows the Windows-key release. The shipped `HotkeyState`
  always passes Win down/up through; make sure no other keyboard remapper/hook
  is swallowing Win-up. Restart `rse-hotkey.exe` and test Win alone (Start menu
  should open). If a stuck state persists, press and release both Windows keys
  once, or sign out/in.
- **Popup does not appear on Win+S**: confirm `rse-hotkey.exe` is running
  (`Get-Process rse-hotkey`), `rse-search-popup.exe` sits next to it, and the
  HKCU Run value `RustSearchEngineHotkey` exists. Check
  `%LOCALAPPDATA%\RustSearchEngine\logs\hotkey.log` and `popup.log`. Another
  app may have registered Win+S; check `RegisterHotKey` behavior in the log
  (`backend=KeyboardHook` is expected).
- **Popup shows "Search service is not running"**: start the service with
  `rust-search-engine.exe start-service` (elevated) or run
  `rust-search-engine.exe run-server` in the foreground, then press F5 in the
  popup. `verify-setup` reports whether the service is installed/Running and
  whether the pipe answers with `index_ready=true`.
- **Service does not start**: run `rust-search-engine.exe service-status` and
  check `%PROGRAMDATA%\RustSearchEngine\logs\service.log` (or the foreground
  `run-server` output). Re-run `verify-setup`; the service is installed with
  Automatic start and recovery actions (restart 5s/10s/30s, reset 24h).
- **"State file lost" / `recover-searchapp`**: if `searchapp_state.toml` is
  missing or corrupt while `SearchApp.exe` is `.bak`, run
  `rust-search-engine.exe recover-searchapp` elevated. It restores from the
  newest valid backup under `%PROGRAMDATA%\RustSearchEngine\backups`. Use
  `--from <path>` to point at a specific backup. If the primary state file is
  corrupt, `enable-searchapp` refuses to parse it; run `recover-searchapp`
  first. Never delete `SearchApp.exe.bak` manually while the primary state is
  missing.
- **`WSearch` state file lost while disabled**: `enable-wsearch` has no prior
  state to restore, so re-enable manually from an elevated prompt:
  `sc.exe config WSearch start= auto` and `sc.exe start WSearch` (or use
  Services). The normal disable flow writes `wsearch_state.toml` before
  stopping the service.

## Build and tests

```powershell
cargo check --all-targets
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
cargo build --release
```

MSRV 1.85; no `unwrap`/`expect` in production paths. Unit tests use mocked
SCM/SearchApp/WSearch/registry/IPC backends; `setup-replace --dry-run`,
`verify-setup` (text/JSON) and all failure paths can be exercised without
Administrator rights. Real ACL/rename/service/registry changes are only
performed by elevated commands.

## Known limitations

- Raw Win32 popup is dark-theme only; light-theme detection, per-monitor DPI
  scaling, IME candidate placement, and real shell file icons are deferred.
- `SearchApp.exe` suppression requires Administrator and the recorded state
  file for exact restoration. Windows feature updates/repairs can restore
  `SearchApp.exe`; re-run `disable-searchapp`/`setup-replace` afterwards.
- `WSearch` disabled breaks File Explorer search, Outlook indexed search in
  versions that use Windows Search, and Libraries indexing; use
  `enable-wsearch` or `uninstall-replace` to restore.
- SearchApp state backups are kept on disk (newest 5) and are not removed by
  `uninstall-replace`; they are small TOML files and serve as recovery
  evidence. `uninstall-service --purge` removes `%PROGRAMDATA%\RustSearchEngine`
  including backups.
