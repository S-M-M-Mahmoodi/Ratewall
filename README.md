# Ratewall

> **Author & Software Architect:** S.M.M.MAHMOODI  
> **Copyright:** &copy; 2026 S.M.M.MAHMOODI  
> **License:** MIT License  
> **Version:** `1.1.0`

[![Version](https://img.shields.io/badge/version-1.1.0-blue.svg)](https://github.com/S-M-M-Mahmoodi/Ratewall/releases/tag/v1.1.0)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](https://github.com/S-M-M-Mahmoodi/Ratewall)
[![.NET](https://img.shields.io/badge/.NET-10%20LTS%20(WPF)-512BD4.svg)](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)
[![Tests](https://img.shields.io/badge/tests-94%2F94%20passed-brightgreen.svg)](https://github.com/S-M-M-Mahmoodi/Ratewall)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A lightweight, local-first, native Windows desktop network monitor, firewall manager, and per-app bandwidth limiter built on **C# / WPF / .NET 10 (LTS)**.

Ratewall combines the live visibility of **GlassWire**, the connection inspection of **Sniffnet**, and the rule-based control of **Fort Firewall** — plus real per-app Download/Upload rate limiting — with **zero telemetry, zero accounts, and zero cloud sync**.

> **Network Usage Note:** During normal monitoring, firewall, and shaping operation Ratewall makes **no** telemetry or cloud account requests. Optional/explicit network paths are: **Check for Updates on Startup** (enabled by default, toggleable in **Settings**; checks official `api.github.com/repos/S-M-M-Mahmoodi/Ratewall/releases/latest` over HTTPS with SHA-256 verification), **Reverse DNS** (disabled by default; uses OS DNS resolution when enabled), and manual developer diagnostic flags **`--controlled-live-test`** / **`--full-live-test`** (which fetch test payloads from `example.com` and `speed.cloudflare.com`).

---

## What's New in Version 1.1.0

1. **Online Auto-Updater (GitHub Releases)**:
   - Silent startup update check (enabled by default; toggleable via **Check for Updates on Startup** in **Settings**).
   - Top notification banner (`Update to vX.Y.Z`, `Release Notes`, `Dismiss`) plus a dedicated **Software Updates (GitHub Releases)** card in **Settings**.
   - Automatically detects `Standalone` vs. `Framework-Dependent` installations, downloads directly over HTTPS from official GitHub Releases, verifies SHA-256 digests, protects against Zip Slip, backs up to `_backup_updates` with automatic rollback, and preserves `WinDivert.dll` / `WinDivert64.sys`.
2. **Start Minimized to Tray on Windows Startup**:
   - Added the `--minimized` CLI flag and a **Start Minimized to Tray (on Startup)** switch in **Settings**.
   - Updates both standard `HKCU\...\Run` and elevated Task Scheduler (`Ratewall_AutoStart_Elevated`) startup entries.
3. **Stable Full-Cell Executable Path ToolTips**:
   - In-place row reconciliation with hover row-order freeze across **Connections** and **Dashboard → Top Active Applications**.
   - Fast themed Dark/Light hover ToolTips (200 ms delay) showing the full executable path across **Connections**, **Dashboard**, **History & Quotas**, and **Apps**.
4. **Per-User Inno Setup 6 Installer & Release Packaging**:
   - Added `installer/Ratewall.iss` and `scripts/build-installer.ps1` to build all 4 Flowpull-aligned release packages (`standalone-setup.exe`, `setup.exe`, `standalone-portable.zip`, `portable.zip`), with verified `WinDivert 2.2.2-A` included across all packages and user data preserved on upgrades.

---

## Download

Pre-built binaries and installers for **Windows 10 / 11 (x64)** are available on the [Releases page (`v1.1.0`)](https://github.com/S-M-M-Mahmoodi/Ratewall/releases/tag/v1.1.0). All four release packages include official unmodified **WinDivert 2.2.2-A (`x64`)** and [`LICENSE-WinDivert.txt`](LICENSE-WinDivert.txt):

| Package | Approx. Size | .NET 10 Required? | Notes |
| :--- | :---: | :---: | :--- |
| **`Ratewall-v1.1.0-win-x64-standalone-setup.exe`** *(Recommended)* | ~49.9 MB | **No** (bundles .NET 10 runtime) | Per-user Inno Setup installer (`%LocalAppData%\Programs\Ratewall`), zero UAC prompt, offline-ready |
| **`Ratewall-v1.1.0-win-x64-setup.exe`** | ~2.6 MB | **Yes** ([.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)) | Lightweight per-user installer; preserves database across upgrades |
| **`Ratewall-v1.1.0-win-x64-standalone-portable.zip`** | ~66.8 MB | **No** (bundles .NET 10 runtime) | Portable self-contained single-file `Ratewall.exe` |
| **`Ratewall-v1.1.0-win-x64-portable.zip`** | ~0.9 MB | **Yes** ([.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)) | Lightweight portable archive |

> **Per-User & Data Safety Note:** Ratewall installs into `%LocalAppData%\Programs\Ratewall` without Administrator privileges (`PrivilegesRequired=lowest`) and stores its SQLite database and logs separately at `%LocalAppData%\Ratewall`. In-place upgrades, uninstalls, and GitHub auto-updates preserve your database and logs, and auto-updates never overwrite existing `WinDivert.dll` / `WinDivert64.sys` binaries.
>
> **Code Signing & SmartScreen Notice:** `Ratewall.exe` is currently **unsigned** (`NotSigned`), so Windows SmartScreen may display a standard *"Windows protected your PC"* prompt on first run. Because all release packages include the official signed `WinDivert64.sys` kernel driver (optional task checked by default in the installers), Microsoft Defender or Windows Memory Integrity (HVCI) may additionally warn about or block the driver.

---

## Screenshots

### Dashboard
Live Download/Upload graph, physical adapter anti-double-counting, active sockets count, peak speed, and session volume.

![Ratewall Dashboard](docs/screenshots/dashboard.png)

### Apps (Per-App Policies & Session Traffic)
Live per-app speed, in-memory `Session` traffic column, Download/Upload caps, `Focus` tagging, and `Priority` unthrottled flag.

![Ratewall Apps](docs/screenshots/apps.png)

### Connections Inspector
Sortable IPv4/IPv6 socket inspector with live summary bar, curated offline GeoIP lookup, enriched copy, and CDN block warnings.

![Ratewall Connections](docs/screenshots/connections.png)

### Firewall Rule Builder (IPv4 + IPv6)
Aligned rule builder with executable picker, protocol selector, profiles, Ask-on-New-App queue, and read-only OS block rule audit.

![Ratewall Firewall](docs/screenshots/firewall.png)

### Limiter & QoS (Editable Global Presets)
Editable persistent global presets with per-app usage-vs-cap bars and one-click clear actions.

![Ratewall Limiter and QoS](docs/screenshots/limiter.png)

---

## Core Features

- **Dashboard**: Live Download/Upload bandwidth graph (`1m` / `5m` / `1h` / `24h`), physical adapter anti-double-counting, active sockets count, peak speed, and session volume.
- **Apps**: Live per-app speed plus an **in-memory `Session` traffic column** (retains apps with `Closed` sockets during the current session so finished background updates remain visible), **`Session Traffic`** sort mode, per-app Download & Upload caps, `Focus` distraction tagging, `Priority` unthrottled flag, and single-click stable controls with hover row-freeze.
- **Connections Inspector**: Sorting by `Traffic (Total)`, `Download`, `Upload`, `Process`, `State`, or `Protocol`; a **Live Summary Bar** comparing open TCP bytes vs. Dashboard `Session Total`; curated offline GeoIP lookup (with IANA RIR fallback and optional local `geoip.csv` override); enriched `Copy` (exe path, GeoIP, bytes, rDNS) + full-cell exe path hover tooltip; and CDN block risk warnings.
- **Firewall**: IPv4 + IPv6 Rule Builder with aligned field labels/hints, **`Browse...`** executable picker, **`Protocol` dropdown** (`Any`, `Tcp`, `Udp`, `IcmpV4`, `IcmpV6`), Profiles (`Normal`, `Focus`, `Gaming`, `Strict`), interactive Ask-on-New-App queue with bounded timeout, and Read-Only OS Windows Firewall outbound block audit.
- **Limiter & QoS**: Editable, persistent global presets (`Unrestricted`: `0/0`, `Focus`: `2048/512`, `Gaming`: `0/512`, `Metered Saver`: `350/128` KB/s; `0` = Unlimited) with live updates, **`Reset Recommended`**, per-app usage-vs-cap bars, and per-row `Clear` button.
- **History & Quotas**: SQLite `v4` persistent hourly history (`24 Hours`, `7 Days`, `30 Days`, `90 Days`), optional Quota **`Auto-Block`**, and **In-Memory Rolling Quota Monitor** (dual configurable `5 min` / `100 MB` soft triggers).
- **Companion Monitoring & Exports**: Floating always-on-top **Mini Speed Widget** (`244×92`), curated offline GeoIP lookup, read-only **`hosts` & DNS Change Monitor**, persistent **`alert_timeline`** in **Alerts & Integrity**, and local RFC-4180 CSV (formula-injection safe) / indented JSON exports.
- **GitHub Releases Auto-Updater**: Checks `S-M-M-Mahmoodi/Ratewall` over HTTPS on startup (toggleable in **Settings**), detects `Standalone` vs. `Framework-Dependent`, verifies **SHA-256** digests, protects `WinDivert*` and user data, and supports rollback via `_backup_updates`.
- **System Tray & Single Instance**: Single-instance mutex (`Local\Ratewall.SingleInstance.v1`), System Tray with clean Quit, Dark/Light themes, custom app icon, **Windows Startup** (standard HKCU `Run` **or** optional elevated Task Scheduler `HighestAvailable`) with **Start Minimized to Tray (`--minimized`)**, rotating file logs, and one-click **`Cleanup / Restore All`**.

---

## Operating Modes Comparison

| Mode | Badge | Admin Required | Driver Required | App / IP Blocking | Per-App Speed Cap | Persistence / Cleanup |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Read-Only Monitor** *(default)* | `MONITORING ONLY` | No (`asInvoker`) | None | Read-only (shows OS conflicts) | No | Zero OS changes |
| **Simulation** | `DRY-RUN` | No | None | Simulated in-memory | Simulated Token Bucket + Burst tool | Stored only in local SQLite |
| **Windows Firewall COM** | `WINDOWS FIREWALL` | Yes | None | Yes (IPv4 + IPv6 via `HNetCfg.FwPolicy2`) | No | `Ratewall_*` rules only; **never alters Default Outbound Policy**; optional auto-remove on exit |
| **WinDivert Packet Engine** | `ACTIVE FILTER + SHAPER` | Yes | Optional `WinDivert.dll` + `WinDivert64.sys` | Yes (`FLOW`/`SOCKET` PID map) | Yes (non-blocking scheduled Token Bucket delay queue) | Automatic **Fail-Open** watchdog closes handles on stall |

---

## Solution Layout

| Project / Directory | Description |
| :--- | :--- |
| `src/Ratewall.Core` | Domain models, Token Bucket shaper, SQLite `winsqlite3.dll` store, rolling quota monitor, GeoIP/hosts/DNS monitors, CSV/JSON exporters, GitHub Releases updater, rotating logger |
| `src/Ratewall.Platform.Windows` | 64-bit `MIB_IF_ROW2` NIC monitoring, IPv4/IPv6 socket inspection, `HNetCfg.FwPolicy2` COM firewall adapter, dynamic WinDivert P/Invoke + Authenticode/SHA-256 verifier, startup registration |
| `src/Ratewall.App` | Native WPF desktop app (.NET 10, Dark/Light themes, custom `.ico`, System Tray, Mini Speed Widget, 8 views, CLI diagnostic flags) |
| `installer/` | Per-user Inno Setup 6 script (`Ratewall.iss`, LZMA2/max, WinDivert 2.2.2-A task checked by default, HKCU startup cleanup preserving user data) |
| `scripts/` | `build-installer.ps1` (builds all 4 Flowpull-aligned release packages in `%TEMP%` staging, verifies WinDivert hashes, generates `SHA256SUMS.txt`) |
| `tests/Ratewall.Tests` | xUnit unit & mock-isolated integration tests (`94/94` passed) covering shaping, firewall rules, SQLite, rolling quotas, updater security, and UI lifecycle |
| `docs/` | Release notes (`release-notes-v1.1.0.md`) and UI screenshots |

---

## Key Safety & Engineering Guarantees

- **Local Storage & Zero Bundled DB Binaries**: Uses Windows' built-in `winsqlite3.dll` (WAL mode, explicit startup probe, stepwise schema migrations, automatic corrupt-DB backup & recovery), native Windows `.ttf` fonts (`Segoe UI Variable`, `Cascadia Mono` / `Consolas`), and embedded vector `StreamGeometry` icons. Reverse DNS is **disabled by default**.
- **Anti-Double-Counting NIC Stats**: Reads 64-bit `MIB_IF_ROW2` counters and sums only physical `HardwareInterface` adapters for `"All Physical Adapters"` so active VPN/TUN/VMware/WAN Miniport interfaces never double bandwidth graphs.
- **Honest Non-Admin UX**: Without Administrator privileges, Ratewall displays real adapter bandwidth, open TCP/UDP IPv4/IPv6 sockets, process names, and PIDs — honestly showing `Requires Admin` only in per-app byte/speed columns where Windows enforces `ERROR_ACCESS_DENIED`.
- **Protected Safety Exemptions**: Even in `Strict` or `Panic` mode, Ratewall protects itself, Loopback (`127.0.0.0/8`, `::1`), Multicast/Broadcast (`224.0.0.0/4`, `ff00::/8`, `255.255.255.255`), **DHCPv4/v6**, **ICMPv4 Type 3 (PMTUD)**, **ICMPv6**, optional Private LAN subnets, optional **DNS (53/853)**, and loopback local proxy ports (`1080`, `10808`, `10809`, `2080`, `2081`, `7890`, `7891`, `9090`).
- **CDN Collateral Warning**: Warns before blocking shared CDN IPv4/IPv6 addresses (Cloudflare, Fastly, Akamai, Google, CloudFront, Azure CDN).
- **Non-Blocking Token Bucket Shaper**: Uses a bounded `PriorityQueue` delay queue (`ScheduledPacketDelayQueue`) so throttling one downloader **never** calls `Thread.Sleep` on the packet loop and never lags games or browsers. Enforces a **`0.5s` Token Debt floor** so coalesced `64 KB` (LSO/RSC) packets on low limits never cause multi-second freezes.
- **WinDivert Correctness**: Combines `WINDIVERT_LAYER_FLOW` + `WINDIVERT_LAYER_SOCKET` (`Sniff | RecvOnly`) for accurate short-lived PID attribution (preventing kernel `PID 4` / `System` WFP/VPN events from overwriting real owning processes), reinjects on the **same handle** it received from, **recalculates checksums** (`WinDivertHelperCalcChecksums`), and runs a **3-second Fail-Open Watchdog** with Sleep/Wake awareness.
- **IKEv2 / IPsec VPN Note**: On Windows built-in IKEv2 VPN connections, kernel IPsec encapsulates inbound download packets inside encrypted `UDP:4500` traffic before `WINDIVERT_LAYER_NETWORK` sees them. Per-app **blocking** and **upload limiting** work over IKEv2, while inbound IKEv2 download traffic can be throttled via the **Global Download Limit** (or per-app directly when not using kernel IPsec).
- **In-Memory Rolling Quota Monitor**: Eliminates the up-to-1-hour quota enforcement gap without sub-hourly SQLite buckets or schema changes. Dual configurable soft triggers (default **5 minutes** or **100 MB** new traffic) reuse the existing enforcement pipeline (`MonitoringOnly` never enforces, self-protection and Panic precedence preserved, caps never relaxed) while the hourly SQLite bucket remains the authoritative source of truth. After restart, until warm-up/rehydration completes from the current DB hour bucket + live counters, quota checks safely fall back to the hourly boundary.
- **Hardened Auto-Updater**: Allows only direct HTTPS downloads from official `github.com/S-M-M-Mahmoodi/Ratewall` and GitHub release CDNs, blocks loopback/private/raw IP hosts, verifies SHA-256 digests, rejects Zip Slip traversal, backs up to `_backup_updates` with rollback on error, and never overwrites `WinDivert*` binaries.
- **Rotating File Logging**: GUI-subsystem crashes and background thread errors are never silently lost (`%LOCALAPPDATA%\Ratewall\logs\ratewall.log`, 5 MB × 5 archives).

---

## Prerequisites

- **Windows 10 / 11 (x64)**
- **For Framework-Dependent build (`~1.26 MB` extracted / `~0.8 MB` zipped):** `.NET 10 Windows Desktop Runtime (x64)`
- **For Standalone builds (`~66.7 MB` zipped):** No runtime required
- **For building from source:** `.NET 10 SDK` (configured via `global.json` with `rollForward: "latestMinor"`), and optionally **Inno Setup 6** (`JRSoftware.InnoSetup`) for building `Setup.exe`

---

## Build, Test & Publish

```powershell
# Build (warnings treated as errors)
dotnet build Ratewall.sln -c Release

# Run full unit & mock-isolated integration test suite (94/94)
dotnet test Ratewall.sln -c Release --no-build

# Lightweight framework-dependent publish (~1.26 MB extracted)
dotnet publish src/Ratewall.App/Ratewall.App.csproj -c Release -r win-x64 --self-contained false -o artifacts/Ratewall

# Optional self-contained single-file publish (no .NET runtime needed on target PC)
dotnet publish src/Ratewall.App/Ratewall.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o artifacts/Ratewall-Standalone

# Build all 4 release packages (Standalone + Framework-Dependent setups & portable ZIPs) and update SHA256SUMS.txt
powershell -ExecutionPolicy Bypass -File .\scripts\build-installer.ps1
```

---

## Optional WinDivert Setup & Defender / SmartScreen Notes

The **source repository** does **not** commit or bundle `WinDivert.dll` or `WinDivert64.sys`. **All four** release packages (`standalone-setup.exe`, `setup.exe`, `standalone-portable.zip`, `portable.zip`) redistribute the unmodified official WinDivert `2.2.2-A (x64)` binaries under **LGPL v3 / GPL v2** alongside [`LICENSE-WinDivert.txt`](LICENSE-WinDivert.txt). In the Inno Setup installers, the WinDivert task is checked by default and can be unchecked during installation if needed.

If you are building from source or want to verify/replace WinDivert manually:
1. Download the official signed **WinDivert 2.2.2-A (x64)** archive from https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip (mirror: https://reqrypt.org/download/WinDivert-2.2.2-A.zip).
2. Verify pinned SHA-256 hashes (also enforced at runtime by `WinDivertBinaryVerifier` alongside `WinVerifyTrust` Authenticode verification on `WinDivert64.sys`):
   - **Provenance:** Upstream `reqrypt.org` does not publish a separate checksum manifest. These SHA-256 values were computed directly on **2026-12-21** from the official GitHub Release `v2.2.2` archive (`WinDivert-2.2.2-A.zip`) after verifying `WinDivert64.sys` Authenticode via Windows `WinVerifyTrust`. Any mismatch fails closed.
   - `WinDivert-2.2.2-A.zip`: `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`
   - `x64\WinDivert64.sys`: `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` *(Authenticode Valid)*
   - `x64\WinDivert.dll`: `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` *(unsigned upstream in 2.2.2-A; verified by pinned SHA-256)*
3. Copy **only** `x64\WinDivert.dll` and `x64\WinDivert64.sys` next to `Ratewall.exe`.
4. Run `Ratewall.exe --windivert-selftest` (or click **Run Safe WinDivert Self-Test** in **Settings**) to verify SHA-256, Authenticode, and Win32 error code `87`. Run elevated for the read-only `FLOW`/`Loopback` Sniff check.
5. Run `Ratewall.exe` as Administrator and explicitly switch mode to `ACTIVE FILTER + SHAPER`.

**Microsoft Defender / HVCI Notice:** Because `WinDivert64.sys` is a kernel packet-inspection driver, Microsoft Defender, SmartScreen, or Windows Memory Integrity (HVCI / Vulnerable Driver Blocklist) may flag or block loading it (Win32 errors `225`, `577`, or `1275`). Ratewall detects this cleanly, explains the error, and stays safely in `MONITORING ONLY` or Windows Firewall COM mode.

---

## CLI Flags

Diagnostic flags bypass the single-instance mutex so they can be run safely alongside a normal session, are parsed centrally by `CliDiagnosticOptions`, and log results to `%LOCALAPPDATA%\Ratewall\logs\ratewall.log`:

| Flag | Admin Required | Safety & Side Effects | Purpose |
| :--- | :---: | :--- | :--- |
| `--minimized` | No | Safe (normal startup) | Starts Ratewall minimized to the System Tray (used by Windows startup entry). |
| `--smoke-test` | No | Safe read-only (zero OS changes) | Waits for initial monitoring snapshot, visits every page, toggles Dark/Light theme and `DRY-RUN`, and exits with code `0`. |
| `--phase5-selftest` | No *(more detail if elevated)* | Safe read-only (isolated temp DB; zero OS changes) | Verifies offline GeoIP, `hosts`/DNS integrity diff, SQLite alert timeline, CSV/JSON export, VPN awareness, and off-screen `MiniSpeedWidgetWindow` render. |
| `--windivert-selftest` | Optional *(needed for Sniff check)* | Safe read-only (`SNIFF` / loopback only; leaves `Ratewall_* = 0`) | Verifies WinDivert `2.2.2-A` SHA-256 + Authenticode, Win32 error `87`, `FLOW` PID tracking, and `>3s` silence watchdog. |
| `--controlled-live-test` | Yes | **Makes network requests** (`example.com`, `speed.cloudflare.com`) and temporary `Ratewall_*` COM rule; `finally` guarantees `Ratewall_* = 0` | Controlled real-system COM firewall rule creation/removal and WinDivert per-app shaping sanity check. |
| `--full-live-test` | Yes | **Makes network requests** (`example.com`, `speed.cloudflare.com`) and temporary live test (`curl.exe` / `chrome.exe` / isolated temp files); `finally` guarantees `Ratewall_* = 0` | End-to-end elevated check: COM + `LocalPorts`, WinDivert upload/download shaping metrics, companion features, Ask-on-New-App Fail-Closed, and widget render check. |

---

## Manual Verification Checklist

- **Honest non-Admin monitoring:** Launch without elevation and verify live adapter speed, active sockets, PIDs, and `Requires Admin` strictly in per-app byte/speed columns.
- **Stable path tooltips:** Hover any row in **Connections**, **Dashboard → Top Active Applications**, **History & Quotas**, or **Apps** and confirm the full executable path tooltip stays visible.
- **Per-app shaping & presets:** Switch to `ACTIVE FILTER + SHAPER` (Admin + WinDivert), apply a per-app limit or edit a global preset in **Limiter & QoS**, and verify non-blocking throughput caps.
- **Firewall safety & audit:** Inspect read-only OS outbound block rules in **Firewall**, test profiles and Ask-on-New-App timeout, and verify **`Cleanup / Restore All`** leaves zero `Ratewall_*` rules.
- **In-memory rolling quota:** Configure a test quota and soft triggers in **Settings** and confirm mid-hour alerts/enforcement reuse the same guardrails (`MonitoringOnly` never enforces).
- **Start minimized & auto-updater:** Enable **Start Minimized to Tray** in **Settings** and click **Check for Updates** to confirm GitHub Releases connectivity and flavor detection.

---

## Automated Verification & Test Suite

```powershell
dotnet build Ratewall.sln -c Release
dotnet test Ratewall.sln -c Release --no-build
```

- **Release Build:** `0 Warning(s), 0 Error(s)`
- **xUnit Suite:** **`94/94 Passed`** (covering Token Bucket scheduling, Fail-Open Watchdog, IPv4/IPv6 exemptions, COM firewall sync, WinDivert binary/header verification, SQLite WAL migrations, rolling quota monitor, GeoIP/hosts/DNS monitors, CSV/JSON exports, GitHub Releases updater security, and WPF UI lifecycle).

---

## License & Attribution

- Ratewall source code: [MIT License](LICENSE) — `Copyright (c) 2026 S.M.M.MAHMOODI`
- Third-party notices and optional WinDivert dual-license text: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [LICENSE-WinDivert.txt](LICENSE-WinDivert.txt)
