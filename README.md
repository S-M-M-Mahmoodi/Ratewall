# Ratewall

A lightweight, local-first, native Windows desktop network monitor, firewall manager, and per-app bandwidth limiter built with **C# / WPF on .NET 10 (LTS)**.

Ratewall combines the live visibility of **GlassWire**, the connection inspection of **Sniffnet**, and the rule-based control of **Fort Firewall** — plus real per-app Download/Upload rate limiting — with **zero telemetry, zero accounts, and zero background cloud calls**.

> **Network Usage Note:** During normal monitoring, firewall, and shaping operation Ratewall makes **no** telemetry or cloud account requests. Optional/explicit network paths are: **Check for Updates on Startup** (enabled by default, toggleable in **Settings**; checks official `api.github.com/repos/S-M-M-Mahmoodi/Ratewall/releases/latest` over HTTPS with SHA-256 verification), **Reverse DNS** (disabled by default; uses OS DNS resolution when enabled), and manual developer diagnostic flags **`--controlled-live-test`** / **`--full-live-test`** (which fetch test payloads from `example.com` and `speed.cloudflare.com`).

---

## Download

Pre-built binaries are available on the [Releases page (`v1.1.0`)](https://github.com/S-M-M-Mahmoodi/Ratewall/releases/tag/v1.1.0):

| Package | Approx. Size | .NET 10 Required? | WinDivert 2.2.2-A | Notes |
| :--- | :---: | :---: | :---: | :--- |
| **`Ratewall-v1.1.0-win-x64-standalone.zip`** *(Recommended)* | ~66.7 MB | **No** (bundles .NET 10 runtime) | Not included | Self-contained; add WinDivert manually later if desired |
| **`Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip`** | ~66.8 MB | **No** (bundles .NET 10 runtime) | **Included** (official unmodified `x64`) | Includes `WinDivert.dll`, `WinDivert64.sys`, and `LICENSE-WinDivert.txt` |
| **`Ratewall-v1.1.0-win-x64.zip`** | ~0.8 MB | **Yes** ([.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)) | Not included | Lightweight download (`~1.3 MB` extracted) |

> **Code Signing & SmartScreen Notice:** `Ratewall.exe` is currently **unsigned** (`NotSigned`), so Windows SmartScreen may display a standard *"Windows protected your PC"* prompt on first run even for the clean packages. If you use the `with-windivert` archive, Microsoft Defender or HVCI may additionally warn about or block the `WinDivert64.sys` kernel driver.

---

## Screenshots


### Dashboard
![Ratewall Dashboard](docs/screenshots/dashboard.png)

### Apps (Per-App Policies & Session Traffic)
![Ratewall Apps](docs/screenshots/apps.png)

### Connections Inspector
![Ratewall Connections](docs/screenshots/connections.png)

### Firewall Rule Builder (IPv4 + IPv6)
![Ratewall Firewall](docs/screenshots/firewall.png)

### Limiter & QoS (Editable Global Presets)
![Ratewall Limiter and QoS](docs/screenshots/limiter.png)

---

## Core Pages & Features

- **Dashboard**: Live Download/Upload bandwidth graph (`1m` / `5m` / `1h` / `24h`), physical adapter anti-double-counting, active sockets count, peak speed, and session volume.
- **Apps**: Live per-app speed plus an **in-memory `Session` traffic column** (retains apps with `Closed` sockets during the current session so finished background updates remain visible), **`Session Traffic`** sort mode, per-app Download & Upload caps, `Focus` distraction tagging, `Priority` unthrottled flag, and single-click stable controls with hover row-freeze.
- **Connections**: Sorting by `Traffic (Total)`, `Download`, `Upload`, `Process`, `State`, or `Protocol`; a **Live Summary Bar** comparing open TCP bytes vs. Dashboard `Session Total` (transparently explaining closed connections and UDP/QUIC); curated offline GeoIP lookup (with IANA RIR fallback and optional local `geoip.csv` override); enriched `Copy` (exe path, GeoIP, bytes, rDNS) + exe path hover tooltip; and CDN block risk warnings.
- **Firewall**: IPv4 + IPv6 Rule Builder with aligned field labels/hints, **`Browse...`** executable picker, **`Protocol` dropdown** (`Any`, `Tcp`, `Udp`, `IcmpV4`, `IcmpV6`), Profiles (`Normal`, `Focus`, `Gaming`, `Strict`), interactive Ask-on-New-App queue with bounded timeout, and Read-Only OS Windows Firewall outbound block audit.
- **Limiter & QoS**: **Editable, persistent global presets** (`Unrestricted`: `0/0`, `Focus`: `2048/512`, `Gaming`: `0/512`, `Metered Saver`: `350/128` KB/s; `0` = Unlimited) with live updates, **`Reset Recommended`**, per-app usage-vs-cap bars, and per-row `Clear` button.
- **History & Quotas**: SQLite `v4` persistent hourly history (`24 Hours`, `7 Days`, `30 Days`, `90 Days`), optional Quota **`Auto-Block`**, and **In-Memory Rolling Quota Monitor** (dual configurable `5 min` / `100 MB` soft triggers).
- **Settings & Desktop**: Dark/Light themes, custom app icon across `.exe`/window/tray, System Tray with clean Quit, **Windows Startup** (standard HKCU `Run` **or** optional Administrator/Elevated logon via Task Scheduler `HighestAvailable`, mutually exclusive) with **Start Minimized to Tray (`--minimized`)**, **GitHub Releases Auto-Updater** (silent startup check, SHA-256 verified direct HTTPS downloads, `_backup_updates` rollback, preserves WinDivert), stable executable-path hover ToolTips across `Dashboard`/`Apps`/`Connections`/`History & Quotas`, rotating file logs, and one-click **`Cleanup / Restore All`**.

---

## Operating Modes Comparison

| Mode | Badge | Admin Required | Driver Required | App / IP Blocking | Per-App Speed Cap | Persistence / Cleanup |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Read-Only Monitor** *(default)* | `MONITORING ONLY` | No (`asInvoker`) | None | Read-only (shows OS conflicts) | No | Zero OS changes |
| **Simulation** | `DRY-RUN` | No | None | Simulated in-memory | Simulated Token Bucket + Burst tool | Stored only in local SQLite |
| **Windows Firewall COM** | `WINDOWS FIREWALL` | Yes | None | Yes (IPv4 + IPv6 via `HNetCfg.FwPolicy2`) | No | `Ratewall_*` rules only; **never alters Default Outbound Policy**; optional auto-remove on exit |
| **WinDivert Packet Engine** | `ACTIVE FILTER + SHAPER` | Yes | Optional `WinDivert.dll` + `WinDivert64.sys` | Yes (`FLOW`/`SOCKET` PID map) | Yes (non-blocking scheduled Token Bucket delay queue) | Automatic **Fail-Open** watchdog closes handles on stall |

---

## Key Safety & Engineering Guarantees

- **Local Storage & Privacy**: Uses Windows' built-in `winsqlite3.dll` (WAL mode, zero bundled SQLite binaries, explicit startup availability probe, stepwise schema migrations, and automatic corrupt-DB backup & recovery), native Windows `.ttf` fonts (`Segoe UI Variable`, `Cascadia Mono` / `Consolas`), and embedded vector `StreamGeometry` icons. Reverse DNS is **disabled by default**.
- **Anti-Double-Counting NIC Stats**: Reads 64-bit `MIB_IF_ROW2` counters and sums only physical `HardwareInterface` adapters for `"All Physical Adapters"` so active VPN/TUN/VMware/WAN Miniport interfaces never double your bandwidth graphs.
- **Honest Non-Admin UX**: When run without Administrator privileges, Ratewall displays real adapter bandwidth, open TCP/UDP IPv4/IPv6 sockets, process names, and PIDs — honestly showing `Requires Admin` only in per-app byte/speed columns where Windows enforces `ERROR_ACCESS_DENIED`.
- **Protected Safety Exemptions**: Even in `Strict` or `Panic` mode, Ratewall protects itself, Loopback (`127.0.0.0/8`, `::1`), Multicast/Broadcast (`224.0.0.0/4`, `ff00::/8`, `255.255.255.255`), **DHCPv4/v6**, **ICMPv6**, optional Private LAN subnets, optional **DNS (53/853)**, and loopback local proxy ports (`1080`, `10808`, `10809`, `2080`, `2081`, `7890`, `7891`, `9090`).
- **CDN Collateral Warning**: Warns before blocking shared CDN IPv4/IPv6 addresses (Cloudflare, Fastly, Akamai, Google, CloudFront, Azure CDN).
- **Non-Blocking Token Bucket Shaper**: Uses a bounded `PriorityQueue` delay queue (`ScheduledPacketDelayQueue`) so throttling one downloader **never** calls `Thread.Sleep` on the packet loop and never lags games or browsers. Enforces a **`0.5s` Token Debt floor** so coalesced `64 KB` (LSO/RSC) packets on low limits never cause multi-second freezes.
- **WinDivert Correctness**: Combines `WINDIVERT_LAYER_FLOW` + `WINDIVERT_LAYER_SOCKET` (`Sniff | RecvOnly`) for accurate short-lived PID attribution (and prevents kernel `PID 4` / `System` WFP/VPN events from overwriting real owning user processes), always reinjects on the **same handle** it received from, always **recalculates checksums** (`WinDivertHelperCalcChecksums`), and uses a **3-second Fail-Open Watchdog** with Sleep/Wake awareness.
- **IKEv2 / IPsec VPN Note**: On Windows built-in IKEv2 VPN connections, kernel IPsec encapsulates inbound download packets inside encrypted `UDP:4500` traffic before `WINDIVERT_LAYER_NETWORK` sees them. Per-app **blocking** and **upload limiting** work over IKEv2 (because outbound packets remain plaintext on the virtual adapter with their owning PID), while inbound IKEv2 download traffic can be throttled via the **Global Download Limit** (or per-app directly when not using kernel IPsec).
- **Rotating File Logging**: GUI-subsystem crashes and background thread errors are never silently lost (`%LOCALAPPDATA%\Ratewall\logs\ratewall.log`, 5 MB × 5 archives).
- **In-Memory Rolling Quota Monitor**: Eliminates the up-to-1-hour quota enforcement gap without sub-hourly SQLite buckets or schema changes. Unflushed live bytes are tracked in memory and evaluated via dual soft triggers (whichever arrives first: **5 minutes** or **100 MB** new traffic, configurable in **Settings**) reusing the exact same enforcement/guard pipeline (`MonitoringOnly` never enforces, self-protection and Panic precedence preserved, caps never relaxed). The authoritative **hourly-bucket SQLite hard check** remains the source of truth; on shutdown and rollover unflushed bytes flush to SQLite. After a restart, until warm-up/rehydration finishes from the current DB hour bucket + live counters, quota enforcement safely falls back to the hourly boundary check.

---

## Prerequisites

- **Windows 10 / 11 (x64)**
- **For framework-dependent build (`~1.26 MB` extracted / `~792 KB` zipped):** `.NET 10 Windows Desktop Runtime (x64)`
- **For standalone builds (`~66.7 MB` zipped):** No runtime required
- **For building from source:** `.NET 10 SDK` (configured via `global.json` with `rollForward: "latestMinor"`)

---

## Build, Test & Publish

```powershell
# Build (warnings treated as errors)
dotnet build Ratewall.sln -c Release

# Run full unit & mock-isolated integration test suite
dotnet test Ratewall.sln -c Release

# Lightweight framework-dependent publish (~1.26 MB extracted)
dotnet publish src/Ratewall.App/Ratewall.App.csproj -c Release -r win-x64 --self-contained false -o artifacts/Ratewall

# Optional self-contained single-file publish (no .NET runtime needed on target PC)
dotnet publish src/Ratewall.App/Ratewall.App.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o artifacts/Ratewall-Standalone
```

---

## Optional WinDivert Setup & Defender / SmartScreen Notes

The **source repository** and standard release archives (`Ratewall-v1.1.0-win-x64.zip`, `Ratewall-v1.1.0-win-x64-standalone.zip`) do **not** bundle `WinDivert.dll` or `WinDivert64.sys`. Only the optional release archive `Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip` redistributes the unmodified official WinDivert `2.2.2-A (x64)` binaries under **LGPL v3 / GPL v2** alongside [`LICENSE-WinDivert.txt`](LICENSE-WinDivert.txt).

If you downloaded a package without WinDivert and want to enable `ACTIVE FILTER + SHAPER` packet-level bandwidth shaping manually:
1. Download the official signed **WinDivert 2.2.2-A (x64)** archive from https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip (mirror: https://reqrypt.org/download/WinDivert-2.2.2-A.zip).
2. Verify pinned SHA-256 hashes (also enforced at runtime by `WinDivertBinaryVerifier` alongside `WinVerifyTrust` Authenticode verification on `WinDivert64.sys`):
   - **Provenance:** Upstream `reqrypt.org` does not publish a separate checksum manifest. The SHA-256 values below were computed directly by the Ratewall maintainers on **2026-12-21** from the official GitHub Release `v2.2.2` archive (`WinDivert-2.2.2-A.zip`) after verifying the `WinDivert64.sys` kernel Authenticode signature via Windows `WinVerifyTrust`. Any mismatch fails closed.
   - `WinDivert-2.2.2-A.zip`: `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`
   - `x64\WinDivert64.sys`: `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` *(Authenticode Valid)*
   - `x64\WinDivert.dll`: `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` *(unsigned upstream in 2.2.2-A; verified by pinned SHA-256)*
3. Copy **only** `x64\WinDivert.dll` and `x64\WinDivert64.sys` next to `Ratewall.exe`.
4. Run `Ratewall.exe --windivert-selftest` (or click **Run Safe WinDivert Self-Test** in **Settings**) to verify SHA-256, Authenticode, and Win32 error code `87`. Run elevated for the read-only `FLOW`/`Loopback` Sniff check.
5. Run `Ratewall.exe` as Administrator and explicitly switch mode to `ACTIVE FILTER + SHAPER`.

**Microsoft Defender / HVCI Notice:** Because `WinDivert64.sys` is a kernel packet-inspection driver, Microsoft Defender, SmartScreen, or Windows Memory Integrity (HVCI / Vulnerable Driver Blocklist) may flag or block loading it (Win32 errors `225`, `577`, or `1275`). Ratewall detects this cleanly, explains the error, and stays safely in `MONITORING ONLY` or Windows Firewall COM mode.

---

## Companion Monitoring & Export Features

- **Floating Mini Speed Widget**: Draggable, always-on-top desktop overlay (`244×92`) toggled from the Header (`Widget`), Settings, or System Tray.
- **Offline GeoIP Lookup (Curated Coverage)**: Built-in longest-prefix IPv4/IPv6 CIDR catalog (`OfflineGeoIpCatalog`) covers a curated subset of common cloud, CDN, and ISP prefixes with Anycast CDN awareness and honest IANA RIR regional fallback (it is **not** a full global IP database). Users can supply a local `geoip.csv` file for broader coverage.
- **Read-Only `hosts` & DNS Change Monitor**: SHA-256 and parsed mapping diffs for Windows `hosts` and active adapter DNS servers (`HostsAndDnsChangeMonitor`) with zero OS changes.
- **Persistent Alert Timeline**: SQLite `alert_timeline` table surfaced in the **Alerts & Integrity** page with search, severity, and category filters.
- **Local CSV / JSON Exports**: RFC-4180 CSV (with spreadsheet formula-injection protection) and indented JSON exports across Connections, History, Firewall Rules/Policies, and Alerts.

---

## CLI Diagnostic & Verification Flags

All diagnostic flags bypass the single-instance mutex so they can be run safely alongside a normal session, are parsed centrally by `CliDiagnosticOptions`, and log results to `%LOCALAPPDATA%\Ratewall\logs\ratewall.log`:

| Flag | Admin Required | Safety & Side Effects | What It Verifies |
| :--- | :---: | :--- | :--- |
| `--smoke-test` | No | Safe read-only (zero OS changes) | Waits for initial background monitoring snapshot, visits every page, toggles Dark/Light theme and `DRY-RUN`, and exits cleanly. |
| `--phase5-selftest` | No *(more detail if elevated)* | Safe read-only (uses isolated temp DB; zero OS changes) | Offline GeoIP, `hosts`/DNS integrity diff, SQLite alert timeline, CSV/JSON export, VPN awareness, and off-screen `MiniSpeedWidgetWindow` render. |
| `--windivert-selftest` | Optional *(needed for Sniff check)* | Safe read-only (`SNIFF` / loopback only; leaves `Ratewall_* = 0`) | WinDivert `2.2.2-A` SHA-256 + Authenticode, Win32 error `87`, `FLOW` PID tracking, and `>3s` silence watchdog. |
| `--controlled-live-test` | Yes | **Makes network requests** (`example.com`, `speed.cloudflare.com`) and temporary `Ratewall_*` COM rule; auto-protects active VPN/session apps; `finally` guarantees `Ratewall_* = 0` | Controlled real-system COM firewall rule creation/removal and WinDivert per-app shaping sanity check. |
| `--full-live-test` | Yes | **Makes network requests** (`example.com`, `speed.cloudflare.com`) and temporary live test (`curl.exe` / `chrome.exe` / isolated temp files); auto-protects active VPN/session apps; `finally` guarantees `Ratewall_* = 0` | End-to-end elevated check: COM + `LocalPorts`, WinDivert upload/download shaping metrics, companion features, Ask-on-New-App Fail-Closed, and widget render check. |

---

## License

- Ratewall source code: [MIT License](LICENSE) — `Copyright (c) 2026 S.M.M.MAHMOODI`
- Third-party notices and optional WinDivert dual-license text: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md), [LICENSE-WinDivert.txt](LICENSE-WinDivert.txt)
