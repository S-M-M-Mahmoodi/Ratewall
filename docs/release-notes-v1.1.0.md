# Ratewall v1.1.0

Native Windows desktop network monitor, firewall manager, and per-app bandwidth limiter built on **C# / WPF / .NET 10 (LTS)** — combining the live visibility of **GlassWire**, the connection inspection of **Sniffnet**, and the rule-based control of **Fort Firewall** with zero telemetry and zero accounts.

## What's New in v1.1.0

- **Online Auto-Updater (GitHub Releases)**: Silent startup update check (enabled by default; toggleable in **Settings**), top notification banner (`Update to vX.Y.Z`, `Release Notes`, `Dismiss`), automatic `Standalone` vs. `Framework-Dependent` detection, direct HTTPS-only GitHub downloads, SHA-256 verification, Zip Slip protection, `_backup_updates` rollback, and preservation of `WinDivert.dll` / `WinDivert64.sys`.
- **Start Minimized to Tray on Windows Startup**: Added `--minimized` CLI flag and **Start Minimized to Tray (on Startup)** switch in **Settings**, updating both standard `HKCU\...\Run` and elevated Task Scheduler (`Ratewall_AutoStart_Elevated`) entries.
- **Stable Full-Cell Executable Path ToolTips**: In-place row reconciliation with hover row-order freeze across **Connections** and **Dashboard → Top Active Applications**, plus themed Dark/Light hover ToolTips (200 ms delay) across **Connections**, **Dashboard**, **History & Quotas**, and **Apps**.

## Highlights

- **Live Dashboard & Anti-Double-Count NIC Stats**: Smooth `1m` / `5m` / `1h` / `24h` bandwidth graph powered by 64-bit `MIB_IF_ROW2` counters, excluding virtual VPN/TUN interfaces from `"All Physical Adapters"` to avoid double-counting.
- **Apps & In-Memory Session Tracking**: Retains apps with `Closed` sockets during the current session, supports **`Session Traffic`** sorting, per-app Download/Upload caps, `Focus` tagging, and `Priority` unthrottled flags.
- **Connections Inspector & Curated Offline GeoIP**: Sortable IPv4/IPv6 socket inspector with live open-TCP vs. Dashboard `Session Total` summary bar, curated offline GeoIP lookup (with optional local `geoip.csv` override), enriched `Copy`, and CDN block collateral warnings.
- **IPv4 + IPv6 Windows Firewall COM & Profiles**: Rule builder with executable picker, protocol selector, `Normal`/`Focus`/`Gaming`/`Strict` profiles, Ask-on-New-App queue with bounded timeout, protected exemptions (Loopback, DHCP, ICMPv4 PMTUD, ICMPv6, optional LAN/DNS, loopback proxy ports), and read-only OS outbound block audit. Never alters Windows Default Outbound Policy.
- **Non-Blocking Token Bucket Limiter & Editable Global Presets**: Bounded `PriorityQueue` delay queue (zero `Thread.Sleep` on packet loop, `0.5s` Token Debt floor), WinDivert `FLOW`/`SOCKET` PID tracking with 3-second Fail-Open Watchdog, and persistent editable presets (`Unrestricted`, `Focus`, `Gaming`, `Metered Saver`).
- **SQLite WAL History & In-Memory Rolling Quotas**: Uses Windows' built-in `winsqlite3.dll` (zero bundled SQLite binaries), persistent hourly history (`24h`/`7d`/`30d`/`90d`), optional Quota `Auto-Block`, and dual configurable `5 min` / `100 MB` in-memory rolling soft triggers.
- **Companion Monitoring & Local Exports**: Floating always-on-top **Mini Speed Widget** (`244×92`), read-only `hosts`/DNS change monitor, persistent `alert_timeline`, and RFC-4180 CSV / indented JSON exports.

## Downloads

All four release packages include unmodified official **WinDivert 2.2.2-A (`x64`)** (`WinDivert.dll`, `WinDivert64.sys`) and `LICENSE-WinDivert.txt`:

| File | Size | .NET 10 Required? | SHA-256 |
| :--- | :---: | :---: | :--- |
| `Ratewall-v1.1.0-win-x64-standalone-setup.exe` *(Recommended)* | 49.87 MB | No | `6eb8975e4a46569087ebd2ebd81ad0db9e31bed7d54653845c2f8b2d29e57de2` |
| `Ratewall-v1.1.0-win-x64-setup.exe` | 2.64 MB | Yes | `16c80b7f884e466ec3bd2db98bf8cff2efed1b3050888a0fe54f682c2b746ea2` |
| `Ratewall-v1.1.0-win-x64-standalone-portable.zip` | 66.79 MB | No | `0586753ebf283d2abefdde4255f35e1929cdd7a2dae91cc005bf258ef863d1e7` |
| `Ratewall-v1.1.0-win-x64-portable.zip` | 0.88 MB | Yes | `a4881b75327db816a3c1360604dba1f6a3527d21e15da0844fadaac9f14d774d` |

> **Per-User, Code Signing & SmartScreen Notice:** No Administrator privileges are required for installation (`%LocalAppData%\Programs\Ratewall`) or `MONITORING ONLY` / `DRY-RUN` modes. `Ratewall.exe` is currently **unsigned** (`NotSigned`), so Windows SmartScreen may prompt on first run. Because all packages include the official signed **`WinDivert64.sys`** kernel driver (`v2.2.2-A`), browsers, Microsoft Defender, or Windows Memory Integrity (HVCI) may additionally warn about or block it (Win32 errors `225`, `577`, or `1275`). In the Inno Setup installers, the WinDivert task is checked by default and can be unchecked during installation if needed.

> **WinDivert License Notice:** All four release packages redistribute the unmodified official `WinDivert.dll` and `WinDivert64.sys` binaries from [basil00/WinDivert v2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2), distributed under the dual **LGPL v3 / GPL v2** license and loaded dynamically alongside `THIRD_PARTY_NOTICES.md` and `LICENSE-WinDivert.txt`.

> **IKEv2 / IPsec VPN Note:** On Windows built-in IKEv2 VPN connections, kernel IPsec encapsulates inbound download packets inside encrypted `UDP:4500` traffic before `WINDIVERT_LAYER_NETWORK` sees them. Per-app **blocking** and **upload limiting** work over IKEv2, while inbound IKEv2 download traffic should be throttled via the **Global Download Limit** (or per-app directly when not using kernel IPsec).

## Verification

- `dotnet build Ratewall.sln -c Release`: **0 Warning(s), 0 Error(s)**
- `dotnet test Ratewall.sln -c Release --no-build`: **94/94 Passed**
- `scripts\build-installer.ps1`: **4/4 Packages Verified** (both Inno Setup 6 installers passed silent install, SHA-256 check, `--smoke-test`, `--windivert-selftest`, and clean uninstall preserving user DB; both portable ZIPs verified for required files and exact WinDivert 2.2.2-A SHA-256 hashes)
