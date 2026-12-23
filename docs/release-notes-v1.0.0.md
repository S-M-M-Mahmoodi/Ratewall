# Ratewall v1.0.0

A lightweight, local-first, native Windows desktop network monitor, firewall manager, and per-app bandwidth limiter built with **C# / WPF on .NET 10 (LTS)**.

## Downloads

| Package | Approx. Size | .NET 10 Required? | WinDivert 2.2.2-A | Best For |
| :--- | :---: | :---: | :---: | :--- |
| **`Ratewall-v1.0.0-win-x64-standalone.zip`** *(Recommended)* | ~66.7 MB | **No** (self-contained) | Not included | Most users — runs without installing `.NET 10` |
| **`Ratewall-v1.0.0-win-x64-standalone-with-windivert.zip`** | ~66.8 MB | **No** (self-contained) | **Included** (official unmodified `x64`) | Users who want `ACTIVE FILTER + SHAPER` ready out of the box |
| **`Ratewall-v1.0.0-win-x64.zip`** | ~0.8 MB | **Yes** ([.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)) | Not included | Lightweight download (`~1.26 MB` extracted) when `.NET 10` is installed |

> **Code Signing & SmartScreen Notice:**
> `Ratewall.exe` is currently **unsigned** (`NotSigned`), so Windows SmartScreen may show a standard prompt on first run for any package. Additionally, the optional `Ratewall-v1.0.0-win-x64-standalone-with-windivert.zip` archive includes the official signed **`WinDivert64.sys`** kernel packet-inspection driver (v2.2.2-A), which browsers, Microsoft Defender, or Windows Memory Integrity (HVCI) may flag or block (Win32 errors `225`, `577`, or `1275`).

> **WinDivert License Notice:**
> Only `Ratewall-v1.0.0-win-x64-standalone-with-windivert.zip` redistributes the unmodified official `WinDivert.dll` and `WinDivert64.sys` binaries from [basil00/WinDivert v2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2), distributed under the dual **LGPL v3 / GPL v2** license and loaded dynamically. Both `THIRD_PARTY_NOTICES.md` and `LICENSE-WinDivert.txt` are included in the archive.

> **IKEv2 / IPsec VPN Note:**
> On Windows built-in IKEv2 VPN connections, kernel IPsec encapsulates inbound download packets inside encrypted `UDP:4500` traffic before `WINDIVERT_LAYER_NETWORK` sees them. Per-app **blocking** and **upload limiting** work over IKEv2, while inbound IKEv2 download traffic should be throttled via the **Global Download Limit** (or per-app directly when not using kernel IPsec).

## Highlights

- **Dashboard**: Live Download/Upload bandwidth graph (`1m` / `5m` / `1h` / `24h`), 64-bit physical adapter counters (no VPN/TUN double-counting), active sockets, peak speed, and session volume.
- **Apps**: Live per-app speed plus an **in-memory `Session` traffic column** (retains apps with `Closed` sockets during the session so finished background updates remain visible), **`Session Traffic`** sort mode, per-app Download & Upload caps, `Focus` distraction tagging, `Priority` unthrottled flag, and stable single-click controls.
- **Connections**: Sorting by `Traffic (Total)`, `Download`, `Upload`, `Process`, `State`, or `Protocol`; **Live Summary Bar** comparing open TCP bytes vs. Dashboard `Session Total` (explaining closed sockets & UDP/QUIC); curated offline GeoIP lookup (with IANA RIR fallback and optional local `geoip.csv` override); enriched `Copy` (exe path, GeoIP, bytes, rDNS) + exe path hover tooltip; and CDN block risk warnings.
- **Firewall**: IPv4 + IPv6 Rule Builder with aligned field labels/hints, **`Browse...`** executable picker, **`Protocol` dropdown** (`Any`, `Tcp`, `Udp`, `IcmpV4`, `IcmpV6`), `WINDOWS FIREWALL` COM backend (`HNetCfg.FwPolicy2`), Profiles (`Normal`, `Focus`, `Gaming`, `Strict`), Ask-on-New-App queue with bounded timeout, and Read-Only OS Windows Firewall outbound block audit.
- **Limiter & QoS**: **Editable, persistent global presets** (`Unrestricted`: `0/0`, `Focus`: `2048/512`, `Gaming`: `0/512`, `Metered Saver`: `350/128` KB/s; `0` = Unlimited) with live updates, **`Reset Recommended`**, per-app usage-vs-cap bars, and per-row `Clear`.
- **History & Quotas**: SQLite `v4` persistent hourly history (`24 Hours`, `7 Days`, `30 Days`, `90 Days`), optional Quota **`Auto-Block`**, and **In-Memory Rolling Quota Monitor** (dual configurable `5 min` / `100 MB` soft triggers).
- **Companion Tools**: Floating Mini Speed Widget, Read-Only `hosts` & DNS Change Monitor, Persistent Alert Timeline, and local CSV/JSON exports.
- **Desktop Integration**: Custom multi-size Windows 11 icon, Dark/Light themes, System Tray with clean Quit, **Windows Startup** (standard HKCU `Run` or optional Administrator/Elevated logon via Task Scheduler `HighestAvailable`), rotating file logs, and one-click **`Cleanup / Restore All`**.

## License

MIT License — Copyright (c) 2026 S.M.M.MAHMOODI
