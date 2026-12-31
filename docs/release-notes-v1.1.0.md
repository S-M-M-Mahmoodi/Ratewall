# Ratewall v1.1.0

## What's New in v1.1.0

- **Online Auto-Updater (GitHub Releases)**:
  - Silent startup update check (enabled by default; toggleable via **Check for Updates on Startup** in **Settings**).
  - Top notification banner (`Update to vX.Y.Z`, `Release Notes`, `Dismiss` for the current session) plus a dedicated **Software Updates (GitHub Releases)** card in **Settings**.
  - Automatically detects your installation flavor (`Standalone` vs. `Framework-Dependent`) and downloads the matching official package — never auto-downloading or overwriting `WinDivert.dll` / `WinDivert64.sys`.
  - Security & safety guarantees: direct HTTPS-only downloads from official GitHub Releases (no third-party proxies), SHA-256 verification against the GitHub Release asset digest, Zip Slip path-traversal protection, automatic backup to `_backup_updates` with rollback on error, and automatic restart.
- **Start Minimized to Tray on Windows Startup**:
  - Added the **`--minimized`** CLI flag and a **`Start Minimized to Tray (on Startup)`** switch in **Settings**.
  - Automatically updates both standard `HKCU\...\Run` and elevated **Task Scheduler** (`Ratewall_AutoStart_Elevated`) startup entries so Ratewall boots quietly into the System Tray.
- **Stable Full-Cell Executable Path ToolTips**:
  - Fixed disappearing hover ToolTips by switching `Connections` and `Dashboard → Top Active Applications` to in-place row reconciliation with hover row-order freeze.
  - Added fast, themed Dark/Light hover ToolTips (200 ms delay) showing the full executable path across **Connections**, **Dashboard**, **History & Quotas**, and **Apps**.

## Downloads

| Package | Approx. Size | .NET 10 Required? | WinDivert 2.2.2-A | Best For |
| :--- | :---: | :---: | :---: | :--- |
| **`Ratewall-v1.1.0-win-x64-standalone.zip`** *(Recommended)* | ~66.7 MB | **No** (self-contained) | Not included | Most users — runs without installing `.NET 10` |
| **`Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip`** | ~66.8 MB | **No** (self-contained) | **Included** (official unmodified `x64`) | Users who want `ACTIVE FILTER + SHAPER` ready out of the box |
| **`Ratewall-v1.1.0-win-x64.zip`** | ~0.8 MB | **Yes** ([.NET 10 Desktop Runtime x64](https://dotnet.microsoft.com/en-us/download/dotnet/10.0)) | Not included | Lightweight download (`~1.3 MB` extracted) when `.NET 10` is installed |

> **Code Signing & SmartScreen Notice:**
> `Ratewall.exe` is currently **unsigned** (`NotSigned`), so Windows SmartScreen may show a standard prompt on first run for any package. Additionally, the optional `Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip` archive includes the official signed **`WinDivert64.sys`** kernel packet-inspection driver (v2.2.2-A), which browsers, Microsoft Defender, or Windows Memory Integrity (HVCI) may flag or block (Win32 errors `225`, `577`, or `1275`).

> **WinDivert License Notice:**
> Only `Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip` redistributes the unmodified official `WinDivert.dll` and `WinDivert64.sys` binaries from [basil00/WinDivert v2.2.2](https://github.com/basil00/WinDivert/releases/tag/v2.2.2), distributed under the dual **LGPL v3 / GPL v2** license and loaded dynamically. Both `THIRD_PARTY_NOTICES.md` and `LICENSE-WinDivert.txt` are included in the archive.

> **IKEv2 / IPsec VPN Note:**
> On Windows built-in IKEv2 VPN connections, kernel IPsec encapsulates inbound download packets inside encrypted `UDP:4500` traffic before `WINDIVERT_LAYER_NETWORK` sees them. Per-app **blocking** and **upload limiting** work over IKEv2, while inbound IKEv2 download traffic should be throttled via the **Global Download Limit** (or per-app directly when not using kernel IPsec).

## License

MIT License — Copyright (c) 2026 S.M.M.MAHMOODI
