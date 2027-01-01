# Third-Party Notices

Ratewall is built primarily on Windows OS components with zero telemetry and zero cloud accounts. Depending on which release package you download, third-party components are included as described below.

## 1. Windows Operating System Components (Used at Runtime)
- **Microsoft Windows `winsqlite3.dll`**: Built-in SQLite 3 library included with Windows 10/11, accessed via P/Invoke for local WAL-mode usage history and rule persistence.
- **Native Windows APIs**: `iphlpapi.dll`, `kernel32.dll`, `shell32.dll`, `user32.dll`, `dwmapi.dll`, and Windows Firewall COM (`HNetCfg.FwPolicy2`).

## 2. .NET 10 Windows Desktop Runtime
- **Project**: Microsoft .NET 10 — https://github.com/dotnet/runtime
- **License**: MIT License
- **Distribution Note**:
  - The framework-dependent packages (`Ratewall-v1.1.0-win-x64-setup.exe` and `Ratewall-v1.1.0-win-x64-portable.zip`) do **not** bundle the runtime; they require `.NET 10 Windows Desktop Runtime (x64)` installed on the machine.
  - The standalone packages (`Ratewall-v1.1.0-win-x64-standalone-setup.exe` and `Ratewall-v1.1.0-win-x64-standalone-portable.zip`) **bundle** the self-contained Microsoft .NET 10 Windows Desktop Runtime (`win-x64`).

## 3. WinDivert 2.2.2-A (Optional Packet-Engine Dependency)
- **Project**: WinDivert (Windows Packet Divert) — https://reqrypt.org/windivert.html
- **Source Code**: https://github.com/basil00/WinDivert (release `v2.2.2`, archive `WinDivert-2.2.2-A.zip`)
- **Author**: Basil
- **License**: Dual-licensed under **GNU Lesser General Public License v3 (LGPL v3)** or **GNU General Public License v2 (GPL v2)**. The full upstream license text is provided in [`LICENSE-WinDivert.txt`](LICENSE-WinDivert.txt).
- **Distribution Note**:
  - The **source repository** does **not** commit or bundle `WinDivert.dll` or `WinDivert64.sys`.
  - **All four** release packages (`Ratewall-v1.1.0-win-x64-standalone-setup.exe`, `Ratewall-v1.1.0-win-x64-setup.exe`, `Ratewall-v1.1.0-win-x64-standalone-portable.zip`, and `Ratewall-v1.1.0-win-x64-portable.zip`) redistribute the unmodified official **WinDivert 2.2.2-A (`x64`)** binaries (`WinDivert.dll` and `WinDivert64.sys`), loaded dynamically at runtime (never statically linked) alongside `LICENSE-WinDivert.txt`. In the Inno Setup installers, the `windivert` task is checked by default and can optionally be deselected during installation.
  - Packet-level active filtering and bandwidth shaping only activate when running as Administrator and explicitly switching to `ACTIVE FILTER + SHAPER` mode.

## 4. Test-Only NuGet Packages (Not Shipped with `Ratewall.exe`)
- `Microsoft.NET.Test.Sdk` (MIT License)
- `xunit` (Apache-2.0 License)
- `xunit.runner.visualstudio` (Apache-2.0 License)
