using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32;
using Ratewall.Core.Logging;

namespace Ratewall.Platform.Windows.Diagnostics;

public sealed record ReadOnlyWindowsBlockRuleInfo(
    string Name,
    string? ApplicationName,
    string? RemoteAddresses,
    string? RemotePorts,
    int Protocol);

public sealed record WinDivertPresenceInfo(
    bool DllPresent,
    bool SysDriverPresent,
    bool ServiceRegisteredInRegistry,
    string SearchDirectory,
    string StatusMessage);

public sealed record WindowsFirewallAuditReport(
    DateTimeOffset ScannedUtc,
    int TotalRuleCount,
    IReadOnlyList<string> OrphanedRatewallRuleNames,
    IReadOnlyList<ReadOnlyWindowsBlockRuleInfo> ConflictingNonRatewallOutboundBlockRules,
    bool AuditSucceeded,
    string? ErrorMessage);

public sealed class WindowsEnvironmentAuditor
{
    public const string RatewallRulePrefix = "Ratewall_";

    private readonly Lock _sync = new();
    private readonly IRatewallLogger? _logger;
    private readonly TimeProvider _timeProvider;
    private readonly TimeSpan _firewallCacheDuration;

    private WindowsFirewallAuditReport? _cachedFirewallAudit;
    private long _lastAuditTimestamp = long.MinValue;
    private bool _auditInFlight;

    public WindowsEnvironmentAuditor(
        IRatewallLogger? logger = null,
        TimeProvider? timeProvider = null,
        TimeSpan? firewallCacheDuration = null)
    {
        _logger = logger;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _firewallCacheDuration = firewallCacheDuration ?? TimeSpan.FromSeconds(30);
    }

    public static bool IsCurrentProcessElevated()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    public static bool IsUacEnabled()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", writable: false);
            var value = key?.GetValue("EnableLUA");
            return value is int intVal && intVal == 1;
        }
        catch
        {
            return true;
        }
    }

    public static WinDivertPresenceInfo CheckWinDivertFilesReadOnly(string? searchDirectory = null)
    {
        var dir = string.IsNullOrWhiteSpace(searchDirectory) ? AppContext.BaseDirectory : searchDirectory;
        var dllExists = File.Exists(Path.Combine(dir, "WinDivert.dll"));
        var sysExists = File.Exists(Path.Combine(dir, "WinDivert64.sys"));
        var serviceExists = false;

        try
        {
            using var servicesKey = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services", writable: false);
            if (servicesKey is not null)
            {
                foreach (var name in servicesKey.GetSubKeyNames())
                {
                    if (name.Contains("WinDivert", StringComparison.OrdinalIgnoreCase))
                    {
                        serviceExists = true;
                        break;
                    }
                }
            }
        }
        catch
        {
            // Ignore read-only registry inspection issues.
        }

        var msg = (dllExists, sysExists, serviceExists) switch
        {
            (false, false, false) => "WinDivert not bundled or installed (safe read-only mode).",
            (true, true, false) => "WinDivert files present locally; driver service not installed.",
            (_, _, true) => "Existing WinDivert service registration detected in Windows Registry.",
            _ => "Incomplete WinDivert files detected; driver cannot start."
        };

        return new WinDivertPresenceInfo(dllExists, sysExists, serviceExists, dir, msg);
    }

    public WindowsFirewallAuditReport ReadWindowsFirewallAudit(bool forceRefresh = false)
    {
        var now = _timeProvider.GetTimestamp();

        lock (_sync)
        {
            if (!forceRefresh &&
                _cachedFirewallAudit is not null &&
                _lastAuditTimestamp != long.MinValue &&
                _timeProvider.GetElapsedTime(_lastAuditTimestamp, now) < _firewallCacheDuration)
            {
                return _cachedFirewallAudit;
            }
        }

        var report = ScanWindowsFirewallReadOnly();
        lock (_sync)
        {
            _cachedFirewallAudit = report;
            _lastAuditTimestamp = now;
        }

        return report;
    }

    public WindowsFirewallAuditReport ReadWindowsFirewallAuditNonBlocking()
    {
        var now = _timeProvider.GetTimestamp();
        WindowsFirewallAuditReport? snapshot;
        bool shouldLaunch;

        lock (_sync)
        {
            snapshot = _cachedFirewallAudit;
            var cacheFresh = snapshot is not null &&
                             _lastAuditTimestamp != long.MinValue &&
                             _timeProvider.GetElapsedTime(_lastAuditTimestamp, now) < _firewallCacheDuration;
            shouldLaunch = !cacheFresh && !_auditInFlight;
            if (shouldLaunch)
            {
                _auditInFlight = true;
            }
        }

        if (shouldLaunch)
        {
            _ = Task.Run(() =>
            {
                try
                {
                    var report = ScanWindowsFirewallReadOnly();
                    lock (_sync)
                    {
                        _cachedFirewallAudit = report;
                        _lastAuditTimestamp = _timeProvider.GetTimestamp();
                    }
                }
                finally
                {
                    lock (_sync)
                    {
                        _auditInFlight = false;
                    }
                }
            });
        }

        return snapshot ?? new WindowsFirewallAuditReport(
            _timeProvider.GetUtcNow(),
            0,
            [],
            [],
            AuditSucceeded: false,
            ErrorMessage: "Initial read-only scan in progress...");
    }

    private WindowsFirewallAuditReport ScanWindowsFirewallReadOnly()
    {
        object? policyObj = null;
        object? rulesObj = null;
        var orphaned = new List<string>();
        var blocks = new List<ReadOnlyWindowsBlockRuleInfo>();
        var total = 0;

        try
        {
            var comType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (comType is null)
            {
                return new WindowsFirewallAuditReport(
                    _timeProvider.GetUtcNow(), 0, orphaned, blocks, false, "HNetCfg.FwPolicy2 COM type unavailable.");
            }

            policyObj = Activator.CreateInstance(comType);
            if (policyObj is null)
            {
                return new WindowsFirewallAuditReport(
                    _timeProvider.GetUtcNow(), 0, orphaned, blocks, false, "Failed to instantiate HNetCfg.FwPolicy2.");
            }

            dynamic policy = policyObj;
            rulesObj = policy.Rules;

            // NET_FW_RULE_DIR_OUT = 2, NET_FW_ACTION_BLOCK = 0
            foreach (dynamic rule in (System.Collections.IEnumerable)rulesObj)
            {
                total++;
                try
                {
                    string name = rule.Name ?? string.Empty;
                    if (name.StartsWith(RatewallRulePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        orphaned.Add(name);
                    }
                    else if ((bool)rule.Enabled && (int)rule.Direction == 2 && (int)rule.Action == 0)
                    {
                        blocks.Add(new ReadOnlyWindowsBlockRuleInfo(
                            Name: name,
                            ApplicationName: rule.ApplicationName as string,
                            RemoteAddresses: rule.RemoteAddresses as string,
                            RemotePorts: rule.RemotePorts as string,
                            Protocol: (int)rule.Protocol));
                    }
                }
                finally
                {
                    ReleaseComQuietly(rule);
                }
            }

            _logger?.Info(
                "FirewallAudit",
                $"Read-only Windows Firewall scan: total={total}, orphanedRatewall={orphaned.Count}, externalOutboundBlocks={blocks.Count}.");

            return new WindowsFirewallAuditReport(
                _timeProvider.GetUtcNow(),
                total,
                orphaned,
                blocks,
                AuditSucceeded: true,
                ErrorMessage: null);
        }
        catch (Exception ex)
        {
            _logger?.Warn("FirewallAudit", $"Read-only Windows Firewall audit failed gracefully: {ex.Message}", ex);
            return new WindowsFirewallAuditReport(
                _timeProvider.GetUtcNow(),
                total,
                orphaned,
                blocks,
                AuditSucceeded: false,
                ErrorMessage: ex.Message);
        }
        finally
        {
            ReleaseComQuietly(rulesObj);
            ReleaseComQuietly(policyObj);
        }
    }

    private static void ReleaseComQuietly(object? obj)
    {
        if (obj is not null && Marshal.IsComObject(obj))
        {
            try
            {
                Marshal.ReleaseComObject(obj);
            }
            catch
            {
                // Ignore cleanup failure on COM release.
            }
        }
    }
}
