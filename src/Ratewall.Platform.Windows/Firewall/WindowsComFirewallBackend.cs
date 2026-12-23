using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Ratewall.Core.Firewall;
using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Diagnostics;

namespace Ratewall.Platform.Windows.Firewall;

public sealed record ComFirewallRuleSpec(
    string Name,
    string Description,
    string? ApplicationName,
    int Protocol,
    int Direction,
    int Action,
    string? RemoteAddresses,
    string? RemotePorts,
    bool Enabled,
    int Profiles = 0x7FFFFFFF,
    string Grouping = "Ratewall",
    string? LocalPorts = null);

public sealed record FirewallSyncResult(
    bool Succeeded,
    int RulesApplied,
    int RulesSkippedSafety,
    string Message);

public interface IFirewallComAdapter
{
    IReadOnlyList<string> GetExistingRatewallRuleNames();
    void AddOrReplaceRule(ComFirewallRuleSpec spec);
    bool RemoveRule(string ratewallRuleName);
    int RemoveAllRatewallRules();
}

/// <summary>
/// Locale-independent Windows Firewall adapter via native HNetCfg.FwPolicy2 COM API.
/// Strictly manages only "Ratewall_*" rules and never modifies DefaultOutboundAction.
/// </summary>
public sealed class NativeHNetCfgFirewallComAdapter : IFirewallComAdapter
{
    public const string RulePrefix = WindowsEnvironmentAuditor.RatewallRulePrefix;

    public IReadOnlyList<string> GetExistingRatewallRuleNames()
    {
        object? policyObj = null;
        object? rulesObj = null;
        var names = new List<string>();

        try
        {
            policyObj = CreatePolicy2();
            dynamic policy = policyObj;
            rulesObj = policy.Rules;

            foreach (dynamic rule in (System.Collections.IEnumerable)rulesObj)
            {
                try
                {
                    string name = rule.Name ?? string.Empty;
                    if (name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        names.Add(name);
                    }
                }
                finally
                {
                    ReleaseComQuietly(rule);
                }
            }
        }
        finally
        {
            ReleaseComQuietly(rulesObj);
            ReleaseComQuietly(policyObj);
        }

        return names;
    }

    public void AddOrReplaceRule(ComFirewallRuleSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);
        if (!spec.Name.StartsWith(RulePrefix, StringComparison.Ordinal))
        {
            throw new ArgumentException($"Firewall rule name MUST start with '{RulePrefix}'.", nameof(spec));
        }

        object? policyObj = null;
        object? rulesObj = null;
        object? ruleObj = null;

        try
        {
            policyObj = CreatePolicy2();
            dynamic policy = policyObj;
            rulesObj = policy.Rules;

            // Remove existing rule of same name if present.
            try
            {
                ((dynamic)rulesObj).Remove(spec.Name);
            }
            catch
            {
                // Rule did not exist yet.
            }

            var ruleType = Type.GetTypeFromProgID("HNetCfg.FwRule")
                           ?? throw new InvalidOperationException("HNetCfg.FwRule COM type unavailable.");
            ruleObj = Activator.CreateInstance(ruleType)
                      ?? throw new InvalidOperationException("Failed to create HNetCfg.FwRule instance.");

            dynamic rule = ruleObj;
            rule.Name = spec.Name;
            rule.Grouping = spec.Grouping;
            rule.Description = spec.Description;
            rule.Protocol = spec.Protocol;
            rule.Direction = spec.Direction; // 1 = In, 2 = Out
            rule.Action = spec.Action;       // 0 = Block, 1 = Allow
            rule.Enabled = spec.Enabled;
            rule.Profiles = spec.Profiles;

            if (!string.IsNullOrWhiteSpace(spec.ApplicationName))
            {
                rule.ApplicationName = spec.ApplicationName;
            }

            if (!string.IsNullOrWhiteSpace(spec.RemoteAddresses))
            {
                rule.RemoteAddresses = spec.RemoteAddresses;
            }

            if (!string.IsNullOrWhiteSpace(spec.RemotePorts) && spec.Protocol is 6 or 17)
            {
                rule.RemotePorts = spec.RemotePorts;
            }

            if (!string.IsNullOrWhiteSpace(spec.LocalPorts) && spec.Protocol is 6 or 17)
            {
                rule.LocalPorts = spec.LocalPorts;
            }

            ((dynamic)rulesObj).Add(rule);
        }
        finally
        {
            ReleaseComQuietly(ruleObj);
            ReleaseComQuietly(rulesObj);
            ReleaseComQuietly(policyObj);
        }
    }

    public bool RemoveRule(string ratewallRuleName)
    {
        if (string.IsNullOrWhiteSpace(ratewallRuleName) ||
            !ratewallRuleName.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        object? policyObj = null;
        object? rulesObj = null;
        try
        {
            policyObj = CreatePolicy2();
            dynamic policy = policyObj;
            rulesObj = policy.Rules;
            ((dynamic)rulesObj).Remove(ratewallRuleName);
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            ReleaseComQuietly(rulesObj);
            ReleaseComQuietly(policyObj);
        }
    }

    public int RemoveAllRatewallRules()
    {
        var names = GetExistingRatewallRuleNames();
        if (names.Count == 0)
        {
            return 0;
        }

        object? policyObj = null;
        object? rulesObj = null;
        var removed = 0;

        try
        {
            policyObj = CreatePolicy2();
            dynamic policy = policyObj;
            rulesObj = policy.Rules;

            foreach (var name in names)
            {
                if (!name.StartsWith(RulePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                try
                {
                    ((dynamic)rulesObj).Remove(name);
                    removed++;
                }
                catch
                {
                    // Continue removing remaining Ratewall_* rules.
                }
            }
        }
        finally
        {
            ReleaseComQuietly(rulesObj);
            ReleaseComQuietly(policyObj);
        }

        return removed;
    }

    private static object CreatePolicy2()
    {
        var comType = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
                      ?? throw new InvalidOperationException("HNetCfg.FwPolicy2 COM type unavailable.");
        return Activator.CreateInstance(comType)
               ?? throw new InvalidOperationException("Failed to instantiate HNetCfg.FwPolicy2.");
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
                // Ignore COM release cleanup issues.
            }
        }
    }
}

public sealed class WindowsComFirewallBackend
{
    public const string RulePrefix = WindowsEnvironmentAuditor.RatewallRulePrefix;

    // Public IPv4/IPv6 ranges excluding Loopback, RFC1918 LAN, Link-Local, Multicast, and ULA.
    private const string PublicInternetIpv4AndIpv6 =
        "1.0.0.0-9.255.255.255,11.0.0.0-126.255.255.255,128.0.0.0-169.253.255.255,169.255.0.0-172.15.255.255,172.32.0.0-192.167.255.255,192.169.0.0-223.255.255.255,2000::/3";

    private readonly IFirewallComAdapter _adapter;
    private readonly IRatewallLogger? _logger;

    public WindowsComFirewallBackend(IFirewallComAdapter? adapter = null, IRatewallLogger? logger = null)
    {
        _adapter = adapter ?? new NativeHNetCfgFirewallComAdapter();
        _logger = logger;
    }

    public FirewallSyncResult SyncRules(
        IReadOnlyList<FirewallRule> rules,
        IReadOnlyList<AppPolicy> appPolicies,
        bool isPanicMode,
        SafetyOptions safetyOptions,
        bool isElevated,
        FirewallProfileKind activeProfile = FirewallProfileKind.Normal)
    {
        if (!isElevated)
        {
            return new FirewallSyncResult(
                false,
                0,
                0,
                "Windows Firewall backend requires Administrator privileges.");
        }

        try
        {
            // [F-08] Two-phase sync: snapshot existing, add/replace ALL desired rules FIRST, then delete stale old rules.
            // Prevents any rule-less security gap if a crash or COM error happens mid-sync.
            var existingNames = _adapter.GetExistingRatewallRuleNames();
            var desiredNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var selfNormalized = string.IsNullOrWhiteSpace(safetyOptions.SelfExecutablePath)
                ? null
                : SqliteTrafficStore.NormalizeAppPath(safetyOptions.SelfExecutablePath);

            var applied = 0;
            var skipped = 0;

            if (isPanicMode)
            {
                var name = $"{RulePrefix}Panic_Outbound_Block";
                _adapter.AddOrReplaceRule(new ComFirewallRuleSpec(
                    Name: name,
                    Description: "Ratewall Panic Mode (excludes LAN, Loopback, Multicast, DHCP, ICMPv6).",
                    ApplicationName: null,
                    Protocol: 256, // NET_FW_IP_PROTOCOL_ANY
                    Direction: 2,  // Outbound
                    Action: 0,     // Block
                    RemoteAddresses: PublicInternetIpv4AndIpv6,
                    RemotePorts: null,
                    Enabled: true));
                desiredNames.Add(name);
                applied++;
            }

            foreach (var rule in rules)
            {
                if (!rule.IsEnabled)
                {
                    continue;
                }

                if (IsSelfProcessPath(rule.AppPath, selfNormalized) && rule.Action == RuleAction.Block)
                {
                    skipped++;
                    _logger?.Warn("ComFirewall", $"Skipped rule '{rule.Name}' because it attempts to block Ratewall itself.");
                    continue;
                }

                var remoteAddresses = !string.IsNullOrWhiteSpace(rule.RemoteCidr)
                    ? rule.RemoteCidr
                    : rule.Scope == NetworkScope.InternetOnly
                        ? PublicInternetIpv4AndIpv6
                        : rule.Scope == NetworkScope.LanOnly
                            ? "LocalSubnet"
                            : null;

                var comProtocol = rule.Protocol == RuleProtocol.Any ? 256 : (int)rule.Protocol;
                var comAction = rule.Action == RuleAction.Block ? 0 : 1;

                if (rule.Direction is TrafficDirection.Outbound or TrafficDirection.Both)
                {
                    var outName = $"{RulePrefix}Rule_{rule.Id}_Out";
                    _adapter.AddOrReplaceRule(new ComFirewallRuleSpec(
                        Name: outName,
                        Description: $"Ratewall rule: {rule.Name}",
                        ApplicationName: rule.AppPath,
                        Protocol: comProtocol,
                        Direction: 2,
                        Action: comAction,
                        RemoteAddresses: remoteAddresses,
                        RemotePorts: rule.RemotePorts,
                        Enabled: true,
                        LocalPorts: rule.LocalPorts));
                    desiredNames.Add(outName);
                    applied++;
                }

                if (rule.Direction is TrafficDirection.Inbound or TrafficDirection.Both)
                {
                    var inName = $"{RulePrefix}Rule_{rule.Id}_In";
                    _adapter.AddOrReplaceRule(new ComFirewallRuleSpec(
                        Name: inName,
                        Description: $"Ratewall rule: {rule.Name}",
                        ApplicationName: rule.AppPath,
                        Protocol: comProtocol,
                        Direction: 1,
                        Action: comAction,
                        RemoteAddresses: remoteAddresses,
                        RemotePorts: rule.RemotePorts,
                        Enabled: true,
                        LocalPorts: rule.LocalPorts));
                    desiredNames.Add(inName);
                    applied++;
                }
            }

            foreach (var policy in appPolicies)
            {
                var blockedByFocus = activeProfile == FirewallProfileKind.Focus
                    && policy.IsDistractionApp
                    && policy.Action != AppDefaultAction.Allow;
                var shouldBlock = policy.Action == AppDefaultAction.Block || blockedByFocus;
                if (!shouldBlock)
                {
                    continue;
                }

                if (IsSelfProcessPath(policy.AppPath, selfNormalized))
                {
                    skipped++;
                    continue;
                }

                // [F-08] Deterministic SHA-256 rule ID (string.GetHashCode is randomized per .NET process).
                var stableId = ComputeDeterministicAppId(policy.AppPath);
                var appRuleName = $"{RulePrefix}App_{stableId}_Out";
                var description = blockedByFocus && policy.Action != AppDefaultAction.Block
                    ? $"Ratewall Focus-blocked distraction app: {policy.AppName}"
                    : $"Ratewall blocked app: {policy.AppName}";
                _adapter.AddOrReplaceRule(new ComFirewallRuleSpec(
                    Name: appRuleName,
                    Description: description,
                    ApplicationName: policy.AppPath,
                    Protocol: 256,
                    Direction: 2,
                    Action: 0,
                    RemoteAddresses: safetyOptions.ExemptLanTraffic ? PublicInternetIpv4AndIpv6 : null,
                    RemotePorts: null,
                    Enabled: true));
                desiredNames.Add(appRuleName);
                applied++;
            }

            // Phase 2: remove only stale Ratewall_* rules no longer in desiredNames.
            foreach (var oldName in existingNames)
            {
                if (!desiredNames.Contains(oldName))
                {
                    _adapter.RemoveRule(oldName);
                }
            }

            _logger?.Info("ComFirewall", $"Synced {applied} Ratewall_* rules via HNetCfg.FwPolicy2 (skipped={skipped}, DefaultOutboundPolicy untouched).");
            return new FirewallSyncResult(true, applied, skipped, $"Applied {applied} Ratewall_* rules to Windows Firewall.");
        }
        catch (Exception ex)
        {
            _logger?.Error("ComFirewall", $"Failed to sync Windows Firewall rules: {ex.Message}", ex);
            return new FirewallSyncResult(false, 0, 0, $"Windows Firewall COM error: {ex.Message}");
        }
    }

    public int CleanupAllRatewallRules()
    {
        try
        {
            var removed = _adapter.RemoveAllRatewallRules();
            _logger?.Info("ComFirewall", $"Cleaned up {removed} Ratewall_* Windows Firewall rules.");
            return removed;
        }
        catch (Exception ex)
        {
            _logger?.Warn("ComFirewall", $"Cleanup error: {ex.Message}", ex);
            return 0;
        }
    }

    public static string ComputeDeterministicAppId(string appPath)
    {
        var normalized = SqliteTrafficStore.NormalizeAppPath(appPath);
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(normalized));
        return Convert.ToHexString(hash.AsSpan(0, 6)); // 12 uppercase hex chars
    }

    private static bool IsSelfProcessPath(string? candidate, string? selfNormalized)
    {
        if (string.IsNullOrWhiteSpace(candidate) || string.IsNullOrWhiteSpace(selfNormalized))
        {
            return false;
        }

        return string.Equals(
            SqliteTrafficStore.NormalizeAppPath(candidate),
            selfNormalized,
            StringComparison.Ordinal);
    }
}
