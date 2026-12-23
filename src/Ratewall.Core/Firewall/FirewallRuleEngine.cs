using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;
using Ratewall.Core.Storage.Models;

namespace Ratewall.Core.Firewall;

public enum DecisionSource
{
    ProtectedExemption = 0,
    PanicMode = 1,
    FirewallRule = 2,
    AppPolicy = 3,
    AskQueue = 4,
    ProfileDefault = 5
}

public sealed record FirewallDecision(
    RuleAction Action,
    DecisionSource Source,
    string Reason,
    string? MatchedRuleId = null,
    ExemptionReason ExemptionReason = ExemptionReason.None);

public sealed class FirewallRuleEngine
{
    private readonly Lock _sync = new();
    private readonly SafetyPolicyGuard _safetyGuard;
    private readonly AskNewAppQueue _askQueue;
    private readonly IRatewallLogger? _logger;

    private readonly List<CompiledRule> _rules = [];
    private readonly Dictionary<string, AppPolicy> _appPolicies = new(StringComparer.Ordinal);

    private FirewallProfileKind _activeProfile = FirewallProfileKind.Normal;
    private FirewallProfileKind? _profileBeforePanic;
    private bool _isPanicMode;

    public bool AskOnNewAppEnabled { get; set; }

    public FirewallProfileKind ActiveProfile
    {
        get
        {
            lock (_sync)
            {
                return _activeProfile;
            }
        }
    }

    public bool IsPanicMode
    {
        get
        {
            lock (_sync)
            {
                return _isPanicMode;
            }
        }
    }

    public AskNewAppQueue AskQueue => _askQueue;
    public SafetyPolicyGuard SafetyGuard => _safetyGuard;

    public FirewallRuleEngine(
        SafetyPolicyGuard? safetyGuard = null,
        AskNewAppQueue? askQueue = null,
        IRatewallLogger? logger = null)
    {
        _safetyGuard = safetyGuard ?? new SafetyPolicyGuard();
        _askQueue = askQueue ?? new AskNewAppQueue(logger: logger);
        _logger = logger;
    }

    public void SetProfile(FirewallProfileKind profile)
    {
        lock (_sync)
        {
            if (_isPanicMode)
            {
                _profileBeforePanic = profile;
                return;
            }

            _activeProfile = profile;
        }

        _logger?.Info("Firewall", $"Switched active profile to {profile}.");
    }

    public void ActivatePanicBlockInternet()
    {
        lock (_sync)
        {
            if (_isPanicMode)
            {
                return;
            }

            _profileBeforePanic = _activeProfile;
            _isPanicMode = true;
        }

        _logger?.Warn("Firewall", "Panic / Block Internet activated. Critical base protocols remain protected.");
    }

    public void RestoreFromPanic()
    {
        FirewallProfileKind restored;
        lock (_sync)
        {
            if (!_isPanicMode)
            {
                return;
            }

            restored = _profileBeforePanic ?? FirewallProfileKind.Normal;
            _activeProfile = restored;
            _profileBeforePanic = null;
            _isPanicMode = false;
        }

        _logger?.Info("Firewall", $"Restored from Panic mode back to profile {restored}.");
    }

    public void ReplaceRules(IEnumerable<FirewallRule> rules)
    {
        ArgumentNullException.ThrowIfNull(rules);
        var compiled = new List<CompiledRule>();
        foreach (var rule in rules)
        {
            if (!rule.IsEnabled)
            {
                continue;
            }

            // [F-09] Per-rule try/catch ensures one corrupted DB rule never breaks loading all valid rules.
            try
            {
                compiled.Add(CompiledRule.Compile(rule));
            }
            catch (Exception ex)
            {
                _logger?.Warn("Firewall", $"Skipping invalid rule '{rule.Name}' (id={rule.Id}): {ex.Message}");
            }
        }

        // Sort by ascending priority; within same priority, Block precedes Allow (Block > Allow).
        compiled.Sort(static (a, b) =>
        {
            var p = a.Rule.Priority.CompareTo(b.Rule.Priority);
            if (p != 0)
            {
                return p;
            }

            return b.Rule.Action.CompareTo(a.Rule.Action);
        });

        lock (_sync)
        {
            _rules.Clear();
            _rules.AddRange(compiled);
        }
    }

    public void ReplaceAppPolicies(IEnumerable<AppPolicy> policies)
    {
        ArgumentNullException.ThrowIfNull(policies);
        lock (_sync)
        {
            _appPolicies.Clear();
            foreach (var policy in policies)
            {
                _appPolicies[SqliteTrafficStore.NormalizeAppPath(policy.AppPath)] = policy;
            }
        }
    }

    public void SetAppPolicy(AppPolicy policy)
    {
        ArgumentNullException.ThrowIfNull(policy);
        lock (_sync)
        {
            _appPolicies[SqliteTrafficStore.NormalizeAppPath(policy.AppPath)] = policy;
        }
    }

    public FirewallDecision Evaluate(PacketFlowMetadata packet)
    {
        ArgumentNullException.ThrowIfNull(packet);

        bool panic;
        FirewallProfileKind profile;
        lock (_sync)
        {
            panic = _isPanicMode;
            profile = _activeProfile;
        }

        var strictOrPanic = panic || profile == FirewallProfileKind.Strict;

        // 1. Mandatory protected exemptions (self, DHCPv4/v6, ICMPv6, loopback, multicast, proxy ports, LAN, optional DNS).
        var exemption = _safetyGuard.Evaluate(packet, strictOrPanic);
        if (exemption.IsExempt)
        {
            return new FirewallDecision(
                RuleAction.Allow,
                DecisionSource.ProtectedExemption,
                exemption.Description,
                ExemptionReason: exemption.Reason);
        }

        // 2. Panic / Block Internet.
        if (panic)
        {
            return new FirewallDecision(
                RuleAction.Block,
                DecisionSource.PanicMode,
                "Blocked by Panic / Block Internet mode.");
        }

        var normalizedApp = SqliteTrafficStore.NormalizeAppPath(packet.AppPath);
        CompiledRule? matchedRule = null;
        AppPolicy? appPolicy;

        lock (_sync)
        {
            for (var i = 0; i < _rules.Count; i++)
            {
                if (_rules[i].Matches(packet, normalizedApp))
                {
                    matchedRule = _rules[i];
                    break;
                }
            }

            _appPolicies.TryGetValue(normalizedApp, out appPolicy);
        }

        // 3. Explicit Firewall Rule (Block > Allow at equal priority).
        if (matchedRule is not null)
        {
            return new FirewallDecision(
                matchedRule.Rule.Action,
                DecisionSource.FirewallRule,
                $"Matched rule '{matchedRule.Rule.Name}' (priority={matchedRule.Rule.Priority}).",
                matchedRule.Rule.Id);
        }

        // 4. Explicit App Policy.
        if (appPolicy is not null && appPolicy.Action != AppDefaultAction.Default)
        {
            var action = appPolicy.Action == AppDefaultAction.Block ? RuleAction.Block : RuleAction.Allow;
            return new FirewallDecision(
                action,
                DecisionSource.AppPolicy,
                $"Matched app policy ({appPolicy.Action}) for '{appPolicy.AppName}'.");
        }

        // 5. Ask on New App (only for unknown apps with no explicit rule or policy).
        if (AskOnNewAppEnabled && !string.IsNullOrWhiteSpace(packet.AppPath))
        {
            var askResult = _askQueue.GetOrEnqueue(packet, out _);
            return askResult switch
            {
                AskResolution.BlockPermanent or AskResolution.BlockSessionOnly =>
                    new FirewallDecision(RuleAction.Block, DecisionSource.AskQueue, $"Blocked by Ask decision ({askResult})."),
                AskResolution.TemporarySessionDeny =>
                    new FirewallDecision(RuleAction.Block, DecisionSource.AskQueue, "Temporary session deny (fail-closed) after Ask timeout."),
                AskResolution.TemporarySessionAllow =>
                    new FirewallDecision(RuleAction.Allow, DecisionSource.AskQueue, "Temporary session allow after Ask timeout."),
                AskResolution.AllowPermanent or AskResolution.AllowSessionOnly =>
                    new FirewallDecision(RuleAction.Allow, DecisionSource.AskQueue, $"Allowed by Ask decision ({askResult})."),
                _ =>
                    // Fail-open while prompt is pending within its bounded timeout window.
                    new FirewallDecision(RuleAction.Allow, DecisionSource.AskQueue, "Awaiting user Ask decision (bounded timeout active).")
            };
        }

        // 6. Active Profile default behavior.
        if (profile == FirewallProfileKind.Focus && appPolicy is { IsDistractionApp: true })
        {
            return new FirewallDecision(
                RuleAction.Block,
                DecisionSource.ProfileDefault,
                "Blocked distraction app under Focus profile.");
        }

        if (profile == FirewallProfileKind.Strict)
        {
            return new FirewallDecision(
                RuleAction.Block,
                DecisionSource.ProfileDefault,
                "Blocked unlisted app under Strict profile.");
        }

        return new FirewallDecision(
            RuleAction.Allow,
            DecisionSource.ProfileDefault,
            $"Allowed by {profile} profile default.");
    }

    private sealed class CompiledRule
    {
        public FirewallRule Rule { get; }
        private readonly string? _normalizedAppPath;
        private readonly IpCidrPrefix? _remoteCidr;
        private readonly PortRange[]? _remotePortRanges;
        private readonly PortRange[]? _localPortRanges;

        private CompiledRule(
            FirewallRule rule,
            string? normalizedAppPath,
            IpCidrPrefix? remoteCidr,
            PortRange[]? remotePortRanges,
            PortRange[]? localPortRanges)
        {
            Rule = rule;
            _normalizedAppPath = normalizedAppPath;
            _remoteCidr = remoteCidr;
            _remotePortRanges = remotePortRanges;
            _localPortRanges = localPortRanges;
        }

        public static CompiledRule Compile(FirewallRule rule)
        {
            var appPath = string.IsNullOrWhiteSpace(rule.AppPath)
                ? null
                : SqliteTrafficStore.NormalizeAppPath(rule.AppPath);

            IpCidrPrefix? cidr = null;
            if (!string.IsNullOrWhiteSpace(rule.RemoteCidr))
            {
                cidr = IpCidrPrefix.Parse(rule.RemoteCidr);
            }

            PortRange[]? remotePorts = null;
            if (!string.IsNullOrWhiteSpace(rule.RemotePorts))
            {
                remotePorts = ParsePortRanges(rule.RemotePorts);
            }

            // [S-04] Support matching local ports (e.g. inbound RDP on LocalPort 3389).
            PortRange[]? localPorts = null;
            if (!string.IsNullOrWhiteSpace(rule.LocalPorts))
            {
                localPorts = ParsePortRanges(rule.LocalPorts);
            }

            return new CompiledRule(rule, appPath, cidr, remotePorts, localPorts);
        }

        public bool Matches(PacketFlowMetadata packet, string normalizedPacketApp)
        {
            if (Rule.Direction != TrafficDirection.Both && Rule.Direction != packet.Direction)
            {
                return false;
            }

            if (Rule.Protocol != RuleProtocol.Any && (int)Rule.Protocol != packet.IpProtocol)
            {
                return false;
            }

            if (_normalizedAppPath is not null &&
                !string.Equals(_normalizedAppPath, normalizedPacketApp, StringComparison.Ordinal))
            {
                return false;
            }

            if (Rule.Scope != NetworkScope.Any)
            {
                var isLan = SafetyPolicyGuard.IsLanOrLocalAddress(packet.RemoteAddress);
                if (Rule.Scope == NetworkScope.LanOnly && !isLan)
                {
                    return false;
                }

                if (Rule.Scope == NetworkScope.InternetOnly && isLan)
                {
                    return false;
                }
            }

            if (_remoteCidr.HasValue && !_remoteCidr.Value.Contains(packet.RemoteAddress))
            {
                return false;
            }

            if (_remotePortRanges is { Length: > 0 } && !MatchesAnyPort(_remotePortRanges, packet.RemotePort))
            {
                return false;
            }

            if (_localPortRanges is { Length: > 0 } && !MatchesAnyPort(_localPortRanges, packet.LocalPort))
            {
                return false;
            }

            return true;
        }

        private static bool MatchesAnyPort(PortRange[] ranges, int port)
        {
            for (var i = 0; i < ranges.Length; i++)
            {
                if (port >= ranges[i].Start && port <= ranges[i].End)
                {
                    return true;
                }
            }

            return false;
        }

        private static PortRange[] ParsePortRanges(string spec)
        {
            var tokens = spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var list = new List<PortRange>(tokens.Length);

            foreach (var token in tokens)
            {
                var dash = token.IndexOf('-');
                if (dash > 0)
                {
                    var start = int.Parse(token[..dash].Trim());
                    var end = int.Parse(token[(dash + 1)..].Trim());
                    ValidatePort(start);
                    ValidatePort(end);
                    if (end < start)
                    {
                        throw new FormatException($"Invalid port range '{token}'.");
                    }

                    list.Add(new PortRange(start, end));
                }
                else
                {
                    var port = int.Parse(token);
                    ValidatePort(port);
                    list.Add(new PortRange(port, port));
                }
            }

            return [.. list];
        }

        private static void ValidatePort(int port)
        {
            if (port is < 0 or > 65535)
            {
                throw new FormatException($"Port {port} is outside valid range 0..65535.");
            }
        }

        private readonly record struct PortRange(int Start, int End);
    }
}
