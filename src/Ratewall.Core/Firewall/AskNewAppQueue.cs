using Ratewall.Core.Logging;
using Ratewall.Core.Networking;
using Ratewall.Core.Storage;

namespace Ratewall.Core.Firewall;

public enum AskResolution
{
    Pending = 0,
    AllowPermanent = 1,
    BlockPermanent = 2,
    AllowSessionOnly = 3,
    BlockSessionOnly = 4,
    TemporarySessionAllow = 5,
    TemporarySessionDeny = 6
}

/// <summary>
/// [S-11] Controls what happens when an Ask-on-New-App prompt expires without user input.
/// Default is TemporarySessionAllow (fail-open for usability); TemporarySessionDeny enables fail-closed security.
/// </summary>
public enum AskTimeoutFallbackMode
{
    TemporarySessionAllow = 0,
    TemporarySessionDeny = 1
}

public sealed record AskPromptItem(
    string AppPath,
    string AppName,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset ExpiresUtc,
    PacketFlowMetadata SampleFlow);

public sealed record AskDecisionEvent(
    string AppPath,
    string AppName,
    AskResolution Resolution,
    bool TimedOut);

public sealed class AskNewAppQueue
{
    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(20);

    private readonly Lock _sync = new();
    private readonly TimeProvider _timeProvider;
    private readonly IRatewallLogger? _logger;
    private readonly Dictionary<string, AskPromptItem> _pending = new(StringComparer.Ordinal);
    private readonly Dictionary<string, AskResolution> _sessionDecisions = new(StringComparer.Ordinal);

    public TimeSpan Timeout { get; set; }
    public AskTimeoutFallbackMode TimeoutFallbackMode { get; set; } = AskTimeoutFallbackMode.TemporarySessionAllow;

    private AskResolution ResolveTimeoutFallback() =>
        TimeoutFallbackMode == AskTimeoutFallbackMode.TemporarySessionDeny
            ? AskResolution.TemporarySessionDeny
            : AskResolution.TemporarySessionAllow;

    public event EventHandler<AskDecisionEvent>? PromptTimedOut;
    public event EventHandler<AskPromptItem>? PromptEnqueued;

    public AskNewAppQueue(
        TimeSpan? timeout = null,
        TimeProvider? timeProvider = null,
        IRatewallLogger? logger = null)
    {
        Timeout = timeout ?? DefaultTimeout;
        if (Timeout <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(timeout), "Ask queue timeout must be positive.");
        }

        _timeProvider = timeProvider ?? TimeProvider.System;
        _logger = logger;
    }

    public AskResolution GetOrEnqueue(PacketFlowMetadata flow, out AskPromptItem? prompt)
    {
        ArgumentNullException.ThrowIfNull(flow);
        var key = SqliteTrafficStore.NormalizeAppPath(flow.AppPath);
        AskPromptItem? newlyEnqueued = null;
        AskDecisionEvent? timedOutEvent = null;

        lock (_sync)
        {
            var now = _timeProvider.GetUtcNow();
            if (_sessionDecisions.TryGetValue(key, out var existingDecision))
            {
                prompt = null;
                return existingDecision;
            }

            if (_pending.TryGetValue(key, out var existingPrompt))
            {
                if (now >= existingPrompt.ExpiresUtc)
                {
                    var fallback = ResolveTimeoutFallback();
                    _pending.Remove(key);
                    _sessionDecisions[key] = fallback;
                    timedOutEvent = new AskDecisionEvent(
                        existingPrompt.AppPath,
                        existingPrompt.AppName,
                        fallback,
                        TimedOut: true);
                    prompt = null;
                }
                else
                {
                    prompt = existingPrompt;
                    return AskResolution.Pending;
                }
            }
            else
            {
                var effectiveName = string.IsNullOrWhiteSpace(flow.AppName) ? Path.GetFileName(flow.AppPath) : flow.AppName;
                newlyEnqueued = new AskPromptItem(
                    AppPath: key,
                    AppName: effectiveName,
                    FirstSeenUtc: now,
                    ExpiresUtc: now + Timeout,
                    SampleFlow: flow);
                _pending[key] = newlyEnqueued;
                prompt = newlyEnqueued;
            }
        }

        if (timedOutEvent is not null)
        {
            LogAndNotifyTimeout(timedOutEvent);
            return timedOutEvent.Resolution;
        }

        if (newlyEnqueued is not null)
        {
            _logger?.Info("AskQueue", $"New app awaiting decision: '{newlyEnqueued.AppName}' (timeout={Timeout.TotalSeconds:0}s).");
            PromptEnqueued?.Invoke(this, newlyEnqueued);
        }

        return AskResolution.Pending;
    }

    public IReadOnlyList<AskDecisionEvent> SweepExpiredPrompts()
    {
        List<AskDecisionEvent>? expired = null;

        lock (_sync)
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var (key, item) in _pending.ToArray())
            {
                if (now >= item.ExpiresUtc)
                {
                    var fallback = ResolveTimeoutFallback();
                    _pending.Remove(key);
                    _sessionDecisions[key] = fallback;
                    expired ??= [];
                    expired.Add(new AskDecisionEvent(
                        item.AppPath,
                        item.AppName,
                        fallback,
                        TimedOut: true));
                }
            }
        }

        if (expired is null)
        {
            return [];
        }

        foreach (var evt in expired)
        {
            LogAndNotifyTimeout(evt);
        }

        return expired;
    }

    public bool ResolvePrompt(string appPath, AskResolution resolution)
    {
        if (resolution == AskResolution.Pending)
        {
            throw new ArgumentException("Resolution cannot be Pending.", nameof(resolution));
        }

        var key = SqliteTrafficStore.NormalizeAppPath(appPath);
        lock (_sync)
        {
            var removed = _pending.Remove(key);
            _sessionDecisions[key] = resolution;
            _logger?.Info("AskQueue", $"Resolved app '{key}' with {resolution} (wasPending={removed}).");
            return removed;
        }
    }

    public bool TryGetSessionDecision(string appPath, out AskResolution resolution)
    {
        var key = SqliteTrafficStore.NormalizeAppPath(appPath);
        lock (_sync)
        {
            return _sessionDecisions.TryGetValue(key, out resolution);
        }
    }

    public IReadOnlyList<AskPromptItem> GetPendingPrompts()
    {
        lock (_sync)
        {
            return [.. _pending.Values];
        }
    }

    public void ClearSessionDecisions()
    {
        lock (_sync)
        {
            _sessionDecisions.Clear();
            _pending.Clear();
        }
    }

    private void LogAndNotifyTimeout(AskDecisionEvent evt)
    {
        _logger?.Warn(
            "AskQueue",
            $"Ask prompt timed out for '{evt.AppName}' ({evt.AppPath}). Applied {evt.Resolution} (not persisted permanently).");
        PromptTimedOut?.Invoke(this, evt);
    }
}
