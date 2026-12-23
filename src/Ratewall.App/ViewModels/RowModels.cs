using System.Windows.Media;
using Ratewall.Core.Alerts;
using Ratewall.Core.Firewall;
using Ratewall.Core.Networking;
using Ratewall.Core.Shaping;
using Ratewall.Core.Storage.Models;
using Ratewall.Platform.Windows.Adapters;
using Ratewall.Platform.Windows.Connections;
using Ratewall.Platform.Windows.Processes;

namespace Ratewall.App.ViewModels;

public enum NavPage
{
    Dashboard = 0,
    Apps = 1,
    Connections = 2,
    Firewall = 3,
    Limiter = 4,
    History = 5,
    Alerts = 6,
    Settings = 7
}

public sealed record AdapterOption(ulong? InterfaceLuid, string DisplayName, AdapterCategory? Category, bool IsUp)
{
    public static readonly AdapterOption AllPhysical =
        new(null, "All Physical Adapters (No VPN Double-Count)", null, true);

    public override string ToString() => DisplayName;
}

public sealed record SpeedPresetOption(string Label, long BytesPerSec)
{
    public override string ToString() => Label;
}

public sealed class AppRowViewModel : ObservableObject
{
    private string _pidSummary = string.Empty;
    private int _activeConnections;
    private int _establishedConnections;
    private string _liveSpeedText = string.Empty;
    private string _sessionUsageText = string.Empty;
    private long _sessionTotalBytes;
    private bool _isProxyOrVpn;
    private string _proxyTooltip = string.Empty;
    private ImageSource? _icon;
    private AppDefaultAction _action;
    private long _downloadLimitBps;
    private long _uploadLimitBps;
    private bool _isPriority;
    private bool _isDistraction;
    private string _actionBadge = "Default";
    private string _downloadCapText = "Unlimited";
    private string _uploadCapText = "Unlimited";
    private string _enforcementHint = "Policy Only";

    public string RowKey { get; init; } = string.Empty;
    public required string AppKey { get; init; }
    public required string ProcessName { get; init; }
    public required string PolicyPath { get; init; }
    public required string DisplayPath { get; init; }
    public required bool IsAccessDenied { get; init; }

    public required string PidSummary
    {
        get => _pidSummary;
        set => SetProperty(ref _pidSummary, value);
    }

    public required int ActiveConnections
    {
        get => _activeConnections;
        set => SetProperty(ref _activeConnections, value);
    }

    public required int EstablishedConnections
    {
        get => _establishedConnections;
        set => SetProperty(ref _establishedConnections, value);
    }

    public required string LiveSpeedText
    {
        get => _liveSpeedText;
        set => SetProperty(ref _liveSpeedText, value);
    }

    public required string SessionUsageText
    {
        get => _sessionUsageText;
        set => SetProperty(ref _sessionUsageText, value);
    }

    public long SessionTotalBytes
    {
        get => _sessionTotalBytes;
        set => SetProperty(ref _sessionTotalBytes, value);
    }

    public required bool IsProxyOrVpn
    {
        get => _isProxyOrVpn;
        set => SetProperty(ref _isProxyOrVpn, value);
    }

    public string ProxyTooltip
    {
        get => _proxyTooltip;
        set => SetProperty(ref _proxyTooltip, value);
    }

    public ImageSource? Icon
    {
        get => _icon;
        set => SetProperty(ref _icon, value);
    }

    public AppDefaultAction Action
    {
        get => _action;
        set
        {
            if (SetProperty(ref _action, value))
            {
                RaisePropertyChanged(nameof(IsAllowActive));
                RaisePropertyChanged(nameof(IsBlockActive));
            }
        }
    }

    public long DownloadLimitBps
    {
        get => _downloadLimitBps;
        set
        {
            if (SetProperty(ref _downloadLimitBps, value))
            {
                RaisePropertyChanged(nameof(IsCap500KActive));
                RaisePropertyChanged(nameof(IsCap1MActive));
                RaisePropertyChanged(nameof(IsCapCustomDlActive));
                RaisePropertyChanged(nameof(IsUnlimitedActive));
            }
        }
    }

    public long UploadLimitBps
    {
        get => _uploadLimitBps;
        set
        {
            if (SetProperty(ref _uploadLimitBps, value))
            {
                RaisePropertyChanged(nameof(IsCapUlActive));
                RaisePropertyChanged(nameof(IsUnlimitedActive));
            }
        }
    }

    public bool IsPriority
    {
        get => _isPriority;
        set => SetProperty(ref _isPriority, value);
    }

    public bool IsDistraction
    {
        get => _isDistraction;
        set => SetProperty(ref _isDistraction, value);
    }

    public string ActionBadge
    {
        get => _actionBadge;
        set => SetProperty(ref _actionBadge, value);
    }

    public string DownloadCapText
    {
        get => _downloadCapText;
        set => SetProperty(ref _downloadCapText, value);
    }

    public string UploadCapText
    {
        get => _uploadCapText;
        set => SetProperty(ref _uploadCapText, value);
    }

    public string EnforcementHint
    {
        get => _enforcementHint;
        set => SetProperty(ref _enforcementHint, value);
    }

    public bool IsAllowActive => _action == AppDefaultAction.Allow;
    public bool IsBlockActive => _action == AppDefaultAction.Block;
    public bool IsCap500KActive => _downloadLimitBps == 512_000L;
    public bool IsCap1MActive => _downloadLimitBps == 1_048_576L;
    public bool IsCapCustomDlActive => _downloadLimitBps > 0 && _downloadLimitBps != 512_000L && _downloadLimitBps != 1_048_576L;
    public bool IsCapUlActive => _uploadLimitBps > 0;
    public bool IsUnlimitedActive => _downloadLimitBps == 0 && _uploadLimitBps == 0;

    public void ApplyFrom(AppRowViewModel source)
    {
        PidSummary = source.PidSummary;
        ActiveConnections = source.ActiveConnections;
        EstablishedConnections = source.EstablishedConnections;
        LiveSpeedText = source.LiveSpeedText;
        SessionUsageText = source.SessionUsageText;
        SessionTotalBytes = source.SessionTotalBytes;
        IsProxyOrVpn = source.IsProxyOrVpn;
        ProxyTooltip = source.ProxyTooltip;
        if (source.Icon is not null)
        {
            Icon = source.Icon;
        }

        Action = source.Action;
        DownloadLimitBps = source.DownloadLimitBps;
        UploadLimitBps = source.UploadLimitBps;
        IsPriority = source.IsPriority;
        IsDistraction = source.IsDistraction;
        ActionBadge = source.ActionBadge;
        DownloadCapText = source.DownloadCapText;
        UploadCapText = source.UploadCapText;
        EnforcementHint = source.EnforcementHint;
    }
}

public sealed record ConnectionRowViewModel(
    LiveConnectionEntry Entry,
    string AppLabel,
    string ProtocolLabel,
    string IpVersionLabel,
    string State,
    string LocalEndpoint,
    string RemoteEndpoint,
    string ReverseDnsDisplay,
    string BytesDisplay,
    bool IsSharedCdn,
    string CdnProvider,
    string CdnWarningText,
    bool IsProxyOrVpn,
    string VerdictBadge,
    string GeoIpDisplay = "—",
    string GeoIpTooltip = "",
    long TotalBytes = -1);

public sealed record FirewallRuleRowViewModel(
    FirewallRule Rule,
    string ActionText,
    string DirectionText,
    string ProtocolText,
    string ScopeText,
    string TargetAppText,
    string RemoteFilterText,
    string EnabledText);

public sealed record AskPromptRowViewModel(
    AskPromptItem Item,
    string AppName,
    string AppPath,
    string RemainingSecondsText,
    string FallbackText);

public sealed class LimiterPresetViewModel : ObservableObject
{
    private long _downloadKbPerSec;
    private long _uploadKbPerSec;
    private string _downloadKbText = "0";
    private string _uploadKbText = "0";
    private bool _isActive;

    public required string Key { get; init; }
    public required string DisplayName { get; init; }
    public required string Description { get; init; }
    public required long RecommendedDownloadKbPerSec { get; init; }
    public required long RecommendedUploadKbPerSec { get; init; }
    public Action<LimiterPresetViewModel>? OnValuesChanged { get; init; }

    public long DownloadKbPerSec
    {
        get => _downloadKbPerSec;
        set
        {
            var clamped = Math.Max(0, value);
            var changed = SetProperty(ref _downloadKbPerSec, clamped);
            SetProperty(ref _downloadKbText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(DownloadKbText));
            if (changed)
            {
                RaisePropertyChanged(nameof(SummaryBadge));
                OnValuesChanged?.Invoke(this);
            }
        }
    }

    public long UploadKbPerSec
    {
        get => _uploadKbPerSec;
        set
        {
            var clamped = Math.Max(0, value);
            var changed = SetProperty(ref _uploadKbPerSec, clamped);
            SetProperty(ref _uploadKbText, clamped.ToString(System.Globalization.CultureInfo.InvariantCulture), nameof(UploadKbText));
            if (changed)
            {
                RaisePropertyChanged(nameof(SummaryBadge));
                OnValuesChanged?.Invoke(this);
            }
        }
    }

    public string DownloadKbText
    {
        get => _downloadKbText;
        set
        {
            if (SetProperty(ref _downloadKbText, value ?? string.Empty) &&
                long.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= 0)
            {
                if (SetProperty(ref _downloadKbPerSec, parsed, nameof(DownloadKbPerSec)))
                {
                    RaisePropertyChanged(nameof(SummaryBadge));
                    OnValuesChanged?.Invoke(this);
                }
            }
        }
    }

    public string UploadKbText
    {
        get => _uploadKbText;
        set
        {
            if (SetProperty(ref _uploadKbText, value ?? string.Empty) &&
                long.TryParse((value ?? string.Empty).Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsed) &&
                parsed >= 0)
            {
                if (SetProperty(ref _uploadKbPerSec, parsed, nameof(UploadKbPerSec)))
                {
                    RaisePropertyChanged(nameof(SummaryBadge));
                    OnValuesChanged?.Invoke(this);
                }
            }
        }
    }

    public bool IsActive
    {
        get => _isActive;
        set => SetProperty(ref _isActive, value);
    }

    public string SummaryBadge => $"DL: {FormatKb(_downloadKbPerSec)} · UL: {FormatKb(_uploadKbPerSec)}";
    public string RecommendedHint => $"Recommended: DL {FormatKb(RecommendedDownloadKbPerSec)} · UL {FormatKb(RecommendedUploadKbPerSec)}";

    public void SetValuesSilently(long dlKb, long ulKb)
    {
        var clampedDl = Math.Max(0, dlKb);
        var clampedUl = Math.Max(0, ulKb);
        _downloadKbPerSec = clampedDl;
        _uploadKbPerSec = clampedUl;
        _downloadKbText = clampedDl.ToString(System.Globalization.CultureInfo.InvariantCulture);
        _uploadKbText = clampedUl.ToString(System.Globalization.CultureInfo.InvariantCulture);
        RaisePropertyChanged(nameof(DownloadKbPerSec));
        RaisePropertyChanged(nameof(UploadKbPerSec));
        RaisePropertyChanged(nameof(DownloadKbText));
        RaisePropertyChanged(nameof(UploadKbText));
        RaisePropertyChanged(nameof(SummaryBadge));
    }

    public void NormalizeInputs()
    {
        var dl = long.TryParse(_downloadKbText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsedDl) && parsedDl >= 0
            ? parsedDl
            : _downloadKbPerSec;
        var ul = long.TryParse(_uploadKbText.Trim(), System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var parsedUl) && parsedUl >= 0
            ? parsedUl
            : _uploadKbPerSec;
        var changed = dl != _downloadKbPerSec || ul != _uploadKbPerSec;
        SetValuesSilently(dl, ul);
        if (changed)
        {
            OnValuesChanged?.Invoke(this);
        }
    }

    private static string FormatKb(long kb) => kb <= 0 ? "Unlimited" : $"{kb} KB/s";
}

public sealed record LimiterAppRowViewModel(
    string AppName,
    string AppPath,
    string ActualDownloadText,
    string DownloadLimitText,
    double DownloadFillPercent,
    string ActualUploadText,
    string UploadLimitText,
    double UploadFillPercent,
    bool IsPriority,
    string PriorityText,
    long DelayedPackets,
    long DroppedPackets);

public sealed record TopAppUsageRowViewModel(
    string AppName,
    string AppPath,
    string RxText,
    string TxText,
    string TotalText,
    double SharePercent);

public sealed record QuotaRowViewModel(
    TrafficQuota Quota,
    string ScopeText,
    string PeriodText,
    string UsageText,
    double PercentUsed,
    QuotaAlertLevel Level,
    string LevelText);

public sealed record AlertTimelineRowViewModel(
    AlertTimelineEntry Entry,
    string TimeText,
    string SeverityBadge,
    string CategoryText,
    string Title,
    string Details);
