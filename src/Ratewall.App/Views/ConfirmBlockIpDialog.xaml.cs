using System.Net;
using System.Windows;
using Ratewall.App.Services;
using Ratewall.Core.Engine;
using Ratewall.Core.Networking;

namespace Ratewall.App.Views;

public partial class ConfirmBlockIpDialog : Window
{
    public ConfirmBlockIpDialog(
        IPAddress ip,
        string? reverseDns,
        CdnBlockRisk risk,
        EngineOperatingMode operatingMode = EngineOperatingMode.MonitoringOnly)
    {
        InitializeComponent();
        IpTextBlock.Text = string.IsNullOrWhiteSpace(reverseDns) ? ip.ToString() : $"{ip}  ({reverseDns})";

        if (risk.IsSharedCdnOrCritical)
        {
            CdnWarningBox.Visibility = Visibility.Visible;
            CdnTitleText.Text = $"Shared CDN Warning — {risk.ProviderName}";
            CdnBodyText.Text = risk.WarningMessage;
        }

        ModeNoteText.Text = operatingMode switch
        {
            EngineOperatingMode.NetshFirewall =>
                "Windows Firewall Mode: This rule is saved locally and synced to Windows Firewall (Ratewall_* prefix only). Default Outbound Policy is never modified.",
            EngineOperatingMode.ActiveFilterAndShaper =>
                "Active Filter + Shaper Mode: This rule is saved locally and enforced immediately by the live WinDivert engine.",
            EngineOperatingMode.DryRun =>
                "DRY-RUN Mode: This rule is saved locally and simulated in-memory. Windows Firewall is not modified.",
            _ =>
                "Monitoring Only Mode: This rule is saved to Ratewall's local Policy Store only. Switch to Windows Firewall or Active Filter + Shaper mode to enforce it on Windows."
        };

        Loaded += (_, _) => ThemeManager.ApplyTitleBarTheme(this, ThemeManager.IsDarkTheme);
    }

    private void OnConfirmClick(object sender, RoutedEventArgs e) => DialogResult = true;

    private void OnCancelClick(object sender, RoutedEventArgs e) => DialogResult = false;
}
