using System.Net;
using System.Net.Sockets;
using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Platform.Windows.Diagnostics;

namespace Ratewall.Platform.Windows.WinDivert;

public sealed record WinDivertSelfTestReport(
    bool VerificationPassed,
    bool Error87Verified,
    bool KernelSniffExecuted,
    bool LoopbackAddressAndPidVerified,
    bool SilentWatchdogVerified,
    int OrphanedRatewallRulesAfterTest,
    int InvalidFilterErrorCode,
    int NonAdminErrorCode,
    string Summary);

/// <summary>
/// Safe, strictly read-only (SNIFF | RECV_ONLY) WinDivert 2.2.2-A self-test runner.
/// Never blocks packets, never modifies traffic, and never writes Windows Firewall rules.
/// </summary>
public static class WinDivertSelfTestRunner
{
    public static WinDivertSelfTestReport RunSafeSelfTest(
        string directory,
        bool isElevated,
        IRatewallLogger? logger = null)
    {
        var verification = WinDivertBinaryVerifier.VerifyDirectory(directory);
        if (!verification.IsVerified)
        {
            return new WinDivertSelfTestReport(
                false, false, false, false, false, 0, 0, 0,
                $"Binary verification failed: {verification.Message}");
        }

        if (!DynamicWinDivertNativeApi.TryLoadFromDirectory(directory, out var api, out var loadErr) || api is null)
        {
            return new WinDivertSelfTestReport(
                true, false, false, false, false, 0, 0, 0,
                $"Load failed: {loadErr}");
        }

        using (api)
        {
            // 1. [F-05] Deliberately invalid filter MUST return Win32 error 87 (ERROR_INVALID_PARAMETER).
            var invalidHandle = api.Open(
                "invalid_filter_syntax_$$$",
                WinDivertLayer.Network,
                0,
                WinDivertFlags.Sniff | WinDivertFlags.RecvOnly,
                out var invalidErr);
            if (invalidHandle != nint.Zero && invalidHandle != DynamicWinDivertNativeApi.InvalidHandleValue)
            {
                api.Close(invalidHandle);
            }

            var err87Ok = invalidErr == 87;
            logger?.Info("WinDivertSelfTest", $"Invalid filter Open returned Win32 error={invalidErr} (expected 87).");

            if (!isElevated)
            {
                var denyHandle = api.Open(
                    "loopback",
                    WinDivertLayer.Network,
                    0,
                    WinDivertFlags.Sniff | WinDivertFlags.RecvOnly,
                    out var nonAdminErr);
                if (denyHandle != nint.Zero && denyHandle != DynamicWinDivertNativeApi.InvalidHandleValue)
                {
                    api.Close(denyHandle);
                }

                var msg =
                    $"User-mode checks complete: [S-02] Verified (SHA-256 + WinVerifyTrust), [F-05] Invalid filter={invalidErr} (expected 87), Non-Admin Open={nonAdminErr} ({WinDivertErrorTranslator.Describe(nonAdminErr)}). Run as Administrator for kernel FLOW/Loopback Sniff & 3.2s silence test.";
                logger?.Info("WinDivertSelfTest", msg);
                return new WinDivertSelfTestReport(
                    true, err87Ok, false, false, false, 0, invalidErr, nonAdminErr, msg);
            }

            // 2. Elevated read-only kernel SNIFF | RECV_ONLY loopback & PID mapping test
            var flowHandle = api.Open(
                "true",
                WinDivertLayer.Flow,
                0,
                WinDivertFlags.Sniff | WinDivertFlags.RecvOnly,
                out var flowErr);
            if (flowHandle == nint.Zero || flowHandle == DynamicWinDivertNativeApi.InvalidHandleValue)
            {
                var msg = $"Verified [S-02] & [F-05] ({invalidErr}), but FLOW Sniff open failed: {WinDivertErrorTranslator.Describe(flowErr)}";
                logger?.Warn("WinDivertSelfTest", msg);
                return new WinDivertSelfTestReport(true, err87Ok, false, false, false, 0, invalidErr, flowErr, msg);
            }

            var pidVerified = false;
            var watchdogOk = false;

            try
            {
                using var listener = new TcpListener(IPAddress.Loopback, 0);
                listener.Start();
                var port = ((IPEndPoint)listener.LocalEndpoint).Port;

                var connectTask = Task.Run(() =>
                {
                    using var client = new TcpClient();
                    client.Connect(IPAddress.Loopback, port);
                    using var accepted = listener.AcceptTcpClient();
                });

                Span<byte> dummy = stackalloc byte[16];
                var myPid = Environment.ProcessId;
                var deadline = DateTime.UtcNow.AddSeconds(2);
                while (DateTime.UtcNow < deadline && !pidVerified)
                {
                    if (api.Recv(flowHandle, dummy, out _, out var addr, out _))
                    {
                        if (addr.Flow.ProcessId == myPid &&
                            (addr.Flow.LocalPort == port || addr.Flow.RemotePort == port))
                        {
                            var local = addr.Flow.DecodeLocalAddress(addr.IPv6);
                            var remote = addr.Flow.DecodeRemoteAddress(addr.IPv6);
                            pidVerified = IPAddress.IsLoopback(local) && IPAddress.IsLoopback(remote);
                        }
                    }
                }

                connectTask.Wait(TimeSpan.FromSeconds(1));
                listener.Stop();

                // 3. [F-01] Silent blocking wait >3.2s with pacer heartbeat MUST NOT trigger Fail-Open.
                var failOpenFired = false;
                var wd = new FailOpenWatchdog(_ => failOpenFired = true, TimeSpan.FromSeconds(3));
                wd.Engage();
                var silenceEnd = DateTime.UtcNow.AddMilliseconds(3200);
                while (DateTime.UtcNow < silenceEnd)
                {
                    wd.RecordHeartbeat(queueDepth: 0, queueProgressToken: 0);
                    wd.EvaluateHealth();
                    Thread.Sleep(50);
                }

                watchdogOk = !failOpenFired;
                wd.Disengage();
            }
            finally
            {
                api.Shutdown(flowHandle, WinDivertShutdownHow.Both);
                api.Close(flowHandle);
            }

            var fwAudit = new WindowsEnvironmentAuditor(logger).ReadWindowsFirewallAudit(forceRefresh: true);
            var summary =
                $"Kernel Sniff self-test complete: [S-02]=OK, [F-05]={invalidErr} (expected 87), LoopbackPID={pidVerified}, SilenceWatchdog={watchdogOk}, Ratewall_*={fwAudit.OrphanedRatewallRuleNames.Count}.";
            logger?.Info("WinDivertSelfTest", summary);

            return new WinDivertSelfTestReport(
                true, err87Ok, true, pidVerified, watchdogOk,
                fwAudit.OrphanedRatewallRuleNames.Count, invalidErr, 0, summary);
        }
    }
}
