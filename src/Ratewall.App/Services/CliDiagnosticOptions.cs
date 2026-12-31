namespace Ratewall.App.Services;

/// <summary>
/// [V6-02] Centralized single-pass parser for Ratewall CLI diagnostic flags so flag names live in one place
/// and cannot drift between single-instance detection and startup dispatch.
/// </summary>
public sealed record CliDiagnosticOptions(
    bool SmokeTest,
    bool WinDivertSelfTest,
    bool ControlledLiveTest,
    bool Phase5SelfTest,
    bool FullLiveTest,
    bool StartMinimized = false)
{
    public const string FlagSmokeTest = "--smoke-test";
    public const string FlagWinDivertSelfTest = "--windivert-selftest";
    public const string FlagControlledLiveTest = "--controlled-live-test";
    public const string FlagPhase5SelfTest = "--phase5-selftest";
    public const string FlagFullLiveTest = "--full-live-test";
    public const string FlagMinimized = "--minimized";

    public static readonly IReadOnlyList<string> AllFlags =
    [
        FlagSmokeTest,
        FlagWinDivertSelfTest,
        FlagControlledLiveTest,
        FlagPhase5SelfTest,
        FlagFullLiveTest
    ];

    public bool IsAnyDiagnosticRun =>
        SmokeTest || WinDivertSelfTest || ControlledLiveTest || Phase5SelfTest || FullLiveTest;

    public static CliDiagnosticOptions Parse(IEnumerable<string>? args)
    {
        var smokeTest = false;
        var winDivertSelfTest = false;
        var controlledLiveTest = false;
        var phase5SelfTest = false;
        var fullLiveTest = false;
        var startMinimized = false;

        if (args is not null)
        {
            foreach (var arg in args)
            {
                if (string.Equals(arg, FlagSmokeTest, StringComparison.OrdinalIgnoreCase))
                {
                    smokeTest = true;
                }
                else if (string.Equals(arg, FlagWinDivertSelfTest, StringComparison.OrdinalIgnoreCase))
                {
                    winDivertSelfTest = true;
                }
                else if (string.Equals(arg, FlagControlledLiveTest, StringComparison.OrdinalIgnoreCase))
                {
                    controlledLiveTest = true;
                }
                else if (string.Equals(arg, FlagPhase5SelfTest, StringComparison.OrdinalIgnoreCase))
                {
                    phase5SelfTest = true;
                }
                else if (string.Equals(arg, FlagFullLiveTest, StringComparison.OrdinalIgnoreCase))
                {
                    fullLiveTest = true;
                }
                else if (string.Equals(arg, FlagMinimized, StringComparison.OrdinalIgnoreCase))
                {
                    startMinimized = true;
                }
            }
        }

        return new CliDiagnosticOptions(
            SmokeTest: smokeTest,
            WinDivertSelfTest: winDivertSelfTest,
            ControlledLiveTest: controlledLiveTest,
            Phase5SelfTest: phase5SelfTest,
            FullLiveTest: fullLiveTest,
            StartMinimized: startMinimized);
    }
}
