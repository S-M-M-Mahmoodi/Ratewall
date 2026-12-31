using System.Diagnostics;
using System.Security;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace Ratewall.Platform.Windows.Diagnostics;

public interface IWindowsStartupManager
{
    bool IsEnabled();
    bool TrySetEnabled(bool enabled, string executablePath, out string? errorMessage, bool startMinimized = false);
    bool IsElevatedTaskEnabled();
    bool TrySetElevatedTaskEnabled(bool enabled, string executablePath, bool isElevated, out string? errorMessage, bool startMinimized = false);
}

/// <summary>
/// Manages Ratewall's Windows startup entries:
/// - Standard per-user startup under HKCU\Software\Microsoft\Windows\CurrentVersion\Run (no Admin/UAC).
/// - Optional elevated startup via Windows Task Scheduler (At Log On + RunLevel HighestAvailable,
///   no UAC prompt on sign-in; requires Administrator privileges once to create/delete).
/// </summary>
public sealed class RegistryWindowsStartupManager : IWindowsStartupManager
{
    public const string RunRegistrySubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string ValueName = "Ratewall";
    public const string ElevatedTaskName = "Ratewall_AutoStart_Elevated";
    public const string MinimizedArgument = "--minimized";

    public bool IsEnabled()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(RunRegistrySubKey, writable: false);
            return !string.IsNullOrWhiteSpace(key?.GetValue(ValueName) as string);
        }
        catch
        {
            return false;
        }
    }

    public bool TrySetEnabled(bool enabled, string executablePath, out string? errorMessage, bool startMinimized = false)
    {
        errorMessage = null;
        if (enabled && string.IsNullOrWhiteSpace(executablePath))
        {
            errorMessage = "Executable path is empty.";
            return false;
        }

        try
        {
            using var key = Registry.CurrentUser.CreateSubKey(RunRegistrySubKey, writable: true);
            if (key is null)
            {
                errorMessage = "Could not open HKCU Run registry key.";
                return false;
            }

            if (enabled)
            {
                var fullPath = Path.GetFullPath(executablePath);
                var command = startMinimized
                    ? $"\"{fullPath}\" {MinimizedArgument}"
                    : $"\"{fullPath}\"";
                key.SetValue(ValueName, command, RegistryValueKind.String);
            }
            else
            {
                key.DeleteValue(ValueName, throwOnMissingValue: false);
            }

            return true;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ArgumentException)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    public bool IsElevatedTaskEnabled()
    {
        var (exitCode, _, _) = RunSchtasks(["/Query", "/TN", ElevatedTaskName], timeoutMs: 3000);
        return exitCode == 0;
    }

    public bool TrySetElevatedTaskEnabled(bool enabled, string executablePath, bool isElevated, out string? errorMessage, bool startMinimized = false)
    {
        errorMessage = null;
        if (!isElevated)
        {
            errorMessage = "Elevated startup requires running Ratewall as Administrator.";
            return false;
        }

        if (!enabled)
        {
            var (delExit, delOut, delErr) = RunSchtasks(["/Delete", "/F", "/TN", ElevatedTaskName], timeoutMs: 5000);
            if (delExit == 0)
            {
                return true;
            }

            var combined = $"{delErr} {delOut}".Trim();
            if (combined.Contains("cannot find", StringComparison.OrdinalIgnoreCase) ||
                combined.Contains("does not exist", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }

            errorMessage = string.IsNullOrWhiteSpace(combined)
                ? $"schtasks /Delete exited with code {delExit}."
                : combined;
            return false;
        }

        if (string.IsNullOrWhiteSpace(executablePath))
        {
            errorMessage = "Executable path is empty.";
            return false;
        }

        var fullPath = Path.GetFullPath(executablePath);
        string? userId = null;
        try
        {
            userId = WindowsIdentity.GetCurrent().Name;
        }
        catch
        {
            // Fall back to empty UserId if identity lookup fails.
        }

        var xml = BuildElevatedTaskXml(fullPath, userId, startMinimized ? MinimizedArgument : null);
        var tempXmlPath = Path.Combine(Path.GetTempPath(), $"ratewall_task_{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(tempXmlPath, xml, Encoding.Unicode);
            var (createExit, createOut, createErr) = RunSchtasks(
                ["/Create", "/F", "/TN", ElevatedTaskName, "/XML", tempXmlPath],
                timeoutMs: 8000);
            if (createExit == 0)
            {
                return true;
            }

            var combined = $"{createErr} {createOut}".Trim();
            errorMessage = string.IsNullOrWhiteSpace(combined)
                ? $"schtasks /Create exited with code {createExit}."
                : combined;
            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException)
        {
            errorMessage = ex.Message;
            return false;
        }
        finally
        {
            try
            {
                if (File.Exists(tempXmlPath))
                {
                    File.Delete(tempXmlPath);
                }
            }
            catch
            {
                // Best-effort temp cleanup.
            }
        }
    }

    public static string BuildElevatedTaskXml(string executablePath, string? userId = null, string? arguments = null)
    {
        var fullPath = Path.GetFullPath(executablePath);
        var workDir = Path.GetDirectoryName(fullPath) ?? string.Empty;
        var escapedExe = SecurityElement.Escape(fullPath) ?? fullPath;
        var escapedDir = SecurityElement.Escape(workDir) ?? workDir;
        var argsElement = !string.IsNullOrWhiteSpace(arguments)
            ? $"      <Arguments>{SecurityElement.Escape(arguments)}</Arguments>\r\n"
            : string.Empty;
        var userElement = !string.IsNullOrWhiteSpace(userId)
            ? $"      <UserId>{SecurityElement.Escape(userId)}</UserId>\r\n"
            : string.Empty;
        var principalUserElement = !string.IsNullOrWhiteSpace(userId)
            ? $"      <UserId>{SecurityElement.Escape(userId)}</UserId>\r\n"
            : string.Empty;

        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>Launches Ratewall with Administrator privileges at user logon in safe MONITORING ONLY mode (no UAC prompt).</Description>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
            {userElement}    </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
            {principalUserElement}      <LogonType>InteractiveToken</LogonType>
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>false</AllowHardTerminate>
                <StartWhenAvailable>true</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{escapedExe}</Command>
            {argsElement}      <WorkingDirectory>{escapedDir}</WorkingDirectory>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    private static (int ExitCode, string StdOut, string StdErr) RunSchtasks(IReadOnlyList<string> args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "schtasks.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            foreach (var arg in args)
            {
                psi.ArgumentList.Add(arg);
            }

            using var proc = Process.Start(psi);
            if (proc is null)
            {
                return (-1, string.Empty, "Failed to start schtasks.exe.");
            }

            var stdOutTask = proc.StandardOutput.ReadToEndAsync();
            var stdErrTask = proc.StandardError.ReadToEndAsync();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return (-2, string.Empty, "schtasks.exe timed out.");
            }

            Task.WaitAll([stdOutTask, stdErrTask], TimeSpan.FromSeconds(1));
            var stdOut = stdOutTask.IsCompletedSuccessfully ? stdOutTask.Result : string.Empty;
            var stdErr = stdErrTask.IsCompletedSuccessfully ? stdErrTask.Result : string.Empty;
            return (proc.ExitCode, stdOut, stdErr);
        }
        catch (Exception ex)
        {
            return (-3, string.Empty, ex.Message);
        }
    }
}
