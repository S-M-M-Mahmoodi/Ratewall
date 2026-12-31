using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Threading;
using Ratewall.App.ViewModels;
using Ratewall.Core.Engine;
using Ratewall.Core.Logging;
using Ratewall.Core.Storage;
using Ratewall.Core.Updates;

namespace Ratewall.Tests;

public sealed class GitHubReleaseUpdaterTests
{
    private sealed class StubHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(handler(request));
    }

    private sealed class FakeUpdater : IGitHubReleaseUpdater
    {
        public string CurrentVersion => "1.0.0";
        public UpdateCheckResult? NextCheckResult { get; set; }
        public PreparedUpdateResult? NextPreparedResult { get; set; }
        public bool LaunchSucceeded { get; set; } = true;
        public int CheckCalls { get; private set; }
        public int DownloadCalls { get; private set; }
        public int LaunchCalls { get; private set; }

        public RatewallInstallFlavor DetectInstallFlavor(string installDirectory) => RatewallInstallFlavor.FrameworkDependent;

        public Task<UpdateCheckResult> CheckForUpdateAsync(string installDirectory, CancellationToken ct = default)
        {
            CheckCalls++;
            return Task.FromResult(NextCheckResult ?? new UpdateCheckResult(
                true, false, "1.0.0", "1.0.0", "v1.0.0", "v1.0.0", "", "",
                GitHubReleaseUpdater.ReleasesPageUrl, null, null, 0, null,
                RatewallInstallFlavor.FrameworkDependent, "Up to date."));
        }

        public Task<PreparedUpdateResult> DownloadAndStageUpdateAsync(
            UpdateCheckResult update, string installDirectory, int currentProcessId,
            IProgress<string>? progress = null, CancellationToken ct = default)
        {
            DownloadCalls++;
            progress?.Report("Downloading test package...");
            return Task.FromResult(NextPreparedResult ?? new PreparedUpdateResult(
                true, "Staged OK.", Path.GetTempPath(), Path.GetTempPath(), "apply.ps1", ["Ratewall.exe"]));
        }

        public bool TryLaunchApplyScript(PreparedUpdateResult prepared, out string? errorMessage)
        {
            LaunchCalls++;
            errorMessage = LaunchSucceeded ? null : "Simulated launch error";
            return LaunchSucceeded;
        }
    }

    [Fact]
    public void ParseVersion_And_IsNewerVersion_CompareSemVerAndTagPrefixesAccurately()
    {
        Assert.Equal([1, 2, 3], GitHubReleaseUpdater.ParseVersion("v1.2.3"));
        Assert.Equal([1, 0, 0], GitHubReleaseUpdater.ParseVersion("1.0.0"));
        Assert.True(GitHubReleaseUpdater.IsNewerVersion("v1.1.0", "1.0.0"));
        Assert.True(GitHubReleaseUpdater.IsNewerVersion("v1.0.1", "1.0.0"));
        Assert.True(GitHubReleaseUpdater.IsNewerVersion("v2.0", "1.9.9"));
        Assert.False(GitHubReleaseUpdater.IsNewerVersion("v1.0.0", "1.0.0"));
        Assert.False(GitHubReleaseUpdater.IsNewerVersion("v0.9.9", "1.0.0"));
    }

    [Fact]
    public void IsSafeDownloadUrl_AllowsOnlyOfficialGitHubRepoAndRejectsProxiesHttpAndPrivateIps()
    {
        Assert.True(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/Ratewall-v1.1.0-win-x64.zip", out _));
        Assert.True(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://release-assets.githubusercontent.com/abc/def.zip", out _));
        Assert.True(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://objects.githubusercontent.com/abc/def.zip", out _));

        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "http://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/a.zip", out _));
        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://gh-proxy.org/https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/a.zip", out _));
        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://ghproxy.net/https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/a.zip", out _));
        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl(
            "https://github.com/evil-user/Ratewall/releases/download/v1.1.0/a.zip", out _));
        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl("https://127.0.0.1/update.zip", out _));
        Assert.False(GitHubReleaseUpdater.IsSafeDownloadUrl("https://192.168.1.5/update.zip", out _));
    }

    [Fact]
    public void SelectReleaseAsset_AutoDetectsStandaloneVsFrameworkDependentAndNeverPicksWinDivertBundle()
    {
        var assets = new ReleaseAssetInfo[]
        {
            new("Ratewall-v1.1.0-win-x64-standalone-with-windivert.zip", "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/wd.zip", 100, null),
            new("Ratewall-v1.1.0-win-x64-standalone.zip", "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/sa.zip", 90, null),
            new("Ratewall-v1.1.0-win-x64.zip", "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/fw.zip", 10, null)
        };

        var sa = GitHubReleaseUpdater.SelectReleaseAsset(assets, RatewallInstallFlavor.Standalone);
        Assert.NotNull(sa);
        Assert.Equal("Ratewall-v1.1.0-win-x64-standalone.zip", sa.Name);

        var fw = GitHubReleaseUpdater.SelectReleaseAsset(assets, RatewallInstallFlavor.FrameworkDependent);
        Assert.NotNull(fw);
        Assert.Equal("Ratewall-v1.1.0-win-x64.zip", fw.Name);

        // If only a WinDivert bundle exists, auto-updater refuses to pick it.
        var onlyWd = GitHubReleaseUpdater.SelectReleaseAsset([assets[0]], RatewallInstallFlavor.Standalone);
        Assert.Null(onlyWd);
    }

    [Fact]
    public async Task DownloadAndStageUpdateAsync_VerifiesSha256ProtectsWinDivertRejectsZipSlipAndGeneratesRollbackScript()
    {
        var installDir = Path.Combine(Path.GetTempPath(), $"rw_upd_inst_{Guid.NewGuid():N}");
        Directory.CreateDirectory(installDir);
        string? createdStageRoot = null;

        try
        {
            // Seed FrameworkDependent install marker
            File.WriteAllText(Path.Combine(installDir, "Ratewall.dll"), "old-dll");

            // Build valid zip containing Ratewall.exe, Ratewall.dll, and WinDivert64.sys (must be skipped!)
            var validZipBytes = CreateZipBytes([
                ("Ratewall.exe", "new-exe"),
                ("Ratewall.dll", "new-dll"),
                ("LICENSE", "MIT"),
                ("WinDivert64.sys", "must-never-overwrite")
            ]);
            var validHash = "sha256:" + Convert.ToHexStringLower(SHA256.HashData(validZipBytes));

            // 1. Check SHA-256 mismatch aborts cleanly
            using (var badHashHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(validZipBytes)
            }))
            using (var updater = new GitHubReleaseUpdater(badHashHandler, currentVersion: "1.0.0"))
            {
                var badUpdate = new UpdateCheckResult(
                    true, true, "1.0.0", "1.1.0", "v1.1.0", "v1.1.0", "notes", "",
                    GitHubReleaseUpdater.ReleasesPageUrl,
                    "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/Ratewall-v1.1.0-win-x64.zip",
                    "Ratewall-v1.1.0-win-x64.zip", validZipBytes.Length, "sha256:0000000000000000",
                    RatewallInstallFlavor.FrameworkDependent, "Update available");

                var res = await updater.DownloadAndStageUpdateAsync(badUpdate, installDir, 12345);
                Assert.False(res.Success);
                Assert.Contains("SHA-256", res.Message, StringComparison.Ordinal);
            }

            // 2. Check Zip Slip rejection
            var zipSlipBytes = CreateZipBytes([
                ("Ratewall.exe", "exe"),
                ("../../evil.dll", "bad")
            ]);
            using (var slipHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(zipSlipBytes)
            }))
            using (var updater = new GitHubReleaseUpdater(slipHandler, currentVersion: "1.0.0"))
            {
                var slipUpdate = new UpdateCheckResult(
                    true, true, "1.0.0", "1.1.0", "v1.1.0", "v1.1.0", "notes", "",
                    GitHubReleaseUpdater.ReleasesPageUrl,
                    "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/Ratewall-v1.1.0-win-x64.zip",
                    "Ratewall-v1.1.0-win-x64.zip", zipSlipBytes.Length, null,
                    RatewallInstallFlavor.FrameworkDependent, "Update available");

                var res = await updater.DownloadAndStageUpdateAsync(slipUpdate, installDir, 12345);
                Assert.False(res.Success);
                Assert.Contains("Security violation", res.Message, StringComparison.Ordinal);
            }

            // 3. Valid package stages cleanly, skips WinDivert64.sys, and writes rollback apply script
            using (var okHandler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(validZipBytes)
            }))
            using (var updater = new GitHubReleaseUpdater(okHandler, currentVersion: "1.0.0"))
            {
                var okUpdate = new UpdateCheckResult(
                    true, true, "1.0.0", "1.1.0", "v1.1.0", "v1.1.0", "notes", "",
                    GitHubReleaseUpdater.ReleasesPageUrl,
                    "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/Ratewall-v1.1.0-win-x64.zip",
                    "Ratewall-v1.1.0-win-x64.zip", validZipBytes.Length, validHash,
                    RatewallInstallFlavor.FrameworkDependent, "Update available");

                var res = await updater.DownloadAndStageUpdateAsync(okUpdate, installDir, 98765);
                Assert.True(res.Success, res.Message);
                Assert.NotNull(res.StagingDirectory);
                Assert.NotNull(res.ApplyScriptPath);
                createdStageRoot = Directory.GetParent(res.StagingDirectory)?.FullName;

                Assert.Contains("Ratewall.exe", res.StagedFiles);
                Assert.Contains("Ratewall.dll", res.StagedFiles);
                Assert.Contains("LICENSE", res.StagedFiles);
                Assert.DoesNotContain(res.StagedFiles, f => f.Contains("WinDivert", StringComparison.OrdinalIgnoreCase));
                Assert.False(File.Exists(Path.Combine(res.StagingDirectory, "WinDivert64.sys")));

                var script = await File.ReadAllTextAsync(res.ApplyScriptPath);
                Assert.Contains("$parentPid = 98765", script, StringComparison.Ordinal);
                Assert.Contains("_backup_updates", script, StringComparison.Ordinal);
                Assert.Contains("update_error.log", script, StringComparison.Ordinal);
                Assert.Contains("Start-Process", script, StringComparison.Ordinal);
            }
        }
        finally
        {
            try { if (createdStageRoot is not null && Directory.Exists(createdStageRoot)) Directory.Delete(createdStageRoot, true); } catch { }
            try { if (Directory.Exists(installDir)) Directory.Delete(installDir, true); } catch { }
        }
    }

    [Fact]
    public async Task CheckForUpdateAsync_ParsesGitHubReleaseJsonAndAssetDigest()
    {
        var installDir = Path.Combine(Path.GetTempPath(), $"rw_upd_api_{Guid.NewGuid():N}");
        Directory.CreateDirectory(installDir);
        try
        {
            const string json = """
                {
                  "tag_name": "v1.2.0",
                  "name": "Ratewall v1.2.0",
                  "body": "Added auto-update and start minimized.",
                  "published_at": "2026-12-31T18:00:00Z",
                  "html_url": "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/tag/v1.2.0",
                  "assets": [
                    {
                      "name": "Ratewall-v1.2.0-win-x64-standalone-with-windivert.zip",
                      "browser_download_url": "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.2.0/Ratewall-v1.2.0-win-x64-standalone-with-windivert.zip",
                      "size": 70000000,
                      "digest": "sha256:aaaa"
                    },
                    {
                      "name": "Ratewall-v1.2.0-win-x64-standalone.zip",
                      "browser_download_url": "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.2.0/Ratewall-v1.2.0-win-x64-standalone.zip",
                      "size": 69900000,
                      "digest": "sha256:bbbb"
                    }
                  ]
                }
                """;

            using var handler = new StubHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
            using var updater = new GitHubReleaseUpdater(handler, currentVersion: "1.0.0");

            // Empty installDir -> detected as Standalone -> picks clean standalone asset (not WinDivert)
            var result = await updater.CheckForUpdateAsync(installDir);
            Assert.True(result.Success);
            Assert.True(result.HasUpdate);
            Assert.Equal("1.2.0", result.LatestVersion);
            Assert.Equal("v1.2.0", result.TagName);
            Assert.Equal(RatewallInstallFlavor.Standalone, result.DetectedFlavor);
            Assert.Equal("Ratewall-v1.2.0-win-x64-standalone.zip", result.AssetName);
            Assert.Equal("sha256:bbbb", result.ExpectedSha256);
            Assert.Contains("auto-update", result.ReleaseNotes, StringComparison.Ordinal);
        }
        finally
        {
            try { if (Directory.Exists(installDir)) Directory.Delete(installDir, true); } catch { }
        }
    }

    [Fact]
    public async Task MainViewModel_UpdateFlow_ChecksShowsBannerDismissesPersistsAndRestarts()
    {
        var tempDb = Path.Combine(Path.GetTempPath(), $"rw_upd_vm_{Guid.NewGuid():N}.db");
        var tempLog = Path.Combine(Path.GetTempPath(), $"rw_upd_vm_{Guid.NewGuid():N}.log");
        try
        {
            var fake = new FakeUpdater
            {
                NextCheckResult = new UpdateCheckResult(
                    true, true, "1.0.0", "1.1.0", "v1.1.0", "Ratewall v1.1.0", "Release notes here", "",
                    "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/tag/v1.1.0",
                    "https://github.com/S-M-M-Mahmoodi/Ratewall/releases/download/v1.1.0/Ratewall-v1.1.0-win-x64.zip",
                    "Ratewall-v1.1.0-win-x64.zip", 800_000, null,
                    RatewallInstallFlavor.FrameworkDependent, "New version v1.1.0 is available.")
            };

            var restartRequested = false;
            using (var store = new SqliteTrafficStore(tempDb))
            using (var logger = new RotatingFileLogger(tempLog))
            using (var vm = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger, store, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => false, uiPostOverride: a => a(),
                enableMonitorIcons: false, updater: fake))
            {
                vm.RequestRestartForUpdateCallback = () => restartRequested = true;
                Assert.True(vm.CheckUpdatesOnStartup);
                Assert.False(vm.ShowUpdateBanner);

                var res = await vm.CheckForUpdatesAsync(silent: true);
                Assert.NotNull(res);
                Assert.True(vm.HasUpdateAvailable);
                Assert.True(vm.ShowUpdateBanner);
                Assert.Contains("v1.1.0", vm.UpdateBannerTitle, StringComparison.Ordinal);
                Assert.Equal("Release notes here", vm.UpdateReleaseNotes);
                Assert.Equal("Update to v1.1.0", vm.UpdateInstallButtonText);

                vm.DismissUpdateBannerCommand.Execute(null);
                Assert.False(vm.ShowUpdateBanner);
                Assert.True(vm.HasUpdateAvailable);

                var ok = await vm.InstallAvailableUpdateAsync();
                Assert.True(ok);
                Assert.Equal(1, fake.DownloadCalls);
                Assert.Equal(1, fake.LaunchCalls);
                Assert.True(restartRequested);

                vm.CheckUpdatesOnStartup = false;
            }

            // Persisted startup-check toggle survives restart
            using (var store2 = new SqliteTrafficStore(tempDb))
            using (var logger2 = new RotatingFileLogger(tempLog))
            using (var vm2 = new MainViewModel(
                Dispatcher.CurrentDispatcher, logger2, store2, new FailOpenWatchdog(_ => { }),
                isElevatedOverride: () => false, uiPostOverride: a => a(),
                enableMonitorIcons: false, updater: new FakeUpdater()))
            {
                Assert.False(vm2.CheckUpdatesOnStartup);
            }

            // Verify XAML wiring
            var dir = new DirectoryInfo(AppContext.BaseDirectory);
            while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "Ratewall.sln")))
            {
                dir = dir.Parent;
            }
            Assert.NotNull(dir);
            var xaml = File.ReadAllText(Path.Combine(dir.FullName, "src", "Ratewall.App", "MainWindow.xaml"));
            Assert.Contains("ShowUpdateBanner", xaml, StringComparison.Ordinal);
            Assert.Contains("CheckUpdatesOnStartup", xaml, StringComparison.Ordinal);
            Assert.Contains("CheckForUpdatesCommand", xaml, StringComparison.Ordinal);
            Assert.Contains("InstallUpdateCommand", xaml, StringComparison.Ordinal);
            Assert.Contains("Software Updates (GitHub Releases)", xaml, StringComparison.Ordinal);
        }
        finally
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
            {
                try { if (File.Exists(tempDb + suffix)) File.Delete(tempDb + suffix); } catch { }
            }

            try { if (File.Exists(tempLog)) File.Delete(tempLog); } catch { }
        }
    }

    private static byte[] CreateZipBytes(IEnumerable<(string EntryPath, string Content)> entries)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var (path, content) in entries)
            {
                var entry = archive.CreateEntry(path);
                using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
                writer.Write(content);
            }
        }

        return ms.ToArray();
    }
}
