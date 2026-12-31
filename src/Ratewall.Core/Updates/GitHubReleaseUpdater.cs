using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Ratewall.Core.Logging;

namespace Ratewall.Core.Updates;

public enum RatewallInstallFlavor
{
    FrameworkDependent = 0,
    Standalone = 1
}

public sealed record ReleaseAssetInfo(
    string Name,
    string DownloadUrl,
    long SizeBytes,
    string? Digest);

public sealed record UpdateCheckResult(
    bool Success,
    bool HasUpdate,
    string CurrentVersion,
    string LatestVersion,
    string TagName,
    string ReleaseName,
    string ReleaseNotes,
    string PublishedAt,
    string HtmlUrl,
    string? DownloadUrl,
    string? AssetName,
    long AssetSizeBytes,
    string? ExpectedSha256,
    RatewallInstallFlavor DetectedFlavor,
    string Message);

public sealed record PreparedUpdateResult(
    bool Success,
    string Message,
    string? StagingDirectory,
    string? BackupDirectory,
    string? ApplyScriptPath,
    IReadOnlyList<string> StagedFiles);

public interface IGitHubReleaseUpdater
{
    string CurrentVersion { get; }
    RatewallInstallFlavor DetectInstallFlavor(string installDirectory);
    Task<UpdateCheckResult> CheckForUpdateAsync(string installDirectory, CancellationToken ct = default);
    Task<PreparedUpdateResult> DownloadAndStageUpdateAsync(
        UpdateCheckResult update,
        string installDirectory,
        int currentProcessId,
        IProgress<string>? progress = null,
        CancellationToken ct = default);
    bool TryLaunchApplyScript(PreparedUpdateResult prepared, out string? errorMessage);
}

public sealed partial class GitHubReleaseUpdater : IGitHubReleaseUpdater, IDisposable
{
    public const string DefaultRepository = "S-M-M-Mahmoodi/Ratewall";
    public const string ReleasesPageUrl = "https://github.com/S-M-M-Mahmoodi/Ratewall/releases";
    public const string LatestReleaseApiUrl = "https://api.github.com/repos/S-M-M-Mahmoodi/Ratewall/releases/latest";
    public const string UserAgent = "Ratewall-Updater/1.0";

    private static readonly HashSet<string> AllowedDownloadHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "github.com",
        "api.github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "codeload.github.com",
        "github-releases.githubusercontent.com"
    };

    private static readonly HashSet<string> AllowedExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe",
        ".dll",
        ".json",
        ".md",
        ".txt"
    };

    private static readonly HashSet<string> AllowedExactFilenames = new(StringComparer.OrdinalIgnoreCase)
    {
        "LICENSE"
    };

    private readonly HttpClient _httpClient;
    private readonly bool _ownsClient;
    private readonly IRatewallLogger? _logger;
    private bool _disposed;

    public string CurrentVersion { get; }

    public GitHubReleaseUpdater(
        HttpMessageHandler? httpHandler = null,
        string? currentVersion = null,
        IRatewallLogger? logger = null)
    {
        _logger = logger;
        CurrentVersion = string.IsNullOrWhiteSpace(currentVersion)
            ? ResolveAssemblyVersion()
            : currentVersion.Trim();

        if (httpHandler is not null)
        {
            _httpClient = new HttpClient(httpHandler, disposeHandler: false);
            _ownsClient = true;
        }
        else
        {
            _httpClient = new HttpClient(new SocketsHttpHandler
            {
                AllowAutoRedirect = true,
                MaxAutomaticRedirections = 5,
                ConnectTimeout = TimeSpan.FromSeconds(15)
            }, disposeHandler: true);
            _ownsClient = true;
        }

        _httpClient.Timeout = TimeSpan.FromMinutes(3);
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd(UserAgent);
        _httpClient.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
    }

    public static string ResolveAssemblyVersion()
    {
        var ver = typeof(GitHubReleaseUpdater).Assembly.GetName().Version;
        if (ver is null)
        {
            return "1.0.0";
        }

        var build = Math.Max(0, ver.Build);
        return $"{ver.Major}.{ver.Minor}.{build}";
    }

    public static int[] ParseVersion(string? version)
    {
        if (string.IsNullOrWhiteSpace(version))
        {
            return [0];
        }

        var matches = DigitsRegex().Matches(version);
        if (matches.Count == 0)
        {
            return [0];
        }

        var parts = new int[matches.Count];
        for (var i = 0; i < matches.Count; i++)
        {
            parts[i] = int.TryParse(matches[i].Value, out var n) ? n : 0;
        }

        return parts;
    }

    public static bool IsNewerVersion(string? remoteVersion, string? currentVersion)
    {
        var remote = ParseVersion(remoteVersion);
        var current = ParseVersion(currentVersion);
        var maxLen = Math.Max(remote.Length, current.Length);
        for (var i = 0; i < maxLen; i++)
        {
            var r = i < remote.Length ? remote[i] : 0;
            var c = i < current.Length ? current[i] : 0;
            if (r != c)
            {
                return r > c;
            }
        }

        return false;
    }

    public RatewallInstallFlavor DetectInstallFlavor(string installDirectory) =>
        DetectFlavorStatic(installDirectory);

    public static RatewallInstallFlavor DetectFlavorStatic(string installDirectory)
    {
        if (string.IsNullOrWhiteSpace(installDirectory))
        {
            return RatewallInstallFlavor.Standalone;
        }

        var hasAppDll = File.Exists(Path.Combine(installDirectory, "Ratewall.dll"));
        var hasDepsJson = File.Exists(Path.Combine(installDirectory, "Ratewall.deps.json"));
        return (hasAppDll || hasDepsJson)
            ? RatewallInstallFlavor.FrameworkDependent
            : RatewallInstallFlavor.Standalone;
    }

    public static ReleaseAssetInfo? SelectReleaseAsset(
        IReadOnlyList<ReleaseAssetInfo> assets,
        RatewallInstallFlavor flavor)
    {
        if (assets.Count == 0)
        {
            return null;
        }

        // Never auto-download or overwrite WinDivert kernel driver bundles.
        var safeZips = assets
            .Where(a =>
                a.Name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
                !a.Name.Contains("windivert", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(a.DownloadUrl))
            .ToArray();

        if (safeZips.Length == 0)
        {
            return null;
        }

        if (flavor == RatewallInstallFlavor.Standalone)
        {
            return safeZips.FirstOrDefault(a =>
                       a.Name.Contains("standalone", StringComparison.OrdinalIgnoreCase) &&
                       a.Name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
                   ?? safeZips.FirstOrDefault(a => a.Name.Contains("standalone", StringComparison.OrdinalIgnoreCase))
                   ?? safeZips.FirstOrDefault(a => a.Name.Contains("win-x64", StringComparison.OrdinalIgnoreCase))
                   ?? safeZips[0];
        }

        return safeZips.FirstOrDefault(a =>
                   a.Name.Contains("win-x64", StringComparison.OrdinalIgnoreCase) &&
                   !a.Name.Contains("standalone", StringComparison.OrdinalIgnoreCase))
               ?? safeZips.FirstOrDefault(a => !a.Name.Contains("standalone", StringComparison.OrdinalIgnoreCase))
               ?? safeZips.FirstOrDefault(a => a.Name.Contains("standalone", StringComparison.OrdinalIgnoreCase))
               ?? safeZips[0];
    }

    public static bool IsSafeDownloadUrl(string? url, out string error)
    {
        error = string.Empty;
        if (string.IsNullOrWhiteSpace(url))
        {
            error = "Download URL is empty.";
            return false;
        }

        if (!Uri.TryCreate(url.Trim(), UriKind.Absolute, out var uri))
        {
            error = "Download URL is malformed.";
            return false;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            error = "Untrusted URL scheme: updates must use HTTPS.";
            return false;
        }

        var host = uri.DnsSafeHost.ToLowerInvariant();
        if (host is "localhost" or "127.0.0.1" or "::1" or "0.0.0.0" ||
            IPAddress.TryParse(host, out _))
        {
            error = "Private, loopback, or raw IP addresses are not permitted for updates.";
            return false;
        }

        if (!AllowedDownloadHosts.Contains(host))
        {
            error = $"Untrusted host '{host}': updates must come directly from official GitHub Releases.";
            return false;
        }

        var path = uri.AbsolutePath.ToLowerInvariant();
        if (host is "github.com" or "codeload.github.com")
        {
            if (!path.StartsWith("/s-m-m-mahmoodi/ratewall/", StringComparison.Ordinal))
            {
                error = "Download URL does not point to the official Ratewall repository.";
                return false;
            }
        }
        else if (host == "api.github.com")
        {
            if (!path.StartsWith("/repos/s-m-m-mahmoodi/ratewall/", StringComparison.Ordinal))
            {
                error = "API URL does not point to the official Ratewall repository.";
                return false;
            }
        }

        return true;
    }

    public static string ResolveSafeReleasesPageUrl(string? candidate) =>
        !string.IsNullOrWhiteSpace(candidate) &&
        candidate.StartsWith("https://github.com/S-M-M-Mahmoodi/Ratewall", StringComparison.OrdinalIgnoreCase)
            ? candidate
            : ReleasesPageUrl;

    public static bool VerifySha256IfProvided(byte[] payload, string? expectedDigest, out string actualSha256)
    {
        actualSha256 = Convert.ToHexStringLower(SHA256.HashData(payload));
        if (string.IsNullOrWhiteSpace(expectedDigest))
        {
            return true;
        }

        var normalized = expectedDigest.Trim();
        if (normalized.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            normalized = normalized["sha256:".Length..].Trim();
        }

        return string.Equals(actualSha256, normalized, StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsProtectedUpdatePath(string relativePath)
    {
        var normalized = relativePath.Replace('\\', '/').TrimStart('/');
        if (string.IsNullOrWhiteSpace(normalized))
        {
            return true;
        }

        var lower = normalized.ToLowerInvariant();
        var fileName = Path.GetFileName(lower);

        if (lower.StartsWith("__macosx/", StringComparison.Ordinal) ||
            lower.StartsWith("_backup_updates/", StringComparison.Ordinal) ||
            fileName == ".ds_store" ||
            fileName.StartsWith("windivert", StringComparison.Ordinal) ||
            fileName == "geoip.csv" ||
            fileName.EndsWith(".db", StringComparison.Ordinal) ||
            fileName.EndsWith(".db-wal", StringComparison.Ordinal) ||
            fileName.EndsWith(".db-shm", StringComparison.Ordinal) ||
            fileName.EndsWith(".log", StringComparison.Ordinal) ||
            fileName.Contains(".log.", StringComparison.Ordinal))
        {
            return true;
        }

        return false;
    }

    public static bool ExtractAndValidateZipToStage(
        Stream zipStream,
        string stagingDirectory,
        out List<string> stagedRelativePaths,
        out string? error)
    {
        stagedRelativePaths = [];
        error = null;

        try
        {
            Directory.CreateDirectory(stagingDirectory);
            var fullStageRoot = Path.GetFullPath(stagingDirectory);
            if (!fullStageRoot.EndsWith(Path.DirectorySeparatorChar))
            {
                fullStageRoot += Path.DirectorySeparatorChar;
            }

            using var archive = new ZipArchive(zipStream, ZipArchiveMode.Read, leaveOpen: true);
            var fileEntries = archive.Entries
                .Where(e => !string.IsNullOrEmpty(e.Name))
                .ToArray();

            if (fileEntries.Length == 0)
            {
                error = "Update archive is empty.";
                return false;
            }

            // Strip a single common root folder if the archive wraps everything in one directory.
            var rawNames = fileEntries.Select(e => e.FullName.Replace('\\', '/')).ToArray();
            var rootPrefix = string.Empty;
            var slashIdx = rawNames[0].IndexOf('/');
            if (slashIdx > 0)
            {
                var candidate = rawNames[0][..(slashIdx + 1)];
                if (rawNames.All(n => n.StartsWith(candidate, StringComparison.Ordinal)))
                {
                    rootPrefix = candidate;
                }
            }

            var planned = new List<(ZipArchiveEntry Entry, string RelPath, string DestPath)>(fileEntries.Length);
            foreach (var entry in fileEntries)
            {
                var rawName = entry.FullName.Replace('\\', '/');
                var relName = (!string.IsNullOrEmpty(rootPrefix) && rawName.StartsWith(rootPrefix, StringComparison.Ordinal))
                    ? rawName[rootPrefix.Length..]
                    : rawName;

                if (string.IsNullOrWhiteSpace(relName) || relName.EndsWith('/'))
                {
                    continue;
                }

                // Reject Zip Slip path traversal before checking anything else.
                if (relName.Contains("..", StringComparison.Ordinal) || Path.IsPathRooted(relName))
                {
                    error = $"Security violation: illegal file path '{relName}' in update archive.";
                    return false;
                }

                var osRelPath = relName.Replace('/', Path.DirectorySeparatorChar);
                var destPath = Path.GetFullPath(Path.Combine(stagingDirectory, osRelPath));
                if (!destPath.StartsWith(fullStageRoot, StringComparison.OrdinalIgnoreCase))
                {
                    error = $"Security violation: path '{relName}' escapes the staging directory.";
                    return false;
                }

                if (IsProtectedUpdatePath(relName))
                {
                    continue;
                }

                var ext = Path.GetExtension(relName);
                var fileName = Path.GetFileName(relName);
                if (!AllowedExtensions.Contains(ext) && !AllowedExactFilenames.Contains(fileName))
                {
                    error = $"Rejected unexpected file type '{ext}' in update archive ({relName}).";
                    return false;
                }

                planned.Add((entry, osRelPath, destPath));
            }

            if (planned.Count == 0)
            {
                error = "No valid updatable files found in the archive.";
                return false;
            }

            var hasRatewallExe = planned.Any(p =>
                string.Equals(Path.GetFileName(p.RelPath), "Ratewall.exe", StringComparison.OrdinalIgnoreCase));
            if (!hasRatewallExe)
            {
                error = "Update archive does not contain Ratewall.exe.";
                return false;
            }

            foreach (var (entry, relPath, destPath) in planned)
            {
                var parent = Path.GetDirectoryName(destPath);
                if (!string.IsNullOrEmpty(parent))
                {
                    Directory.CreateDirectory(parent);
                }

                entry.ExtractToFile(destPath, overwrite: true);
                stagedRelativePaths.Add(relPath);
            }

            return true;
        }
        catch (InvalidDataException ex)
        {
            error = $"Invalid zip archive: {ex.Message}";
            return false;
        }
        catch (Exception ex)
        {
            error = $"Failed to extract update archive: {ex.Message}";
            return false;
        }
    }

    public static string BuildApplyUpdatePowerShellScript(
        int parentPid,
        string installDirectory,
        string stagingDirectory,
        string backupDirectory,
        string relaunchExePath)
    {
        static string PsQuote(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";

        var qInstall = PsQuote(Path.GetFullPath(installDirectory));
        var qStage = PsQuote(Path.GetFullPath(stagingDirectory));
        var qBackup = PsQuote(Path.GetFullPath(backupDirectory));
        var qExe = PsQuote(Path.GetFullPath(relaunchExePath));

        return $$"""
            $ErrorActionPreference = 'Stop'
            $parentPid = {{parentPid}}
            $installDir = {{qInstall}}
            $stageDir = {{qStage}}
            $backupDir = {{qBackup}}
            $relaunchExe = {{qExe}}

            $deadline = (Get-Date).AddSeconds(30)
            while ((Get-Date) -lt $deadline) {
                $proc = Get-Process -Id $parentPid -ErrorAction SilentlyContinue
                if (-not $proc) { break }
                Start-Sleep -Milliseconds 250
            }
            Start-Sleep -Milliseconds 500

            $backedUp = @()
            try {
                New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                $stageFiles = Get-ChildItem -Path $stageDir -Recurse -File
                foreach ($sf in $stageFiles) {
                    $rel = $sf.FullName.Substring($stageDir.Length).TrimStart('\', '/')
                    $dest = Join-Path $installDir $rel
                    $bkp = Join-Path $backupDir $rel
                    if (Test-Path -LiteralPath $dest) {
                        $bkpParent = Split-Path -Path $bkp -Parent
                        if (-not (Test-Path -LiteralPath $bkpParent)) {
                            New-Item -ItemType Directory -Path $bkpParent -Force | Out-Null
                        }
                        Copy-Item -LiteralPath $dest -Destination $bkp -Force
                        $backedUp += [PSCustomObject]@{ Dest = $dest; Backup = $bkp }
                    }
                    $destParent = Split-Path -Path $dest -Parent
                    if (-not (Test-Path -LiteralPath $destParent)) {
                        New-Item -ItemType Directory -Path $destParent -Force | Out-Null
                    }
                    Copy-Item -LiteralPath $sf.FullName -Destination $dest -Force
                }
            }
            catch {
                $errMsg = $_.Exception.Message
                try {
                    if (-not (Test-Path -LiteralPath $backupDir)) {
                        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
                    }
                    Set-Content -LiteralPath (Join-Path $backupDir 'update_error.log') -Value $errMsg -Encoding UTF8
                } catch {}
                foreach ($item in $backedUp) {
                    try {
                        Copy-Item -LiteralPath $item.Backup -Destination $item.Dest -Force
                    } catch {}
                }
            }
            finally {
                if (Test-Path -LiteralPath $relaunchExe) {
                    try {
                        Start-Process -FilePath $relaunchExe -WorkingDirectory $installDir
                    } catch {}
                }
                try {
                    $stageRoot = Split-Path -Path $stageDir -Parent
                    if ($stageRoot -like '*RatewallUpdate_*' -and (Test-Path -LiteralPath $stageRoot)) {
                        Start-Sleep -Milliseconds 300
                        Remove-Item -LiteralPath $stageRoot -Recurse -Force -ErrorAction SilentlyContinue
                    }
                } catch {}
            }
            """;
    }

    public async Task<UpdateCheckResult> CheckForUpdateAsync(string installDirectory, CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var flavor = DetectInstallFlavor(installDirectory);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, LatestReleaseApiUrl);
            using var resp = await _httpClient.SendAsync(req, ct).ConfigureAwait(false);

            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                return new UpdateCheckResult(
                    Success: true,
                    HasUpdate: false,
                    CurrentVersion: CurrentVersion,
                    LatestVersion: CurrentVersion,
                    TagName: string.Empty,
                    ReleaseName: string.Empty,
                    ReleaseNotes: string.Empty,
                    PublishedAt: string.Empty,
                    HtmlUrl: ReleasesPageUrl,
                    DownloadUrl: null,
                    AssetName: null,
                    AssetSizeBytes: 0,
                    ExpectedSha256: null,
                    DetectedFlavor: flavor,
                    Message: "No published releases found on GitHub yet.");
            }

            if (!resp.IsSuccessStatusCode)
            {
                return FailedCheck(flavor, $"GitHub API returned HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).");
            }

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            var tagName = root.TryGetProperty("tag_name", out var tagEl) ? tagEl.GetString()?.Trim() ?? string.Empty : string.Empty;
            var latestVersion = tagName.TrimStart('v', 'V');
            var releaseName = root.TryGetProperty("name", out var nameEl) ? nameEl.GetString()?.Trim() ?? tagName : tagName;
            var body = root.TryGetProperty("body", out var bodyEl) ? bodyEl.GetString() ?? string.Empty : string.Empty;
            var publishedAt = root.TryGetProperty("published_at", out var pubEl) ? pubEl.GetString() ?? string.Empty : string.Empty;
            var htmlUrl = root.TryGetProperty("html_url", out var htmlEl) && !string.IsNullOrWhiteSpace(htmlEl.GetString())
                ? htmlEl.GetString()!
                : ReleasesPageUrl;

            var assets = new List<ReleaseAssetInfo>();
            if (root.TryGetProperty("assets", out var assetsEl) && assetsEl.ValueKind == JsonValueKind.Array)
            {
                foreach (var a in assetsEl.EnumerateArray())
                {
                    var name = a.TryGetProperty("name", out var aName) ? aName.GetString() ?? string.Empty : string.Empty;
                    var dlUrl = a.TryGetProperty("browser_download_url", out var aUrl) ? aUrl.GetString() ?? string.Empty : string.Empty;
                    var size = a.TryGetProperty("size", out var aSize) && aSize.TryGetInt64(out var parsedSize) ? parsedSize : 0L;
                    var digest = a.TryGetProperty("digest", out var aDigest) ? aDigest.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(name) && !string.IsNullOrWhiteSpace(dlUrl))
                    {
                        assets.Add(new ReleaseAssetInfo(name, dlUrl, size, digest));
                    }
                }
            }

            var hasUpdate = IsNewerVersion(latestVersion, CurrentVersion);
            var selected = SelectReleaseAsset(assets, flavor);
            var message = hasUpdate
                ? (selected is not null
                    ? $"New version v{latestVersion} is available (matching package: {selected.Name})."
                    : $"New version v{latestVersion} is available, but no compatible .zip asset was found.")
                : $"You are up to date (v{CurrentVersion}).";

            return new UpdateCheckResult(
                Success: true,
                HasUpdate: hasUpdate,
                CurrentVersion: CurrentVersion,
                LatestVersion: latestVersion,
                TagName: tagName,
                ReleaseName: string.IsNullOrWhiteSpace(releaseName) ? tagName : releaseName,
                ReleaseNotes: body,
                PublishedAt: publishedAt,
                HtmlUrl: htmlUrl,
                DownloadUrl: selected?.DownloadUrl,
                AssetName: selected?.Name,
                AssetSizeBytes: selected?.SizeBytes ?? 0,
                ExpectedSha256: selected?.Digest,
                DetectedFlavor: flavor,
                Message: message);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return FailedCheck(flavor, "Update check timed out while contacting GitHub Releases.");
        }
        catch (Exception ex)
        {
            _logger?.Debug("Updater", $"Update check failed: {ex.Message}");
            return FailedCheck(flavor, $"Could not reach GitHub Releases: {ex.Message}");
        }
    }

    public async Task<PreparedUpdateResult> DownloadAndStageUpdateAsync(
        UpdateCheckResult update,
        string installDirectory,
        int currentProcessId,
        IProgress<string>? progress = null,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (string.IsNullOrWhiteSpace(update.DownloadUrl))
        {
            return new PreparedUpdateResult(false, "No downloadable release package URL was found.", null, null, null, []);
        }

        if (!IsSafeDownloadUrl(update.DownloadUrl, out var urlError))
        {
            return new PreparedUpdateResult(false, $"Security check blocked download: {urlError}", null, null, null, []);
        }

        if (!CheckDirectoryWritable(installDirectory, out var writeError))
        {
            return new PreparedUpdateResult(
                false,
                $"Cannot write to installation folder '{installDirectory}'. Try running Ratewall as Administrator. ({writeError})",
                null, null, null, []);
        }

        try
        {
            progress?.Report($"Downloading {update.AssetName ?? "update package"} from GitHub...");
            using var req = new HttpRequestMessage(HttpMethod.Get, update.DownloadUrl);
            using var resp = await _httpClient.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
            {
                return new PreparedUpdateResult(
                    false,
                    $"Download failed with HTTP {(int)resp.StatusCode} ({resp.ReasonPhrase}).",
                    null, null, null, []);
            }

            // Re-validate final URI after any HTTP redirect.
            var finalUri = resp.RequestMessage?.RequestUri?.ToString();
            if (!string.IsNullOrWhiteSpace(finalUri) && !IsSafeDownloadUrl(finalUri, out var redirectErr))
            {
                return new PreparedUpdateResult(false, $"Security check blocked redirected download: {redirectErr}", null, null, null, []);
            }

            var payload = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            if (payload.Length == 0)
            {
                return new PreparedUpdateResult(false, "Downloaded update archive is empty.", null, null, null, []);
            }

            progress?.Report("Verifying SHA-256 checksum...");
            if (!VerifySha256IfProvided(payload, update.ExpectedSha256, out var actualSha256))
            {
                _logger?.Warn("Updater", $"SHA-256 mismatch for '{update.AssetName}'. Expected={update.ExpectedSha256}, Actual={actualSha256}.");
                return new PreparedUpdateResult(
                    false,
                    $"SHA-256 verification failed for '{update.AssetName}'. Update was aborted safely.",
                    null, null, null, []);
            }

            progress?.Report("Extracting and validating update package...");
            var workRoot = Path.Combine(Path.GetTempPath(), $"RatewallUpdate_{Guid.NewGuid():N}");
            var stagingDir = Path.Combine(workRoot, "staged");
            var backupDir = Path.Combine(installDirectory, "_backup_updates", $"backup_{DateTime.Now:yyyyMMdd_HHmmss}");

            using var ms = new MemoryStream(payload, writable: false);
            if (!ExtractAndValidateZipToStage(ms, stagingDir, out var stagedFiles, out var extractError))
            {
                try { if (Directory.Exists(workRoot)) Directory.Delete(workRoot, recursive: true); } catch { }
                return new PreparedUpdateResult(false, extractError ?? "Failed to stage update files.", null, null, null, []);
            }

            var relaunchExe = Path.Combine(installDirectory, "Ratewall.exe");
            var scriptPath = Path.Combine(workRoot, "apply-update.ps1");
            var scriptContent = BuildApplyUpdatePowerShellScript(
                currentProcessId,
                installDirectory,
                stagingDir,
                backupDir,
                relaunchExe);
            await File.WriteAllTextAsync(scriptPath, scriptContent, Encoding.UTF8, ct).ConfigureAwait(false);

            _logger?.Info("Updater", $"Staged {stagedFiles.Count} files for v{update.LatestVersion} (sha256={actualSha256}, backup={backupDir}).");
            return new PreparedUpdateResult(
                Success: true,
                Message: $"Update v{update.LatestVersion} verified and staged ({stagedFiles.Count} files). Restarting...",
                StagingDirectory: stagingDir,
                BackupDirectory: backupDir,
                ApplyScriptPath: scriptPath,
                StagedFiles: stagedFiles);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new PreparedUpdateResult(false, "Download timed out while fetching the update package.", null, null, null, []);
        }
        catch (Exception ex)
        {
            _logger?.Error("Updater", $"Update download/staging failed: {ex.Message}", ex);
            return new PreparedUpdateResult(false, $"Failed to prepare update: {ex.Message}", null, null, null, []);
        }
    }

    public bool TryLaunchApplyScript(PreparedUpdateResult prepared, out string? errorMessage)
    {
        errorMessage = null;
        if (!prepared.Success || string.IsNullOrWhiteSpace(prepared.ApplyScriptPath) || !File.Exists(prepared.ApplyScriptPath))
        {
            errorMessage = "Prepared update script is missing.";
            return false;
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe"),
                UseShellExecute = false,
                CreateNoWindow = true,
                WindowStyle = ProcessWindowStyle.Hidden
            };
            psi.ArgumentList.Add("-NoProfile");
            psi.ArgumentList.Add("-NonInteractive");
            psi.ArgumentList.Add("-WindowStyle");
            psi.ArgumentList.Add("Hidden");
            psi.ArgumentList.Add("-ExecutionPolicy");
            psi.ArgumentList.Add("Bypass");
            psi.ArgumentList.Add("-File");
            psi.ArgumentList.Add(prepared.ApplyScriptPath);

            var proc = Process.Start(psi);
            if (proc is null)
            {
                errorMessage = "Could not launch the update installer process.";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            errorMessage = ex.Message;
            return false;
        }
    }

    private static bool CheckDirectoryWritable(string directory, out string? errorMessage)
    {
        errorMessage = null;
        var probe = Path.Combine(directory, $".ratewall_write_probe_{Guid.NewGuid():N}.tmp");
        try
        {
            Directory.CreateDirectory(directory);
            File.WriteAllText(probe, "ok");
            File.Delete(probe);
            return true;
        }
        catch (Exception ex)
        {
            errorMessage = ex.Message;
            return false;
        }
        finally
        {
            try { if (File.Exists(probe)) File.Delete(probe); } catch { }
        }
    }

    private UpdateCheckResult FailedCheck(RatewallInstallFlavor flavor, string message) => new(
        Success: false,
        HasUpdate: false,
        CurrentVersion: CurrentVersion,
        LatestVersion: CurrentVersion,
        TagName: string.Empty,
        ReleaseName: string.Empty,
        ReleaseNotes: string.Empty,
        PublishedAt: string.Empty,
        HtmlUrl: ReleasesPageUrl,
        DownloadUrl: null,
        AssetName: null,
        AssetSizeBytes: 0,
        ExpectedSha256: null,
        DetectedFlavor: flavor,
        Message: message);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (_ownsClient)
        {
            _httpClient.Dispose();
        }
    }

    [GeneratedRegex(@"\d+")]
    private static partial Regex DigitsRegex();
}
