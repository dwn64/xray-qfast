using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json.Serialization;

namespace ServiceLib.Services;

public sealed class AppUpdateGitHubRelease
{
    [JsonPropertyName("tag_name")]
    public string? TagName { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("draft")]
    public bool Draft { get; set; }

    [JsonPropertyName("prerelease")]
    public bool Prerelease { get; set; }

    [JsonPropertyName("published_at")]
    public string? PublishedAt { get; set; }

    [JsonPropertyName("body")]
    public string? Body { get; set; }

    [JsonPropertyName("assets")]
    public List<AppUpdateGitHubReleaseAsset>? Assets { get; set; }
}

public sealed class AppUpdateGitHubReleaseAsset
{
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("size")]
    public long Size { get; set; }

    [JsonPropertyName("content_type")]
    public string? ContentType { get; set; }

    [JsonPropertyName("digest")]
    public string? Digest { get; set; }

    [JsonPropertyName("browser_download_url")]
    public string? BrowserDownloadUrl { get; set; }
}

public sealed class StagedAppUpdate
{
    public string TagName { get; set; } = string.Empty;
    public string Version { get; set; } = string.Empty;
    public string ReleaseName { get; set; } = string.Empty;
    public string ReleaseNotes { get; set; } = string.Empty;
    public string PublishedAt { get; set; } = string.Empty;
    public string AssetName { get; set; } = string.Empty;
    public string ExpectedSha256 { get; set; } = string.Empty;
    public string ZipPath { get; set; } = string.Empty;
    public string ExtractedDir { get; set; } = string.Empty;
    public string StagedAtUtc { get; set; } = string.Empty;
}

public enum AppUpdateCheckStatus
{
    UpToDate,
    UpdateAvailable,
    UnsupportedPlatform,
    Error,
}

public sealed class AppUpdateCheckResult
{
    public AppUpdateCheckStatus Status { get; init; }
    public string Message { get; init; } = string.Empty;
    public string CurrentVersion { get; init; } = string.Empty;
    public string? TargetVersion { get; init; }
    public string? TagName { get; init; }
    public string? ReleaseName { get; init; }
    public string? ReleaseNotes { get; init; }
    public string? PublishedAt { get; init; }
    public string? AssetName { get; init; }
    public long AssetSize { get; init; }
    public string? DownloadUrl { get; init; }
    public string? ExpectedSha256 { get; init; }
    public string? ChecksumsUrl { get; init; }
    public StagedAppUpdate? Staged { get; init; }
}

public readonly record struct AppUpdateDownloadProgress(
    long BytesDownloaded,
    long TotalBytes,
    double BytesPerSecond,
    string Phase);

/// <summary>
/// Public GitHub Releases updater for <c>dwn64/xray-qfast</c>.
/// Works anonymously without any token, prefers rate-limit-free <c>releases/latest</c>
/// redirect discovery for stable releases with GitHub API fallback, supports automatic
/// proxy/direct fallback, mandatory SHA-256 verification (GitHub asset digest or SHA256SUMS),
/// path-traversal-safe ZIP staging, and pre-flight Xray smoke verification.
/// </summary>
public sealed class AppUpdateService
{
    private static readonly string _tag = "AppUpdateService";
    private static readonly string[] ProtectedTopDirs = ["guiconfigs", "guilogs", "guitemps"];

    private readonly Func<IWebProxy?, HttpClient>? _customHttpClientFactory;
    private readonly Func<IWebProxy?, HttpClient> _httpClientFactory;
    private readonly Func<bool, Task<IWebProxy?>> _proxyResolver;
    private readonly Func<string> _currentVersionProvider;
    private readonly Func<string> _stagingRootProvider;

    public AppUpdateService(
        Config _config,
        Func<IWebProxy?, HttpClient>? httpClientFactory = null,
        Func<bool, Task<IWebProxy?>>? proxyResolver = null,
        Func<string>? currentVersionProvider = null,
        Func<string>? stagingRootProvider = null)
    {
        _customHttpClientFactory = httpClientFactory;
        _httpClientFactory = httpClientFactory ?? CreateDefaultHttpClient;
        _proxyResolver = proxyResolver ?? ResolveProxyAsync;
        _currentVersionProvider = currentVersionProvider ?? Utils.GetVersionInfo;
        _stagingRootProvider = stagingRootProvider ?? (() => Utils.GetTempPath("update-staging"));
    }

    public static string? ResolveExpectedAssetName()
    {
        if (OperatingSystem.IsWindows() && RuntimeInformation.ProcessArchitecture == Architecture.X64)
        {
            return "xray-qfast-win-x64.zip";
        }
        return null;
    }

    public static string DefaultReleasesWebUrl =>
        $"{Global.GithubUrl}/{Global.CoreUrls[ECoreType.v2rayN]}/releases";

    public static string DefaultReleasesApiBaseUrl =>
        AppUpdateDefaults.BuiltInBaseUrl.Trim().TrimEnd('/');

    public async Task<AppUpdateCheckResult> CheckForUpdateAsync(
        bool includePreRelease = false,
        bool preferProxy = true,
        string? assetNameOverride = null,
        CancellationToken cancellationToken = default)
    {
        var currentVerStr = _currentVersionProvider();
        var assetName = assetNameOverride ?? ResolveExpectedAssetName();
        if (string.IsNullOrWhiteSpace(assetName))
        {
            return new AppUpdateCheckResult
            {
                Status = AppUpdateCheckStatus.UnsupportedPlatform,
                CurrentVersion = currentVerStr,
                Message = ResUI.MsgNotSupport,
            };
        }

        var currentVer = SemanticVersion.ParseOrZero(currentVerStr);
        var baseUrl = DefaultReleasesApiBaseUrl;

        try
        {
            // For stable releases, prefer GitHub's lightweight /releases/latest redirect (zero API rate limit).
            if (!includePreRelease)
            {
                var redirectTag = await TryGetLatestTagViaRedirectAsync(preferProxy, cancellationToken);
                if (!string.IsNullOrWhiteSpace(redirectTag)
                    && SemanticVersion.TryParse(redirectTag, out var redirectVer)
                    && redirectVer is not null)
                {
                    if (redirectVer <= currentVer)
                    {
                        return new AppUpdateCheckResult
                        {
                            Status = AppUpdateCheckStatus.UpToDate,
                            CurrentVersion = currentVerStr,
                            Message = string.Format(ResUI.IsLatestN, ECoreType.v2rayN, currentVer.ToStandardVersionString("v")),
                        };
                    }

                    var tag = redirectTag.Trim();
                    var stagedRedirect = TryLoadVerifiedStagedUpdate(tag);
                    return new AppUpdateCheckResult
                    {
                        Status = AppUpdateCheckStatus.UpdateAvailable,
                        CurrentVersion = currentVerStr,
                        TargetVersion = redirectVer.ToStandardVersionString("v"),
                        TagName = tag,
                        ReleaseName = $"xray-qfast {tag}",
                        AssetName = assetName,
                        DownloadUrl = ResolveAssetUrl(baseUrl, tag, assetName, null),
                        ChecksumsUrl = ResolveAssetUrl(baseUrl, tag, "SHA256SUMS", null),
                        Staged = stagedRedirect,
                        Message = string.Format(ResUI.MsgCheckUpdateHasNewVersion, ECoreType.v2rayN, redirectVer.ToStandardVersionString("v")),
                    };
                }
            }

            // Pre-release lookup or fallback when /releases/latest redirect is unavailable.
            var listUrl = $"{baseUrl}/releases?per_page=10";
            var (statusCode, body) = await GetStringWithFallbackAsync(listUrl, preferProxy, cancellationToken);

            if (statusCode == HttpStatusCode.Forbidden)
            {
                return new AppUpdateCheckResult
                {
                    Status = AppUpdateCheckStatus.Error,
                    CurrentVersion = currentVerStr,
                    Message = "GitHub API 请求受限 (HTTP 403)，请稍后重试",
                };
            }

            List<AppUpdateGitHubRelease>? releases = null;
            if (statusCode == HttpStatusCode.OK && !string.IsNullOrWhiteSpace(body))
            {
                releases = JsonUtils.Deserialize<List<AppUpdateGitHubRelease>>(body);
            }
            else if (!includePreRelease)
            {
                var latestUrl = $"{baseUrl}/releases/latest";
                var (latestStatus, latestBody) = await GetStringWithFallbackAsync(latestUrl, preferProxy, cancellationToken);
                if (latestStatus == HttpStatusCode.Forbidden)
                {
                    return new AppUpdateCheckResult
                    {
                        Status = AppUpdateCheckStatus.Error,
                        CurrentVersion = currentVerStr,
                        Message = "GitHub API 请求受限 (HTTP 403)，请稍后重试",
                    };
                }
                if (latestStatus == HttpStatusCode.NotFound)
                {
                    return new AppUpdateCheckResult
                    {
                        Status = AppUpdateCheckStatus.UpToDate,
                        CurrentVersion = currentVerStr,
                        Message = string.Format(ResUI.IsLatestN, ECoreType.v2rayN, currentVer.ToStandardVersionString("v")),
                    };
                }
                if (latestStatus != HttpStatusCode.OK || string.IsNullOrWhiteSpace(latestBody))
                {
                    return new AppUpdateCheckResult
                    {
                        Status = AppUpdateCheckStatus.Error,
                        CurrentVersion = currentVerStr,
                        Message = $"检查更新失败 (HTTP {(int)latestStatus})",
                    };
                }
                var single = JsonUtils.Deserialize<AppUpdateGitHubRelease>(latestBody);
                releases = single != null ? [single] : [];
            }
            else
            {
                return new AppUpdateCheckResult
                {
                    Status = AppUpdateCheckStatus.Error,
                    CurrentVersion = currentVerStr,
                    Message = $"检查更新失败 (HTTP {(int)statusCode})",
                };
            }

            AppUpdateGitHubRelease? bestRelease = null;
            AppUpdateGitHubReleaseAsset? bestAsset = null;
            SemanticVersion? bestVersion = null;

            foreach (var rel in releases ?? [])
            {
                if (rel == null || rel.Draft || string.IsNullOrWhiteSpace(rel.TagName))
                {
                    continue;
                }
                if (!includePreRelease && rel.Prerelease)
                {
                    continue;
                }
                var asset = rel.Assets?.FirstOrDefault(a =>
                    string.Equals(a.Name, assetName, StringComparison.OrdinalIgnoreCase));
                if (asset == null)
                {
                    continue;
                }
                if (!SemanticVersion.TryParse(rel.TagName, out var candidateVer) || candidateVer is null)
                {
                    continue;
                }
                if (bestVersion == null || candidateVer > bestVersion)
                {
                    bestVersion = candidateVer;
                    bestRelease = rel;
                    bestAsset = asset;
                }
            }

            if (bestRelease == null || bestAsset == null || bestVersion == null || bestVersion <= currentVer)
            {
                return new AppUpdateCheckResult
                {
                    Status = AppUpdateCheckStatus.UpToDate,
                    CurrentVersion = currentVerStr,
                    Message = string.Format(ResUI.IsLatestN, ECoreType.v2rayN, currentVer.ToStandardVersionString("v")),
                };
            }

            var tagName = bestRelease.TagName!.Trim();
            var downloadUrl = ResolveAssetUrl(baseUrl, tagName, assetName, bestAsset.BrowserDownloadUrl);
            var checksumsAsset = bestRelease.Assets?.FirstOrDefault(a =>
                string.Equals(a.Name, "SHA256SUMS", StringComparison.OrdinalIgnoreCase)
                || string.Equals(a.Name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase));
            var checksumsUrl = checksumsAsset != null
                ? ResolveAssetUrl(baseUrl, tagName, checksumsAsset.Name!, checksumsAsset.BrowserDownloadUrl)
                : ResolveAssetUrl(baseUrl, tagName, "SHA256SUMS", null);
            var expectedSha = ParseSha256Digest(bestAsset.Digest);

            var staged = TryLoadVerifiedStagedUpdate(tagName, expectedSha);

            return new AppUpdateCheckResult
            {
                Status = AppUpdateCheckStatus.UpdateAvailable,
                CurrentVersion = currentVerStr,
                TargetVersion = bestVersion.ToStandardVersionString("v"),
                TagName = tagName,
                ReleaseName = string.IsNullOrWhiteSpace(bestRelease.Name) ? $"xray-qfast {tagName}" : bestRelease.Name,
                ReleaseNotes = bestRelease.Body ?? string.Empty,
                PublishedAt = bestRelease.PublishedAt ?? string.Empty,
                AssetName = assetName,
                AssetSize = bestAsset.Size,
                DownloadUrl = downloadUrl,
                ExpectedSha256 = expectedSha,
                ChecksumsUrl = checksumsUrl,
                Staged = staged,
                Message = string.Format(ResUI.MsgCheckUpdateHasNewVersion, ECoreType.v2rayN, bestVersion.ToStandardVersionString("v")),
            };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            return new AppUpdateCheckResult
            {
                Status = AppUpdateCheckStatus.Error,
                CurrentVersion = currentVerStr,
                Message = $"检查更新失败：{ex.Message}",
            };
        }
    }

    public async Task<StagedAppUpdate> DownloadAndStageUpdateAsync(
        AppUpdateCheckResult checkResult,
        bool preferProxy = true,
        IProgress<AppUpdateDownloadProgress>? progress = null,
        bool runSmokeTest = true,
        CancellationToken cancellationToken = default)
    {
        if (checkResult.Status != AppUpdateCheckStatus.UpdateAvailable
            || string.IsNullOrWhiteSpace(checkResult.TagName)
            || string.IsNullOrWhiteSpace(checkResult.DownloadUrl)
            || string.IsNullOrWhiteSpace(checkResult.AssetName))
        {
            throw new InvalidOperationException("没有可下载的有效更新版本");
        }

        var tagName = checkResult.TagName;
        var expectedSha = checkResult.ExpectedSha256;

        if (string.IsNullOrWhiteSpace(expectedSha) && !string.IsNullOrWhiteSpace(checkResult.ChecksumsUrl))
        {
            var (sumStatus, sumBody) = await GetStringWithFallbackAsync(checkResult.ChecksumsUrl, preferProxy, cancellationToken);
            if (sumStatus == HttpStatusCode.OK && !string.IsNullOrWhiteSpace(sumBody))
            {
                expectedSha = ParseSha256FromSums(sumBody, checkResult.AssetName);
            }
        }

        if (!IsValidSha256Hex(expectedSha))
        {
            throw new InvalidOperationException($"发布元数据缺少有效的 {checkResult.AssetName} SHA-256 校验值，已拒绝安装");
        }

        var existing = TryLoadVerifiedStagedUpdate(tagName, expectedSha);
        if (existing != null)
        {
            progress?.Report(new AppUpdateDownloadProgress(checkResult.AssetSize, checkResult.AssetSize, 0, "已就绪"));
            return existing;
        }

        var safeTagDirName = SanitizePathSegment(tagName);
        var stageDir = Path.Combine(_stagingRootProvider(), safeTagDirName);
        var zipPath = Path.Combine(stageDir, checkResult.AssetName);
        var partPath = zipPath + ".part";
        var extractedDir = Path.Combine(stageDir, "extracted");
        var readyPath = Path.Combine(stageDir, "ready.json");

        Directory.CreateDirectory(stageDir);

        // Reuse already-downloaded zip if hash matches, otherwise stream download atomically.
        var needDownload = !File.Exists(zipPath)
            || !string.Equals(await ComputeFileSha256Async(zipPath, cancellationToken), expectedSha, StringComparison.OrdinalIgnoreCase);

        if (needDownload)
        {
            if (File.Exists(partPath))
            {
                File.Delete(partPath);
            }
            if (File.Exists(readyPath))
            {
                File.Delete(readyPath);
            }

            await DownloadFileWithFallbackAsync(
                checkResult.DownloadUrl,
                preferProxy,
                partPath,
                checkResult.AssetSize,
                progress,
                cancellationToken);

            progress?.Report(new AppUpdateDownloadProgress(checkResult.AssetSize, checkResult.AssetSize, 0, "校验 SHA-256..."));
            var actualSha = await ComputeFileSha256Async(partPath, cancellationToken);
            if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                TryDeleteFile(partPath);
                throw new InvalidOperationException($"安装包 SHA-256 校验失败（期望 {expectedSha![..12]}…，实际 {actualSha[..12]}…）");
            }

            File.Move(partPath, zipPath, true);
        }

        progress?.Report(new AppUpdateDownloadProgress(checkResult.AssetSize, checkResult.AssetSize, 0, ResUI.MsgUnpacking));
        ExtractAndValidateZip(zipPath, extractedDir);

        if (runSmokeTest && OperatingSystem.IsWindows())
        {
            progress?.Report(new AppUpdateDownloadProgress(checkResult.AssetSize, checkResult.AssetSize, 0, "验证新版 Xray 核心..."));
            await SmokeTestXrayAsync(extractedDir, cancellationToken);
        }

        var staged = new StagedAppUpdate
        {
            TagName = tagName,
            Version = checkResult.TargetVersion ?? tagName,
            ReleaseName = checkResult.ReleaseName ?? $"xray-qfast {tagName}",
            ReleaseNotes = checkResult.ReleaseNotes ?? string.Empty,
            PublishedAt = checkResult.PublishedAt ?? string.Empty,
            AssetName = checkResult.AssetName,
            ExpectedSha256 = expectedSha!,
            ZipPath = zipPath,
            ExtractedDir = extractedDir,
            StagedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
        };

        var readyTmp = readyPath + ".tmp";
        await File.WriteAllTextAsync(readyTmp, JsonUtils.Serialize(staged, true), cancellationToken);
        File.Move(readyTmp, readyPath, true);

        progress?.Report(new AppUpdateDownloadProgress(checkResult.AssetSize, checkResult.AssetSize, 0, ResUI.OperationSuccess));
        return staged;
    }

    public StagedAppUpdate? TryLoadVerifiedStagedUpdate(string tagName, string? expectedSha = null)
    {
        try
        {
            var stageDir = Path.Combine(_stagingRootProvider(), SanitizePathSegment(tagName));
            var readyPath = Path.Combine(stageDir, "ready.json");
            if (!File.Exists(readyPath))
            {
                return null;
            }
            var staged = JsonUtils.Deserialize<StagedAppUpdate>(File.ReadAllText(readyPath));
            if (staged == null
                || !string.Equals(staged.TagName, tagName, StringComparison.OrdinalIgnoreCase)
                || string.IsNullOrWhiteSpace(staged.ExtractedDir)
                || !Directory.Exists(staged.ExtractedDir))
            {
                return null;
            }
            if (!string.IsNullOrWhiteSpace(expectedSha)
                && !string.Equals(staged.ExpectedSha256, expectedSha, StringComparison.OrdinalIgnoreCase))
            {
                return null;
            }
            if (!HasRequiredStagedFiles(staged.ExtractedDir))
            {
                return null;
            }
            return staged;
        }
        catch
        {
            return null;
        }
    }

    public static void ExtractAndValidateZip(string zipPath, string extractedDir)
    {
        if (Directory.Exists(extractedDir))
        {
            Directory.Delete(extractedDir, true);
        }
        Directory.CreateDirectory(extractedDir);

        var fullDestRoot = Path.GetFullPath(extractedDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;

        using var archive = ZipFile.OpenRead(zipPath);
        var fileEntries = archive.Entries
            .Where(e => !string.IsNullOrEmpty(e.Name) && !e.FullName.EndsWith('/') && !e.FullName.EndsWith('\\'))
            .ToList();

        if (fileEntries.Count == 0)
        {
            throw new InvalidOperationException("更新包为空或已损坏");
        }

        // Handle both flat archives (xray-qfast.exe at root) and single-folder archives (xray-qfast-win-x64/xray-qfast.exe).
        var commonPrefix = DetectSingleTopLevelWrapperPrefix(fileEntries);

        foreach (var entry in fileEntries)
        {
            var rawRel = entry.FullName.Replace('\\', '/').TrimStart('/');
            if (!string.IsNullOrEmpty(commonPrefix) && rawRel.StartsWith(commonPrefix, StringComparison.OrdinalIgnoreCase))
            {
                rawRel = rawRel[commonPrefix.Length..];
            }
            if (string.IsNullOrWhiteSpace(rawRel))
            {
                continue;
            }

            var segments = rawRel.Split('/', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length == 0 || segments.Any(s => s is "." or ".."))
            {
                throw new InvalidOperationException($"更新包包含非法路径：{entry.FullName}");
            }

            // Never allow any update archive to touch user data directories.
            if (ProtectedTopDirs.Contains(segments[0], StringComparer.OrdinalIgnoreCase))
            {
                continue;
            }

            var targetPath = Path.GetFullPath(Path.Combine(extractedDir, Path.Combine(segments)));
            if (!targetPath.StartsWith(fullDestRoot, OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            {
                throw new InvalidOperationException($"检测到路径穿越，已拒绝更新包：{entry.FullName}");
            }

            var parentDir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(parentDir))
            {
                Directory.CreateDirectory(parentDir);
            }
            entry.ExtractToFile(targetPath, true);
        }

        if (!HasRequiredStagedFiles(extractedDir))
        {
            Directory.Delete(extractedDir, true);
            throw new InvalidOperationException("更新包内容不完整（缺少 xray-qfast.exe / xray.exe / wintun.dll）");
        }
    }

    public static bool HasRequiredStagedFiles(string extractedDir)
    {
        var required = new[]
        {
            "xray-qfast.exe",
            Path.Combine("bin", "xray", "xray.exe"),
            Path.Combine("bin", "xray", "wintun.dll"),
        };

        foreach (var rel in required)
        {
            var full = Path.Combine(extractedDir, rel);
            if (!File.Exists(full) || new FileInfo(full).Length < 256)
            {
                return false;
            }
        }
        return true;
    }

    public static string? ParseSha256Digest(string? digest)
    {
        if (string.IsNullOrWhiteSpace(digest))
        {
            return null;
        }
        var trimmed = digest.Trim();
        if (trimmed.StartsWith("sha256:", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed["sha256:".Length..].Trim();
        }
        return IsValidSha256Hex(trimmed) ? trimmed.ToLowerInvariant() : null;
    }

    public static string? ParseSha256FromSums(string sumsText, string assetName)
    {
        foreach (var rawLine in sumsText.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.Length < 66)
            {
                continue;
            }
            var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }
            var hash = parts[0].Trim();
            var name = parts[1].Trim().TrimStart('*');
            var fileName = Path.GetFileName(name.Replace('\\', '/'));
            if ((string.Equals(name, assetName, StringComparison.OrdinalIgnoreCase)
                 || string.Equals(fileName, assetName, StringComparison.OrdinalIgnoreCase))
                && IsValidSha256Hex(hash))
            {
                return hash.ToLowerInvariant();
            }
        }
        return null;
    }

    public static bool IsValidSha256Hex(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length != 64)
        {
            return false;
        }
        foreach (var ch in value)
        {
            var ok = (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
            if (!ok)
            {
                return false;
            }
        }
        return true;
    }

    private async Task<string?> TryGetLatestTagViaRedirectAsync(bool preferProxy, CancellationToken cancellationToken)
    {
        var latestUrl = $"{DefaultReleasesWebUrl}/latest";
        var attempts = await BuildProxyAttemptOrderAsync(preferProxy);

        foreach (var proxy in attempts)
        {
            try
            {
                using var client = _customHttpClientFactory != null
                    ? _customHttpClientFactory(proxy)
                    : CreateNoRedirectHttpClient(proxy);
                using var req = new HttpRequestMessage(HttpMethod.Head, latestUrl);
                req.Headers.UserAgent.ParseAdd($"xray-qfast/{Utils.GetVersionInfo()}");
                using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

                var targetUrl = resp.Headers.Location?.ToString()
                    ?? resp.RequestMessage?.RequestUri?.ToString();
                var tag = ExtractTagFromReleaseUrl(targetUrl);
                if (!string.IsNullOrWhiteSpace(tag))
                {
                    return tag;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                Logging.SaveLog($"{_tag} HEAD {latestUrl} failed: {ex.Message}");
            }
        }
        return null;
    }

    public static string? ExtractTagFromReleaseUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url))
        {
            return null;
        }
        var marker = "/releases/tag/";
        var idx = url.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (idx < 0)
        {
            return null;
        }
        var raw = url[(idx + marker.Length)..];
        var cut = raw.IndexOfAny(['?', '#', '/']);
        if (cut >= 0)
        {
            raw = raw[..cut];
        }
        raw = Uri.UnescapeDataString(raw).Trim();
        return string.IsNullOrWhiteSpace(raw) ? null : raw;
    }

    private static string DetectSingleTopLevelWrapperPrefix(List<ZipArchiveEntry> entries)
    {
        string? topDir = null;
        foreach (var entry in entries)
        {
            var normalized = entry.FullName.Replace('\\', '/').TrimStart('/');
            var slash = normalized.IndexOf('/');
            if (slash <= 0)
            {
                return string.Empty;
            }
            var candidate = normalized[..(slash + 1)];
            if (topDir == null)
            {
                topDir = candidate;
            }
            else if (!string.Equals(topDir, candidate, StringComparison.OrdinalIgnoreCase))
            {
                return string.Empty;
            }
        }
        if (topDir != null && !string.Equals(topDir.TrimEnd('/'), "bin", StringComparison.OrdinalIgnoreCase))
        {
            return topDir;
        }
        return string.Empty;
    }

    private static async Task SmokeTestXrayAsync(string extractedDir, CancellationToken cancellationToken)
    {
        var xrayPath = Path.Combine(extractedDir, "bin", "xray", "xray.exe");
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(TimeSpan.FromSeconds(5));
        using var proc = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = xrayPath,
                Arguments = "version",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            },
        };
        if (!proc.Start())
        {
            throw new InvalidOperationException("无法启动新版 xray.exe 进行预检");
        }
        var outputTask = proc.StandardOutput.ReadToEndAsync(cts.Token);
        var errorTask = proc.StandardError.ReadToEndAsync(cts.Token);
        await proc.WaitForExitAsync(cts.Token);
        var stdout = await outputTask;
        var stderr = await errorTask;
        if (proc.ExitCode != 0)
        {
            throw new InvalidOperationException($"新版 xray.exe 预检失败 (exit {proc.ExitCode}): {stderr} {stdout}".Trim());
        }
    }

    private async Task<(HttpStatusCode StatusCode, string Body)> GetStringWithFallbackAsync(
        string url,
        bool preferProxy,
        CancellationToken cancellationToken)
    {
        var attempts = await BuildProxyAttemptOrderAsync(preferProxy);
        Exception? lastEx = null;
        for (var i = 0; i < attempts.Count; i++)
        {
            try
            {
                using var client = _httpClientFactory(attempts[i]);
                using var req = CreateRequest(HttpMethod.Get, url, isDownload: false);
                using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseContentRead, cancellationToken);
                var body = await resp.Content.ReadAsStringAsync(cancellationToken);
                return (resp.StatusCode, body);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                Logging.SaveLog($"{_tag} GET {url} attempt {i + 1}/{attempts.Count} failed: {ex.Message}");
            }
        }
        throw lastEx ?? new HttpRequestException($"无法连接到更新服务器：{url}");
    }

    private async Task DownloadFileWithFallbackAsync(
        string url,
        bool preferProxy,
        string destPath,
        long expectedSize,
        IProgress<AppUpdateDownloadProgress>? progress,
        CancellationToken cancellationToken)
    {
        var attempts = await BuildProxyAttemptOrderAsync(preferProxy);
        Exception? lastEx = null;

        for (var i = 0; i < attempts.Count; i++)
        {
            try
            {
                TryDeleteFile(destPath);
                using var client = _httpClientFactory(attempts[i]);
                client.Timeout = TimeSpan.FromMinutes(10);
                using var req = CreateRequest(HttpMethod.Get, url, isDownload: true);
                using var resp = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                if (!resp.IsSuccessStatusCode)
                {
                    throw new HttpRequestException($"下载更新包失败 (HTTP {(int)resp.StatusCode})");
                }

                var totalBytes = resp.Content.Headers.ContentLength ?? expectedSize;
                await using var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken);
                await using var fileStream = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);

                var buffer = new byte[81920];
                long downloaded = 0;
                var sw = Stopwatch.StartNew();
                var lastReportMs = 0L;

                int read;
                while ((read = await netStream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)) > 0)
                {
                    await fileStream.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    downloaded += read;

                    var nowMs = sw.ElapsedMilliseconds;
                    if (nowMs - lastReportMs >= 200 || (totalBytes > 0 && downloaded >= totalBytes))
                    {
                        lastReportMs = nowMs;
                        var secs = Math.Max(sw.Elapsed.TotalSeconds, 0.05);
                        progress?.Report(new AppUpdateDownloadProgress(downloaded, totalBytes, downloaded / secs, ResUI.Downloading));
                    }
                }
                await fileStream.FlushAsync(cancellationToken);
                return;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                TryDeleteFile(destPath);
                throw;
            }
            catch (Exception ex)
            {
                TryDeleteFile(destPath);
                lastEx = ex;
                Logging.SaveLog($"{_tag} Download {url} attempt {i + 1}/{attempts.Count} failed: {ex.Message}");
                if (ex is HttpRequestException hre && (hre.Message.Contains("401") || hre.Message.Contains("403") || hre.Message.Contains("404")))
                {
                    throw;
                }
            }
        }
        throw lastEx ?? new HttpRequestException($"下载更新包失败：{url}");
    }

    private async Task<List<IWebProxy?>> BuildProxyAttemptOrderAsync(bool preferProxy)
    {
        var list = new List<IWebProxy?>(2);
        var proxy = await _proxyResolver(true);
        if (preferProxy)
        {
            if (proxy != null)
            {
                list.Add(proxy);
            }
            list.Add(null); // automatic direct fallback
        }
        else
        {
            list.Add(null);
            if (proxy != null)
            {
                list.Add(proxy); // automatic proxy fallback
            }
        }
        return list;
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string url, bool isDownload)
    {
        var req = new HttpRequestMessage(method, url);
        req.Headers.UserAgent.ParseAdd($"xray-qfast/{Utils.GetVersionInfo()}");
        if (isDownload)
        {
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/octet-stream"));
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
        }
        else
        {
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));
            req.Headers.TryAddWithoutValidation("X-GitHub-Api-Version", "2022-11-28");
        }
        return req;
    }

    private static HttpClient CreateDefaultHttpClient(IWebProxy? webProxy)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            PooledConnectionLifetime = TimeSpan.FromMinutes(2),
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            UseProxy = webProxy != null,
            Proxy = webProxy,
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(25),
        };
    }

    private static HttpClient CreateNoRedirectHttpClient(IWebProxy? webProxy)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(10),
            AllowAutoRedirect = false,
            UseProxy = webProxy != null,
            Proxy = webProxy,
        };
        return new HttpClient(handler, disposeHandler: true)
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
    }

    private static async Task<IWebProxy?> ResolveProxyAsync(bool useProxy)
    {
        if (!useProxy)
        {
            return null;
        }
        var port = AppManager.Instance.GetLocalPort(EInboundProtocol.socks);
        if (port <= 0 || !await IsTcpPortOpenAsync(Global.Loopback, port))
        {
            return null;
        }
        return new WebProxy($"socks5://{Global.Loopback}:{port}");
    }

    private static async Task<bool> IsTcpPortOpenAsync(string host, int port)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);
            return tcp.Connected;
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveAssetUrl(string baseUrl, string tagName, string assetName, string? reportedUrl)
    {
        if (!string.IsNullOrWhiteSpace(reportedUrl) && Uri.TryCreate(reportedUrl, UriKind.Absolute, out _))
        {
            return reportedUrl;
        }

        if (Uri.TryCreate(baseUrl, UriKind.Absolute, out var uri)
            && string.Equals(uri.Host, "api.github.com", StringComparison.OrdinalIgnoreCase))
        {
            var path = uri.AbsolutePath.Trim('/');
            if (path.StartsWith("repos/", StringComparison.OrdinalIgnoreCase))
            {
                var repoSlug = path["repos/".Length..];
                return $"https://github.com/{repoSlug}/releases/download/{Uri.EscapeDataString(tagName)}/{Uri.EscapeDataString(assetName)}";
            }
        }

        return $"{baseUrl}/releases/download/{Uri.EscapeDataString(tagName)}/{Uri.EscapeDataString(assetName)}";
    }

    private static async Task<string> ComputeFileSha256Async(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private static string SanitizePathSegment(string raw)
    {
        var chars = raw.Select(c => char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_').ToArray();
        return new string(chars);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch
        {
            // Ignore cleanup failure
        }
    }
}
