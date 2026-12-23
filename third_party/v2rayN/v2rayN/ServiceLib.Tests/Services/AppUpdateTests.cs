using System.IO.Compression;
using TUnit.Assertions;
using TUnit.Assertions.Extensions;
using TUnit.Core;

namespace ServiceLib.Tests.Services;

public class AppUpdateTests
{
    private static string CreateTempDir(string prefix)
    {
        var path = Path.Combine(Path.GetTempPath(), $"v2rayn-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static byte[] BuildValidUpdateZip(string versionMarker, bool wrapInTopFolder = false, bool includeEvilGuiConfigs = false)
    {
        using var ms = new MemoryStream();
        using (var archive = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            var prefix = wrapInTopFolder ? "xray-qfast-win-x64/" : string.Empty;
            var padding = new string('X', 512);

            AddEntry(archive, prefix + "xray-qfast.exe", $"EXE-{versionMarker}-{padding}");
            AddEntry(archive, prefix + "bin/xray/xray.exe", $"XRAY-{versionMarker}-{padding}");
            AddEntry(archive, prefix + "bin/xray/wintun.dll", $"WINTUN-{versionMarker}-{padding}");
            AddEntry(archive, prefix + "bin/geosite.dat", $"GEOSITE-{versionMarker}-{padding}");

            if (includeEvilGuiConfigs)
            {
                AddEntry(archive, prefix + "guiConfigs/guiNConfig.json", """{"CORRUPTED":true}""");
            }
        }
        return ms.ToArray();

        static void AddEntry(ZipArchive zip, string path, string text)
        {
            var entry = zip.CreateEntry(path);
            using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
            writer.Write(text);
        }
    }

    private static string ComputeSha256Hex(byte[] bytes)
    {
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
    }

    private sealed class MockHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(handler(request));
        }
    }

    [Test]
    public async Task CheckAndDownload_PublicGitHubRelease_NoToken_VerifiesDigest_StagesAndReusesCache()
    {
        var stagingRoot = CreateTempDir("update-stage");
        try
        {
            var zipBytes = BuildValidUpdateZip("v1.4.0", wrapInTopFolder: true, includeEvilGuiConfigs: true);
            var zipSha = ComputeSha256Hex(zipBytes);
            var receivedRequests = new List<(string Url, string? Auth, string Accept, string UserAgent)>();
            var downloadCount = 0;

            var releasesJson = $$"""
                [
                  {
                    "tag_name": "v1.5.0",
                    "name": "v1.5.0 Draft",
                    "draft": true,
                    "prerelease": false,
                    "published_at": "2026-12-17T00:00:00Z",
                    "body": "Draft should be skipped",
                    "assets": [
                      {
                        "name": "xray-qfast-win-x64.zip",
                        "size": {{zipBytes.Length}},
                        "digest": "sha256:{{zipSha}}",
                        "browser_download_url": "https://github.com/dwn64/xray-qfast/releases/download/v1.5.0/xray-qfast-win-x64.zip"
                      }
                    ]
                  },
                  {
                    "tag_name": "v1.4.1",
                    "name": "v1.4.1 Linux Only",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-16T00:00:00Z",
                    "body": "Linux server hotfix only",
                    "assets": [
                      {
                        "name": "xray-qfast-linux-amd64",
                        "size": 12345,
                        "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                        "browser_download_url": "https://github.com/dwn64/xray-qfast/releases/download/v1.4.1/xray-qfast-linux-amd64"
                      }
                    ]
                  },
                  {
                    "tag_name": "v1.4.0",
                    "name": "v1.4.0 Seamless Update",
                    "draft": false,
                    "prerelease": false,
                    "published_at": "2026-12-15T12:00:00Z",
                    "body": "Fast TUN + Remote DNS",
                    "assets": [
                      {
                        "name": "xray-qfast-win-x64.zip",
                        "size": {{zipBytes.Length}},
                        "digest": "sha256:{{zipSha}}",
                        "browser_download_url": "https://github.com/dwn64/xray-qfast/releases/download/v1.4.0/xray-qfast-win-x64.zip"
                      }
                    ]
                  }
                ]
                """;

            // No custom URL and no token: must default to public GitHub Releases anonymously.
            var config = new Config
            {
                CheckUpdateItem = new CheckUpdateItem
                {
                    UpdateSourceUrl = string.Empty,
                    UpdateSourceToken = string.Empty,
                    UpdateViaProxy = true,
                }
            };

            var proxyAttempts = 0;
            var svc = new AppUpdateService(
                config,
                httpClientFactory: proxy =>
                {
                    if (proxy != null)
                    {
                        proxyAttempts++;
                        return new HttpClient(new MockHttpMessageHandler(_ => throw new HttpRequestException("simulated proxy offline")));
                    }
                    return new HttpClient(new MockHttpMessageHandler(req =>
                    {
                        receivedRequests.Add((
                            req.RequestUri!.ToString(),
                            req.Headers.Authorization?.ToString(),
                            req.Headers.Accept.ToString(),
                            req.Headers.UserAgent.ToString()));

                        if (req.RequestUri.ToString() == "https://api.github.com/repos/dwn64/xray-qfast/releases?per_page=10")
                        {
                            return new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new StringContent(releasesJson, Encoding.UTF8, "application/json")
                            };
                        }
                        if (req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/download/v1.4.0/xray-qfast-win-x64.zip")
                        {
                            downloadCount++;
                            return new HttpResponseMessage(HttpStatusCode.OK)
                            {
                                Content = new ByteArrayContent(zipBytes)
                            };
                        }
                        return new HttpResponseMessage(HttpStatusCode.NotFound);
                    }));
                },
                proxyResolver: _ => Task.FromResult<IWebProxy?>(new WebProxy("socks5://127.0.0.1:10808")),
                currentVersionProvider: () => "1.3.3",
                stagingRootProvider: () => stagingRoot);

            var check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: true, assetNameOverride: "xray-qfast-win-x64.zip");
            await check.Status.Should().BeEqualTo(AppUpdateCheckStatus.UpdateAvailable);
            await check.TagName.Should().BeEqualTo("v1.4.0");
            await check.ExpectedSha256.Should().BeEqualTo(zipSha);
            await (proxyAttempts >= 1).Should().BeTrue(); // Proves proxy-first with automatic direct fallback worked.

            var apiReq = receivedRequests.First(r => r.Url.Contains("/releases?per_page=10"));
            await apiReq.Auth.Should().BeNull(); // Public GitHub Releases require NO token.
            await apiReq.Accept.Should().Contain("application/vnd.github+json");
            await apiReq.UserAgent.Should().StartWith("xray-qfast/");

            var staged = await svc.DownloadAndStageUpdateAsync(check, preferProxy: false, progress: null, runSmokeTest: false);
            await staged.TagName.Should().BeEqualTo("v1.4.0");
            await downloadCount.Should().BeEqualTo(1);
            await AppUpdateService.HasRequiredStagedFiles(staged.ExtractedDir).Should().BeTrue();
            // User data directories inside an archive must NEVER be extracted.
            await Directory.Exists(Path.Combine(staged.ExtractedDir, "guiConfigs")).Should().BeFalse();

            // Subsequent check must instantly detect the already-staged update without re-downloading.
            var checkAgain = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: false, assetNameOverride: "xray-qfast-win-x64.zip");
            await checkAgain.Status.Should().BeEqualTo(AppUpdateCheckStatus.UpdateAvailable);
            await checkAgain.Staged.Should().NotBeNull();
            await checkAgain.Staged!.TagName.Should().BeEqualTo("v1.4.0");
        }
        finally
        {
            if (Directory.Exists(stagingRoot))
            {
                Directory.Delete(stagingRoot, true);
            }
        }
    }

    [Test]
    public async Task CheckAndDownload_WithOptionalGitHubToken_AndSha256SumsFallback_ShouldSucceed()
    {
        var stagingRoot = CreateTempDir("sums-fallback");
        try
        {
            var zipBytes = BuildValidUpdateZip("v1.6.0", wrapInTopFolder: false);
            var zipSha = ComputeSha256Hex(zipBytes);
            var authHeaders = new List<string?>();

            // Release omits asset.digest, providing a SHA256SUMS asset instead.
            var latestJson = $$"""
                {
                  "tag_name": "v1.6.0",
                  "name": "v1.6.0 Sums Verified",
                  "draft": false,
                  "prerelease": false,
                  "published_at": "2026-12-18T00:00:00Z",
                  "body": "Verified via SHA256SUMS",
                  "assets": [
                    {
                      "name": "xray-qfast-win-x64.zip",
                      "size": {{zipBytes.Length}},
                      "browser_download_url": "https://github.com/dwn64/xray-qfast/releases/download/v1.6.0/xray-qfast-win-x64.zip"
                    },
                    {
                      "name": "SHA256SUMS",
                      "size": 128,
                      "browser_download_url": "https://github.com/dwn64/xray-qfast/releases/download/v1.6.0/SHA256SUMS"
                    }
                  ]
                }
                """;

            var shaSumsBody = $"{zipSha}  dist/xray-qfast-win-x64.zip\n";

            var config = new Config
            {
                CheckUpdateItem = new CheckUpdateItem
                {
                    UpdateSourceUrl = "https://api.github.com/repos/dwn64/xray-qfast",
                    UpdateSourceToken = "test_optional_pat_token",
                }
            };

            var svc = new AppUpdateService(
                config,
                httpClientFactory: _ => new HttpClient(new MockHttpMessageHandler(req =>
                {
                    authHeaders.Add(req.Headers.Authorization?.ToString());
                    if (req.RequestUri!.ToString() == "https://api.github.com/repos/dwn64/xray-qfast/releases?per_page=10")
                    {
                        // Simulate fallback to /releases/latest
                        return new HttpResponseMessage(HttpStatusCode.NotFound);
                    }
                    if (req.RequestUri.ToString() == "https://api.github.com/repos/dwn64/xray-qfast/releases/latest")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(latestJson, Encoding.UTF8, "application/json")
                        };
                    }
                    if (req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/download/v1.6.0/SHA256SUMS")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(shaSumsBody, Encoding.UTF8, "text/plain")
                        };
                    }
                    if (req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/download/v1.6.0/xray-qfast-win-x64.zip")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new ByteArrayContent(zipBytes)
                        };
                    }
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                })),
                proxyResolver: _ => Task.FromResult<IWebProxy?>(null),
                currentVersionProvider: () => "1.3.3",
                stagingRootProvider: () => stagingRoot);

            var check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: false, assetNameOverride: "xray-qfast-win-x64.zip");
            await check.Status.Should().BeEqualTo(AppUpdateCheckStatus.UpdateAvailable);
            await check.TagName.Should().BeEqualTo("v1.6.0");
            await check.ExpectedSha256.Should().BeNull();
            await check.ChecksumsUrl.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/v1.6.0/SHA256SUMS");
            await authHeaders.Should().Contain("Bearer test_optional_pat_token");

            var staged = await svc.DownloadAndStageUpdateAsync(check, preferProxy: false, progress: null, runSmokeTest: false);
            await staged.TagName.Should().BeEqualTo("v1.6.0");
            await staged.ExpectedSha256.Should().BeEqualTo(zipSha);
            await AppUpdateService.HasRequiredStagedFiles(staged.ExtractedDir).Should().BeTrue();
        }
        finally
        {
            if (Directory.Exists(stagingRoot))
            {
                Directory.Delete(stagingRoot, true);
            }
        }
    }

    [Test]
    public async Task CheckForUpdate_WhenUnauthorizedOrRateLimited_ShouldReturnAuthRequired()
    {
        foreach (var status in new[] { HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden })
        {
            var stageDir = CreateTempDir("auth-stage");
            try
            {
                var config = new Config
                {
                    CheckUpdateItem = new CheckUpdateItem
                    {
                        UpdateSourceUrl = "https://api.github.com/repos/dwn64/xray-qfast",
                        UpdateSourceToken = status == HttpStatusCode.Unauthorized ? "bad-token" : string.Empty,
                    }
                };

                var svc = new AppUpdateService(
                    config,
                    httpClientFactory: _ => new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(status))),
                    proxyResolver: _ => Task.FromResult<IWebProxy?>(null),
                    currentVersionProvider: () => "1.3.3",
                    stagingRootProvider: () => stageDir);

                var res = await svc.CheckForUpdateAsync(assetNameOverride: "xray-qfast-win-x64.zip");
                await res.Status.Should().BeEqualTo(AppUpdateCheckStatus.AuthRequired);
            }
            finally
            {
                if (Directory.Exists(stageDir))
                {
                    Directory.Delete(stageDir, true);
                }
            }
        }
    }

    [Test]
    public async Task DownloadAndStage_WhenSha256Mismatches_ShouldRejectAndDeleteZip()
    {
        var stagingRoot = CreateTempDir("sha-mismatch");
        try
        {
            var zipBytes = BuildValidUpdateZip("v1.5.0");
            var config = new Config
            {
                CheckUpdateItem = new CheckUpdateItem
                {
                    UpdateSourceUrl = "https://api.github.com/repos/dwn64/xray-qfast",
                    UpdateSourceToken = string.Empty,
                }
            };
            var svc = new AppUpdateService(
                config,
                httpClientFactory: _ => new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new ByteArrayContent(zipBytes)
                })),
                proxyResolver: _ => Task.FromResult<IWebProxy?>(null),
                currentVersionProvider: () => "1.3.3",
                stagingRootProvider: () => stagingRoot);

            var check = new AppUpdateCheckResult
            {
                Status = AppUpdateCheckStatus.UpdateAvailable,
                CurrentVersion = "1.3.3",
                TargetVersion = "1.5.0",
                TagName = "v1.5.0",
                AssetName = "xray-qfast-win-x64.zip",
                AssetSize = zipBytes.Length,
                DownloadUrl = "https://github.com/dwn64/xray-qfast/releases/download/v1.5.0/xray-qfast-win-x64.zip",
                ExpectedSha256 = new string('a', 64),
            };

            Exception? caught = null;
            try
            {
                await svc.DownloadAndStageUpdateAsync(check, preferProxy: false, runSmokeTest: false);
            }
            catch (Exception ex)
            {
                caught = ex;
            }

            await caught.Should().NotBeNull();
            await caught!.Message.Should().Contain("SHA-256");
            await File.Exists(Path.Combine(stagingRoot, "v1.5.0", "xray-qfast-win-x64.zip")).Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(stagingRoot))
            {
                Directory.Delete(stagingRoot, true);
            }
        }
    }

    [Test]
    public async Task ExtractAndValidateZip_WithPathTraversal_ShouldReject()
    {
        var dir = CreateTempDir("zip-slip");
        try
        {
            var zipPath = Path.Combine(dir, "evil.zip");
            using (var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create))
            {
                var e = zip.CreateEntry("../../pwned.exe");
                using var w = new StreamWriter(e.Open());
                w.Write("evil");
            }

            Exception? caught = null;
            try
            {
                AppUpdateService.ExtractAndValidateZip(zipPath, Path.Combine(dir, "extracted"));
            }
            catch (Exception ex)
            {
                caught = ex;
            }
            await caught.Should().NotBeNull();
            await File.Exists(Path.Combine(dir, "pwned.exe")).Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, true);
            }
        }
    }

    [Test]
    public async Task SelfUpdateApplier_AtomicSwap_PreservesGuiConfigs_AndRollsBackOnError()
    {
        var root = CreateTempDir("self-apply");
        try
        {
            var targetDir = Path.Combine(root, "app");
            var stageDir = Path.Combine(root, "stage");
            var backupDir = Path.Combine(root, "backup");
            var resultPath = Path.Combine(root, "update-result.json");
            var logPath = Path.Combine(root, "updater.log");

            Directory.CreateDirectory(Path.Combine(targetDir, "bin", "xray"));
            Directory.CreateDirectory(Path.Combine(targetDir, "guiConfigs"));
            Directory.CreateDirectory(Path.Combine(stageDir, "bin", "xray"));
            Directory.CreateDirectory(Path.Combine(stageDir, "guiConfigs"));

            await File.WriteAllTextAsync(Path.Combine(targetDir, "xray-qfast.exe"), "OLD-APP");
            await File.WriteAllTextAsync(Path.Combine(targetDir, "bin", "xray", "xray.exe"), "OLD-XRAY");
            await File.WriteAllTextAsync(Path.Combine(targetDir, "guiConfigs", "guiNConfig.json"), """{"UserNode":"KEEP-ME"}""");
            await File.WriteAllTextAsync(Path.Combine(targetDir, "guiConfigs", "guiNDB.db"), "USER-SQLITE-DB");

            await File.WriteAllTextAsync(Path.Combine(stageDir, "xray-qfast.exe"), "NEW-APP-1.4.0");
            await File.WriteAllTextAsync(Path.Combine(stageDir, "bin", "xray", "xray.exe"), "NEW-XRAY-1.4.0");
            await File.WriteAllTextAsync(Path.Combine(stageDir, "bin", "new-file.dat"), "BRAND-NEW");
            // Even if stageDir ever contained guiConfigs, SelfUpdateApplier must skip it unconditionally.
            await File.WriteAllTextAsync(Path.Combine(stageDir, "guiConfigs", "guiNConfig.json"), """{"UserNode":"OVERWRITTEN"}""");

            var opts = new SelfUpdateOptions
            {
                ParentPid = 0,
                TargetDir = targetDir,
                StageDir = stageDir,
                BackupDir = backupDir,
                ExeName = "xray-qfast.exe",
                TargetVersion = "v1.4.0",
                ResultPath = resultPath,
                LogPath = logPath,
                Relaunch = false,
            };

            // Verify CLI argument round-trip fidelity.
            var parsed = SelfUpdateApplier.ParseArgs(SelfUpdateApplier.BuildArguments(opts));
            await parsed.TargetDir.Should().BeEqualTo(targetDir);
            await parsed.StageDir.Should().BeEqualTo(stageDir);
            await parsed.TargetVersion.Should().BeEqualTo("v1.4.0");
            await parsed.Relaunch.Should().BeFalse();

            // 1. Test automatic rollback when the 2nd file swap throws (e.g. persistent file lock).
            var swapCalls = 0;
            var failedResult = SelfUpdateApplier.Apply(opts, fileSwapHook: (_, _) =>
            {
                swapCalls++;
                if (swapCalls == 2)
                {
                    throw new IOException("simulated lock failure");
                }
            });

            await failedResult.Success.Should().BeFalse();
            await failedResult.RolledBack.Should().BeTrue();
            await File.ReadAllText(Path.Combine(targetDir, "xray-qfast.exe")).Should().BeEqualTo("OLD-APP");
            await File.ReadAllText(Path.Combine(targetDir, "bin", "xray", "xray.exe")).Should().BeEqualTo("OLD-XRAY");
            await File.Exists(Path.Combine(targetDir, "bin", "new-file.dat")).Should().BeFalse();
            await File.ReadAllText(Path.Combine(targetDir, "guiConfigs", "guiNConfig.json")).Should().Contain("KEEP-ME");

            // 2. Test clean atomic swap.
            var okResult = SelfUpdateApplier.Apply(opts);
            await okResult.Success.Should().BeTrue();
            await File.ReadAllText(Path.Combine(targetDir, "xray-qfast.exe")).Should().BeEqualTo("NEW-APP-1.4.0");
            await File.ReadAllText(Path.Combine(targetDir, "bin", "xray", "xray.exe")).Should().BeEqualTo("NEW-XRAY-1.4.0");
            await File.ReadAllText(Path.Combine(targetDir, "bin", "new-file.dat")).Should().BeEqualTo("BRAND-NEW");
            await File.ReadAllText(Path.Combine(targetDir, "guiConfigs", "guiNConfig.json")).Should().Contain("KEEP-ME");
            await File.ReadAllText(Path.Combine(targetDir, "guiConfigs", "guiNDB.db")).Should().BeEqualTo("USER-SQLITE-DB");

            var writtenResult = JsonUtils.Deserialize<SelfUpdateResult>(await File.ReadAllTextAsync(resultPath));
            await writtenResult.Should().NotBeNull();
            await writtenResult!.Success.Should().BeTrue();
            await writtenResult.Version.Should().BeEqualTo("v1.4.0");
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
    }

    [Test]
    public async Task CoreInfoManager_ShouldNeverExposeUpstreamV2rayNOrXrayForAutoUpdate()
    {
        var types = CoreInfoManager.Instance.GetCheckUpdateCoreTypes();
        await types.Should().NotContain(ECoreType.v2rayN);
        await types.Should().NotContain(ECoreType.Xray);
        await CoreInfoManager.Instance.IsCheckUpdateSupported(ECoreType.v2rayN).Should().BeFalse();
        await CoreInfoManager.Instance.IsCheckUpdateSupported(ECoreType.Xray).Should().BeFalse();
    }
}
