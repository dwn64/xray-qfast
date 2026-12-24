using System.IO.Compression;
using ServiceLib.ViewModels;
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
    public async Task CheckAndDownload_PublicLatestRedirect_NoToken_NoApiCall_VerifiesSha256Sums()
    {
        var stagingRoot = CreateTempDir("redirect-stage");
        try
        {
            var zipBytes = BuildValidUpdateZip("v1.5.0", wrapInTopFolder: false);
            var zipSha = ComputeSha256Hex(zipBytes);
            var shaSumsBody = $"{zipSha}  dist/xray-qfast-win-x64.zip\n";
            var receivedRequests = new List<(HttpMethod Method, string Url, string? Auth)>();

            var svc = new AppUpdateService(
                new Config { CheckUpdateItem = new CheckUpdateItem() },
                httpClientFactory: _ => new HttpClient(new MockHttpMessageHandler(req =>
                {
                    receivedRequests.Add((req.Method, req.RequestUri!.ToString(), req.Headers.Authorization?.ToString()));
                    if (req.Method == HttpMethod.Head
                        && req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/latest")
                    {
                        var resp = new HttpResponseMessage(HttpStatusCode.Found);
                        resp.Headers.Location = new Uri("https://github.com/dwn64/xray-qfast/releases/tag/v1.5.0");
                        return resp;
                    }
                    if (req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/download/v1.5.0/SHA256SUMS")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new StringContent(shaSumsBody, Encoding.UTF8, "text/plain")
                        };
                    }
                    if (req.RequestUri.ToString() == "https://github.com/dwn64/xray-qfast/releases/download/v1.5.0/xray-qfast-win-x64.zip")
                    {
                        return new HttpResponseMessage(HttpStatusCode.OK)
                        {
                            Content = new ByteArrayContent(zipBytes)
                        };
                    }
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                })),
                proxyResolver: _ => Task.FromResult<IWebProxy?>(null),
                currentVersionProvider: () => "1.2.2",
                stagingRootProvider: () => stagingRoot);

            var check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: false, assetNameOverride: "xray-qfast-win-x64.zip");
            await check.Status.Should().BeEqualTo(AppUpdateCheckStatus.UpdateAvailable);
            await check.TagName.Should().BeEqualTo("v1.5.0");
            await check.ChecksumsUrl.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/v1.5.0/SHA256SUMS");
            await receivedRequests.Any(r => r.Url.Contains("api.github.com")).Should().BeFalse();
            await receivedRequests.All(r => r.Auth == null).Should().BeTrue();

            var staged = await svc.DownloadAndStageUpdateAsync(check, preferProxy: false, progress: null, runSmokeTest: false);
            await staged.TagName.Should().BeEqualTo("v1.5.0");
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
    public async Task CheckAndDownload_PublicGitHubApiFallback_NoToken_VerifiesDigest_StagesAndReusesCache()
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

            var config = new Config
            {
                CheckUpdateItem = new CheckUpdateItem
                {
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
    public async Task CheckForUpdate_WhenApiRateLimited_ShouldReturnErrorWithoutTokenPrompt()
    {
        var stageDir = CreateTempDir("rate-limit-stage");
        try
        {
            var svc = new AppUpdateService(
                new Config { CheckUpdateItem = new CheckUpdateItem() },
                httpClientFactory: _ => new HttpClient(new MockHttpMessageHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden))),
                proxyResolver: _ => Task.FromResult<IWebProxy?>(null),
                currentVersionProvider: () => "1.3.3",
                stagingRootProvider: () => stageDir);

            var res = await svc.CheckForUpdateAsync(assetNameOverride: "xray-qfast-win-x64.zip");
            await res.Status.Should().BeEqualTo(AppUpdateCheckStatus.Error);
            await res.Message.Should().NotContain("Token");
        }
        finally
        {
            if (Directory.Exists(stageDir))
            {
                Directory.Delete(stageDir, true);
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
            var svc = new AppUpdateService(
                new Config { CheckUpdateItem = new CheckUpdateItem() },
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
    public async Task CheckUpdateItem_AutoCheckUpdate_ShouldDefaultToFalse_EvenWhenLoadingLegacyConfig()
    {
        var fresh = new CheckUpdateItem();
        await fresh.EnableAutoCheckUpdate.Should().BeFalse();
        await fresh.UpdateViaProxy.Should().BeTrue();

        // Legacy v1.2.2 guiNConfig.json with AutoCheckUpdate=true & token fields must deserialize cleanly
        // with auto-update disabled by default.
        var legacyJson = """
            {
              "CheckUpdateItem": {
                "UpdateViaProxy": true,
                "AutoCheckUpdate": true,
                "AutoDownloadUpdate": true,
                "UpdateSourceUrl": "https://api.github.com/repos/dwn64/xray-qfast",
                "UpdateSourceToken": "ghp_legacy",
                "SelectedCoreTypes": ["GeoFiles"]
              }
            }
            """;
        var loaded = JsonUtils.Deserialize<Config>(legacyJson);
        await loaded.Should().NotBeNull();
        await loaded!.CheckUpdateItem.EnableAutoCheckUpdate.Should().BeFalse();
        await loaded.CheckUpdateItem.UpdateViaProxy.Should().BeTrue();
    }

    [Test]
    public async Task CoreInfoManager_V2rayNAndXray_ShouldPointToPublicXrayQfastReleases()
    {
        var v2rayNInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.v2rayN);
        var xrayInfo = CoreInfoManager.Instance.GetCoreInfo(ECoreType.Xray);

        await v2rayNInfo.Should().NotBeNull();
        await xrayInfo.Should().NotBeNull();

        await v2rayNInfo!.Url.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases");
        await v2rayNInfo.DownloadUrlWin64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-win-x64.zip");

        await xrayInfo!.Url.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases");
        await xrayInfo.DownloadUrlWin64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-windows-amd64.exe");
        await xrayInfo.DownloadUrlWinArm64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-windows-arm64.exe");
        await xrayInfo.DownloadUrlLinux64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-linux-amd64");
        await xrayInfo.DownloadUrlLinuxArm64.Should().BeEqualTo("https://github.com/dwn64/xray-qfast/releases/download/{0}/xray-qfast-linux-arm64");
    }

    [Test]
    public async Task UpdateService_ParseXrayQfastVersion_ShouldExtractTagFromBuildStamp()
    {
        await UpdateService.ParseXrayQfastVersion("Xray 26.12.22 (Xray, Penetrates Everything.) xray-qfast-v1.2.2-b31b6de (go1.25.0 windows/amd64)")
            .Should().BeEqualTo(new SemanticVersion("1.2.2"));

        await UpdateService.ParseXrayQfastVersion("Xray 26.12.22 (Xray, Penetrates Everything.) xray-qfast-v1.3.0-rc.1-a1b2c3d (go1.25.0 linux/amd64)")
            .Should().BeEqualTo(new SemanticVersion("1.3.0-rc.1"));

        await UpdateService.ParseXrayQfastVersion("Xray 26.12.22 (Xray, Penetrates Everything.) xray-qfast-v1.0.0-unknown (go1.25.0 windows/amd64)")
            .Should().BeEqualTo(new SemanticVersion("1.0.0"));

        await UpdateService.ParseXrayQfastVersion("Xray 26.12.22 (Xray, Penetrates Everything.) Custom (go1.25.0 windows/amd64)")
            .Should().BeEqualTo(SemanticVersion.Zero);
    }

    [Test]
    public async Task CheckUpdateViewModel_MigrateLegacySelectedCoreTypes_ShouldEnableV2rayNAndXrayOnce()
    {
        // 1. Fresh install (SelectedCoreTypes == null): marks migrated without mutating null list.
        var fresh = new CheckUpdateItem();
        await CheckUpdateViewModel.MigrateLegacySelectedCoreTypes(fresh, v2rayNSupported: true, xrayInstalled: true)
            .Should().BeFalse();
        await fresh.SelectedCoreTypesMigrated.Should().BeTrue();
        await fresh.SelectedCoreTypes.Should().BeNull();

        // 2. Legacy v1.2.2 config with only GeoFiles: enables v2rayN and Xray once.
        var legacy = new CheckUpdateItem
        {
            SelectedCoreTypes = ["GeoFiles"],
            SelectedCoreTypesMigrated = false,
        };
        await CheckUpdateViewModel.MigrateLegacySelectedCoreTypes(legacy, v2rayNSupported: true, xrayInstalled: true)
            .Should().BeTrue();
        await legacy.SelectedCoreTypesMigrated.Should().BeTrue();
        await legacy.SelectedCoreTypes.Contains("v2rayN").Should().BeTrue();
        await legacy.SelectedCoreTypes.Contains("Xray").Should().BeTrue();
        await legacy.SelectedCoreTypes.Contains("GeoFiles").Should().BeTrue();

        // 3. Subsequent manual uncheck by user after migration must be respected permanently.
        legacy.SelectedCoreTypes = ["GeoFiles"];
        await CheckUpdateViewModel.MigrateLegacySelectedCoreTypes(legacy, v2rayNSupported: true, xrayInstalled: true)
            .Should().BeFalse();
        await legacy.SelectedCoreTypes.Contains("v2rayN").Should().BeFalse();

        // 4. Config already containing Xray or v2rayN is left untouched.
        var alreadyConfigured = new CheckUpdateItem
        {
            SelectedCoreTypes = ["Xray"],
            SelectedCoreTypesMigrated = false,
        };
        await CheckUpdateViewModel.MigrateLegacySelectedCoreTypes(alreadyConfigured, v2rayNSupported: true, xrayInstalled: true)
            .Should().BeFalse();
        await alreadyConfigured.SelectedCoreTypesMigrated.Should().BeTrue();
        await alreadyConfigured.SelectedCoreTypes.Contains("v2rayN").Should().BeFalse();
    }

    [Test]
    public async Task CheckUpdateViewModel_ShouldSkipStandaloneCoreUpdate_OnlySkipsXrayWhenStagedBundleValid()
    {
        await CheckUpdateViewModel.ShouldSkipStandaloneCoreUpdate(ECoreType.Xray, null).Should().BeFalse();

        var root = CreateTempDir("skip-xray");
        try
        {
            var extractedDir = Path.Combine(root, "extracted");
            Directory.CreateDirectory(Path.Combine(extractedDir, "bin", "xray"));
            await File.WriteAllBytesAsync(Path.Combine(extractedDir, "xray-qfast.exe"), new byte[512]);
            await File.WriteAllBytesAsync(Path.Combine(extractedDir, "bin", "xray", "xray.exe"), new byte[512]);
            await File.WriteAllBytesAsync(Path.Combine(extractedDir, "bin", "xray", "wintun.dll"), new byte[512]);

            var validStaged = new StagedAppUpdate
            {
                TagName = "v1.2.4",
                ExtractedDir = extractedDir,
            };

            await CheckUpdateViewModel.ShouldSkipStandaloneCoreUpdate(ECoreType.Xray, validStaged).Should().BeTrue();
            await CheckUpdateViewModel.ShouldSkipStandaloneCoreUpdate(ECoreType.mihomo, validStaged).Should().BeFalse();
            await CheckUpdateViewModel.ShouldSkipStandaloneCoreUpdate(ECoreType.sing_box, validStaged).Should().BeFalse();

            // Incomplete bundle (missing xray.exe) must NOT skip standalone Xray update.
            File.Delete(Path.Combine(extractedDir, "bin", "xray", "xray.exe"));
            await CheckUpdateViewModel.ShouldSkipStandaloneCoreUpdate(ECoreType.Xray, validStaged).Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
    }
}
