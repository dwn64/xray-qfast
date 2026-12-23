using System.Diagnostics;

namespace ServiceLib.Manager;

public enum AppUpdateStateKind
{
    Idle,
    Checking,
    UpToDate,
    UpdateAvailable,
    Downloading,
    ReadyToInstall,
    Applying,
    AuthRequired,
    Error,
}

public sealed class AppUpdateState
{
    public AppUpdateStateKind Kind { get; init; } = AppUpdateStateKind.Idle;
    public string CurrentVersion { get; init; } = Utils.GetVersionInfo();
    public string StatusMessage { get; init; } = string.Empty;
    public AppUpdateCheckResult? CheckResult { get; init; }
    public StagedAppUpdate? Staged { get; init; }
    public double DownloadPercent { get; init; }
    public string DownloadDetail { get; init; } = string.Empty;

    public bool HasActionableUpdate =>
        Kind is AppUpdateStateKind.ReadyToInstall or AppUpdateStateKind.UpdateAvailable;

    public string TopBarBadgeText => Kind switch
    {
        AppUpdateStateKind.ReadyToInstall when Staged != null => $"新版本 {Staged.TagName} 已就绪 · 点击更新",
        AppUpdateStateKind.UpdateAvailable when CheckResult?.TagName != null => $"发现新版本 {CheckResult.TagName}",
        _ => ResUI.menuNewUpdate,
    };
}

/// <summary>
/// Coordinates background silent checks, automatic SHA-256 verified pre-downloading,
/// post-update startup notifications/cleanup, and one-click atomic restart updates.
/// </summary>
public sealed class AppUpdateManager
{
    private static readonly Lazy<AppUpdateManager> _instance = new(() => new());
    public static AppUpdateManager Instance => _instance.Value;

    private static readonly string _tag = "AppUpdateManager";
    private readonly SemaphoreSlim _gate = new(1, 1);
    private AppUpdateState _state = new();
    private string? _lastNotifiedTag;

    public event Action<AppUpdateState>? StateChanged;

    public AppUpdateState CurrentState => _state;

    private AppUpdateManager()
    {
    }

    public static string UpdateResultPath => Utils.GetTempPath("update-result.json");
    public static string StagingRootPath => Utils.GetTempPath("update-staging");
    public static string BackupRootPath => Utils.GetTempPath("update-backup");

    private void Publish(AppUpdateState next)
    {
        _state = next;
        try
        {
            StateChanged?.Invoke(next);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        AppEvents.HasUpdateNotified.Publish(next.HasActionableUpdate);
    }

    /// <summary>
    /// Reads the post-update result written by <see cref="SelfUpdateApplier"/> on startup,
    /// surfaces a clean one-time notification, and cleans up old staging/backup artifacts.
    /// </summary>
    public async Task HandlePostUpdateStartupAsync()
    {
        try
        {
            if (File.Exists(UpdateResultPath))
            {
                var raw = await File.ReadAllTextAsync(UpdateResultPath);
                TryDeleteFile(UpdateResultPath);
                var result = JsonUtils.Deserialize<SelfUpdateResult>(raw);
                if (result != null)
                {
                    if (result.Success)
                    {
                        var ver = string.IsNullOrWhiteSpace(result.Version) ? $"v{Utils.GetVersionInfo()}" : result.Version;
                        NoticeManager.Instance.SendMessageAndEnqueue($"已自动更新至 {ver}，所有节点与配置均已完整保留");
                        CleanupDirectoryQuiet(StagingRootPath);
                        CleanupDirectoryQuiet(BackupRootPath);
                        _ = Task.Run(async () =>
                        {
                            await Task.Delay(2500);
                            CleanupDirectoryQuiet(StagingRootPath);
                            CleanupDirectoryQuiet(BackupRootPath);
                        });
                    }
                    else
                    {
                        var rollbackHint = result.RolledBack ? "已自动回滚到原版本" : "请检查日志";
                        NoticeManager.Instance.SendMessageAndEnqueue($"更新至 {result.Version} 未完成（{rollbackHint}）：{result.Error}");
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
    }

    public async Task CheckInBackgroundAsync(Config config, CancellationToken cancellationToken = default)
    {
        if (config.CheckUpdateItem?.AutoCheckUpdate == false)
        {
            return;
        }
        if (Utils.IsPackagedInstall() || AppUpdateService.ResolveExpectedAssetName() == null)
        {
            return;
        }

        if (!await _gate.WaitAsync(0, cancellationToken))
        {
            return;
        }
        try
        {
            var svc = new AppUpdateService(config);
            var preferProxy = config.CheckUpdateItem?.UpdateViaProxy ?? true;
            var check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: preferProxy, cancellationToken: cancellationToken);

            if (check.Status != AppUpdateCheckStatus.UpdateAvailable || string.IsNullOrWhiteSpace(check.TagName))
            {
                // Stay completely silent in background on UpToDate / AuthRequired / transient errors.
                if (check.Status == AppUpdateCheckStatus.AuthRequired)
                {
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.AuthRequired,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = check.Message,
                        CheckResult = check,
                    });
                }
                else if (check.Status == AppUpdateCheckStatus.UpToDate)
                {
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.UpToDate,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = check.Message,
                        CheckResult = check,
                    });
                }
                return;
            }

            if (string.Equals(config.CheckUpdateItem?.IgnoredAppVersion?.Trim(), check.TagName, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (check.Staged != null)
            {
                NotifyReadyOnce(check, check.Staged);
                return;
            }

            if (config.CheckUpdateItem?.AutoDownloadUpdate != false)
            {
                Publish(new AppUpdateState
                {
                    Kind = AppUpdateStateKind.Downloading,
                    CurrentVersion = check.CurrentVersion,
                    StatusMessage = $"正在后台静默下载 {check.TagName}...",
                    CheckResult = check,
                });

                var progress = new Progress<AppUpdateDownloadProgress>(p =>
                {
                    var pct = p.TotalBytes > 0 ? Math.Clamp(p.BytesDownloaded * 100.0 / p.TotalBytes, 0, 100) : 0;
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.Downloading,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = $"{p.Phase} {check.TagName}",
                        CheckResult = check,
                        DownloadPercent = pct,
                        DownloadDetail = FormatProgressDetail(p),
                    });
                });

                var staged = await svc.DownloadAndStageUpdateAsync(check, preferProxy, progress, runSmokeTest: true, cancellationToken: cancellationToken);
                NotifyReadyOnce(check, staged);
            }
            else
            {
                Publish(new AppUpdateState
                {
                    Kind = AppUpdateStateKind.UpdateAvailable,
                    CurrentVersion = check.CurrentVersion,
                    StatusMessage = $"发现新版本 {check.TagName}",
                    CheckResult = check,
                });
                if (!string.Equals(_lastNotifiedTag, check.TagName, StringComparison.OrdinalIgnoreCase))
                {
                    _lastNotifiedTag = check.TagName;
                    NoticeManager.Instance.Enqueue($"发现 xray-qfast 新版本 {check.TagName}，可点击顶部按钮更新");
                }
            }
        }
        catch (OperationCanceledException)
        {
            // Ignore cancellation on shutdown
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<AppUpdateState> CheckManualAsync(Config config, bool autoStageIfAvailable = false, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Checking,
                CurrentVersion = Utils.GetVersionInfo(),
                StatusMessage = "正在检查 xray-qfast 新版本...",
            });

            var svc = new AppUpdateService(config);
            var preferProxy = config.CheckUpdateItem?.UpdateViaProxy ?? true;
            var check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: preferProxy, cancellationToken: cancellationToken);

            switch (check.Status)
            {
                case AppUpdateCheckStatus.UpToDate:
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.UpToDate,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = check.Message,
                        CheckResult = check,
                    });
                    return _state;

                case AppUpdateCheckStatus.AuthRequired:
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.AuthRequired,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = check.Message,
                        CheckResult = check,
                    });
                    return _state;

                case AppUpdateCheckStatus.UnsupportedPlatform:
                case AppUpdateCheckStatus.Error:
                    Publish(new AppUpdateState
                    {
                        Kind = AppUpdateStateKind.Error,
                        CurrentVersion = check.CurrentVersion,
                        StatusMessage = check.Message,
                        CheckResult = check,
                    });
                    return _state;

                case AppUpdateCheckStatus.UpdateAvailable:
                    if (check.Staged != null)
                    {
                        Publish(new AppUpdateState
                        {
                            Kind = AppUpdateStateKind.ReadyToInstall,
                            CurrentVersion = check.CurrentVersion,
                            StatusMessage = $"新版本 {check.TagName} 已通过 SHA-256 校验，点击即可重启更新",
                            CheckResult = check,
                            Staged = check.Staged,
                            DownloadPercent = 100,
                        });
                        return _state;
                    }

                    if (!autoStageIfAvailable)
                    {
                        Publish(new AppUpdateState
                        {
                            Kind = AppUpdateStateKind.UpdateAvailable,
                            CurrentVersion = check.CurrentVersion,
                            StatusMessage = $"发现新版本 {check.TagName}（{FormatSize(check.AssetSize)}）",
                            CheckResult = check,
                        });
                        return _state;
                    }

                    return await DownloadAndStageLockedAsync(svc, check, preferProxy, cancellationToken);

                default:
                    return _state;
            }
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Error,
                CurrentVersion = Utils.GetVersionInfo(),
                StatusMessage = $"检查更新失败：{ex.Message}",
            });
            return _state;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<AppUpdateState> DownloadAndStageAsync(Config config, CancellationToken cancellationToken = default)
    {
        await _gate.WaitAsync(cancellationToken);
        try
        {
            var svc = new AppUpdateService(config);
            var preferProxy = config.CheckUpdateItem?.UpdateViaProxy ?? true;
            var check = _state.CheckResult;
            if (check == null || check.Status != AppUpdateCheckStatus.UpdateAvailable)
            {
                Publish(new AppUpdateState
                {
                    Kind = AppUpdateStateKind.Checking,
                    CurrentVersion = Utils.GetVersionInfo(),
                    StatusMessage = "正在获取最新版本信息...",
                });
                check = await svc.CheckForUpdateAsync(includePreRelease: false, preferProxy: preferProxy, cancellationToken: cancellationToken);
            }

            if (check.Status != AppUpdateCheckStatus.UpdateAvailable)
            {
                Publish(new AppUpdateState
                {
                    Kind = check.Status == AppUpdateCheckStatus.UpToDate ? AppUpdateStateKind.UpToDate
                        : check.Status == AppUpdateCheckStatus.AuthRequired ? AppUpdateStateKind.AuthRequired
                        : AppUpdateStateKind.Error,
                    CurrentVersion = check.CurrentVersion,
                    StatusMessage = check.Message,
                    CheckResult = check,
                });
                return _state;
            }

            return await DownloadAndStageLockedAsync(svc, check, preferProxy, cancellationToken);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Error,
                CurrentVersion = Utils.GetVersionInfo(),
                StatusMessage = $"下载更新失败：{ex.Message}",
                CheckResult = _state.CheckResult,
            });
            return _state;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<bool> ApplyReadyUpdateAndRestartAsync(Config config)
    {
        var staged = _state.Staged;
        if (staged == null || !Directory.Exists(staged.ExtractedDir) || !AppUpdateService.HasRequiredStagedFiles(staged.ExtractedDir))
        {
            var downloaded = await DownloadAndStageAsync(config);
            staged = downloaded.Staged;
            if (staged == null)
            {
                return false;
            }
        }

        try
        {
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Applying,
                CurrentVersion = _state.CurrentVersion,
                StatusMessage = $"正在应用更新 {staged.TagName} 并重启...",
                CheckResult = _state.CheckResult,
                Staged = staged,
                DownloadPercent = 100,
            });

            var appDir = Utils.StartupPath().TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            var exeName = Path.GetFileName(Utils.GetExePath());
            if (string.IsNullOrWhiteSpace(exeName))
            {
                exeName = "xray-qfast.exe";
            }

            var stagedExe = Path.Combine(staged.ExtractedDir, exeName);
            if (!File.Exists(stagedExe))
            {
                stagedExe = Utils.GetExePath();
            }

            // Copy the single-file updater executable outside appDir so appDir has zero locked files during swap.
            // If running a non-single-file dev build (companion ServiceLib.dll present), execute directly from stage dir.
            string updaterExe;
            var isNonSingleFileBuild = File.Exists(Path.Combine(staged.ExtractedDir, "ServiceLib.dll"));
            if (isNonSingleFileBuild && File.Exists(Path.Combine(staged.ExtractedDir, exeName)))
            {
                updaterExe = stagedExe;
            }
            else
            {
                updaterExe = Path.Combine(Path.GetDirectoryName(staged.ExtractedDir)!, "xray-qfast-updater.exe");
                File.Copy(stagedExe, updaterExe, true);
            }

            var backupDir = Path.Combine(BackupRootPath, $"v{Utils.GetVersionInfo()}-{DateTime.UtcNow:yyyyMMddHHmmss}");
            var options = new SelfUpdateOptions
            {
                ParentPid = Environment.ProcessId,
                TargetDir = appDir,
                StageDir = staged.ExtractedDir,
                BackupDir = backupDir,
                ExeName = exeName,
                TargetVersion = staged.TagName,
                ResultPath = UpdateResultPath,
                LogPath = Utils.GetLogPath("updater.log"),
                Relaunch = true,
            };

            var psi = new ProcessStartInfo
            {
                FileName = updaterExe,
                WorkingDirectory = Path.GetDirectoryName(updaterExe)!,
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            foreach (var arg in SelfUpdateApplier.BuildArguments(options))
            {
                psi.ArgumentList.Add(arg);
            }

            var proc = Process.Start(psi);
            if (proc == null)
            {
                throw new InvalidOperationException("无法启动内置更新程序");
            }

            // Clear ignored tag on intentional upgrade and save config cleanly before exiting.
            if (config.CheckUpdateItem != null)
            {
                config.CheckUpdateItem.IgnoredAppVersion = string.Empty;
            }
            await AppManager.Instance.AppExitAsync(true);
            return true;
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Error,
                CurrentVersion = _state.CurrentVersion,
                StatusMessage = $"启动更新失败：{ex.Message}",
                CheckResult = _state.CheckResult,
                Staged = staged,
            });
            return false;
        }
    }

    public async Task IgnoreAvailableUpdateAsync(Config config)
    {
        var tag = _state.Staged?.TagName ?? _state.CheckResult?.TagName;
        if (string.IsNullOrWhiteSpace(tag))
        {
            return;
        }
        config.CheckUpdateItem ??= new();
        config.CheckUpdateItem.IgnoredAppVersion = tag;
        await ConfigHandler.SaveConfig(config);
        Publish(new AppUpdateState
        {
            Kind = AppUpdateStateKind.Idle,
            CurrentVersion = _state.CurrentVersion,
            StatusMessage = $"已忽略版本 {tag}（随时可手动检查更新）",
        });
    }

    private async Task<AppUpdateState> DownloadAndStageLockedAsync(
        AppUpdateService svc,
        AppUpdateCheckResult check,
        bool preferProxy,
        CancellationToken cancellationToken)
    {
        Publish(new AppUpdateState
        {
            Kind = AppUpdateStateKind.Downloading,
            CurrentVersion = check.CurrentVersion,
            StatusMessage = $"正在下载 {check.TagName}...",
            CheckResult = check,
        });

        var progress = new Progress<AppUpdateDownloadProgress>(p =>
        {
            var pct = p.TotalBytes > 0 ? Math.Clamp(p.BytesDownloaded * 100.0 / p.TotalBytes, 0, 100) : 0;
            Publish(new AppUpdateState
            {
                Kind = AppUpdateStateKind.Downloading,
                CurrentVersion = check.CurrentVersion,
                StatusMessage = $"{p.Phase} {check.TagName}",
                CheckResult = check,
                DownloadPercent = pct,
                DownloadDetail = FormatProgressDetail(p),
            });
        });

        var staged = await svc.DownloadAndStageUpdateAsync(check, preferProxy, progress, runSmokeTest: true, cancellationToken: cancellationToken);
        Publish(new AppUpdateState
        {
            Kind = AppUpdateStateKind.ReadyToInstall,
            CurrentVersion = check.CurrentVersion,
            StatusMessage = $"新版本 {staged.TagName} 已下载并通过 SHA-256 校验，点击即可重启更新",
            CheckResult = check,
            Staged = staged,
            DownloadPercent = 100,
        });
        return _state;
    }

    private void NotifyReadyOnce(AppUpdateCheckResult check, StagedAppUpdate staged)
    {
        Publish(new AppUpdateState
        {
            Kind = AppUpdateStateKind.ReadyToInstall,
            CurrentVersion = check.CurrentVersion,
            StatusMessage = $"新版本 {staged.TagName} 已在后台下载并校验完成，点击重启即可无感更新",
            CheckResult = check,
            Staged = staged,
            DownloadPercent = 100,
        });
        if (!string.Equals(_lastNotifiedTag, staged.TagName, StringComparison.OrdinalIgnoreCase))
        {
            _lastNotifiedTag = staged.TagName;
            NoticeManager.Instance.Enqueue($"xray-qfast {staged.TagName} 已后台下载就绪，点击顶部按钮即可重启更新");
        }
    }

    private static string FormatProgressDetail(AppUpdateDownloadProgress p)
    {
        if (p.TotalBytes <= 0)
        {
            return p.BytesDownloaded > 0 ? FormatSize(p.BytesDownloaded) : p.Phase;
        }
        var speed = p.BytesPerSecond > 0 ? $" · {FormatSize((long)p.BytesPerSecond)}/s" : string.Empty;
        return $"{FormatSize(p.BytesDownloaded)} / {FormatSize(p.TotalBytes)}{speed}";
    }

    private static string FormatSize(long bytes)
    {
        if (bytes <= 0)
        {
            return "0 B";
        }
        const double kb = 1024.0;
        const double mb = kb * 1024.0;
        if (bytes >= mb)
        {
            return $"{bytes / mb:F1} MB";
        }
        if (bytes >= kb)
        {
            return $"{bytes / kb:F0} KB";
        }
        return $"{bytes} B";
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
            // Ignore
        }
    }

    private static void CleanupDirectoryQuiet(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, true);
            }
        }
        catch
        {
            // Ignore locked temp cleanup errors
        }
    }
}
