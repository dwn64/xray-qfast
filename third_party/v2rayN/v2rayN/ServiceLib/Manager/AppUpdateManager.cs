using System.Diagnostics;

namespace ServiceLib.Manager;

/// <summary>
/// Coordinates atomic self-update restart and post-update startup notification/cleanup
/// for user-initiated xray-qfast Windows client upgrades.
/// </summary>
public sealed class AppUpdateManager
{
    private static readonly Lazy<AppUpdateManager> _instance = new(() => new());
    public static AppUpdateManager Instance => _instance.Value;

    private static readonly string _tag = "AppUpdateManager";

    private AppUpdateManager()
    {
    }

    public static string UpdateResultPath => Utils.GetTempPath("update-result.json");
    public static string StagingRootPath => Utils.GetTempPath("update-staging");
    public static string BackupRootPath => Utils.GetTempPath("update-backup");

    /// <summary>
    /// Reads the post-update result written by <see cref="SelfUpdateApplier"/> on startup,
    /// surfaces a one-time notification, and cleans up old staging/backup artifacts.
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
                        NoticeManager.Instance.SendMessageAndEnqueue($"已更新至 {ver}，所有节点与配置均已完整保留");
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

    public async Task<bool> ApplyStagedUpdateAndRestartAsync(StagedAppUpdate staged)
    {
        if (!Directory.Exists(staged.ExtractedDir) || !AppUpdateService.HasRequiredStagedFiles(staged.ExtractedDir))
        {
            return false;
        }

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

        await AppManager.Instance.AppExitAsync(true);
        return true;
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
