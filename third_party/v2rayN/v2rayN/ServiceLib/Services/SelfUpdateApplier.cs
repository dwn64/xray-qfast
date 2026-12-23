using System.Diagnostics;

namespace ServiceLib.Services;

public sealed class SelfUpdateOptions
{
    public int ParentPid { get; set; }
    public string TargetDir { get; set; } = string.Empty;
    public string StageDir { get; set; } = string.Empty;
    public string BackupDir { get; set; } = string.Empty;
    public string ExeName { get; set; } = "xray-qfast.exe";
    public string TargetVersion { get; set; } = string.Empty;
    public string ResultPath { get; set; } = string.Empty;
    public string LogPath { get; set; } = string.Empty;
    public bool Relaunch { get; set; } = true;
}

public sealed class SelfUpdateResult
{
    public bool Success { get; set; }
    public bool RolledBack { get; set; }
    public string Version { get; set; } = string.Empty;
    public string Error { get; set; } = string.Empty;
    public string BackupDir { get; set; } = string.Empty;
    public string AppliedAtUtc { get; set; } = string.Empty;
}

/// <summary>
/// Standalone atomic in-place updater invoked by launching a staged copy of xray-qfast.exe
/// with <c>--apply-update</c> BEFORE Avalonia, SQLite, or native DLLs are loaded.
/// Never touches user data directories (guiConfigs, guiLogs, guiTemps) and automatically
/// rolls back every modified file if any copy/move fails.
/// </summary>
public static class SelfUpdateApplier
{
    public const string ApplyUpdateArg = "--apply-update";

    private static readonly string[] ProtectedTopDirs = ["guiconfigs", "guilogs", "guitemps"];
    private static readonly string[] ManagedChildProcessNames = ["xray", "sing-box", "mihomo"];

    public static bool TryRunFromArgs(string[]? args, out int exitCode)
    {
        exitCode = 0;
        if (args is null || args.Length == 0 || !string.Equals(args[0], ApplyUpdateArg, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var options = ParseArgs(args);
        var result = Apply(options);
        exitCode = result.Success ? 0 : 1;
        return true;
    }

    public static string[] BuildArguments(SelfUpdateOptions options)
    {
        var list = new List<string>
        {
            ApplyUpdateArg,
            "--pid", options.ParentPid.ToString(),
            "--target", options.TargetDir,
            "--stage", options.StageDir,
            "--backup", options.BackupDir,
            "--exe", options.ExeName,
            "--version", options.TargetVersion,
            "--result", options.ResultPath,
            "--log", options.LogPath,
        };
        if (!options.Relaunch)
        {
            list.Add("--no-relaunch");
        }
        return list.ToArray();
    }

    public static SelfUpdateOptions ParseArgs(string[] args)
    {
        var opts = new SelfUpdateOptions();
        for (var i = 1; i < args.Length; i++)
        {
            var key = args[i];
            string? NextVal() => i + 1 < args.Length ? args[++i] : null;

            switch (key)
            {
                case "--pid":
                    if (int.TryParse(NextVal(), out var pid))
                    {
                        opts.ParentPid = pid;
                    }
                    break;
                case "--target":
                    opts.TargetDir = NextVal() ?? string.Empty;
                    break;
                case "--stage":
                    opts.StageDir = NextVal() ?? string.Empty;
                    break;
                case "--backup":
                    opts.BackupDir = NextVal() ?? string.Empty;
                    break;
                case "--exe":
                    opts.ExeName = NextVal() ?? "xray-qfast.exe";
                    break;
                case "--version":
                    opts.TargetVersion = NextVal() ?? string.Empty;
                    break;
                case "--result":
                    opts.ResultPath = NextVal() ?? string.Empty;
                    break;
                case "--log":
                    opts.LogPath = NextVal() ?? string.Empty;
                    break;
                case "--no-relaunch":
                    opts.Relaunch = false;
                    break;
            }
        }
        return opts;
    }

    public static SelfUpdateResult Apply(
        SelfUpdateOptions options,
        Action<string, string>? fileSwapHook = null)
    {
        var result = new SelfUpdateResult
        {
            Version = options.TargetVersion,
            BackupDir = options.BackupDir,
            AppliedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
        };

        void Log(string message)
        {
            if (string.IsNullOrWhiteSpace(options.LogPath))
            {
                return;
            }
            try
            {
                var dir = Path.GetDirectoryName(options.LogPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }
                File.AppendAllText(options.LogPath, $"[{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff}] {message}{Environment.NewLine}");
            }
            catch
            {
                // Ignore logging errors during self-update
            }
        }

        var backedUpFiles = new List<(string RelativePath, string BackupPath, string TargetPath)>();
        var createdFiles = new List<string>();

        try
        {
            Log($"Self-update begin: target={options.TargetDir}, stage={options.StageDir}, version={options.TargetVersion}, parentPid={options.ParentPid}");

            if (string.IsNullOrWhiteSpace(options.TargetDir) || !Directory.Exists(options.TargetDir))
            {
                throw new DirectoryNotFoundException($"目标安装目录不存在：{options.TargetDir}");
            }
            if (string.IsNullOrWhiteSpace(options.StageDir) || !Directory.Exists(options.StageDir))
            {
                throw new DirectoryNotFoundException($"更新暂存目录不存在：{options.StageDir}");
            }

            if (options.ParentPid > 0)
            {
                WaitForParentAndChildrenExit(options.ParentPid, options.TargetDir, Log);
            }

            var targetRoot = Path.GetFullPath(options.TargetDir)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
            var stageRoot = Path.GetFullPath(options.StageDir);
            var backupRoot = string.IsNullOrWhiteSpace(options.BackupDir)
                ? Path.Combine(options.TargetDir, "guiTemps", "update-backup", $"backup-{DateTime.UtcNow:yyyyMMddHHmmss}")
                : Path.GetFullPath(options.BackupDir);
            result.BackupDir = backupRoot;

            var stagedFiles = Directory.GetFiles(stageRoot, "*", SearchOption.AllDirectories);
            if (stagedFiles.Length == 0)
            {
                throw new InvalidOperationException("更新暂存目录中没有任何文件");
            }

            if (Directory.Exists(backupRoot))
            {
                Directory.Delete(backupRoot, true);
            }
            Directory.CreateDirectory(backupRoot);

            var pathComp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            var filesToInstall = new List<(string RelativePath, string SourcePath, string TargetPath)>();

            foreach (var srcFile in stagedFiles)
            {
                var rel = Path.GetRelativePath(stageRoot, srcFile);
                var normalized = rel.Replace('\\', '/').TrimStart('/');
                var segments = normalized.Split('/', StringSplitOptions.RemoveEmptyEntries);
                if (segments.Length == 0 || segments.Any(s => s is "." or ".."))
                {
                    throw new InvalidOperationException($"非法更新文件路径：{rel}");
                }

                // Strictly preserve user configs, databases, logs, and temp staging.
                if (ProtectedTopDirs.Contains(segments[0], StringComparer.OrdinalIgnoreCase))
                {
                    continue;
                }

                var destFile = Path.GetFullPath(Path.Combine(options.TargetDir, rel));
                if (!destFile.StartsWith(targetRoot, pathComp))
                {
                    throw new InvalidOperationException($"目标路径越界：{rel}");
                }

                filesToInstall.Add((rel, srcFile, destFile));
            }

            // Phase 1: Backup existing files that will be replaced.
            foreach (var (rel, _, destFile) in filesToInstall)
            {
                if (!File.Exists(destFile))
                {
                    continue;
                }
                var backupFile = Path.Combine(backupRoot, rel);
                var backupParent = Path.GetDirectoryName(backupFile);
                if (!string.IsNullOrEmpty(backupParent))
                {
                    Directory.CreateDirectory(backupParent);
                }
                CopyWithRetry(destFile, backupFile, Log);
                backedUpFiles.Add((rel, backupFile, destFile));
            }

            // Phase 2: Atomic swap per file with Windows Defender lock retries.
            foreach (var (rel, srcFile, destFile) in filesToInstall)
            {
                var existedBefore = File.Exists(destFile);
                var destParent = Path.GetDirectoryName(destFile);
                if (!string.IsNullOrEmpty(destParent))
                {
                    Directory.CreateDirectory(destParent);
                }

                fileSwapHook?.Invoke(rel, destFile);
                AtomicReplaceWithRetry(srcFile, destFile, Log);
                if (!existedBefore)
                {
                    createdFiles.Add(destFile);
                }
            }

            result.Success = true;
            Log($"Self-update succeeded: swapped {filesToInstall.Count} files.");
        }
        catch (Exception ex)
        {
            Log($"Self-update FAILED: {ex}");
            result.Success = false;
            result.Error = ex.Message;

            // Automatic rollback: remove newly created files and restore every backed-up file.
            try
            {
                foreach (var created in createdFiles)
                {
                    TryDeleteWithRetry(created, Log);
                }
                foreach (var (_, backupFile, destFile) in backedUpFiles)
                {
                    if (File.Exists(backupFile))
                    {
                        AtomicReplaceWithRetry(backupFile, destFile, Log);
                    }
                }
                result.RolledBack = true;
                Log($"Rollback completed: restored {backedUpFiles.Count} files.");
            }
            catch (Exception rbEx)
            {
                result.RolledBack = false;
                result.Error = $"{ex.Message}（回滚时出错：{rbEx.Message}）";
                Log($"Rollback FAILED: {rbEx}");
            }
        }

        WriteResultFile(options.ResultPath, result, Log);

        if (options.Relaunch)
        {
            RelaunchApp(options.TargetDir, options.ExeName, Log);
        }

        return result;
    }

    private static void WaitForParentAndChildrenExit(int parentPid, string targetDir, Action<string> log)
    {
        try
        {
            using var parent = Process.GetProcessById(parentPid);
            if (!parent.HasExited)
            {
                log($"Waiting for parent PID {parentPid} to exit...");
                if (!parent.WaitForExit(10_000))
                {
                    log($"Parent PID {parentPid} did not exit within 10s, terminating...");
                    try
                    {
                        parent.Kill(true);
                        parent.WaitForExit(3_000);
                    }
                    catch (Exception killEx)
                    {
                        log($"Parent kill warning: {killEx.Message}");
                    }
                }
            }
        }
        catch (ArgumentException)
        {
            // Parent already exited
        }
        catch (Exception ex)
        {
            log($"Parent wait warning: {ex.Message}");
        }

        // Clean up any lingering core processes launched from inside targetDir so bin/ files aren't locked.
        var normalizedTarget = Path.GetFullPath(targetDir)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        var pathComp = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        var selfPid = Environment.ProcessId;

        foreach (var procName in ManagedChildProcessNames)
        {
            try
            {
                foreach (var proc in Process.GetProcessesByName(procName))
                {
                    using (proc)
                    {
                        if (proc.Id == selfPid)
                        {
                            continue;
                        }
                        string? exePath = null;
                        try
                        {
                            exePath = proc.MainModule?.FileName;
                        }
                        catch
                        {
                            continue;
                        }
                        if (!string.IsNullOrEmpty(exePath)
                            && Path.GetFullPath(exePath).StartsWith(normalizedTarget, pathComp))
                        {
                            log($"Terminating lingering core process {procName} (PID {proc.Id}) in {targetDir}");
                            proc.Kill();
                            proc.WaitForExit(2_000);
                        }
                    }
                }
            }
            catch
            {
                // Ignore enumeration errors for unrelated processes
            }
        }
    }

    private static void CopyWithRetry(string src, string dst, Action<string> log)
    {
        for (var attempt = 1; attempt <= 8; attempt++)
        {
            try
            {
                File.Copy(src, dst, true);
                return;
            }
            catch when (attempt < 8)
            {
                log($"Retry copy {attempt}/8 for {dst}");
                Thread.Sleep(Math.Min(200 * attempt, 1000));
            }
        }
        File.Copy(src, dst, true);
    }

    private static void AtomicReplaceWithRetry(string src, string dst, Action<string> log)
    {
        var tempDst = $"{dst}.updating.{Environment.ProcessId}";
        for (var attempt = 1; attempt <= 12; attempt++)
        {
            try
            {
                if (File.Exists(tempDst))
                {
                    File.Delete(tempDst);
                }
                File.Copy(src, tempDst, true);
                File.Move(tempDst, dst, true);
                return;
            }
            catch when (attempt < 12)
            {
                TryDeleteQuiet(tempDst);
                log($"Retry replace {attempt}/12 for {dst}");
                Thread.Sleep(Math.Min(250 * attempt, 1000));
            }
        }
        try
        {
            File.Copy(src, tempDst, true);
            File.Move(tempDst, dst, true);
        }
        catch
        {
            TryDeleteQuiet(tempDst);
            throw;
        }
    }

    private static void TryDeleteWithRetry(string path, Action<string> log)
    {
        for (var attempt = 1; attempt <= 5; attempt++)
        {
            try
            {
                if (File.Exists(path))
                {
                    File.Delete(path);
                }
                return;
            }
            catch when (attempt < 5)
            {
                log($"Retry delete {attempt}/5 for {path}");
                Thread.Sleep(200 * attempt);
            }
        }
    }

    private static void TryDeleteQuiet(string path)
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

    private static void WriteResultFile(string resultPath, SelfUpdateResult result, Action<string> log)
    {
        if (string.IsNullOrWhiteSpace(resultPath))
        {
            return;
        }
        try
        {
            var dir = Path.GetDirectoryName(resultPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }
            var tmp = resultPath + ".tmp";
            File.WriteAllText(tmp, JsonUtils.Serialize(result, true));
            File.Move(tmp, resultPath, true);
        }
        catch (Exception ex)
        {
            log($"Failed to write update result file: {ex.Message}");
        }
    }

    private static void RelaunchApp(string targetDir, string exeName, Action<string> log)
    {
        try
        {
            var exePath = Path.Combine(targetDir, exeName);
            if (!File.Exists(exePath))
            {
                log($"Relaunch skipped: executable not found at {exePath}");
                return;
            }
            log($"Relaunching {exePath} {Global.RebootAs}");
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = exePath,
                    Arguments = Global.RebootAs,
                    WorkingDirectory = targetDir,
                    UseShellExecute = false,
                },
            };
            proc.Start();
        }
        catch (Exception ex)
        {
            log($"Failed to relaunch app: {ex.Message}");
        }
    }
}
