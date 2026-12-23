using System.Diagnostics;
using ReactiveUI.Builder;
using ReactiveUI.Primitives.Extensions;
using ServiceLib.ViewModels;

namespace ServiceLib.Tests.Manager;

public class CoreManagerTests
{
    private static int _rxInitialized;

    private static void EnsureReactiveUiInitialized()
    {
        if (Interlocked.Exchange(ref _rxInitialized, 1) == 0)
        {
            RxAppBuilder.CreateReactiveUIBuilder()
                .WithCoreServices()
                .BuildApp();
        }
    }
    [Test]
    [Arguments(ECoreType.sing_box)]
    [Arguments(ECoreType.mihomo)]
    [Arguments(ECoreType.Xray)]
    public async Task ShouldRunAsSudo_TunLaunchOnNonWindows_RequiresElevation(ECoreType coreType)
    {
        await CoreManager.ShouldRunAsSudo(isTunLaunch: true, coreType, isNonWindows: true).Should().BeTrue();
    }

    [Test]
    public async Task ShouldRunAsSudo_NonTunLaunch_ShouldNotElevate()
    {
        // Regression guard for the macOS TUN failure: the elevation decision must follow
        // the context snapshot that generated the config. A launch whose snapshot has TUN
        // disabled must never elevate, and a launch whose snapshot has TUN enabled must
        // elevate regardless of later changes to the live config.
        await CoreManager.ShouldRunAsSudo(isTunLaunch: false, ECoreType.sing_box, isNonWindows: true).Should().BeFalse();
        await CoreManager.ShouldRunAsSudo(isTunLaunch: false, ECoreType.Xray, isNonWindows: true).Should().BeFalse();
    }

    [Test]
    public async Task ShouldRunAsSudo_OnWindows_ShouldNotElevate()
    {
        await CoreManager.ShouldRunAsSudo(isTunLaunch: true, ECoreType.sing_box, isNonWindows: false).Should().BeFalse();
    }

    [Test]
    [Arguments(ECoreType.v2fly)]
    [Arguments(ECoreType.hysteria)]
    [Arguments(null)]
    public async Task ShouldRunAsSudo_UnsupportedCoreType_ShouldNotElevate(ECoreType? coreType)
    {
        await CoreManager.ShouldRunAsSudo(isTunLaunch: true, coreType, isNonWindows: true).Should().BeFalse();
    }

    [Test]
    [NotInParallel]
    public async Task MainWindowReload_WhenNoServersExist_ShouldStopRunningCoreAndClearSystemProxy()
    {
        var configPath = Utils.GetConfigPath(Global.ConfigFileName);
        var backupPath = configPath + $".bak.{Guid.NewGuid():N}";
        var hadExistingConfig = File.Exists(configPath);
        if (hadExistingConfig)
        {
            File.Move(configPath, backupPath, true);
        }

        SQLiteHelper.Instance.CreateTable<SubItem>();
        SQLiteHelper.Instance.CreateTable<ProfileItem>();
        SQLiteHelper.Instance.CreateTable<ProfileExItem>();
        var savedProfiles = await SQLiteHelper.Instance.TableAsync<ProfileItem>().ToListAsync();
        var savedProfileExs = await SQLiteHelper.Instance.TableAsync<ProfileExItem>().ToListAsync();

        var tempDir = Path.Combine(Path.GetTempPath(), $"v2rayn-reload-empty-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var proxyLogPath = Path.Combine(tempDir, "sysproxy-args.txt");
        var proxyScriptPath = Path.Combine(tempDir, "proxy-hook.sh");
        if (OperatingSystem.IsLinux())
        {
            await File.WriteAllTextAsync(proxyScriptPath, $"#!/usr/bin/env bash\nprintf '%s' \"$1\" > '{proxyLogPath}'\n");
            File.SetUnixFileMode(proxyScriptPath,
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        var procField = typeof(CoreManager).GetField("_processService", BindingFlags.Instance | BindingFlags.NonPublic)!;
        ProcessService? dummyCore = null;
        Process? watchedProc = null;

        try
        {
            await SQLiteHelper.Instance.DeleteAllAsync<ProfileExItem>();
            if (savedProfileExs.Count > 0)
            {
                await SQLiteHelper.Instance.InsertAllAsync(savedProfileExs);
            }
            await SQLiteHelper.Instance.DeleteAllAsync<ProfileItem>();

            var config = ServiceLib.Tests.CoreConfig.CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
            config.IndexId = "stale-deleted-server-id";
            config.SystemProxyItem.SysProxyType = OperatingSystem.IsLinux()
                ? ESysProxyType.ForcedChange
                : ESysProxyType.Unchanged;
            config.SystemProxyItem.CustomSystemProxyScriptPath = OperatingSystem.IsLinux() ? proxyScriptPath : null;
            ServiceLib.Tests.CoreConfig.CoreConfigTestFactory.BindAppManagerConfig(config);

            if (!OperatingSystem.IsWindows())
            {
                dummyCore = new ProcessService(
                    fileName: "/bin/sleep",
                    arguments: "30",
                    workingDirectory: tempDir,
                    displayLog: false,
                    redirectInput: false,
                    environmentVars: null,
                    updateFunc: null);
                await dummyCore.StartAsync();
                watchedProc = Process.GetProcessById(dummyCore.Id);
                procField.SetValue(CoreManager.Instance, dummyCore);
            }
            AppManager.Instance.RunningCoreType = ECoreType.sing_box;
            EnsureReactiveUiInitialized();

            var vm = new MainWindowViewModel(skipAutoInit: true)
            {
                ShowClashUI = true,
            };
            await vm.Reload();

            await config.IndexId.Should().BeEqualTo(string.Empty);
            await AppManager.Instance.IsRunningCore(ECoreType.sing_box).Should().BeFalse();
            await (procField.GetValue(CoreManager.Instance) is null).Should().BeTrue();
            if (watchedProc is not null)
            {
                await watchedProc.HasExited.Should().BeTrue();
            }
            if (OperatingSystem.IsLinux())
            {
                await File.Exists(proxyLogPath).Should().BeTrue();
                await (await File.ReadAllTextAsync(proxyLogPath)).Should().BeEqualTo("none");
            }

            // Concurrent burst Reload() calls must serialize cleanly without race/recursion hang or lingering _hasNextReloadJob.
            await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => vm.Reload()));
            var pendingReloadField = typeof(MainWindowViewModel).GetField("_hasNextReloadJob", BindingFlags.Instance | BindingFlags.NonPublic)!;
            await ((int)pendingReloadField.GetValue(vm)!).Should().BeEqualTo(0);

            // Removing the last/active server via ProfilesViewModel.RemoveInvalidServerResult() must also trigger Reload() and stop the running core.
            var invalidNode = ServiceLib.Tests.CoreConfig.CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "invalid-active-1", "dead-node");
            await SQLiteHelper.Instance.InsertAsync(invalidNode);
            config.IndexId = invalidNode.IndexId;
            await ProfileExManager.Instance.Init();
            ProfileExManager.Instance.SetTestDelay(invalidNode.IndexId, -1);

            Process? watchedProc2 = null;
            if (!OperatingSystem.IsWindows())
            {
                var dummyCore2 = new ProcessService(
                    fileName: "/bin/sleep",
                    arguments: "30",
                    workingDirectory: tempDir,
                    displayLog: false,
                    redirectInput: false,
                    environmentVars: null,
                    updateFunc: null);
                await dummyCore2.StartAsync();
                watchedProc2 = Process.GetProcessById(dummyCore2.Id);
                procField.SetValue(CoreManager.Instance, dummyCore2);
            }

            try
            {
                var reloadTriggered = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                using var sub = vm.ProfilesViewModel.ReloadRequested.AsObservable().SubscribeAsync(async _ =>
                {
                    reloadTriggered.TrySetResult(true);
                    await Task.CompletedTask;
                });
                await vm.ProfilesViewModel.RemoveInvalidServerResult();
                var completed = await Task.WhenAny(reloadTriggered.Task, Task.Delay(2000));
                await (completed == reloadTriggered.Task).Should().BeTrue();

                var sw = Stopwatch.StartNew();
                while (sw.ElapsedMilliseconds < 2000 &&
                       (config.IndexId.IsNotEmpty() || (watchedProc2 is not null && !watchedProc2.HasExited)))
                {
                    await Task.Delay(20);
                }
                await config.IndexId.Should().BeEqualTo(string.Empty);
                if (watchedProc2 is not null)
                {
                    await watchedProc2.HasExited.Should().BeTrue();
                }
            }
            finally
            {
                watchedProc2?.Dispose();
            }
        }
        finally
        {
            try
            {
                if (procField.GetValue(CoreManager.Instance) is ProcessService lingering)
                {
                    await lingering.StopAsync();
                    lingering.Dispose();
                    procField.SetValue(CoreManager.Instance, null);
                }
            }
            catch { }
            watchedProc?.Dispose();
            AppManager.Instance.RunningCoreType = ECoreType.v2rayN;

            await SQLiteHelper.Instance.DeleteAllAsync<ProfileExItem>();
            if (savedProfileExs.Count > 0)
            {
                await SQLiteHelper.Instance.InsertAllAsync(savedProfileExs);
            }
            await SQLiteHelper.Instance.DeleteAllAsync<ProfileItem>();
            if (savedProfiles.Count > 0)
            {
                await SQLiteHelper.Instance.InsertAllAsync(savedProfiles);
            }

            if (File.Exists(configPath))
            {
                File.Delete(configPath);
            }
            if (hadExistingConfig && File.Exists(backupPath))
            {
                File.Move(backupPath, configPath, true);
            }
            try
            {
                Directory.Delete(tempDir, true);
            }
            catch { }
        }
    }
}
