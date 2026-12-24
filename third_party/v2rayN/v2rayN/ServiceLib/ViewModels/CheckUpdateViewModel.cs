namespace ServiceLib.ViewModels;

public partial class CheckUpdateViewModel : MyReactiveObject
{
    private const string _geo = "GeoFiles";
    private readonly ECoreType _v2rayN = ECoreType.v2rayN;
    private List<CheckUpdateModel> _lstUpdated = [];
    private StagedAppUpdate? _stagedAppUpdate;
    private static readonly string _tag = "CheckUpdateViewModel";

    public EventChannel<RxVoid> ReloadRequested { get; } = new();

    public BulkObservableCollection<CheckUpdateModel> CheckUpdateModels { get; } = [];
    public ReactiveCommand<RxVoid, RxVoid> CheckUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> CheckOnlyCmd { get; }

    [Reactive] public partial bool EnableUpdateViaProxy { get; set; }

    public CheckUpdateViewModel()
    {
        _config = ConfigTextHandler.Config;
        _config.CheckUpdateItem ??= new();
        MigrateLegacySelectedCoreTypes(
            _config.CheckUpdateItem,
            CoreInfoManager.Instance.IsCheckUpdateSupported(_v2rayN),
            CoreInfoManager.Instance.CoreExecExists(ECoreType.Xray));

        CheckUpdateCmd = ReactiveCommand.CreateFromTask(CheckUpdate);
        CheckUpdateCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            _ = UpdateView(_v2rayN, ex.Message);
        });

        CheckOnlyCmd = ReactiveCommand.CreateFromTask(CheckOnly);
        CheckOnlyCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            _ = UpdateView(_v2rayN, ex.Message);
        });

        EnableUpdateViaProxy = _config.CheckUpdateItem.UpdateViaProxy;

        this.WhenAnyValue(x => x.EnableUpdateViaProxy)
            .Subscribe(c => _ = OnUpdateViaProxyChanged());

        AppEvents.HasUpdateNotified
         .AsObservable()
         .ObserveOn(RxSchedulers.MainThreadScheduler)
         .Subscribe(bl => RefreshCheckUpdateItems(bl));

        RefreshCheckUpdateItems(true);
    }

    private void RefreshCheckUpdateItems(bool hasUpdate)
    {
        if (!hasUpdate)
        {
            return;
        }

        var models = CoreInfoManager.Instance.GetCheckUpdateCoreTypes()
                        .Select(t => GetCheckUpdateModel(t))
                        .ToList();

        models.Add(GetGeoFileCheckUpdateModel());

        CheckUpdateModels.ReplaceRange(models);
    }

    private CheckUpdateModel GetCheckUpdateModel(ECoreType coreType)
    {
        if (coreType == _v2rayN && Utils.IsPackagedInstall())
        {
            return new()
            {
                IsSelected = false,
                IsCheckPreRelease = false,
                ShowCheckPreRelease = false,
                CoreType = coreType,
                IsGeoFile = false,
                Remarks = ResUI.menuCheckUpdate + $" ({ResUI.MsgNotSupport})",
            };
        }

        AppManager.Instance.LastCheckUpdateResults.TryGetValue(coreType, out var lastResult);
        var defaultSelected = coreType == _v2rayN || CoreInfoManager.Instance.CoreExecExists(coreType);
        return new()
        {
            IsSelected = _config.CheckUpdateItem.SelectedCoreTypes?.Contains(coreType.ToString()) ?? defaultSelected,
            IsCheckPreRelease = _config.CheckUpdateItem.CheckPreReleaseCoreTypes?.Contains(coreType.ToString()) ?? false,
            ShowCheckPreRelease = CoreInfoManager.Instance.GetCheckPreRelease(coreType, true),
            CoreType = coreType,
            IsGeoFile = false,
            Remarks = lastResult ?? ResUI.menuCheckUpdate,
        };
    }

    private CheckUpdateModel GetGeoFileCheckUpdateModel()
    {
        return new()
        {
            IsSelected = _config.CheckUpdateItem.SelectedCoreTypes?.Contains(_geo) ?? true,
            IsCheckPreRelease = false,
            ShowCheckPreRelease = false,
            CoreType = null,
            IsGeoFile = true,
            Remarks = ResUI.menuCheckUpdate,
        };
    }

    private async Task OnUpdateViaProxyChanged()
    {
        if (_config.CheckUpdateItem.UpdateViaProxy == EnableUpdateViaProxy)
        {
            return;
        }
        _config.CheckUpdateItem.UpdateViaProxy = EnableUpdateViaProxy;
        await SaveSelectedCoreTypes();
    }

    public static bool MigrateLegacySelectedCoreTypes(CheckUpdateItem? item, bool v2rayNSupported, bool xrayInstalled)
    {
        if (item == null || item.SelectedCoreTypesMigrated)
        {
            return false;
        }

        item.SelectedCoreTypesMigrated = true;
        if (item.SelectedCoreTypes == null)
        {
            return false;
        }

        var v2rayNKey = ECoreType.v2rayN.ToString();
        var xrayKey = ECoreType.Xray.ToString();
        var hasV2rayN = item.SelectedCoreTypes.Contains(v2rayNKey, StringComparer.OrdinalIgnoreCase);
        var hasXray = item.SelectedCoreTypes.Contains(xrayKey, StringComparer.OrdinalIgnoreCase);
        if (hasV2rayN || hasXray)
        {
            return false;
        }

        var changed = false;
        if (v2rayNSupported)
        {
            item.SelectedCoreTypes.Add(v2rayNKey);
            changed = true;
        }
        if (xrayInstalled)
        {
            item.SelectedCoreTypes.Add(xrayKey);
            changed = true;
        }
        return changed;
    }

    public static bool ShouldSkipStandaloneCoreUpdate(ECoreType coreType, StagedAppUpdate? stagedAppUpdate)
    {
        return coreType == ECoreType.Xray
            && stagedAppUpdate != null
            && !string.IsNullOrWhiteSpace(stagedAppUpdate.ExtractedDir)
            && AppUpdateService.HasRequiredStagedFiles(stagedAppUpdate.ExtractedDir);
    }

    private async Task SaveSelectedCoreTypes()
    {
        _config.CheckUpdateItem.SelectedCoreTypesMigrated = true;
        _config.CheckUpdateItem.SelectedCoreTypes =
            CheckUpdateModels.Where(t => t.IsSelected == true)
                            .Select(t => t.CoreTypeForStorage)
                            .ToList();

        _config.CheckUpdateItem.CheckPreReleaseCoreTypes =
           CheckUpdateModels.Where(t => t.IsCheckPreRelease == true)
                           .Select(t => t.CoreTypeForStorage)
                           .ToList();

        await ConfigTextHandler.SaveConfig();
    }

    private async Task CheckOnly()
    {
        await Task.Run(CheckOnlyTask);
    }

    private async Task CheckUpdate()
    {
        await Task.Run(CheckUpdateTask);
    }

    private async Task CheckOnlyTask()
    {
        await SaveSelectedCoreTypes();

        for (var k = CheckUpdateModels.Count - 1; k >= 0; k--)
        {
            var item = CheckUpdateModels[k];
            if (item.IsSelected != true)
            {
                continue;
            }

            await UpdateView(item.CoreType, "...");

            if (item.IsGeoFile)
            {
                await UpdateView(item.CoreType, ResUI.menuCheckOnly + $" ({ResUI.MsgNotSupport})");
                continue;
            }

            if (item.CoreType == null)
            {
                await UpdateView(item.CoreType, ResUI.MsgNotSupport);
                continue;
            }

            using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
            var updateService = new UpdateService(downloadService, _config, async (success, msg) => await Task.CompletedTask);
            var result = await updateService.CheckHasUpdateOnly(item.CoreType.Value, item.IsCheckPreRelease);
            if (result.Success && result.Version != null)
            {
                await UpdateView(item.CoreType, string.Format(ResUI.MsgCheckUpdateHasNewVersion, item.CoreType, result.Version));
            }
            else
            {
                await UpdateView(item.CoreType, result.Msg);
            }
        }
    }

    private async Task CheckUpdateTask()
    {
        _stagedAppUpdate = null;
        _lstUpdated.Clear();
        _lstUpdated = CheckUpdateModels
            .Where(x => x.IsSelected == true)
            .Select(x => new CheckUpdateModel()
            {
                CoreType = x.CoreType,
                IsGeoFile = x.IsGeoFile
            })
            .ToList();
        await SaveSelectedCoreTypes();

        // Update v2rayN client bundle first so that when a new xray-qfast release bundle
        // (which already contains matching bin/xray/xray.exe) is staged, we can skip a
        // redundant standalone Xray binary download.
        var appItem = CheckUpdateModels.FirstOrDefault(x => x.IsSelected == true && x.CoreType == _v2rayN);
        if (appItem != null)
        {
            await UpdateView(_v2rayN, "...");
            if (Utils.IsPackagedInstall())
            {
                await UpdateView(_v2rayN, ResUI.MsgNotSupport);
                UpdatedPlusPlus(_v2rayN, "");
            }
            else
            {
                await CheckUpdateN(appItem.IsCheckPreRelease);
            }
        }

        for (var k = CheckUpdateModels.Count - 1; k >= 0; k--)
        {
            var item = CheckUpdateModels[k];
            if (item.IsSelected != true || item.CoreType == _v2rayN)
            {
                continue;
            }

            if (item.CoreType.HasValue && ShouldSkipStandaloneCoreUpdate(item.CoreType.Value, _stagedAppUpdate))
            {
                await UpdateView(item.CoreType, $"已包含在客户端更新包 ({_stagedAppUpdate!.TagName}) 中，将随客户端一并更新");
                UpdatedPlusPlus(item.CoreType, "");
                continue;
            }

            await UpdateView(item.CoreType, "...");

            if (item.IsGeoFile)
            {
                await CheckUpdateGeo();
            }
            else if (item.CoreType.HasValue)
            {
                await CheckUpdateCore(item, item.IsCheckPreRelease);
            }
        }

        await UpdateFinished();
    }

    private void UpdatedPlusPlus(ECoreType? coreType, string fileName)
    {
        var item = _lstUpdated.FirstOrDefault(x => x.CoreType == coreType);
        if (item == null)
        {
            return;
        }
        item.IsFinished = true;
        if (!fileName.IsNullOrEmpty())
        {
            item.FileName = fileName;
        }
    }

    private async Task CheckUpdateGeo()
    {
        async Task _updateUI(bool success, string msg)
        {
            await UpdateView(null, msg);
            if (success)
            {
                UpdatedPlusPlus(null, "geo");
            }
        }
        using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
        await new UpdateService(downloadService, _config, _updateUI).UpdateGeoFileAll()
            .ContinueWith(t => UpdatedPlusPlus(null, ""));
    }

    private async Task CheckUpdateN(bool preRelease)
    {
        try
        {
            await UpdateView(_v2rayN, string.Format(ResUI.MsgStartUpdating, _v2rayN));
            var svc = new AppUpdateService(_config);
            var check = await svc.CheckForUpdateAsync(includePreRelease: preRelease, preferProxy: EnableUpdateViaProxy);
            if (check.Status != AppUpdateCheckStatus.UpdateAvailable)
            {
                await UpdateView(_v2rayN, check.Message);
                UpdatedPlusPlus(_v2rayN, "");
                return;
            }

            await UpdateView(_v2rayN, check.Message);

            var progress = new Progress<AppUpdateDownloadProgress>(p =>
            {
                var status = p.TotalBytes > 0 && p.BytesPerSecond > 0
                    ? $"{Utils.HumanFy((long)p.BytesPerSecond / 1024)}/s | {Utils.HumanFy(p.BytesDownloaded / 1024)}/{Utils.HumanFy(p.TotalBytes / 1024)}"
                    : p.Phase;
                _ = UpdateView(_v2rayN, status);
            });

            var staged = check.Staged ?? await svc.DownloadAndStageUpdateAsync(check, EnableUpdateViaProxy, progress, runSmokeTest: true);
            _stagedAppUpdate = staged;
            await UpdateView(_v2rayN, ResUI.OperationSuccess);
            UpdatedPlusPlus(_v2rayN, staged.ExtractedDir);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            await UpdateView(_v2rayN, ex.Message);
            UpdatedPlusPlus(_v2rayN, "");
        }
    }

    private async Task CheckUpdateCore(CheckUpdateModel model, bool preRelease)
    {
        async Task _updateUI(bool success, string msg)
        {
            await UpdateView(model.CoreType, msg);
            if (success)
            {
                await UpdateView(model.CoreType, ResUI.MsgUpdateV2rayCoreSuccessfullyMore);
                UpdatedPlusPlus(model.CoreType, msg);
            }
        }

        if (model.CoreType.HasValue)
        {
            using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
            await new UpdateService(downloadService, _config, _updateUI).CheckUpdateCore(model.CoreType.Value, preRelease)
                .ContinueWith(t => UpdatedPlusPlus(model.CoreType, ""));
        }
    }

    private async Task UpdateFinished()
    {
        if (_lstUpdated.Count > 0 && _lstUpdated.Count(x => x.IsFinished == true) == _lstUpdated.Count)
        {
            var hasStagedAppUpdate = _stagedAppUpdate != null;
            var hasCoreUpdate = _lstUpdated.Any(x => !x.IsGeoFile && x.CoreType != _v2rayN && !x.FileName.IsNullOrEmpty());
            var hasGeoUpdate = _lstUpdated.Any(x => x.IsGeoFile && !x.FileName.IsNullOrEmpty());

            if (!hasStagedAppUpdate && !hasCoreUpdate && !hasGeoUpdate)
            {
                return;
            }

            await UpdateFinishedSub(false);
            await Task.Delay(1200);
            if (hasCoreUpdate)
            {
                await UpgradeCore();
            }

            if (hasStagedAppUpdate)
            {
                await Task.Delay(500);
                if (await UpgradeN())
                {
                    return;
                }
            }

            await Task.Delay(500);
            await UpdateFinishedSub(true);
        }
    }

    private async Task UpdateFinishedSub(bool blReload)
    {
        RxSchedulers.MainThreadScheduler.Schedule(() =>
        {
            _ = UpdateFinishedResult(blReload);
        });
        await Task.CompletedTask;
    }

    public async Task UpdateFinishedResult(bool blReload)
    {
        if (blReload)
        {
            ReloadRequested.Publish();
        }
        else
        {
            await CoreManager.Instance.CoreStop();
        }
    }

    private async Task<bool> UpgradeN()
    {
        try
        {
            var staged = _stagedAppUpdate;
            if (staged == null)
            {
                return false;
            }
            return await AppUpdateManager.Instance.ApplyStagedUpdateAndRestartAsync(staged);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            await UpdateView(_v2rayN, ex.Message);
            return false;
        }
    }

    private async Task UpgradeCore()
    {
        foreach (var item in _lstUpdated)
        {
            if (item.FileName.IsNullOrEmpty() || item.IsGeoFile || item.CoreType == _v2rayN)
            {
                continue;
            }

            var fileName = item.FileName;
            if (!File.Exists(fileName))
            {
                continue;
            }

            var coreTypeStr = item.CoreType?.ToString() ?? "";
            var toPath = Utils.GetBinPath("", coreTypeStr);

            if (fileName.Contains(".tar.gz"))
            {
                FileUtils.DecompressTarFile(fileName, toPath);
                var dir = new DirectoryInfo(toPath);
                if (dir.Exists)
                {
                    foreach (var subDir in dir.GetDirectories())
                    {
                        FileUtils.CopyDirectory(subDir.FullName, toPath, false, true);
                        subDir.Delete(true);
                    }
                }
            }
            else if (fileName.Contains(".gz"))
            {
                FileUtils.DecompressFile(fileName, toPath, coreTypeStr);
            }
            else if (fileName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
            {
                FileUtils.ZipExtractToFile(fileName, toPath, "geo");
            }
            else
            {
                // Raw single-file executable (e.g. xray-qfast-windows-amd64.exe / xray-qfast-linux-amd64)
                if (!IsValidStandaloneExecutable(fileName))
                {
                    await UpdateView(item.CoreType, "下载的核心文件无效，已取消替换");
                    if (File.Exists(fileName))
                    {
                        File.Delete(fileName);
                    }
                    continue;
                }
                Directory.CreateDirectory(toPath);
                var exeBase = CoreInfoManager.Instance.GetCoreInfo(item.CoreType ?? ECoreType.Xray)?.CoreExes?.FirstOrDefault()
                    ?? coreTypeStr.ToLowerInvariant();
                var destPath = Path.Combine(toPath, Utils.GetExeName(exeBase));
                File.Copy(fileName, destPath, true);
            }

            if (Utils.IsNonWindows())
            {
                var filesList = new DirectoryInfo(toPath).GetFiles().Select(u => u.FullName).ToList();
                foreach (var file in filesList)
                {
                    await Utils.SetLinuxChmod(Path.Combine(toPath, coreTypeStr.ToLower()));
                }
            }

            await UpdateView(item.CoreType, ResUI.MsgUpdateV2rayCoreSuccessfully);

            if (File.Exists(fileName))
            {
                File.Delete(fileName);
            }
        }
    }

    private static bool IsValidStandaloneExecutable(string filePath)
    {
        var info = new FileInfo(filePath);
        if (!info.Exists || info.Length < 256)
        {
            return false;
        }
        Span<byte> header = stackalloc byte[4];
        using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (fs.Read(header) < 4)
        {
            return false;
        }
        if (Utils.IsWindows())
        {
            return header[0] == (byte)'M' && header[1] == (byte)'Z';
        }
        if (Utils.IsLinux())
        {
            return header[0] == 0x7F && header[1] == (byte)'E' && header[2] == (byte)'L' && header[3] == (byte)'F';
        }
        return true;
    }

    private async Task UpdateView(ECoreType? coreType, string msg)
    {
        var item = new CheckUpdateModel()
        {
            CoreType = coreType,
            IsGeoFile = coreType == null,
            Remarks = msg,
        };

        RxSchedulers.MainThreadScheduler.Schedule(() =>
        {
            _ = UpdateViewResult(item);
        });
        await Task.CompletedTask;
    }

    public async Task UpdateViewResult(CheckUpdateModel model)
    {
        var found = CheckUpdateModels.FirstOrDefault(t => t.CoreType == model.CoreType && t.IsGeoFile == model.IsGeoFile);
        if (found == null)
        {
            return;
        }
        found.Remarks = model.Remarks;
        await Task.CompletedTask;
    }
}
