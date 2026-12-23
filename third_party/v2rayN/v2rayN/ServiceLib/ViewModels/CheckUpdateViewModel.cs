namespace ServiceLib.ViewModels;

public partial class CheckUpdateViewModel : MyReactiveObject
{
    private const string _geo = "GeoFiles";
    private readonly ECoreType _v2rayN = ECoreType.v2rayN;
    private List<CheckUpdateModel> _lstUpdated = [];
    private static readonly string _tag = "CheckUpdateViewModel";

    public EventChannel<RxVoid> ReloadRequested { get; } = new();

    public BulkObservableCollection<CheckUpdateModel> CheckUpdateModels { get; } = [];
    public ReactiveCommand<RxVoid, RxVoid> CheckUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> CheckOnlyCmd { get; }

    public ReactiveCommand<RxVoid, RxVoid> CheckAppUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> ApplyOrDownloadAppUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> IgnoreAppUpdateCmd { get; }
    public ReactiveCommand<RxVoid, RxVoid> SaveUpdateSourceCmd { get; }

    [Reactive] public partial bool EnableUpdateViaProxy { get; set; }
    [Reactive] public partial bool EnableAutoCheckUpdate { get; set; }
    [Reactive] public partial bool EnableAutoDownloadUpdate { get; set; }
    [Reactive] public partial string UpdateSourceUrl { get; set; }
    [Reactive] public partial string UpdateSourceToken { get; set; }
    [Reactive] public partial bool IsUpdateSourceExpanded { get; set; }

    [Reactive] public partial string AppCurrentVersionText { get; set; }
    [Reactive] public partial string AppUpdateStatusText { get; set; }
    [Reactive] public partial string AppUpdateDetailText { get; set; }
    [Reactive] public partial string AppReleaseNotes { get; set; }
    [Reactive] public partial bool ShowReleaseNotes { get; set; }
    [Reactive] public partial bool ShowDownloadProgress { get; set; }
    [Reactive] public partial bool IsProgressIndeterminate { get; set; }
    [Reactive] public partial double DownloadPercent { get; set; }
    [Reactive] public partial bool CanCheckAppUpdate { get; set; }
    [Reactive] public partial bool CanApplyOrDownload { get; set; }
    [Reactive] public partial string PrimaryActionText { get; set; }
    [Reactive] public partial bool CanIgnoreUpdate { get; set; }

    public CheckUpdateViewModel()
    {
        _config = ConfigTextHandler.Config;
        _config.CheckUpdateItem ??= new();

        AppCurrentVersionText = $"当前版本：v{Utils.GetVersionInfo()}";
        AppUpdateStatusText = "自动更新已就绪（点击“检查更新”查看最新版本）";
        AppUpdateDetailText = string.Empty;
        AppReleaseNotes = string.Empty;
        PrimaryActionText = "下载并更新";
        CanCheckAppUpdate = true;

        CheckAppUpdateCmd = ReactiveCommand.CreateFromTask(CheckAppUpdateAsync);
        CheckAppUpdateCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            AppUpdateStatusText = $"检查更新失败：{ex.Message}";
        });

        ApplyOrDownloadAppUpdateCmd = ReactiveCommand.CreateFromTask(ApplyOrDownloadAppUpdateAsync);
        ApplyOrDownloadAppUpdateCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            AppUpdateStatusText = $"更新失败：{ex.Message}";
        });

        IgnoreAppUpdateCmd = ReactiveCommand.CreateFromTask(IgnoreAppUpdateAsync);
        IgnoreAppUpdateCmd.ThrownExceptions.Subscribe(ex => Logging.SaveLog(_tag, ex));

        SaveUpdateSourceCmd = ReactiveCommand.CreateFromTask(SaveUpdateSourceAndCheckAsync);
        SaveUpdateSourceCmd.ThrownExceptions.Subscribe(ex =>
        {
            Logging.SaveLog(_tag, ex);
            AppUpdateStatusText = $"保存更新源失败：{ex.Message}";
        });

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
        EnableAutoCheckUpdate = _config.CheckUpdateItem.AutoCheckUpdate;
        EnableAutoDownloadUpdate = _config.CheckUpdateItem.AutoDownloadUpdate;
        UpdateSourceUrl = _config.CheckUpdateItem.UpdateSourceUrl ?? string.Empty;
        UpdateSourceToken = _config.CheckUpdateItem.UpdateSourceToken ?? string.Empty;

        this.WhenAnyValue(x => x.EnableUpdateViaProxy)
            .Subscribe(c => _ = OnUpdatePrefsChangedAsync());

        this.WhenAnyValue(x => x.EnableAutoCheckUpdate)
            .Subscribe(c => _ = OnUpdatePrefsChangedAsync());

        this.WhenAnyValue(x => x.EnableAutoDownloadUpdate)
            .Subscribe(c => _ = OnUpdatePrefsChangedAsync());

        AppEvents.HasUpdateNotified
         .AsObservable()
         .ObserveOn(RxSchedulers.MainThreadScheduler)
         .Subscribe(bl => RefreshCheckUpdateItems(bl));

        AppUpdateManager.Instance.StateChanged += state =>
        {
            RxSchedulers.MainThreadScheduler.Schedule(() => ApplyAppUpdateState(state));
        };
        ApplyAppUpdateState(AppUpdateManager.Instance.CurrentState);

        RefreshCheckUpdateItems(true);
    }

    public void OnDialogOpened()
    {
        var current = AppUpdateManager.Instance.CurrentState;
        ApplyAppUpdateState(current);
        if (current.Kind is AppUpdateStateKind.Idle or AppUpdateStateKind.Error)
        {
            _ = CheckAppUpdateAsync();
        }
    }

    private void ApplyAppUpdateState(AppUpdateState state)
    {
        AppCurrentVersionText = $"当前版本：v{state.CurrentVersion}";
        AppUpdateStatusText = string.IsNullOrWhiteSpace(state.StatusMessage)
            ? "自动更新已就绪（后台会自动检查并校验新版本）"
            : state.StatusMessage;
        AppUpdateDetailText = state.DownloadDetail;

        var notes = state.Staged?.ReleaseNotes ?? state.CheckResult?.ReleaseNotes ?? string.Empty;
        AppReleaseNotes = notes.Trim();
        ShowReleaseNotes = !string.IsNullOrWhiteSpace(AppReleaseNotes)
            && state.Kind is AppUpdateStateKind.UpdateAvailable or AppUpdateStateKind.Downloading or AppUpdateStateKind.ReadyToInstall or AppUpdateStateKind.Applying;

        ShowDownloadProgress = state.Kind is AppUpdateStateKind.Checking or AppUpdateStateKind.Downloading or AppUpdateStateKind.Applying;
        IsProgressIndeterminate = state.Kind is AppUpdateStateKind.Checking or AppUpdateStateKind.Applying
            || (state.Kind == AppUpdateStateKind.Downloading && state.DownloadPercent <= 0);
        DownloadPercent = state.DownloadPercent;

        var busy = state.Kind is AppUpdateStateKind.Checking or AppUpdateStateKind.Downloading or AppUpdateStateKind.Applying;
        CanCheckAppUpdate = !busy;
        CanApplyOrDownload = state.Kind is AppUpdateStateKind.ReadyToInstall or AppUpdateStateKind.UpdateAvailable;
        CanIgnoreUpdate = state.Kind is AppUpdateStateKind.ReadyToInstall or AppUpdateStateKind.UpdateAvailable;

        PrimaryActionText = state.Kind switch
        {
            AppUpdateStateKind.ReadyToInstall when state.Staged != null => $"立即重启更新 ({state.Staged.TagName})",
            AppUpdateStateKind.ReadyToInstall => "立即重启更新",
            AppUpdateStateKind.UpdateAvailable when state.CheckResult?.TagName != null => $"下载并更新 ({state.CheckResult.TagName})",
            _ => "下载并更新",
        };

        if (state.Kind == AppUpdateStateKind.AuthRequired)
        {
            IsUpdateSourceExpanded = true;
        }
    }

    private async Task PersistUpdateSourceAsync()
    {
        _config.CheckUpdateItem ??= new();
        var changed = false;

        var trimmedUrl = (UpdateSourceUrl ?? string.Empty).Trim();
        var trimmedToken = (UpdateSourceToken ?? string.Empty).Trim();

        if (!string.Equals(_config.CheckUpdateItem.UpdateSourceUrl ?? string.Empty, trimmedUrl, StringComparison.Ordinal))
        {
            _config.CheckUpdateItem.UpdateSourceUrl = trimmedUrl;
            changed = true;
        }
        if (!string.Equals(_config.CheckUpdateItem.UpdateSourceToken ?? string.Empty, trimmedToken, StringComparison.Ordinal))
        {
            _config.CheckUpdateItem.UpdateSourceToken = trimmedToken;
            changed = true;
        }

        if (changed)
        {
            await ConfigTextHandler.SaveConfig();
        }
    }

    private async Task CheckAppUpdateAsync()
    {
        await PersistUpdateSourceAsync();
        await AppUpdateManager.Instance.CheckManualAsync(_config, autoStageIfAvailable: EnableAutoDownloadUpdate);
    }

    private async Task ApplyOrDownloadAppUpdateAsync()
    {
        await PersistUpdateSourceAsync();
        var state = AppUpdateManager.Instance.CurrentState;
        if (state.Kind == AppUpdateStateKind.ReadyToInstall && state.Staged != null)
        {
            await AppUpdateManager.Instance.ApplyReadyUpdateAndRestartAsync(_config);
            return;
        }

        var downloaded = await AppUpdateManager.Instance.DownloadAndStageAsync(_config);
        if (downloaded.Kind == AppUpdateStateKind.ReadyToInstall && downloaded.Staged != null)
        {
            await AppUpdateManager.Instance.ApplyReadyUpdateAndRestartAsync(_config);
        }
    }

    private async Task IgnoreAppUpdateAsync()
    {
        await AppUpdateManager.Instance.IgnoreAvailableUpdateAsync(_config);
    }

    private async Task SaveUpdateSourceAndCheckAsync()
    {
        await PersistUpdateSourceAsync();
        await AppUpdateManager.Instance.CheckManualAsync(_config, autoStageIfAvailable: EnableAutoDownloadUpdate);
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
        var defaultSelected = CoreInfoManager.Instance.CoreExecExists(coreType);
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

    private async Task OnUpdatePrefsChangedAsync()
    {
        _config.CheckUpdateItem ??= new();
        if (_config.CheckUpdateItem.UpdateViaProxy == EnableUpdateViaProxy
            && _config.CheckUpdateItem.AutoCheckUpdate == EnableAutoCheckUpdate
            && _config.CheckUpdateItem.AutoDownloadUpdate == EnableAutoDownloadUpdate)
        {
            return;
        }
        _config.CheckUpdateItem.UpdateViaProxy = EnableUpdateViaProxy;
        _config.CheckUpdateItem.AutoCheckUpdate = EnableAutoCheckUpdate;
        _config.CheckUpdateItem.AutoDownloadUpdate = EnableAutoDownloadUpdate;
        await SaveSelectedCoreTypes();
    }

    private async Task SaveSelectedCoreTypes()
    {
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

            if (item.IsGeoFile || item.CoreType == null)
            {
                await UpdateView(item.CoreType, ResUI.menuCheckOnly + $" ({ResUI.MsgNotSupport})");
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
                await CheckUpdateGeo();
            }
            else if (item.CoreType == _v2rayN)
            {
                await UpdateView(_v2rayN, "请使用上方 xray-qfast 客户端自动更新");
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
                UpdatedPlusPlus(null, "");
            }
        }
        using var downloadService = await DownloadService.CreateDownloadServiceWithCheck(EnableUpdateViaProxy);
        await new UpdateService(downloadService, _config, _updateUI).UpdateGeoFileAll()
            .ContinueWith(t => UpdatedPlusPlus(null, ""));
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
            await UpdateFinishedSub(false);
            await Task.Delay(1200);
            await UpgradeCore();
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

    private async Task UpgradeCore()
    {
        foreach (var item in _lstUpdated)
        {
            if (item.FileName.IsNullOrEmpty() || item.IsGeoFile)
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
            else
            {
                FileUtils.ZipExtractToFile(fileName, toPath, "geo");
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
