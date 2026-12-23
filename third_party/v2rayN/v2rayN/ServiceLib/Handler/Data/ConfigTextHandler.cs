namespace ServiceLib.Handler.Data;

public static class ConfigTextHandler
{
    private static readonly string _configRes = Global.ConfigFileName;
    private static readonly string _tag = "ConfigTextHandler";

    public static Config Config
    {
        get => ConfigState.Instance.Current;
        private set => ConfigState.Instance.SetCurrent(value);
    }

    #region Init

    public static bool Init()
    {
        var config = LoadConfig();
        if (config == null)
        {
            return false;
        }

        Config = config;
        return true;
    }

    /// <summary>
    /// Load the application configuration file
    /// If the file exists, deserialize it from JSON
    /// If not found, create a new Config object with default settings
    /// Initialize default values for missing configuration sections
    /// </summary>
    /// <returns>Config object containing application settings or null if there's an error</returns>
    public static Config? LoadConfig()
    {
        Config? config = null;
        var result = EmbedUtils.LoadResource(Utils.GetConfigPath(_configRes));
        if (result.IsNotEmpty())
        {
            config = JsonUtils.Deserialize<Config>(result);
        }
        else
        {
            if (File.Exists(Utils.GetConfigPath(_configRes)))
            {
                Logging.SaveLog("LoadConfig Exception");
                return null;
            }
        }

        var isNewConfig = config == null;
        config ??= new Config
        {
            ConfigSchemaVersion = Global.CurrentConfigSchemaVersion,
        };

        config.CoreBasicItem ??= new()
        {
            LogEnabled = false,
            Loglevel = "warning",
        };

        if (config.Inbound == null || config.Inbound.Count == 0)
        {
            config.Inbound = [];
            InItem inItem = new()
            {
                Protocol = nameof(EInboundProtocol.socks),
                LocalPort = 10808,
                UdpEnabled = true,
                SniffingEnabled = true,
                DestOverride = ["fakedns", "http", "tls"],
                RouteOnly = true,
            };

            config.Inbound.Add(inItem);
        }
        else
        {
            config.Inbound.First().Protocol = nameof(EInboundProtocol.socks);
            if (config.Inbound.First().LocalPort <= 0)
            {
                config.Inbound.First().LocalPort = 10808;
            }
        }

        config.RoutingBasicItem ??= new();
        if (config.RoutingBasicItem.DomainStrategy.IsNullOrEmpty())
        {
            config.RoutingBasicItem.DomainStrategy = Global.AsIs;
        }

        config.KcpItem ??= new KcpItem
        {
            Mtu = 1350,
            Tti = 50,
            UplinkCapacity = 12,
            DownlinkCapacity = 100,
            CwndMultiplier = 1,
            MaxSendingWindow = 2 * 1024 * 1024,
        };
        config.KcpItem.CwndMultiplier = config.KcpItem.CwndMultiplier <= 0 ? 1 : config.KcpItem.CwndMultiplier;
        config.KcpItem.MaxSendingWindow = config.KcpItem.MaxSendingWindow <= 0 ? (2 * 1024 * 1024) : config.KcpItem.MaxSendingWindow;
        config.GrpcItem ??= new GrpcItem
        {
            IdleTimeout = 60,
            HealthCheckTimeout = 20,
            PermitWithoutStream = false,
            InitialWindowsSize = 0,
        };
        config.TunModeItem ??= new TunModeItem
        {
            EnableTun = false,
            Mtu = 1500,
            IcmpRouting = Global.TunIcmpRoutingPolicies.First(),
            EnableLegacyProtect = false,
        };
        if (config.TunModeItem.Mtu <= 0)
        {
            config.TunModeItem.Mtu = 1500;
        }
        if (config.TunModeItem.IcmpRouting.IsNullOrEmpty())
        {
            config.TunModeItem.IcmpRouting = Global.TunIcmpRoutingPolicies.First();
        }
        config.GuiItem ??= new();
        if (!Global.RootCertProviders.Contains(config.GuiItem.RootCertProvider))
        {
            config.GuiItem.RootCertProvider = Global.RootCertProviders.First();
        }
        config.MsgUIItem ??= new();
        config.SubscriptionWorkflowItem ??= new();

        config.UiItem ??= new();
        config.UiItem.MainColumnItem ??= [];
        config.UiItem.WindowSizeItem ??= [];
        if (config.UiItem.FrozenColumnCount == null)
        {
            var lvColumnItem = config.UiItem.MainColumnItem.OrderBy(t => t.Index).ToList();
            if (lvColumnItem.Count == 0
                || (lvColumnItem.Count >= 2
                    && lvColumnItem[0].Name.Equals("ConfigType")
                    && lvColumnItem[1].Name.Equals("Remarks")))
            {
                config.UiItem.FrozenColumnCount = 2;
            }
            else
            {
                config.UiItem.FrozenColumnCount = 0;
            }
        }

        if (config.UiItem.CurrentLanguage.IsNullOrEmpty())
        {
            config.UiItem.CurrentLanguage = Thread.CurrentThread.CurrentCulture.TwoLetterISOLanguageName.Equals("zh", StringComparison.CurrentCultureIgnoreCase)
                ? Global.Languages.First()
                : Global.Languages[2];
        }

        config.SimpleDNSItem ??= ConfigDbHandler.InitBuiltinSimpleDNS();
        ConfigDbHandler.NormalizeSimpleDNSItem(config.SimpleDNSItem);

        config.SpeedTestItem ??= new();
        if (config.SpeedTestItem.SpeedTestTimeout < 10)
        {
            config.SpeedTestItem.SpeedTestTimeout = 10;
        }
        if (config.SpeedTestItem.SpeedTestUrl.IsNullOrEmpty())
        {
            config.SpeedTestItem.SpeedTestUrl = Global.SpeedTestUrls.First();
        }
        if (config.SpeedTestItem.SpeedPingTestUrl.IsNullOrEmpty())
        {
            config.SpeedTestItem.SpeedPingTestUrl = Global.SpeedPingTestUrls.First();
        }
        config.SpeedTestItem.MixedConcurrencyCount = Math.Max(config.SpeedTestItem.MixedConcurrencyCount, Global.SpeedTestConcurrencyCountMin);
        if (config.SpeedTestItem.UdpTestTarget.IsNullOrEmpty())
        {
            config.SpeedTestItem.UdpTestTarget = Global.UdpTestTargets.First();
        }

        config.Mux4RayUIItem ??= new();
        config.Mux4RayUIItem.MaxInnerConns ??= 8;
        config.Mux4RayUIItem.XudpMaxInnerConns ??= 8;

        config.Mux4SboxUIItem ??= new();
        if (config.Mux4SboxUIItem.MaxConnections is not > 0)
        {
            config.Mux4SboxUIItem.MaxStreams ??= 8;
        }

        config.HysteriaItem ??= new()
        {
            UpMbps = 100,
            DownMbps = 100
        };
        config.ClashUIItem ??= new();
        config.ClashUIItem.ConnectionsColumnItem ??= [];
        config.SystemProxyItem ??= new()
        {
            SysProxyType = ESysProxyType.ForcedChange,
        };
        config.WebDavItem ??= new();
        config.CheckUpdateItem ??= new()
        {
            UpdateViaProxy = true,
            AutoCheckUpdate = true,
            AutoDownloadUpdate = true,
            SelectedCoreTypes = ["GeoFiles"],
            CheckPreReleaseCoreTypes = [],
        };
        config.CheckUpdateItem.SelectedCoreTypes ??= ["GeoFiles"];
        config.CheckUpdateItem.CheckPreReleaseCoreTypes ??= [];
        config.Fragment4RayItem ??= new()
        {
            Packets = "tlshello",
        };
        config.Fragment4RayItem.MaxSplit ??= "0";

        config.HappyEyeballs4RayItem ??= new()
        {
            TryDelayMs = 250,
            PrioritizeIPv6 = false,
            Interleave = 1,
            MaxConcurrentTry = 4,
        };
        if ((config.Fragment4RayItem.Lengths ?? []).Count == 0)
        {
            config.Fragment4RayItem.Lengths = [config.Fragment4RayItem.Length ?? "50-100"];
        }
        if ((config.Fragment4RayItem.Delays ?? []).Count == 0)
        {
            config.Fragment4RayItem.Delays = [config.Fragment4RayItem.Interval ?? "10-20"];
        }
        config.GlobalHotkeys ??= [];

        if (config.SystemProxyItem.SystemProxyExceptions.IsNullOrEmpty())
        {
            config.SystemProxyItem.SystemProxyExceptions = Utils.IsWindows() ? Global.SystemProxyExceptionsWindows : Global.SystemProxyExceptionsLinux;
        }

        if (!isNewConfig && config.ConfigSchemaVersion < Global.CurrentConfigSchemaVersion)
        {
            MigrateConfigSchema(config);
        }

        return config;
    }

    /// <summary>
    /// One-time safe upgrade from legacy configs to the 0-RTT Remote-DNS / error-free TUN profile.
    /// Preserves all user nodes, subscriptions, TUN/SysProxy toggles (including EnableLegacyProtect),
    /// AutoRun, and UI settings.
    /// </summary>
    public static void MigrateConfigSchema(Config config)
    {
        if (config.ConfigSchemaVersion >= Global.CurrentConfigSchemaVersion)
        {
            return;
        }

        config.SimpleDNSItem ??= ConfigDbHandler.InitBuiltinSimpleDNS();
        var dns = config.SimpleDNSItem;

        if (config.ConfigSchemaVersion < 2)
        {
            config.RoutingBasicItem ??= new();
            config.RoutingBasicItem.DomainStrategy = Global.AsIs;

            dns.UseSystemHosts = true;
            dns.AddCommonHosts = true;
            dns.FakeIP = true;
            dns.GlobalFakeIp = false;
            if (string.IsNullOrWhiteSpace(dns.FakeIPRange)
                || string.Equals(dns.FakeIPRange.Trim(), "11.0.0.0/8", StringComparison.OrdinalIgnoreCase))
            {
                dns.FakeIPRange = Global.FakeIPRanges.FirstOrDefault();
            }
            dns.Strategy4Proxy = Global.AsIs;
            dns.EnableHappyEyeballs = false;
            dns.ServeStale = true;
            dns.ParallelQuery = true;

            var directDns = dns.DirectDNS?.Trim() ?? string.Empty;
            if (string.IsNullOrEmpty(directDns)
                || directDns is "119.29.29.29" or "223.5.5.5" or "223.5.5.5,119.29.29.29,https://doh.pub/dns-query")
            {
                dns.DirectDNS = Global.DomainDirectDNSAddress.FirstOrDefault();
            }
            var remoteDns = dns.RemoteDNS?.Trim() ?? string.Empty;
            if (string.IsNullOrEmpty(remoteDns)
                || string.Equals(remoteDns, "https://cloudflare-dns.com/dns-query", StringComparison.OrdinalIgnoreCase))
            {
                dns.RemoteDNS = Global.DomainRemoteDNSAddress.FirstOrDefault();
            }
            if (string.IsNullOrWhiteSpace(dns.BootstrapDNS))
            {
                dns.BootstrapDNS = Global.DomainPureIPDNSAddress.FirstOrDefault();
            }

            if (config.Inbound is { Count: > 0 })
            {
                var inbound = config.Inbound.First();
                var overrides = (inbound.DestOverride ?? ["http", "tls"]).ToList();
                if (!overrides.Contains("fakedns", StringComparer.OrdinalIgnoreCase))
                {
                    overrides.Insert(0, "fakedns");
                }
                if (!overrides.Contains("http", StringComparer.OrdinalIgnoreCase))
                {
                    overrides.Add("http");
                }
                if (!overrides.Contains("tls", StringComparer.OrdinalIgnoreCase))
                {
                    overrides.Add("tls");
                }
                inbound.DestOverride = overrides;
            }

            config.TunModeItem ??= new();
            if (config.TunModeItem.Mtu is <= 0 or 9000)
            {
                config.TunModeItem.Mtu = 1500;
            }

            config.CheckUpdateItem ??= new();
            config.CheckUpdateItem.AutoCheckUpdate = true;
            config.CheckUpdateItem.AutoDownloadUpdate = true;
            config.CheckUpdateItem.SelectedCoreTypes = (config.CheckUpdateItem.SelectedCoreTypes ?? ["GeoFiles"])
                .Where(t => !string.Equals(t, nameof(ECoreType.Xray), StringComparison.OrdinalIgnoreCase)
                         && !string.Equals(t, nameof(ECoreType.v2rayN), StringComparison.OrdinalIgnoreCase))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (config.CheckUpdateItem.SelectedCoreTypes.Count == 0)
            {
                config.CheckUpdateItem.SelectedCoreTypes.Add("GeoFiles");
            }
        }

        if (config.ConfigSchemaVersion < 3)
        {
            // Keep proxied target domains AsIs (0-RTT remote DNS), but resolve proxy server
            // addresses and direct freedom domains via Xray's cached direct-dns instead of
            // bypassing cache / looping through Windows DNS Client in TUN mode.
            if (string.IsNullOrWhiteSpace(dns.Strategy4Freedom)
                || string.Equals(dns.Strategy4Freedom.Trim(), Global.AsIs, StringComparison.OrdinalIgnoreCase))
            {
                dns.Strategy4Freedom = "UseIPv4v6";
            }
            if (string.IsNullOrWhiteSpace(dns.Strategy4ProxyDial)
                || string.Equals(dns.Strategy4ProxyDial.Trim(), Global.AsIs, StringComparison.OrdinalIgnoreCase))
            {
                dns.Strategy4ProxyDial = "UseIPv4v6";
            }
            if (string.IsNullOrWhiteSpace(dns.Strategy4Proxy))
            {
                dns.Strategy4Proxy = Global.AsIs;
            }
        }

        config.ConfigSchemaVersion = Global.CurrentConfigSchemaVersion;
    }

    /// <summary>
    /// Save the configuration to a file
    /// First writes to a temporary file, then replaces the original file
    /// </summary>
    /// <param name="_config">Configuration object to be saved</param>
    /// <returns>0 if successful, -1 if failed</returns>
    public static async Task<int> SaveConfig()
    {
        try
        {
            //save temp file
            var resPath = Utils.GetConfigPath(_configRes);
            var tempPath = $"{resPath}_temp";

            var content = JsonUtils.Serialize(Config, true, true);
            if (content.IsNullOrEmpty())
            {
                return -1;
            }
            await File.WriteAllTextAsync(tempPath, content);

            //rename
            File.Move(tempPath, resPath, true);
        }
        catch (Exception ex)
        {
            Logging.SaveLog(_tag, ex);
            return -1;
        }

        return 0;
    }

    #endregion Init

    #region UIItem

    public static WindowSizeItem? GetWindowSizeItem(string typeName)
    {
        var sizeItem = Config?.UiItem?.WindowSizeItem?.FirstOrDefault(t => t.TypeName == typeName);
        if (sizeItem == null || sizeItem.Width <= 0 || sizeItem.Height <= 0)
        {
            return null;
        }

        return sizeItem;
    }

    public static int SaveWindowSizeItem(string typeName, double width, double height)
    {
        var sizeItem = Config?.UiItem?.WindowSizeItem?.FirstOrDefault(t => t.TypeName == typeName);
        if (sizeItem == null)
        {
            sizeItem = new WindowSizeItem { TypeName = typeName };
            Config.UiItem.WindowSizeItem.Add(sizeItem);
        }

        sizeItem.Width = (int)width;
        sizeItem.Height = (int)height;

        return 0;
    }

    public static int SaveMainGirdHeight(double height1, double height2)
    {
        var uiItem = Config.UiItem ?? new();

        uiItem.MainGirdHeight1 = (int)(height1 + 0.1);
        uiItem.MainGirdHeight2 = (int)(height2 + 0.1);

        return 0;
    }

    #endregion UIItem

    #region DefaultServer

    public static async Task<int> ResetDefaultServer()
    {
        return await SetDefaultServerIndex(Config.IndexId);
    }

    /// <summary>
    /// Set the default server by its index ID
    /// Updates the configuration to use the specified server as default
    /// </summary>
    /// <param name="indexId">Index ID of the server to set as default</param>
    /// <returns>0 if successful, -1 if failed</returns>
    public static async Task<int> SetDefaultServerIndex(string? indexId)
    {
        if (indexId.IsNullOrEmpty())
        {
            return -1;
        }

        Config.PreIndexId = Config.IndexId;
        Config.IndexId = indexId;

        await SaveConfig();

        return 0;
    }

    /// <summary>
    /// Set a default server from the provided list of profiles
    /// Ensures there's always a valid default server selected
    /// </summary>
    /// <param name="lstProfile">List of profile models to choose from</param>
    /// <returns>Result of SetDefaultServerIndex operation</returns>
    public static async Task<int> SetDefaultServer(List<ProfileItemModel> lstProfile)
    {
        if (lstProfile.Exists(t => t.IndexId == Config.IndexId))
        {
            return 0;
        }

        if (await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync(t => t.IndexId == Config.IndexId) != null)
        {
            return 0;
        }
        if (lstProfile.Count > 0)
        {
            return await SetDefaultServerIndex(lstProfile.FirstOrDefault(t => t.Port > 0)?.IndexId ?? lstProfile.First().IndexId);
        }

        var item = await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync(t => t.Port > 0)
            ?? await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync();
        if (item is null)
        {
            if (Config.IndexId.IsNotEmpty())
            {
                Config.IndexId = string.Empty;
                await SaveConfig();
            }
            return -1;
        }
        return await SetDefaultServerIndex(item.IndexId);
    }

    /// <summary>
    /// Get the current default server profile
    /// If the current default is invalid, selects a new default
    /// </summary>
    /// <returns>The default profile item or null if none exists</returns>
    public static async Task<ProfileItem?> GetDefaultServer()
    {
        var item = await ConfigDbQuery.GetProfileItem(Config.IndexId);
        if (item is null)
        {
            var item2 = await SQLiteHelper.Instance.TableAsync<ProfileItem>().FirstOrDefaultAsync();
            if (item2 is null)
            {
                if (Config.IndexId.IsNotEmpty())
                {
                    Config.IndexId = string.Empty;
                    await SaveConfig();
                }
                return null;
            }
            await SetDefaultServerIndex(item2.IndexId);
            return item2;
        }

        return item;
    }

    #endregion DefaultServer

    #region Migrate

    public static async Task MigrateConfigText()
    {
        if (Config?.ConstItem != null)
        {
            Config.GuiItem ??= new GUIItem();
            Config.RoutingBasicItem ??= new RoutingBasicItem();

            Config.GuiItem.SubConvertUrl ??= Config.ConstItem.SubConvertUrl;

            Config.RoutingBasicItem.GeoSourceUrl ??= Config.ConstItem.GeoSourceUrl;
            Config.RoutingBasicItem.SrsSourceUrl ??= Config.ConstItem.SrsSourceUrl;
            Config.RoutingBasicItem.RouteRulesTemplateSourceUrl ??= Config.ConstItem.RouteRulesTemplateSourceUrl;

            Config?.ConstItem = null;

            await SaveConfig();
        }

        if ((Config?.GuiItem?.AutoUpdateInterval ?? 0) != 0)
        {
            Config?.RoutingBasicItem?.AutoUpdateInterval = Config.GuiItem.AutoUpdateInterval;

            Config.GuiItem.AutoUpdateInterval = 0;

            await SaveConfig();
        }
    }

    #endregion Migrate
}
