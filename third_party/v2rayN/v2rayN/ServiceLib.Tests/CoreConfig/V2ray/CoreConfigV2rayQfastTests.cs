using System.Text.Json.Nodes;

namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayQfastTests : CoreConfigV2rayServiceTestsBase
{
    [Test]
    [NotInParallel]
    public async Task LoadConfig_FreshInstall_ShouldProvideWorkingOutOfTheBoxDefaults()
    {
        var configPath = Utils.GetConfigPath(Global.ConfigFileName);
        var backupPath = configPath + $".bak.{Guid.NewGuid():N}";
        var hadExisting = File.Exists(configPath);
        if (hadExisting)
        {
            File.Move(configPath, backupPath, true);
        }

        try
        {
            var defaultInItem = new InItem();
            await defaultInItem.UdpEnabled.Should().BeTrue();
            await defaultInItem.RouteOnly.Should().BeTrue();

            var config = ConfigTextHandler.LoadConfig();
            await config.Should().NotBeNull();
            await config!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await config.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedChange);
            await config.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.AsIs);
            await config.Inbound.First().UdpEnabled.Should().BeTrue();
            await config.Inbound.First().RouteOnly.Should().BeTrue();
            await config.Inbound.First().DestOverride.Should().Contain("fakedns");
            await config.Inbound.First().DestOverride.Should().Contain("http");
            await config.Inbound.First().DestOverride.Should().Contain("tls");
            await config.TunModeItem.EnableLegacyProtect.Should().BeFalse();
            await config.TunModeItem.Mtu.Should().BeEqualTo(1500);
            await config.TunModeItem.IcmpRouting.Should().BeEqualTo(Global.TunIcmpRoutingPolicies.First());

            var dns = config.SimpleDNSItem;
            await dns.UseSystemHosts.Should().BeEqualTo(true);
            await dns.AddCommonHosts.Should().BeEqualTo(true);
            await dns.ParallelQuery.Should().BeEqualTo(true);
            await dns.ServeStale.Should().BeEqualTo(true);
            await dns.EnableHappyEyeballs.Should().BeEqualTo(false);
            await dns.FakeIP.Should().BeEqualTo(true);
            await dns.GlobalFakeIp.Should().BeEqualTo(false);
            await dns.Strategy4Freedom.Should().BeEqualTo("UseIPv4v6");
            await dns.Strategy4Proxy.Should().BeEqualTo(Global.AsIs);
            await dns.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");
            await dns.DirectDNS.Should().BeEqualTo("223.5.5.5,119.29.29.29");
            await dns.RemoteDNS.Should().Contain("https://1.1.1.1/dns-query");
            await dns.RemoteDNS.Should().NotContain("cloudflare-dns.com");
            await dns.BootstrapDNS.Should().BeEqualTo("223.5.5.5");
            await dns.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");

            // Legacy v1.3.x config (ConfigSchemaVersion=0) must migrate once to AsIs + Smart Split FakeDNS
            // while preserving user's selected server, TUN/SysProxy toggles (including EnableLegacyProtect),
            // and explicit Inbound preferences.
            Directory.CreateDirectory(Path.GetDirectoryName(configPath)!);
            await File.WriteAllTextAsync(configPath, """
                {
                  "IndexId": "user-node-123",
                  "Inbound": [{"LocalPort": 10808, "DestOverride": ["http", "tls"]}],
                  "SystemProxyItem": {"SysProxyType": 1},
                  "RoutingBasicItem": {"DomainStrategy": "IPIfNonMatch"},
                  "TunModeItem": {"EnableTun": true, "EnableLegacyProtect": true, "Mtu": 0, "IcmpRouting": ""},
                  "CheckUpdateItem": {"SelectedCoreTypes": ["v2rayN", "Xray", "GeoFiles"]},
                  "SimpleDNSItem": {
                    "DirectDNS": "",
                    "RemoteDNS": "   ",
                    "BootstrapDNS": "",
                    "FakeIP": false,
                    "GlobalFakeIp": true,
                    "FakeIPRange": "11.0.0.0/8",
                    "Strategy4Freedom": "AsIs",
                    "Strategy4Proxy": "UseIPv4v6",
                    "Strategy4ProxyDial": "AsIs",
                    "EnableHappyEyeballs": true
                  }
                }
                """);
            var upgraded = ConfigTextHandler.LoadConfig();
            await upgraded.Should().NotBeNull();
            await upgraded!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await upgraded.IndexId.Should().BeEqualTo("user-node-123");
            await upgraded.TunModeItem.EnableTun.Should().BeTrue();
            await upgraded.TunModeItem.EnableLegacyProtect.Should().BeTrue();
            await upgraded.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedChange);
            await upgraded.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.AsIs);
            await upgraded.Inbound.First().UdpEnabled.Should().BeTrue();
            await upgraded.Inbound.First().RouteOnly.Should().BeTrue();
            await upgraded.Inbound.First().DestOverride.Should().Contain("fakedns");
            await upgraded.TunModeItem.Mtu.Should().BeEqualTo(1500);
            await upgraded.TunModeItem.IcmpRouting.Should().BeEqualTo(Global.TunIcmpRoutingPolicies.First());
            await upgraded.SimpleDNSItem.FakeIP.Should().BeEqualTo(true);
            await upgraded.SimpleDNSItem.GlobalFakeIp.Should().BeEqualTo(false);
            await upgraded.SimpleDNSItem.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");
            await upgraded.SimpleDNSItem.Strategy4Freedom.Should().BeEqualTo("UseIPv4v6");
            await upgraded.SimpleDNSItem.Strategy4Proxy.Should().BeEqualTo(Global.AsIs);
            await upgraded.SimpleDNSItem.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");
            await upgraded.SimpleDNSItem.EnableHappyEyeballs.Should().BeEqualTo(false);
            await upgraded.SimpleDNSItem.DirectDNS.Should().BeEqualTo(Global.DomainDirectDNSAddress.First());
            await upgraded.SimpleDNSItem.RemoteDNS.Should().BeEqualTo(Global.DomainRemoteDNSAddress.First());
            await upgraded.SimpleDNSItem.BootstrapDNS.Should().BeEqualTo(Global.DomainPureIPDNSAddress.First());
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().NotContain("v2rayN");
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().NotContain("Xray");
            await upgraded.CheckUpdateItem.SelectedCoreTypes.Should().Contain("GeoFiles");

            // Schema v2 -> v3 upgrades AsIs Strategy4ProxyDial/Strategy4Freedom to UseIPv4v6
            // while preserving intentional user customizations (FakeIP=false, UseIPv4, IPOnDemand, EnableLegacyProtect=true).
            await File.WriteAllTextAsync(configPath, """
                {
                  "ConfigSchemaVersion": 2,
                  "RoutingBasicItem": {"DomainStrategy": "IPOnDemand"},
                  "TunModeItem": {"EnableLegacyProtect": true},
                  "SimpleDNSItem": {"FakeIP": false, "Strategy4Freedom": "UseIPv4", "Strategy4ProxyDial": "AsIs"}
                }
                """);
            var v2Custom = ConfigTextHandler.LoadConfig();
            await v2Custom.Should().NotBeNull();
            await v2Custom!.ConfigSchemaVersion.Should().BeEqualTo(Global.CurrentConfigSchemaVersion);
            await v2Custom.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.IPOnDemand);
            await v2Custom.TunModeItem.EnableLegacyProtect.Should().BeTrue();
            await v2Custom.SimpleDNSItem.FakeIP.Should().BeEqualTo(false);
            await v2Custom.SimpleDNSItem.Strategy4Freedom.Should().BeEqualTo("UseIPv4");
            await v2Custom.SimpleDNSItem.Strategy4ProxyDial.Should().BeEqualTo("UseIPv4v6");

            // Explicit user opt-out (UdpEnabled=false, RouteOnly=false) and empty Inbound array must both behave soundly.
            await File.WriteAllTextAsync(configPath, """{"Inbound":[{"LocalPort":10808,"UdpEnabled":false,"RouteOnly":false}]}""");
            var explicitOptOut = ConfigTextHandler.LoadConfig();
            await explicitOptOut.Should().NotBeNull();
            await explicitOptOut!.Inbound.First().UdpEnabled.Should().BeFalse();
            await explicitOptOut.Inbound.First().RouteOnly.Should().BeFalse();

            await File.WriteAllTextAsync(configPath, """{"Inbound":[]}""");
            var emptyInbound = ConfigTextHandler.LoadConfig();
            await emptyInbound.Should().NotBeNull();
            await emptyInbound!.Inbound.Should().HaveCount(1);
            await emptyInbound.Inbound.First().LocalPort.Should().BeEqualTo(10808);
            await emptyInbound.Inbound.First().UdpEnabled.Should().BeTrue();
            await emptyInbound.Inbound.First().RouteOnly.Should().BeTrue();

            // Even if an upgraded config still had EnableLegacyProtect=true, missing sing-box falls back to native Xray TUN.
            config.TunModeItem.EnableTun = true;
            config.TunModeItem.EnableLegacyProtect = true;
            if (!CoreInfoManager.Instance.CoreExecExists(ECoreType.sing_box))
            {
                var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-tun", "tun-check");
                var preSocks = CoreConfigContextBuilder.GetPreSocksItem(config, node, ECoreType.Xray);
                await preSocks.Should().BeNull();
            }
        }
        finally
        {
            if (File.Exists(configPath))
            {
                File.Delete(configPath);
            }
            if (hadExisting && File.Exists(backupPath))
            {
                File.Move(backupPath, configPath, true);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_ZeroTunMtuAndEmptySimpleDns_ShouldFallbackTo1500AndBuiltinDns()
    {
        var xrayCfg = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        xrayCfg.TunModeItem.EnableTun = true;
        xrayCfg.TunModeItem.Mtu = 0;
        xrayCfg.SimpleDNSItem.DirectDNS = "";
        xrayCfg.SimpleDNSItem.RemoteDNS = "   ";
        xrayCfg.SimpleDNSItem.BootstrapDNS = "";
        xrayCfg.SimpleDNSItem.FakeIP = true;
        xrayCfg.SimpleDNSItem.FakeIPRange = "";
        CoreConfigTestFactory.BindAppManagerConfig(xrayCfg);
        var xrayNode = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-mtu-xray", "mtu-xray");
        var xrayCtx = CoreConfigTestFactory.CreateContext(xrayCfg, xrayNode, ECoreType.Xray) with
        {
            IsTunEnabled = true,
            ProtectDomainList = ["full:example.com"],
            RoutingItem = new RoutingItem
            {
                Id = "r-empty-dns-xray",
                Remarks = "empty-dns-xray",
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        OutboundTag = Global.DirectTag,
                        Domain = ["domain:baidu.com", "#trailing-comment"],
                    },
                    new()
                    {
                        Enabled = true,
                        OutboundTag = Global.ProxyTag,
                        Domain = ["#only-comment"],
                    }
                })
            }
        };

        var xrayRes = new CoreConfigV2rayService(xrayCtx).GenerateClientConfigContent();
        await xrayRes.Success.Should().BeTrue();
        var v2rayOut = JsonUtils.Deserialize<V2rayConfig>(xrayRes.Data!.ToString())!;
        var xrayTun = v2rayOut.inbounds.FirstOrDefault(i => i.protocol == "tun");
        await xrayTun.Should().NotBeNull();
        await xrayTun!.settings.MTU.Should().BeEqualTo(1500);
        await v2rayOut.fakedns.Should().NotBeNull();
        var xrayDns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(v2rayOut.dns))!;
        var xrayDnsJson = JsonUtils.Serialize(xrayDns.servers);
        await xrayDnsJson.Should().NotContain("223.5.5.5,119.29.29.29");
        await xrayDnsJson.Should().NotContain("dns-query,https://");
        await xrayDns.servers.Any(s => s is JsonValue v && v.TryGetValue<string>(out var str) && str == "https://1.1.1.1/dns-query").Should().BeTrue();
        await xrayDns.servers.Any(s => s is JsonValue v && v.TryGetValue<string>(out var str) && str == "https://dns.google/dns-query").Should().BeTrue();
        await xrayDns.servers.Any(s => s is JsonValue v && v.TryGetValue<string>(out var str) && str == "1.1.1.1").Should().BeTrue();
        var xrayServerObjs = xrayDns.servers
            .OfType<JsonObject>()
            .Select(o => JsonUtils.Deserialize<DnsServer4Ray>(o.ToJsonString()))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("full:dns.google"));
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("full:dns.msftncsi.com"));
        await xrayServerObjs.Should().Contain(s =>
            s.address == "223.5.5.5"
            && s.domains != null
            && s.domains.Contains("domain:baidu.com"));
        // Trailing `#comment` must not drop the rule via ArgumentOutOfRangeException, and comment-only domains must not emit empty domain rules.
        await v2rayOut.routing.rules.Should().Contain(r => r.domain != null && r.domain.Contains("domain:baidu.com") && r.outboundTag == Global.DirectTag);
        await v2rayOut.routing.rules.Any(r => r.domain is { Count: 0 }).Should().BeFalse();

        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", ".."));
        var xrayBin = Path.Combine(repoRoot, "dist", "xray-qfast-linux-amd64");
        if (OperatingSystem.IsLinux() && File.Exists(xrayBin))
        {
            var tmpCfg = Path.Combine(Path.GetTempPath(), $"v2rayn-empty-dns-verify-{Guid.NewGuid():N}.json");
            try
            {
                await File.WriteAllTextAsync(tmpCfg, xrayRes.Data!.ToString());
                var psi = new System.Diagnostics.ProcessStartInfo(xrayBin)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                psi.ArgumentList.Add("run");
                psi.ArgumentList.Add("-test");
                psi.ArgumentList.Add("-c");
                psi.ArgumentList.Add(tmpCfg);
                using var proc = System.Diagnostics.Process.Start(psi)!;
                var stdout = await proc.StandardOutput.ReadToEndAsync();
                var stderr = await proc.StandardError.ReadToEndAsync();
                await proc.WaitForExitAsync();
                await proc.ExitCode.Should().BeEqualTo(0).Because($"xray test -c failed on empty SimpleDNS fallback: {stdout} {stderr}");
            }
            finally
            {
                if (File.Exists(tmpCfg))
                {
                    File.Delete(tmpCfg);
                }
            }
        }

        // Null SimpleDnsItem in CoreConfigContext must also fall back cleanly without NRE, and Singbox hosts must not mutate Global.PredefinedHosts.
        var predefinedCountBefore = Global.PredefinedHosts.Count;
        var nullDnsXrayRes = new CoreConfigV2rayService(xrayCtx with { SimpleDnsItem = null! }).GenerateClientConfigContent();
        await nullDnsXrayRes.Success.Should().BeTrue();
        var nullDnsXrayOut = JsonUtils.Deserialize<V2rayConfig>(nullDnsXrayRes.Data!.ToString())!;
        await (nullDnsXrayOut.dns is not null).Should().BeTrue();

        var sboxCfg = CoreConfigTestFactory.CreateConfig(ECoreType.sing_box);
        sboxCfg.TunModeItem.EnableTun = true;
        sboxCfg.TunModeItem.Mtu = 0;
        sboxCfg.SimpleDNSItem.DirectDNS = "";
        sboxCfg.SimpleDNSItem.RemoteDNS = "   ";
        sboxCfg.SimpleDNSItem.BootstrapDNS = "";
        sboxCfg.SimpleDNSItem.FakeIP = true;
        sboxCfg.SimpleDNSItem.FakeIPRange = "";
        sboxCfg.SimpleDNSItem.AddCommonHosts = true;
        sboxCfg.SimpleDNSItem.UseSystemHosts = true;
        sboxCfg.SimpleDNSItem.Hosts = "custom-host.invalid 198.51.100.42";
        CoreConfigTestFactory.BindAppManagerConfig(sboxCfg);
        var sboxNode = CoreConfigTestFactory.CreateSocksNode(ECoreType.sing_box, "n-mtu-sbox", "mtu-sbox");
        var sboxCtx = CoreConfigTestFactory.CreateContext(sboxCfg, sboxNode, ECoreType.sing_box) with { IsTunEnabled = true };

        var sboxRes = new CoreConfigSingboxService(sboxCtx).GenerateClientConfigContent();
        await sboxRes.Success.Should().BeTrue();
        var sboxOut = JsonUtils.Deserialize<SingboxConfig>(sboxRes.Data!.ToString())!;
        var sboxTun = sboxOut.inbounds.FirstOrDefault(i => i.type == "tun");
        await sboxTun.Should().NotBeNull();
        await sboxTun!.mtu.Should().BeEqualTo(1500);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxDirectDNSTag);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxRemoteDNSTag);
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxLocalDNSTag && !string.IsNullOrEmpty(s.server));
        await sboxOut.dns.servers.Should().Contain(s => s.tag == Global.SingboxFakeDNSTag && s.inet4_range == Global.FakeIPRanges.First());
        await Global.PredefinedHosts.ContainsKey("custom-host.invalid").Should().BeFalse();
        await Global.PredefinedHosts.Count.Should().BeEqualTo(predefinedCountBefore);

        var nullDnsSboxRes = new CoreConfigSingboxService(sboxCtx with { SimpleDnsItem = null! }).GenerateClientConfigContent();
        await nullDnsSboxRes.Success.Should().BeTrue();
        var nullDnsSboxOut = JsonUtils.Deserialize<SingboxConfig>(nullDnsSboxRes.Data!.ToString())!;
        await (nullDnsSboxOut.dns is not null).Should().BeTrue();
    }

    [Test]
    [Arguments(Global.ProxyTag)]
    [Arguments(Global.DirectTag)]
    public async Task GenerateClientConfigContent_DnsRoutingRules_ShouldPrecedeCatchAllPortRules(string catchAllOutbound)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.RoutingBasicItem.DomainStrategy = Global.IPIfNonMatch;
        config.SimpleDNSItem = ConfigDbHandler.InitBuiltinSimpleDNS();
        config.SimpleDNSItem.RemoteDNS = "https://dns-remote.example/dns-query";
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var node = CoreConfigTestFactory.CreateVmessNode(ECoreType.Xray, "n-main", "main");
        var context = CoreConfigTestFactory.CreateContext(config, node, ECoreType.Xray) with
        {
            RoutingItem = new RoutingItem
            {
                Id = $"r-catchall-{catchAllOutbound}",
                Remarks = catchAllOutbound,
                RuleSet = JsonUtils.Serialize(new List<RulesItem>
                {
                    new()
                    {
                        Enabled = true,
                        Port = "0-65535",
                        OutboundTag = catchAllOutbound,
                    }
                })
            }
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        var dns = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var dnsServers = dns.servers
            .OfType<JsonObject>()
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(s.ToJsonString()))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();

        // BootstrapDNS must carry a direct-dns tag so resolving DoH server hostnames never deadlocks via proxy.
        var bootstrapTaggedDirect = dnsServers.Any(s =>
            s.address == "223.5.5.5"
            && s.domains?.Contains("full:dns-remote.example") == true
            && (s.tag ?? string.Empty).StartsWith(Global.DirectDnsTag, StringComparison.Ordinal));
        await bootstrapTaggedDirect.Should().BeTrue();

        var directDnsIdx = cfg.routing.rules.FindIndex(r =>
            r.outboundTag == Global.DirectTag
            && r.inboundTag?.Any(t => t.StartsWith(Global.DirectDnsTag, StringComparison.Ordinal)) == true);
        var dnsModuleIdx = cfg.routing.rules.FindIndex(r =>
            r.inboundTag?.Contains(Global.DnsTag) == true);
        var catchAllIdx = cfg.routing.rules.FindIndex(r => r.port == "0-65535");

        await (directDnsIdx >= 0).Should().BeTrue();
        await (dnsModuleIdx >= 0).Should().BeTrue();
        await (catchAllIdx >= 0).Should().BeTrue();
        await (directDnsIdx < catchAllIdx).Should().BeTrue();
        await (dnsModuleIdx < catchAllIdx).Should().BeTrue();
    }

    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_FreshDefaultsWithQFast_ShouldConfigureSplitDnsAndTunMtu(bool enableTun)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.RoutingBasicItem.DomainStrategy = Global.AsIs;
        config.Inbound.First().RouteOnly = true;
        config.SimpleDNSItem = ConfigDbHandler.InitBuiltinSimpleDNS();
        config.HappyEyeballs4RayItem = new HappyEyeballs4RayItem
        {
            TryDelayMs = 250,
            PrioritizeIPv6 = false,
            Interleave = 1,
            MaxConcurrentTry = 4,
        };
        config.TunModeItem = new TunModeItem
        {
            EnableTun = enableTun,
            Mtu = 1500,
            IcmpRouting = Global.TunIcmpRoutingPolicies.First(),
            EnableLegacyProtect = false,
        };
        CoreConfigTestFactory.BindAppManagerConfig(config);

        var qfastNode = new ProfileItem
        {
            IndexId = "n-qfast",
            ConfigType = EConfigType.QFast,
            CoreType = ECoreType.Xray,
            Remarks = "QFast-HK",
            Address = "qfast-hk.example.com",
            Port = 38443,
            Password = "test-qfast-psk",
            Network = "qfast",
        };
        var context = CoreConfigTestFactory.CreateContext(config, qfastNode, ECoreType.Xray) with
        {
            IsTunEnabled = enableTun,
            RoutingItem = new RoutingItem
            {
                Id = "r-white",
                Remarks = "V4-绕过大陆(Whitelist)",
                RuleSet = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + "white"),
                DomainStrategy = string.Empty,
                DomainStrategy4Singbox = string.Empty,
            },
            SimpleDnsItem = config.SimpleDNSItem,
            ProtectDomainList = ["full:qfast-hk.example.com"],
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");

        var cfg = JsonUtils.Deserialize<V2rayConfig>(result.Data!.ToString())!;
        await cfg.routing.domainStrategy.Should().BeEqualTo(Global.AsIs);

        // Proxied target domains stay AsIs (0-RTT remote DNS), while proxy server dialing and
        // freedom direct domains use Xray's cached direct-dns (UseIPv4v6) to avoid system DNS loops.
        var proxyOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        var directOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.DirectTag);
        await proxyOb.Should().NotBeNull();
        await proxyOb!.protocol.Should().BeEqualTo("qfast");
        await (proxyOb.targetStrategy is null or Global.AsIs).Should().BeTrue();
        await proxyOb.streamSettings?.sockopt?.domainStrategy.Should().BeEqualTo("UseIPv4v6");
        await directOb?.streamSettings?.sockopt?.domainStrategy.Should().BeEqualTo("UseIPv4v6");

        // Smart Split FakeDNS: 198.18.0.0/15, bare "fakedns" ahead of remoteDNS fallback,
        // and socks inbound sniffing includes "fakedns" for simultaneous System Proxy + TUN operation.
        await cfg.fakedns.Should().NotBeNull();
        await cfg.fakedns!["ipPool"]!.GetValue<string>().Should().BeEqualTo("198.18.0.0/15");
        await cfg.fakedns["poolSize"]!.GetValue<long>().Should().BeEqualTo(131071L);
        var socksInbound = cfg.inbounds.FirstOrDefault(i => i.tag == EInboundProtocol.socks.ToString());
        await socksInbound.Should().NotBeNull();
        await socksInbound!.sniffing.destOverride.Should().Contain("fakedns");

        var dnsParsed = JsonUtils.Deserialize<Dns4Ray>(JsonUtils.Serialize(cfg.dns))!;
        var bareFakeIdx = dnsParsed.servers.FindIndex(s => s is JsonValue v && v.TryGetValue<string>(out var str) && str == "fakedns");
        var remoteDohIdx = dnsParsed.servers.FindIndex(s => s is JsonValue v && v.TryGetValue<string>(out var str) && str == "https://1.1.1.1/dns-query");
        await (bareFakeIdx >= 0).Should().BeTrue();
        await (remoteDohIdx > bareFakeIdx).Should().BeTrue();

        // Direct/protect DNS server groups must share one direct-dns tag per group (same Xray PolicyID)
        // and mark finalQuery=true on the last server so CN/protect domains never leak into FakeDNS or remote DoH.
        var parsedDnsObjs = dnsParsed.servers
            .OfType<JsonObject>()
            .Select(s => JsonUtils.Deserialize<DnsServer4Ray>(s.ToJsonString()))
            .Where(s => s is not null)
            .Cast<DnsServer4Ray>()
            .ToList();
        var protectServers = parsedDnsObjs.Where(s => s.domains?.Contains("full:qfast-hk.example.com") == true).ToList();
        await protectServers.Should().HaveCount(2);
        await protectServers[0].tag.Should().BeEqualTo(protectServers[1].tag);
        await protectServers[1].finalQuery.Should().BeEqualTo(true);

        var cnServers = parsedDnsObjs.Where(s => s.domains?.Contains("geosite:cn") == true).ToList();
        await cnServers.Should().HaveCount(2);
        await cnServers[0].tag.Should().BeEqualTo(cnServers[1].tag);
        await cnServers[1].finalQuery.Should().BeEqualTo(true);

        var fakeDomainServers = parsedDnsObjs.Where(s => s.address == "fakedns").ToList();
        await fakeDomainServers.All(s => s.finalQuery != true).Should().BeTrue();

        // Disabling FakeIP must cleanly strip "fakedns" from inbound destOverride so Xray never errors on missing FakeDNSEngine.
        config.SimpleDNSItem.FakeIP = false;
        var noFakeRes = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await noFakeRes.Success.Should().BeTrue();
        var noFakeCfg = JsonUtils.Deserialize<V2rayConfig>(noFakeRes.Data!.ToString())!;
        await noFakeCfg.fakedns.Should().BeNull();
        await noFakeCfg.inbounds.All(i => i.sniffing?.destOverride?.Contains("fakedns") != true).Should().BeTrue();
        config.SimpleDNSItem.FakeIP = true;

        // Enabling TCP TLS fragment globally must not attach a bogus finalmask onto security="none" QFast outbound.
        config.CoreBasicItem.EnableFragment = true;
        var fragResult = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await fragResult.Success.Should().BeTrue();
        var fragCfg = JsonUtils.Deserialize<V2rayConfig>(fragResult.Data!.ToString())!;
        var fragProxyOb = fragCfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await fragProxyOb.streamSettings?.finalmask.Should().BeNull();
        config.CoreBasicItem.EnableFragment = false;

        if (enableTun)
        {
            var tunInbound = cfg.inbounds.FirstOrDefault(i => i.protocol == "tun");
            await tunInbound.Should().NotBeNull();
            await tunInbound!.settings.MTU.Should().BeEqualTo(1500);
            await tunInbound.settings.dns.Should().Contain("172.18.0.2");
            await tunInbound.settings.dns.Should().NotContain("1.1.1.1");
            await tunInbound.sniffing.destOverride.Should().Contain("fakedns");

            // Anti-self-loop rules: Xray's own PID ("self/") and TUN's own local IP (/32) must be blocked
            // before TUN port-53 or sibling process rules, and "self/" must never be routed to dns/direct.
            var selfBlockIdx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.process?.Contains("self/") == true
                && r.outboundTag == Global.BlockTag);
            var tunSelfIpBlockIdx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.ip?.Contains("172.18.0.1/32") == true
                && r.outboundTag == Global.BlockTag);
            var tunPort53Idx = cfg.routing.rules.FindIndex(r =>
                r.inboundTag?.Contains("tun") == true
                && r.port == "53"
                && r.outboundTag == Global.DnsOutboundTag);

            await (selfBlockIdx >= 0).Should().BeTrue();
            await (tunSelfIpBlockIdx >= 0).Should().BeTrue();
            await (tunPort53Idx > selfBlockIdx).Should().BeTrue();
            await (tunPort53Idx > tunSelfIpBlockIdx).Should().BeTrue();
            await cfg.routing.rules.Any(r =>
                r.process?.Contains("self/") == true
                && r.outboundTag is Global.DnsOutboundTag or Global.DirectTag).Should().BeFalse();
        }

        // When the Linux Xray binary and geo cache exist in workspace, validate all 3 built-in routing presets via `xray test -c`.
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", ".."));
        var xrayBin = Environment.GetEnvironmentVariable("V2RAYN_TEST_XRAY_BIN");
        if (string.IsNullOrWhiteSpace(xrayBin))
        {
            xrayBin = Path.Combine(repoRoot, "dist", "xray-qfast-linux-amd64");
        }
        var geoDir = Path.Combine(repoRoot, "work", "geo-cache");
        if (OperatingSystem.IsLinux() && File.Exists(xrayBin) && File.Exists(Path.Combine(geoDir, "geoip.dat")) && File.Exists(Path.Combine(geoDir, "geosite.dat")))
        {
            foreach (var preset in new[] { "white", "black", "global" })
            {
                var presetCtx = context with
                {
                    RoutingItem = new RoutingItem
                    {
                        Id = $"r-{preset}",
                        Remarks = preset,
                        RuleSet = EmbedUtils.GetEmbedText(Global.CustomRoutingFileName + preset),
                        DomainStrategy = string.Empty,
                        DomainStrategy4Singbox = string.Empty,
                    }
                };
                var presetRes = new CoreConfigV2rayService(presetCtx).GenerateClientConfigContent();
                await presetRes.Success.Should().BeTrue();

                var tmpCfg = Path.Combine(Path.GetTempPath(), $"v2rayn-xray-verify-{preset}-{enableTun}-{Guid.NewGuid():N}.json");
                try
                {
                    await File.WriteAllTextAsync(tmpCfg, presetRes.Data!.ToString());
                    var psi = new System.Diagnostics.ProcessStartInfo(xrayBin)
                    {
                        RedirectStandardOutput = true,
                        RedirectStandardError = true,
                        UseShellExecute = false,
                    };
                    psi.ArgumentList.Add("run");
                    psi.ArgumentList.Add("-test");
                    psi.ArgumentList.Add("-c");
                    psi.ArgumentList.Add(tmpCfg);
                    psi.Environment["XRAY_LOCATION_ASSET"] = geoDir;

                    using var proc = System.Diagnostics.Process.Start(psi)!;
                    var stdout = await proc.StandardOutput.ReadToEndAsync();
                    var stderr = await proc.StandardError.ReadToEndAsync();
                    await proc.WaitForExitAsync();
                    await proc.ExitCode.Should().BeEqualTo(0).Because($"xray test -c failed for preset={preset} tun={enableTun}: {stdout} {stderr}");
                }
                finally
                {
                    if (File.Exists(tmpCfg))
                    {
                        File.Delete(tmpCfg);
                    }
                }
            }
        }
    }

    [Test]
    public async Task TryDeriveTunDnsPeer_ShouldComputeValidSubnetPeerAndRejectInvalidCidrs()
    {
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.1/30", out var p1).Should().BeTrue();
        await p1.Should().BeEqualTo("172.18.0.2");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.2/30", out var p2).Should().BeTrue();
        await p2.Should().BeEqualTo("172.18.0.1");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("10.0.0.1/24", out var p3).Should().BeTrue();
        await p3.Should().BeEqualTo("10.0.0.2");

        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.1/31", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("172.18.0.0/30", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("255.255.255.255/30", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("fc00::172:18:0:1/126", out _).Should().BeFalse();
        await CoreConfigV2rayService.TryDeriveTunDnsPeer("", out _).Should().BeFalse();
    }
}
