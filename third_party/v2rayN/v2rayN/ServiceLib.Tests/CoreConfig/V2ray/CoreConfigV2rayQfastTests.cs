namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayQfastTests : CoreConfigV2rayServiceTestsBase
{
    [Test]
    [NotInParallel]
    public async Task LoadConfig_FreshInstall_ShouldMatchUpstreamDefaultsWithNativeXrayTun()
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
            await defaultInItem.UdpEnabled.Should().BeFalse();
            await defaultInItem.RouteOnly.Should().BeFalse();
            await defaultInItem.DestOverride.Should().NotContain("fakedns");
            await defaultInItem.DestOverride.Should().Contain("http");
            await defaultInItem.DestOverride.Should().Contain("tls");

            var config = ConfigTextHandler.LoadConfig();
            await config.Should().NotBeNull();
            await config!.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedClear);
            await config.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.DomainStrategies.First());
            await config.Inbound.First().UdpEnabled.Should().BeTrue();
            await config.Inbound.First().RouteOnly.Should().BeFalse();
            await config.Inbound.First().DestOverride.Should().NotContain("fakedns");
            await config.Inbound.First().DestOverride.Should().Contain("http");
            await config.Inbound.First().DestOverride.Should().Contain("tls");
            await config.TunModeItem.EnableLegacyProtect.Should().BeFalse();
            await config.TunModeItem.Mtu.Should().BeEqualTo(1500);
            await config.TunModeItem.IcmpRouting.Should().BeEqualTo(Global.TunIcmpRoutingPolicies.First());

            var dns = config.SimpleDNSItem;
            await dns.UseSystemHosts.Should().BeEqualTo(false);
            await dns.AddCommonHosts.Should().BeEqualTo(true);
            await dns.ParallelQuery.Should().BeEqualTo(false);
            await dns.ServeStale.Should().BeEqualTo(false);
            await dns.EnableHappyEyeballs.Should().BeEqualTo(false);
            await dns.FakeIP.Should().BeEqualTo(false);
            await dns.GlobalFakeIp.Should().BeEqualTo(true);
            await dns.DirectDNS.Should().BeEqualTo(Global.DomainDirectDNSAddress.First());
            await dns.RemoteDNS.Should().BeEqualTo(Global.DomainRemoteDNSAddress.First());
            await dns.BootstrapDNS.Should().BeEqualTo(Global.DomainPureIPDNSAddress.First());
            await dns.FakeIPRange.Should().BeEqualTo("198.18.0.0/15");

            // Existing guiNConfig.json must be preserved verbatim without forced schema migration.
            Directory.CreateDirectory(Path.GetDirectoryName(configPath)!);
            await File.WriteAllTextAsync(configPath, """
                {
                  "IndexId": "user-node-123",
                  "Inbound": [{"LocalPort": 10808, "UdpEnabled": false, "RouteOnly": true, "DestOverride": ["http", "tls"]}],
                  "SystemProxyItem": {"SysProxyType": 1},
                  "RoutingBasicItem": {"DomainStrategy": "AsIs"},
                  "TunModeItem": {"EnableTun": true, "EnableLegacyProtect": true, "Mtu": 1400, "IcmpRouting": "direct"},
                  "SimpleDNSItem": {
                    "DirectDNS": "223.5.5.5",
                    "RemoteDNS": "https://1.1.1.1/dns-query",
                    "BootstrapDNS": "223.5.5.5",
                    "FakeIP": true,
                    "GlobalFakeIp": false,
                    "FakeIPRange": "198.18.0.0/15"
                  }
                }
                """);
            var existing = ConfigTextHandler.LoadConfig();
            await existing.Should().NotBeNull();
            await existing!.IndexId.Should().BeEqualTo("user-node-123");
            await existing.TunModeItem.EnableTun.Should().BeTrue();
            await existing.TunModeItem.EnableLegacyProtect.Should().BeTrue();
            await existing.TunModeItem.Mtu.Should().BeEqualTo(1400);
            await existing.TunModeItem.IcmpRouting.Should().BeEqualTo("direct");
            await existing.SystemProxyItem.SysProxyType.Should().BeEqualTo(ESysProxyType.ForcedChange);
            await existing.RoutingBasicItem.DomainStrategy.Should().BeEqualTo(Global.AsIs);
            await existing.Inbound.First().UdpEnabled.Should().BeFalse();
            await existing.Inbound.First().RouteOnly.Should().BeTrue();
            await existing.SimpleDNSItem.FakeIP.Should().BeEqualTo(true);
            await existing.SimpleDNSItem.GlobalFakeIp.Should().BeEqualTo(false);
            await existing.SimpleDNSItem.DirectDNS.Should().BeEqualTo("223.5.5.5");
            await existing.SimpleDNSItem.RemoteDNS.Should().BeEqualTo("https://1.1.1.1/dns-query");

            // Empty Inbound array recovers cleanly with upstream defaults.
            await File.WriteAllTextAsync(configPath, """{"Inbound":[]}""");
            var emptyInbound = ConfigTextHandler.LoadConfig();
            await emptyInbound.Should().NotBeNull();
            await emptyInbound!.Inbound.Should().HaveCount(1);
            await emptyInbound.Inbound.First().LocalPort.Should().BeEqualTo(10808);
            await emptyInbound.Inbound.First().UdpEnabled.Should().BeTrue();
            await emptyInbound.Inbound.First().RouteOnly.Should().BeFalse();

            // Even if a config has EnableLegacyProtect=true, missing sing-box falls back to native Xray TUN.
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
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_UpstreamDefaultsWithQFast_ShouldConfigureQFastAndTunAntiLoop(bool enableTun)
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        config.RoutingBasicItem.DomainStrategy = Global.DomainStrategies.First();
        config.SimpleDNSItem = ConfigDbHandler.InitBuiltinSimpleDNS();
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
        var proxyOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        await proxyOb.Should().NotBeNull();
        await proxyOb!.protocol.Should().BeEqualTo("qfast");

        // Upstream default has FakeIP disabled: no fakedns block and no fakedns in destOverride.
        await cfg.fakedns.Should().BeNull();
        await cfg.inbounds.All(i => i.sniffing?.destOverride?.Contains("fakedns") != true).Should().BeTrue();

        // Even if an older guiNConfig.json still had "fakedns" in Inbound.DestOverride, keeping FakeIP=false
        // must cleanly strip "fakedns" so Xray never fails to start on missing FakeDNSEngine.
        config.Inbound.First().DestOverride = ["fakedns", "http", "tls"];
        var strippedRes = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await strippedRes.Success.Should().BeTrue();
        var strippedCfg = JsonUtils.Deserialize<V2rayConfig>(strippedRes.Data!.ToString())!;
        await strippedCfg.fakedns.Should().BeNull();
        await strippedCfg.inbounds.All(i => i.sniffing?.destOverride?.Contains("fakedns") != true).Should().BeTrue();
        config.Inbound.First().DestOverride = ["http", "tls"];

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

        // Validate all 3 built-in routing presets via `xray run -test -c` when the Linux Xray binary & geo cache exist.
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
