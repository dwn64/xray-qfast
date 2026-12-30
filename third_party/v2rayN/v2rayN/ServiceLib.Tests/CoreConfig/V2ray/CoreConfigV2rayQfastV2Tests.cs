namespace ServiceLib.Tests.CoreConfig.V2ray;

public class CoreConfigV2rayQfastV2Tests : CoreConfigV2rayServiceTestsBase
{
    [Test]
    [Arguments(false)]
    [Arguments(true)]
    public async Task GenerateClientConfigContent_UpstreamDefaultsWithQFastV2_ShouldConfigureQFastV2AndTunAntiLoop(bool enableTun)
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

        var qfastV2Node = new ProfileItem
        {
            IndexId = "n-qfastv2",
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Remarks = "QFastV2-HK",
            Address = "qfastv2-hk.example.com",
            Port = 38443,
            Password = "test-qfastv2-psk",
            Network = "qfastv2",
        };
        var context = CoreConfigTestFactory.CreateContext(config, qfastV2Node, ECoreType.Xray) with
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
            ProtectDomainList = ["full:qfastv2-hk.example.com"],
        };

        var result = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await result.Success.Should().BeTrue().Because($"ret msg: {result.Msg}");

        var rawJson = result.Data!.ToString()!;
        await rawJson.Contains("\"qfastv2Settings\"").Should().BeTrue();
        await rawJson.Contains("\"qfastSettings\"").Should().BeFalse();

        var cfg = JsonUtils.Deserialize<V2rayConfig>(rawJson)!;
        var proxyOb = cfg.outbounds.FirstOrDefault(o => o.tag == Global.ProxyTag);
        await proxyOb.Should().NotBeNull();
        await proxyOb!.protocol.Should().BeEqualTo("qfastv2");
        await proxyOb.streamSettings.network.Should().BeEqualTo("qfastv2");
        await proxyOb.streamSettings.security.Should().BeEqualTo("none");
        await proxyOb.streamSettings.qfastSettings.Should().BeNull();
        await proxyOb.streamSettings.qfastv2Settings.Should().NotBeNull();
        await proxyOb.streamSettings.qfastv2Settings!.cipher.Should().BeEqualTo("aegis-128l");
        await proxyOb.streamSettings.qfastv2Settings.priority.Should().BeEqualTo("zero-retx");

        // Enabling TCP TLS fragment globally must not attach a bogus finalmask onto security="none" QFastV2 outbound.
        config.CoreBasicItem.EnableFragment = true;
        var fragResult = new CoreConfigV2rayService(context).GenerateClientConfigContent();
        await fragResult.Success.Should().BeTrue();
        var fragCfg = JsonUtils.Deserialize<V2rayConfig>(fragResult.Data!.ToString())!;
        var fragProxyOb = fragCfg.outbounds.First(o => o.tag == Global.ProxyTag);
        await fragProxyOb.streamSettings?.finalmask.Should().BeNull();
        config.CoreBasicItem.EnableFragment = false;

        // Validate all 3 built-in routing presets via `xray run -test -c` when the Linux Xray binary & geo cache exist.
        var (xrayBin, geoDir) = LocateXrayTestAssets();
        if (xrayBin is not null && geoDir is not null)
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
                await RunXrayConfigTestAsync(xrayBin, geoDir, $"preset-{preset}-tun-{enableTun}", presetRes.Data!.ToString()!);
            }
        }
    }

    [Test]
    public async Task GenerateClientConfigContent_QFastV2Settings_ShouldEmitExactV2SchemaOmitDefaultsAndIsolateFromV1()
    {
        var config = CoreConfigTestFactory.CreateConfig(ECoreType.Xray);
        CoreConfigTestFactory.BindAppManagerConfig(config);

        // 1. Minimal default V2 profile omits optional fields.
        var defaultNode = new ProfileItem
        {
            IndexId = "n-qfastv2-def",
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Remarks = "QFastV2-Default",
            Address = "qfastv2.example.com",
            Port = 443,
            Password = "psk-default",
            Network = "qfastv2",
        };
        var defRes = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, defaultNode, ECoreType.Xray)).GenerateClientConfigContent();
        await defRes.Success.Should().BeTrue().Because($"ret msg: {defRes.Msg}");
        var defJson = defRes.Data!.ToString()!;
        await defJson.Contains("\"qfastv2Settings\"").Should().BeTrue();
        await defJson.Contains("\"qfastSettings\"").Should().BeFalse();

        var defOb = JsonUtils.Deserialize<V2rayConfig>(defJson)!.outbounds.First(o => o.tag == Global.ProxyTag);
        await defOb.protocol.Should().BeEqualTo("qfastv2");
        await defOb.settings.psk.Should().BeEqualTo("psk-default");
        await defOb.streamSettings.network.Should().BeEqualTo("qfastv2");
        await defOb.streamSettings.security.Should().BeEqualTo("none");
        await defOb.streamSettings.qfastSettings.Should().BeNull();
        var defQs = defOb.streamSettings.qfastv2Settings!;
        await defQs.cipher.Should().BeEqualTo("aegis-128l");
        await defQs.priority.Should().BeEqualTo("zero-retx");
        await defQs.maxMTU.Should().BeNull();
        await defQs.congestion.Should().BeNull();
        await defQs.upMbps.Should().BeNull();
        await defQs.downMbps.Should().BeNull();
        await defQs.brutalLossComp.Should().BeNull();
        await defQs.fec.Should().BeNull();
        await defQs.replayWindowSec.Should().BeNull();
        await defQs.idleTimeoutSec.Should().BeNull();
        await defQs.keepAliveSec.Should().BeNull();
        await defQs.udpIdleTimeoutSec.Should().BeNull();
        await defQs.streamReceiveWindow.Should().BeNull();
        await defQs.connReceiveWindow.Should().BeNull();

        // 2. Full custom V2 profile emits every V2 field and zero V1 fields.
        var fullNode = new ProfileItem
        {
            IndexId = "n-qfastv2-full",
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Remarks = "QFastV2-Full",
            Address = "qfastv2.example.com",
            Port = 8443,
            Password = "psk-full",
            Network = "qfastv2",
        };
        fullNode.SetProtocolExtra(new ProtocolExtraItem
        {
            QfastV2Cipher = "aes-256-gcm",
            QfastV2Priority = "bandwidth",
            CongestionControl = "brutal",
            UpMbps = 50,
            DownMbps = 200,
            QfastV2BrutalLossComp = true,
            QfastV2FecMode = "auto",
            QfastV2FecMaxOverhead = 35,
            QfastV2MaxMtu = 1360,
            QfastV2ReplayWindowSec = 0,
            QfastV2KeepAliveSec = 0,
            QfastV2IdleTimeoutSec = 90,
            QfastV2UdpIdleTimeoutSec = 120,
            QfastV2StreamWindowMb = 32,
            QfastV2ConnWindowMb = 64,
        });
        var fullRes = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, fullNode, ECoreType.Xray)).GenerateClientConfigContent();
        await fullRes.Success.Should().BeTrue().Because($"ret msg: {fullRes.Msg}");
        var fullJson = fullRes.Data!.ToString()!;
        var fullOb = JsonUtils.Deserialize<V2rayConfig>(fullJson)!.outbounds.First(o => o.tag == Global.ProxyTag);
        var fullQs = fullOb.streamSettings.qfastv2Settings!;
        await fullQs.cipher.Should().BeEqualTo("aes-256-gcm");
        await fullQs.priority.Should().BeEqualTo("bandwidth");
        await fullQs.congestion.Should().BeEqualTo("brutal");
        await fullQs.upMbps.Should().BeEqualTo(50);
        await fullQs.downMbps.Should().BeEqualTo(200);
        await fullQs.brutalLossComp.Should().BeEqualTo(true);
        await fullQs.fec.Should().NotBeNull();
        await fullQs.fec!.mode.Should().BeEqualTo("auto");
        await fullQs.fec.maxOverhead.Should().BeEqualTo(35);
        await fullQs.maxMTU.Should().BeEqualTo(1360);
        await fullQs.replayWindowSec.Should().BeEqualTo(0);
        await fullQs.keepAliveSec.Should().BeEqualTo(0);
        await fullQs.idleTimeoutSec.Should().BeEqualTo(90);
        await fullQs.udpIdleTimeoutSec.Should().BeEqualTo(120);
        await fullQs.streamReceiveWindow.Should().BeEqualTo(32L * 1024 * 1024);
        await fullQs.connReceiveWindow.Should().BeEqualTo(64L * 1024 * 1024);

        var streamNode = JsonUtils.ParseJson(fullJson)!["outbounds"]![0]!["streamSettings"]!.AsObject();
        await streamNode.ContainsKey("qfastv2Settings").Should().BeTrue();
        await streamNode.ContainsKey("qfastSettings").Should().BeFalse();
        var qsObj = streamNode["qfastv2Settings"]!.AsObject();
        await qsObj.ContainsKey("mtu").Should().BeFalse();
        await qsObj.ContainsKey("bbrProfile").Should().BeFalse();
        var fecObj = qsObj["fec"]!.AsObject();
        await fecObj.ContainsKey("profile").Should().BeFalse();
        await fecObj.ContainsKey("dataShards").Should().BeFalse();
        await fecObj.ContainsKey("parityShards").Should().BeFalse();
        await fecObj.ContainsKey("flushMs").Should().BeFalse();
        await fecObj.ContainsKey("smallThreshold").Should().BeFalse();
        await fecObj.ContainsKey("firstPktDup").Should().BeFalse();

        // 3. fec=off emits { "mode": "off" } without maxOverhead, and maxMTU=1452 is omitted.
        var offNode = new ProfileItem
        {
            IndexId = "n-qfastv2-off",
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Remarks = "QFastV2-Off",
            Address = "qfastv2.example.com",
            Port = 443,
            Password = "psk-off",
            Network = "qfastv2",
        };
        offNode.SetProtocolExtra(new ProtocolExtraItem
        {
            CongestionControl = "reno",
            QfastV2FecMode = "off",
            QfastV2FecMaxOverhead = 25,
            QfastV2MaxMtu = 1452,
        });
        var offRes = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, offNode, ECoreType.Xray)).GenerateClientConfigContent();
        await offRes.Success.Should().BeTrue();
        var offJson = offRes.Data!.ToString()!;
        var offQs = JsonUtils.Deserialize<V2rayConfig>(offJson)!.outbounds.First(o => o.tag == Global.ProxyTag).streamSettings.qfastv2Settings!;
        await offQs.congestion.Should().BeEqualTo("reno");
        await offQs.maxMTU.Should().BeNull();
        await offQs.fec.Should().NotBeNull();
        await offQs.fec!.mode.Should().BeEqualTo("off");
        await offQs.fec.maxOverhead.Should().BeNull();

        // 4. Coexisting V1 profile still emits "qfast" + "qfastSettings" and NO "qfastv2Settings".
        var v1Node = new ProfileItem
        {
            IndexId = "n-qfast-v1",
            ConfigType = EConfigType.QFast,
            CoreType = ECoreType.Xray,
            Remarks = "QFast-V1",
            Address = "qfast.example.com",
            Port = 443,
            Password = "psk-v1",
            Network = "qfast",
        };
        var v1Res = new CoreConfigV2rayService(CoreConfigTestFactory.CreateContext(config, v1Node, ECoreType.Xray)).GenerateClientConfigContent();
        await v1Res.Success.Should().BeTrue();
        var v1Json = v1Res.Data!.ToString()!;
        await v1Json.Contains("\"qfastSettings\"").Should().BeTrue();
        await v1Json.Contains("\"qfastv2Settings\"").Should().BeFalse();

        // 5. Validate all generated configs directly with `xray run -test -c` when binary & geo exist.
        var (xrayBin, geoDir) = LocateXrayTestAssets();
        if (xrayBin is not null && geoDir is not null)
        {
            foreach (var (name, json) in new[] { ("v2-default", defJson), ("v2-full", fullJson), ("v2-off", offJson), ("v1-coexist", v1Json) })
            {
                await RunXrayConfigTestAsync(xrayBin, geoDir, name, json);
            }
        }
    }

    private static (string? xrayBin, string? geoDir) LocateXrayTestAssets()
    {
        if (!OperatingSystem.IsLinux())
        {
            return (null, null);
        }
        var repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "..", ".."));
        var xrayBin = Environment.GetEnvironmentVariable("V2RAYN_TEST_XRAY_BIN");
        if (string.IsNullOrWhiteSpace(xrayBin))
        {
            xrayBin = Path.Combine(repoRoot, "dist", "xray-qfast-linux-amd64");
        }
        var geoDir = Path.Combine(repoRoot, "work", "geo-cache");
        if (File.Exists(xrayBin) && File.Exists(Path.Combine(geoDir, "geoip.dat")) && File.Exists(Path.Combine(geoDir, "geosite.dat")))
        {
            return (xrayBin, geoDir);
        }
        return (null, null);
    }

    private static async Task RunXrayConfigTestAsync(string xrayBin, string geoDir, string name, string json)
    {
        var tmpCfg = Path.Combine(Path.GetTempPath(), $"v2rayn-qfastv2-verify-{name}-{Guid.NewGuid():N}.json");
        try
        {
            await File.WriteAllTextAsync(tmpCfg, json);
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
            await proc.ExitCode.Should().BeEqualTo(0).Because($"xray run -test -c failed for {name}: {stdout} {stderr}");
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
