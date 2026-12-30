namespace ServiceLib.Tests.Fmt;

public class QfastV2FmtTests
{
    [Test]
    public async Task StrictIsolation_V1AndV2SchemesNeverCrossResolve()
    {
        // qfast:// resolves ONLY to V1 (EConfigType.QFast), never to V2.
        var v1 = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?priority=bandwidth#V1", out var msg1);
        await v1.Should().NotBeNull().Because($"msg: {msg1}");
        await v1!.ConfigType.Should().BeEqualTo(EConfigType.QFast);
        await v1.Network.Should().BeEqualTo("qfast");
        await QfastV2Fmt.Resolve("qfast://secret@1.2.3.4:443", out _).Should().BeNull();
        await QfastV2Fmt.Resolve("qfast://secret@1.2.3.4:443?priority=bandwidth#Legacy", out _).Should().BeNull();

        // qfastv2:// resolves ONLY to V2 (EConfigType.QFastV2), never to V1.
        var v2 = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443?priority=bandwidth#V2", out var msg2);
        await v2.Should().NotBeNull().Because($"msg: {msg2}");
        await v2!.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await v2.Network.Should().BeEqualTo("qfastv2");
        await QfastFmt.Resolve("qfastv2://secret@1.2.3.4:443", out _).Should().BeNull();
        await QfastFmt.Resolve("qfastv2://secret@1.2.3.4:443?priority=bandwidth#V2", out _).Should().BeNull();
    }

    [Test]
    public async Task RoundTrip_AllV2Params_PreservesAllFields()
    {
        var uri = "qfastv2://p%40ss%3Aword@qf.example.com:8443?cipher=aes-256-gcm&priority=bandwidth&cc=brutal&up=50&down=200&loss_comp=1&fec_max=40&max_mtu=1360&rw=120&keepalive=15&idle=120&udp_idle=180&swin=32&cwin=64#My%20QFastV2";
        var item = FmtHandler.ResolveConfig(uri, out var msg);

        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await item.CoreType.Should().BeEqualTo(ECoreType.Xray);
        await item.Address.Should().BeEqualTo("qf.example.com");
        await item.Port.Should().BeEqualTo(8443);
        await item.Password.Should().BeEqualTo("p@ss:word");
        await item.Remarks.Should().BeEqualTo("My QFastV2");
        await item.Network.Should().BeEqualTo("qfastv2");
        await item.StreamSecurity.Should().BeEqualTo("none");

        var extra = item.GetProtocolExtra();
        await extra.QfastV2Cipher.Should().BeEqualTo("aes-256-gcm");
        await extra.QfastV2Priority.Should().BeEqualTo("bandwidth");
        await extra.CongestionControl.Should().BeEqualTo("brutal");
        await extra.UpMbps.Should().BeEqualTo(50);
        await extra.DownMbps.Should().BeEqualTo(200);
        await extra.QfastV2BrutalLossComp.Should().BeEqualTo(true);
        await extra.QfastV2FecMode.Should().BeEqualTo("auto");
        await extra.QfastV2FecMaxOverhead.Should().BeEqualTo(40);
        await extra.QfastV2MaxMtu.Should().BeEqualTo(1360);
        await extra.QfastV2ReplayWindowSec.Should().BeEqualTo(120);
        await extra.QfastV2KeepAliveSec.Should().BeEqualTo(15);
        await extra.QfastV2IdleTimeoutSec.Should().BeEqualTo(120);
        await extra.QfastV2UdpIdleTimeoutSec.Should().BeEqualTo(180);
        await extra.QfastV2StreamWindowMb.Should().BeEqualTo(32);
        await extra.QfastV2ConnWindowMb.Should().BeEqualTo(64);

        // V1 fields remain completely untouched/null on a V2 profile.
        await extra.QfastCipher.Should().BeNull();
        await extra.QfastMtu.Should().BeNull();
        await extra.QfastFecMode.Should().BeNull();

        var exported = FmtHandler.GetShareUri(item);
        await exported.Should().NotBeNull();
        await exported!.StartsWith("qfastv2://").Should().BeTrue();
        await exported.Contains("cipher=aes-256-gcm").Should().BeTrue();
        await exported.Contains("priority=bandwidth").Should().BeTrue();
        await exported.Contains("cc=brutal").Should().BeTrue();
        await exported.Contains("up=50").Should().BeTrue();
        await exported.Contains("down=200").Should().BeTrue();
        await exported.Contains("loss_comp=1").Should().BeTrue();
        await exported.Contains("fec_max=40").Should().BeTrue();
        await exported.Contains("max_mtu=1360").Should().BeTrue();
        await exported.Contains("rw=120").Should().BeTrue();
        await exported.Contains("keepalive=15").Should().BeTrue();
        await exported.Contains("idle=120").Should().BeTrue();
        await exported.Contains("udp_idle=180").Should().BeTrue();
        await exported.Contains("swin=32").Should().BeTrue();
        await exported.Contains("cwin=64").Should().BeTrue();
        await exported.Contains("fec=auto").Should().BeFalse();

        var reparsed = FmtHandler.ResolveConfig(exported, out _);
        await reparsed.Should().NotBeNull();
        await reparsed!.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await reparsed.Password.Should().BeEqualTo("p@ss:word");
        var extra2 = reparsed.GetProtocolExtra();
        await extra2.QfastV2Cipher.Should().BeEqualTo("aes-256-gcm");
        await extra2.QfastV2Priority.Should().BeEqualTo("bandwidth");
        await extra2.CongestionControl.Should().BeEqualTo("brutal");
        await extra2.UpMbps.Should().BeEqualTo(50);
        await extra2.DownMbps.Should().BeEqualTo(200);
        await extra2.QfastV2BrutalLossComp.Should().BeEqualTo(true);
        await extra2.QfastV2FecMode.Should().BeEqualTo("auto");
        await extra2.QfastV2FecMaxOverhead.Should().BeEqualTo(40);
        await extra2.QfastV2MaxMtu.Should().BeEqualTo(1360);
        await extra2.QfastV2ReplayWindowSec.Should().BeEqualTo(120);
        await extra2.QfastV2KeepAliveSec.Should().BeEqualTo(15);
        await extra2.QfastV2IdleTimeoutSec.Should().BeEqualTo(120);
        await extra2.QfastV2UdpIdleTimeoutSec.Should().BeEqualTo(180);
        await extra2.QfastV2StreamWindowMb.Should().BeEqualTo(32);
        await extra2.QfastV2ConnWindowMb.Should().BeEqualTo(64);
    }

    [Test]
    public async Task RoundTrip_RenoFecOffAndZeroTimers_Works()
    {
        var item = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4?cc=reno&fec=off&fec_max=30&loss_comp=1&rw=0&keepalive=0#RenoOff", out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await item.Port.Should().BeEqualTo(443);

        var ex = item.GetProtocolExtra();
        await ex.CongestionControl.Should().BeEqualTo("reno");
        await ex.QfastV2FecMode.Should().BeEqualTo("off");
        await ex.QfastV2BrutalLossComp.Should().BeEqualTo(false);
        await ex.QfastV2ReplayWindowSec.Should().BeEqualTo(0);
        await ex.QfastV2KeepAliveSec.Should().BeEqualTo(0);

        var exported = FmtHandler.GetShareUri(item)!;
        await exported.Contains("cc=reno").Should().BeTrue();
        await exported.Contains("fec=off").Should().BeTrue();
        await exported.Contains("rw=0").Should().BeTrue();
        await exported.Contains("keepalive=0").Should().BeTrue();
        await exported.Contains("fec_max=").Should().BeFalse();
        await exported.Contains("loss_comp=").Should().BeFalse();

        var reparsed = FmtHandler.ResolveConfig(exported, out _)!;
        var ex2 = reparsed.GetProtocolExtra();
        await ex2.CongestionControl.Should().BeEqualTo("reno");
        await ex2.QfastV2FecMode.Should().BeEqualTo("off");
        await ex2.QfastV2ReplayWindowSec.Should().BeEqualTo(0);
        await ex2.QfastV2KeepAliveSec.Should().BeEqualTo(0);
    }

    [Test]
    public async Task AddQFastV2Server_PreservesLeadingTrailingWhitespaceInPSK_AndNormalizesV2Fields()
    {
        var uri = "qfastv2://%20secret%20@127.0.0.1:443?priority=BANDWIDTH&cc=BRUTAL";
        var item = FmtHandler.ResolveConfig(uri, out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.Password.Should().BeEqualTo(" secret ");

        // Mutate extra to unnormalized values before saving through AddQFastV2Server (toFile: false).
        item.SetProtocolExtra(item.GetProtocolExtra() with
        {
            QfastV2Priority = "  BANDWIDTH  ",
            QfastV2Cipher = "  AES-128-GCM ",
            CongestionControl = "  RENO ",
            QfastV2BrutalLossComp = true, // cleared because cc != brutal
            QfastV2MaxMtu = 1100, // clamped to 1200
        });
        var rc = await ConfigDbHandler.AddQFastV2Server(item, toFile: false);
        await rc.Should().BeEqualTo(0);
        await item.ConfigType.Should().BeEqualTo(EConfigType.QFastV2);
        await item.Network.Should().BeEqualTo("qfastv2");
        await item.Password.Should().BeEqualTo(" secret ");

        var ex = item.GetProtocolExtra();
        await ex.QfastV2Priority.Should().BeEqualTo("bandwidth");
        await ex.QfastV2Cipher.Should().BeEqualTo("aes-128-gcm");
        await ex.CongestionControl.Should().BeEqualTo("reno");
        await ex.QfastV2BrutalLossComp.Should().BeEqualTo(false);
        await ex.QfastV2MaxMtu.Should().BeEqualTo(1200);

        var exported = FmtHandler.GetShareUri(item);
        await exported.Should().NotBeNull();
        var reparsed = FmtHandler.ResolveConfig(exported!, out _);
        await reparsed.Should().NotBeNull();
        await reparsed!.Password.Should().BeEqualTo(" secret ");
    }

    [Test]
    public async Task Resolve_PreservesWhitespaceOnlyPSK()
    {
        var item = FmtHandler.ResolveConfig("qfastv2://%20%20%20@127.0.0.1:443", out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.Password.Should().BeEqualTo("   ");

        var rc = await ConfigDbHandler.AddQFastV2Server(item, toFile: false);
        await rc.Should().BeEqualTo(0);
        await item.Password.Should().BeEqualTo("   ");
    }

    [Test]
    public async Task DefaultsOmitted_MaxMtuClamped_AndLegacyV1QueryParamsIgnored()
    {
        // Default profile omits all query params and has no stray '?'.
        var def = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443#Clean", out var msg)!;
        await def.Should().NotBeNull().Because($"msg: {msg}");
        var defEx = def.GetProtocolExtra();
        await defEx.QfastV2Cipher.Should().BeEqualTo("aegis-128l");
        await defEx.QfastV2Priority.Should().BeEqualTo("zero-retx");
        await defEx.CongestionControl.Should().BeEqualTo("auto");
        await defEx.QfastV2FecMode.Should().BeEqualTo("auto");
        await defEx.QfastV2FecMaxOverhead.Should().BeEqualTo(0);
        await defEx.QfastV2MaxMtu.Should().BeEqualTo(0);
        await defEx.QfastV2ReplayWindowSec.Should().BeEqualTo(300);
        await defEx.QfastV2KeepAliveSec.Should().BeEqualTo(10);
        await defEx.QfastV2IdleTimeoutSec.Should().BeEqualTo(30);
        await defEx.QfastV2UdpIdleTimeoutSec.Should().BeEqualTo(60);
        await defEx.QfastV2StreamWindowMb.Should().BeEqualTo(0);
        await defEx.QfastV2ConnWindowMb.Should().BeEqualTo(0);

        var defUri = FmtHandler.GetShareUri(def)!;
        await defUri.Should().BeEqualTo("qfastv2://secret@1.2.3.4:443#Clean");

        // Bandwidth priority emits only priority=bandwidth.
        var bw = FmtHandler.ResolveConfig("qfastv2://secret@qf.example.com:443?cipher=aegis-128l&priority=bandwidth#Fast", out _)!;
        await FmtHandler.GetShareUri(bw).Should().BeEqualTo("qfastv2://secret@qf.example.com:443?priority=bandwidth#Fast");

        // max_mtu clamps into [1200..1452] and omits 0 or 1452 on export.
        var mtuLow = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443?max_mtu=1000#Low", out _)!;
        await mtuLow.GetProtocolExtra().QfastV2MaxMtu.Should().BeEqualTo(1200);
        await FmtHandler.GetShareUri(mtuLow)!.Contains("max_mtu=1200").Should().BeTrue();

        var mtuHigh = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443?max_mtu=1600#High", out _)!;
        await mtuHigh.GetProtocolExtra().QfastV2MaxMtu.Should().BeEqualTo(1452);
        await FmtHandler.GetShareUri(mtuHigh).Should().BeEqualTo("qfastv2://secret@1.2.3.4:443#High");

        var mtuDef = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443?max_mtu=1452#DefMtu", out _)!;
        await FmtHandler.GetShareUri(mtuDef).Should().BeEqualTo("qfastv2://secret@1.2.3.4:443#DefMtu");

        // When swin > cwin, conn window automatically lifts to >= swin.
        var clamped = FmtHandler.ResolveConfig("qfastv2://secret@1.2.3.4:443?swin=48&cwin=20", out _)!;
        await clamped.GetProtocolExtra().QfastV2StreamWindowMb.Should().BeEqualTo(48);
        await clamped.GetProtocolExtra().QfastV2ConnWindowMb.Should().BeEqualTo(48);

        // V1 query params and V1 enum values have zero backward compat: ignored/normalized to V2 defaults.
        var v1Noise = FmtHandler.ResolveConfig(
            "qfastv2://secret@1.2.3.4:443?cc=auto-bandwidth&bbr=conservative&fec=6:3&fec_profile=extreme&flush=6&small=384&dup=0&mtu=1280&dev=old#CleanV2",
            out _)!;
        var v1Ex = v1Noise.GetProtocolExtra();
        await v1Ex.CongestionControl.Should().BeEqualTo("auto");
        await v1Ex.QfastV2FecMode.Should().BeEqualTo("auto");
        await v1Ex.QfastV2MaxMtu.Should().BeEqualTo(0);
        await FmtHandler.GetShareUri(v1Noise).Should().BeEqualTo("qfastv2://secret@1.2.3.4:443#CleanV2");
    }

    [Test]
    public async Task GlobalOptions_MatchQfastV2SpecAndCoexistWithV1()
    {
        await ((int)EConfigType.QFast).Should().BeEqualTo(901);
        await ((int)EConfigType.QFastV2).Should().BeEqualTo(902);

        await Global.QfastV2Protocol.Should().BeEqualTo("qfastv2://");
        await Global.ProtocolShares[EConfigType.QFast].Should().BeEqualTo("qfast://");
        await Global.ProtocolTypes[EConfigType.QFast].Should().BeEqualTo("qfast");
        await Global.ProtocolShares[EConfigType.QFastV2].Should().BeEqualTo("qfastv2://");
        await Global.ProtocolTypes[EConfigType.QFastV2].Should().BeEqualTo("qfastv2");

        await Global.XraySupportConfigType.Contains(EConfigType.QFast).Should().BeTrue();
        await Global.XraySupportConfigType.Contains(EConfigType.QFastV2).Should().BeTrue();
        await Global.SingboxSupportConfigType.Contains(EConfigType.QFast).Should().BeFalse();
        await Global.SingboxSupportConfigType.Contains(EConfigType.QFastV2).Should().BeFalse();
        await AppManager.Instance.GetCoreType(null, EConfigType.QFastV2).Should().BeEqualTo(ECoreType.Xray);

        await string.Join(",", Global.QfastV2Ciphers).Should().BeEqualTo("aegis-128l,aes-128-gcm,aes-256-gcm,chacha20-poly1305");
        await string.Join(",", Global.QfastV2Priorities).Should().BeEqualTo("zero-retx,bandwidth");
        await string.Join(",", Global.QfastV2CongestionControls).Should().BeEqualTo("auto,brutal,reno");
        await string.Join(",", Global.QfastV2FecModes).Should().BeEqualTo("auto,off");
    }
}
