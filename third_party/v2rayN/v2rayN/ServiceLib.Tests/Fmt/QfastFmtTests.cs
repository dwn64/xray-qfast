namespace ServiceLib.Tests.Fmt;

public class QfastFmtTests
{
    [Test]
    public async Task RoundTrip_AutoFecAndBrutal_PreservesAllFields()
    {
        var uri = "qfast://p%40ss%3Aword@qf.example.com:8443?cipher=aes-256-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_profile=extreme&fec_max=40&flush=6&dup=0&mtu=1180&rw=120&keepalive=15#My%20QFast";
        var item = FmtHandler.ResolveConfig(uri, out var msg);

        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.ConfigType.Should().BeEqualTo(EConfigType.QFast);
        await item.CoreType.Should().BeEqualTo(ECoreType.Xray);
        await item.Address.Should().BeEqualTo("qf.example.com");
        await item.Port.Should().BeEqualTo(8443);
        await item.Password.Should().BeEqualTo("p@ss:word");
        await item.Remarks.Should().BeEqualTo("My QFast");
        await item.Network.Should().BeEqualTo("qfast");
        await item.StreamSecurity.Should().BeEqualTo("none");

        var extra = item.GetProtocolExtra();
        await extra.QfastCipher.Should().BeEqualTo("aes-256-gcm");
        await extra.CongestionControl.Should().BeEqualTo("brutal");
        await extra.UpMbps.Should().BeEqualTo(50);
        await extra.DownMbps.Should().BeEqualTo(200);
        await extra.QfastBrutalLossComp.Should().BeEqualTo(true);
        await extra.QfastFecMode.Should().BeEqualTo("auto");
        await extra.QfastFecProfile.Should().BeEqualTo("extreme");
        await extra.QfastFecMaxOverhead.Should().BeEqualTo(40);
        await extra.QfastFecFlushMs.Should().BeEqualTo(6);
        await extra.QfastFirstPktDup.Should().BeEqualTo(false);
        await extra.QfastMtu.Should().BeEqualTo(1180);
        await extra.QfastReplayWindowSec.Should().BeEqualTo(120);
        await extra.QfastKeepAliveSec.Should().BeEqualTo(15);

        var exported = FmtHandler.GetShareUri(item);
        await exported.Should().NotBeNull();
        var reparsed = FmtHandler.ResolveConfig(exported!, out _);
        await reparsed.Should().NotBeNull();
        await reparsed!.Password.Should().BeEqualTo("p@ss:word");
        var extra2 = reparsed.GetProtocolExtra();
        await extra2.QfastFecProfile.Should().BeEqualTo("extreme");
        await extra2.QfastFecMaxOverhead.Should().BeEqualTo(40);
        await extra2.QfastFirstPktDup.Should().BeEqualTo(false);
        await extra2.QfastMtu.Should().BeEqualTo(1180);
    }

    [Test]
    public async Task RoundTrip_FixedFecAndOff_Works()
    {
        var fixedItem = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?fec=6:3&cc=bbr&bbr=conservative#Fixed", out _);
        await fixedItem.Should().NotBeNull();
        var fe = fixedItem!.GetProtocolExtra();
        await fe.QfastFecMode.Should().BeEqualTo("fixed");
        await fe.QfastFecDataShards.Should().BeEqualTo(6);
        await fe.QfastFecParityShards.Should().BeEqualTo(3);
        await fe.CongestionControl.Should().BeEqualTo("bbr");
        await fe.QfastBbrProfile.Should().BeEqualTo("conservative");

        var offItem = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4?fec=off", out _);
        await offItem.Should().NotBeNull();
        await offItem!.Port.Should().BeEqualTo(443);
        await offItem.GetProtocolExtra().QfastFecMode.Should().BeEqualTo("off");
    }

    [Test]
    public async Task XrayOnly_SupportMembership_ExcludesSingbox()
    {
        await Global.XraySupportConfigType.Contains(EConfigType.QFast).Should().BeTrue();
        await Global.SingboxSupportConfigType.Contains(EConfigType.QFast).Should().BeFalse();
    }

    [Test]
    public async Task AddQFastServer_PreservesLeadingTrailingWhitespaceInPSK_AndNormalizesProfile()
    {
        var uri = "qfast://%20secret%20@127.0.0.1:443?fec=auto&fec_profile=EXTREME";
        var item = FmtHandler.ResolveConfig(uri, out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.Password.Should().BeEqualTo(" secret ");

        // Mutate extra to unnormalized case before saving through AddQFastServer (toFile: false).
        item.SetProtocolExtra(item.GetProtocolExtra() with { QfastFecProfile = "  BALANCED  " });
        var cfg = new Config();
        var rc = await ConfigHandler.AddQFastServer(cfg, item, toFile: false);
        await rc.Should().BeEqualTo(0);
        await item.Password.Should().BeEqualTo(" secret ");
        await item.GetProtocolExtra().QfastFecProfile.Should().BeEqualTo("balanced");

        var exported = FmtHandler.GetShareUri(item);
        await exported.Should().NotBeNull();
        var reparsed = FmtHandler.ResolveConfig(exported!, out _);
        await reparsed.Should().NotBeNull();
        await reparsed!.Password.Should().BeEqualTo(" secret ");
    }

    [Test]
    public async Task Resolve_PreservesWhitespaceOnlyPSK()
    {
        var item = FmtHandler.ResolveConfig("qfast://%20%20%20@127.0.0.1:443?fec=auto", out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");
        await item!.Password.Should().BeEqualTo("   ");

        var cfg = new Config();
        var rc = await ConfigHandler.AddQFastServer(cfg, item, toFile: false);
        await rc.Should().BeEqualTo(0);
        await item.Password.Should().BeEqualTo("   ");
    }

    [Test]
    public async Task RoundTrip_AdvancedTransportParams_PreservedAndDefaultsOmitted()
    {
        var uri = "qfast://secret@1.2.3.4:8443?cc=brutal&up=80&down=300&fec=10:2&flush=6&small=384&mtu=1450&idle=120&udp_idle=180&swin=32&cwin=64#Adv";
        var item = FmtHandler.ResolveConfig(uri, out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");

        var ex = item!.GetProtocolExtra();
        await ex.QfastFecSmallThreshold.Should().BeEqualTo(384);
        await ex.QfastMtu.Should().BeEqualTo(1450);
        await ex.QfastIdleTimeoutSec.Should().BeEqualTo(120);
        await ex.QfastUdpIdleTimeoutSec.Should().BeEqualTo(180);
        await ex.QfastStreamWindowMb.Should().BeEqualTo(32);
        await ex.QfastConnWindowMb.Should().BeEqualTo(64);

        var exported = FmtHandler.GetShareUri(item)!;
        await exported.Contains("dev=").Should().BeFalse();
        await exported.Contains("small=384").Should().BeTrue();
        await exported.Contains("mtu=1450").Should().BeTrue();
        await exported.Contains("idle=120").Should().BeTrue();
        await exported.Contains("udp_idle=180").Should().BeTrue();
        await exported.Contains("swin=32").Should().BeTrue();
        await exported.Contains("cwin=64").Should().BeTrue();

        var reparsed = FmtHandler.ResolveConfig(exported, out _)!;
        var ex2 = reparsed.GetProtocolExtra();
        await ex2.QfastFecSmallThreshold.Should().BeEqualTo(384);
        await ex2.QfastMtu.Should().BeEqualTo(1450);
        await ex2.QfastIdleTimeoutSec.Should().BeEqualTo(120);
        await ex2.QfastUdpIdleTimeoutSec.Should().BeEqualTo(180);
        await ex2.QfastStreamWindowMb.Should().BeEqualTo(32);
        await ex2.QfastConnWindowMb.Should().BeEqualTo(64);

        // Outer IP MTU clamps into [860..1500] when specified; 0 means default 1280.
        var mtuLow = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?mtu=700", out _)!;
        await mtuLow.GetProtocolExtra().QfastMtu.Should().BeEqualTo(860);
        var mtuHigh = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?mtu=1600", out _)!;
        await mtuHigh.GetProtocolExtra().QfastMtu.Should().BeEqualTo(1500);

        // Legacy dev= query param is ignored cleanly and never re-emitted.
        var legacyDev = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?dev=old-phone", out _)!;
        await FmtHandler.GetShareUri(legacyDev)!.Contains("dev=").Should().BeFalse();

        // When swin > cwin, conn window automatically lifts to >= swin.
        var clamped = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443?swin=48&cwin=20", out _)!;
        await clamped.GetProtocolExtra().QfastStreamWindowMb.Should().BeEqualTo(48);
        await clamped.GetProtocolExtra().QfastConnWindowMb.Should().BeEqualTo(48);

        // Default values must be omitted from exported share URI.
        var def = FmtHandler.ResolveConfig("qfast://secret@1.2.3.4:443", out _)!;
        var defEx = def.GetProtocolExtra();
        await defEx.QfastCipher.Should().BeEqualTo("aegis-128l");
        await defEx.CongestionControl.Should().BeEqualTo("auto");
        await defEx.QfastFecMode.Should().BeEqualTo("auto");
        await defEx.QfastFecProfile.Should().BeEqualTo("zero-retx");
        await defEx.QfastMtu.Should().BeEqualTo(0);
        await defEx.QfastFecFlushMs.Should().BeEqualTo(0);
        await defEx.QfastStreamWindowMb.Should().BeEqualTo(0);
        await defEx.QfastConnWindowMb.Should().BeEqualTo(0);

        var defUri = FmtHandler.GetShareUri(def)!;
        await defUri.Contains("cipher=").Should().BeFalse();
        await defUri.Contains("priority=").Should().BeFalse();
        await defUri.Contains("cc=").Should().BeFalse();
        await defUri.Contains("fec=").Should().BeFalse();
        await defUri.Contains("mtu=").Should().BeFalse();
        await defUri.Contains("flush=").Should().BeFalse();
        await defUri.Contains("small=").Should().BeFalse();
        await defUri.Contains("idle=").Should().BeFalse();
        await defUri.Contains("udp_idle=").Should().BeFalse();
        await defUri.Contains("swin=").Should().BeFalse();
        await defUri.Contains("cwin=").Should().BeFalse();
    }

    [Test]
    public async Task RoundTrip_PriorityBandwidthAndAegis128L_ConciseUri()
    {
        var uri = "qfast://secret@qf.example.com:443?cipher=aegis-128l&priority=bandwidth#Fast";
        var item = FmtHandler.ResolveConfig(uri, out var msg);
        await item.Should().NotBeNull().Because($"msg: {msg}");

        var ex = item!.GetProtocolExtra();
        await ex.QfastCipher.Should().BeEqualTo("aegis-128l");
        await ex.CongestionControl.Should().BeEqualTo("auto-bandwidth");
        await ex.QfastFecMode.Should().BeEqualTo("auto");
        await ex.QfastFecProfile.Should().BeEqualTo("bandwidth");
        await ex.QfastMtu.Should().BeEqualTo(0);
        await ex.QfastFecFlushMs.Should().BeEqualTo(0);
        await QfastFmt.IsPurePriority(
            ex.CongestionControl, ex.UpMbps ?? 0, ex.DownMbps ?? 0,
            ex.QfastBrutalLossComp == true, ex.QfastFecMode, ex.QfastFecProfile,
            ex.QfastFecMaxOverhead ?? 0, ex.QfastFecFlushMs ?? 0,
            ex.QfastFecSmallThreshold ?? 256, ex.QfastFirstPktDup ?? true).Should().BeTrue();

        var exported = FmtHandler.GetShareUri(item)!;
        await exported.Contains("cipher=").Should().BeFalse();
        await exported.Contains("priority=bandwidth").Should().BeTrue();
        await exported.Contains("cc=").Should().BeFalse();
        await exported.Contains("fec_profile=").Should().BeFalse();

        // Non-default aes-128-gcm must be explicitly emitted and round-tripped.
        var aesItem = FmtHandler.ResolveConfig("qfast://secret@qf.example.com:443?cipher=aes-128-gcm", out _)!;
        await aesItem.GetProtocolExtra().QfastCipher.Should().BeEqualTo("aes-128-gcm");
        var aesUri = FmtHandler.GetShareUri(aesItem)!;
        await aesUri.Contains("cipher=aes-128-gcm").Should().BeTrue();
        await FmtHandler.ResolveConfig(aesUri, out _)!.GetProtocolExtra().QfastCipher.Should().BeEqualTo("aes-128-gcm");

        // Optional ceiling + dynamic-brutal alias + explicit override round-trip.
        var ceiling = FmtHandler.ResolveConfig("qfast://secret@qf.example.com:443?priority=bandwidth&down=400&fec_max=20", out _)!;
        var ceilingUri = FmtHandler.GetShareUri(ceiling)!;
        await ceilingUri.Contains("priority=bandwidth").Should().BeTrue();
        await ceilingUri.Contains("down=400").Should().BeTrue();
        await ceilingUri.Contains("fec_max=20").Should().BeTrue();
        var ceilingRe = FmtHandler.ResolveConfig(ceilingUri, out _)!.GetProtocolExtra();
        await ceilingRe.CongestionControl.Should().BeEqualTo("auto-bandwidth");
        await ceilingRe.QfastFecProfile.Should().BeEqualTo("bandwidth");
        await ceilingRe.DownMbps.Should().BeEqualTo(400);
        await ceilingRe.QfastFecMaxOverhead.Should().BeEqualTo(20);

        var alias = FmtHandler.ResolveConfig("qfast://secret@qf.example.com:443?cc=dynamic-brutal&fec=eco", out _)!.GetProtocolExtra();
        await alias.CongestionControl.Should().BeEqualTo("auto-bandwidth");
        await alias.QfastFecMode.Should().BeEqualTo("auto");
        await alias.QfastFecProfile.Should().BeEqualTo("balanced");
    }

    [Test]
    public async Task GlobalOptions_IncludeAegisAndDynamicBrutal()
    {
        await Global.QfastCiphers[0].Should().BeEqualTo("aegis-128l");
        await Global.QfastCiphers.Contains("aes-128-gcm").Should().BeTrue();
        await Global.QfastCongestionControls.Contains("auto").Should().BeTrue();
        await Global.QfastCongestionControls.Contains("auto-bandwidth").Should().BeTrue();
        await Global.QfastFecProfiles.Contains("bandwidth").Should().BeTrue();
    }
}
