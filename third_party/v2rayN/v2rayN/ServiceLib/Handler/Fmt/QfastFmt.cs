namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Share URI codec for qfast:// matching docs/QFAST.md:
///   Concise zero-config (default aegis-128l + zero-retx priority):
///     qfast://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;#Remark
///   Bandwidth priority (dynamic Brutal + lean dynamic FEC):
///     qfast://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;?priority=bandwidth#Remark
///   Full manual tuning:
///     qfast://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;?cipher=aes-128-gcm&amp;cc=brutal&amp;up=50&amp;down=200&amp;fec=auto&amp;fec_profile=extreme&amp;flush=6&amp;mtu=1180#Remark
/// </summary>
public class QfastFmt : BaseFmt
{
    public const string DefaultCipher = "aegis-128l";
    public const string DefaultPriority = "zero-retx";
    public const string PriorityBandwidth = "bandwidth";
    public const string DefaultCongestion = "auto";
    public const string CongestionAutoBandwidth = "auto-bandwidth";
    public const string DefaultBbrProfile = "aggressive";
    public const string DefaultFecMode = "auto";
    public const string DefaultFecProfile = "zero-retx";
    public const string FecProfileBandwidth = "bandwidth";
    public const int DefaultFecMaxOverhead = 0; // 0 = continuous utility-solved dynamic overhead (no static cap)
    public const int DefaultFecDataShards = 8;
    public const int DefaultFecParityShards = 2;
    public const int DefaultFecFlushMs = 0; // 0 = dynamic RTT-proportional auto (3..12ms)
    public const int DefaultFecSmallThreshold = 256;
    public const int DefaultMtu = 0; // 0 = default static outer IP MTU (1280)
    public const int DefaultOuterMtu = 1280;
    public const int MinMtu = 860;
    public const int MaxMtu = 1500;
    public const int DefaultReplayWindowSec = 300;
    public const int DefaultKeepAliveSec = 10;
    public const int DefaultIdleTimeoutSec = 30;
    public const int DefaultUdpIdleTimeoutSec = 60;
    public const int DefaultStreamWindowMb = 0; // 0 = dynamic BDP auto-tuning (8 -> 64 MiB client)
    public const int DefaultConnWindowMb = 0; // 0 = dynamic BDP auto-tuning (20 -> 160 MiB client)

    public static ProfileItem? Resolve(string str, out string msg)
    {
        msg = ResUI.ConfigurationFormatIncorrect;
        var url = Utils.TryUri(str);
        if (url == null || !string.Equals(url.Scheme, "qfast", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var item = new ProfileItem
        {
            ConfigType = EConfigType.QFast,
            CoreType = ECoreType.Xray,
            Address = url.IdnHost,
            Port = url.Port == -1 ? 443 : url.Port,
            Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Password = Utils.UrlDecode(url.UserInfo),
            Network = "qfast",
            StreamSecurity = "none",
        };
        if (item.Remarks.IsNullOrEmpty())
        {
            item.Remarks = "qfast";
        }
        if (item.Address.IsNullOrEmpty() || item.Port <= 0 || item.Port > 65535 || string.IsNullOrEmpty(item.Password))
        {
            return null;
        }

        var query = Utils.ParseQueryString(url.Query);
        var cipher = NormalizeCipher(GetQueryDecoded(query, "cipher"));
        var priority = NormalizePriority(GetQueryDecoded(query, "priority"));
        var up = ParseNonNegInt(GetQueryValue(query, "up"), 0);
        var down = ParseNonNegInt(GetQueryValue(query, "down"), 0);
        var cc = NormalizeCongestion(GetQueryDecoded(query, "cc"), priority);
        var bbr = NormalizeBbrProfile(GetQueryDecoded(query, "bbr"));
        var lossCompRaw = GetQueryValue(query, "loss_comp");
        var lossComp = cc == "brutal" && (lossCompRaw == "1" || string.Equals(lossCompRaw, "true", StringComparison.OrdinalIgnoreCase));

        var fecMode = DefaultFecMode;
        var fecD = DefaultFecDataShards;
        var fecP = DefaultFecParityShards;
        var fecSpec = GetQueryDecoded(query, "fec").Trim().ToLowerInvariant();
        var fecEcoAlias = false;
        if (fecSpec == "off")
        {
            fecMode = "off";
        }
        else if (fecSpec == "eco")
        {
            fecMode = "auto";
            fecEcoAlias = true;
        }
        else if (fecSpec == "auto" || fecSpec.Length == 0)
        {
            fecMode = "auto";
        }
        else if (fecSpec.Contains(':'))
        {
            var parts = fecSpec.Split(':', 2);
            if (int.TryParse(parts[0], out var d) && int.TryParse(parts[1], out var p) && d > 0 && p >= 0)
            {
                fecMode = "fixed";
                fecD = Math.Clamp(d, 1, 32);
                fecP = Math.Clamp(p, 0, Math.Min(32, 48 - fecD));
            }
        }

        var rawFecProfile = GetQueryDecoded(query, "fec_profile");
        var fecProfile = string.IsNullOrWhiteSpace(rawFecProfile) && fecEcoAlias
            ? "balanced"
            : NormalizeFecProfile(rawFecProfile, fecMode == "auto" ? priority : null);
        var fecMax = Math.Clamp(ParseNonNegInt(GetQueryValue(query, "fec_max"), DefaultFecMaxOverhead), 0, 100);
        var flushMs = NormalizeOptionalRange(ParseNonNegInt(GetQueryValue(query, "flush"), DefaultFecFlushMs), 1, 100);
        var smallThreshold = NormalizePositiveRange(ParsePosInt(GetQueryValue(query, "small"), DefaultFecSmallThreshold), DefaultFecSmallThreshold, 64, 600);
        var dupRaw = GetQueryValue(query, "dup");
        var firstPktDup = !(dupRaw == "0" || string.Equals(dupRaw, "false", StringComparison.OrdinalIgnoreCase));
        var mtu = NormalizeOptionalRange(ParseNonNegInt(GetQueryValue(query, "mtu"), DefaultMtu), MinMtu, MaxMtu);
        var rw = ParseNonNegInt(GetQueryValue(query, "rw"), DefaultReplayWindowSec);
        var keepAlive = ParseNonNegInt(GetQueryValue(query, "keepalive"), DefaultKeepAliveSec);
        var idleTimeout = NormalizePositiveRange(ParsePosInt(GetQueryValue(query, "idle"), DefaultIdleTimeoutSec), DefaultIdleTimeoutSec, 5, 3600);
        var udpIdleTimeout = NormalizePositiveRange(ParsePosInt(GetQueryValue(query, "udp_idle"), DefaultUdpIdleTimeoutSec), DefaultUdpIdleTimeoutSec, 5, 3600);
        var streamWinMb = NormalizeOptionalRange(ParseNonNegInt(GetQueryValue(query, "swin"), DefaultStreamWindowMb), 8, 256);
        var connWinMb = NormalizeConnWindowMb(ParseNonNegInt(GetQueryValue(query, "cwin"), DefaultConnWindowMb), streamWinMb);

        item.SetProtocolExtra(new ProtocolExtraItem
        {
            CongestionControl = cc,
            UpMbps = up,
            DownMbps = down,
            QfastCipher = cipher,
            QfastBbrProfile = bbr,
            QfastBrutalLossComp = lossComp,
            QfastFecMode = fecMode,
            QfastFecProfile = fecProfile,
            QfastFecMaxOverhead = fecMax,
            QfastFecDataShards = fecD,
            QfastFecParityShards = fecP,
            QfastFecFlushMs = flushMs,
            QfastFecSmallThreshold = smallThreshold,
            QfastFirstPktDup = firstPktDup,
            QfastMtu = mtu,
            QfastReplayWindowSec = rw,
            QfastKeepAliveSec = keepAlive,
            QfastIdleTimeoutSec = idleTimeout,
            QfastUdpIdleTimeoutSec = udpIdleTimeout,
            QfastStreamWindowMb = streamWinMb,
            QfastConnWindowMb = connWinMb,
        });

        msg = string.Empty;
        return item;
    }

    public static string? ToUri(ProfileItem? item)
    {
        if (item == null)
        {
            return null;
        }
        var extra = item.GetProtocolExtra();
        var up = Math.Max(0, extra.UpMbps ?? 0);
        var down = Math.Max(0, extra.DownMbps ?? 0);
        var cipher = NormalizeCipher(extra.QfastCipher);
        var cc = NormalizeCongestion(extra.CongestionControl);
        var bbr = NormalizeBbrProfile(extra.QfastBbrProfile);
        var lossComp = cc == "brutal" && extra.QfastBrutalLossComp == true;
        var fecMode = NormalizeFecMode(extra.QfastFecMode);
        var fecProfile = NormalizeFecProfile(extra.QfastFecProfile);
        var fecMax = Math.Clamp(extra.QfastFecMaxOverhead ?? DefaultFecMaxOverhead, 0, 100);
        var fecD = Math.Clamp(extra.QfastFecDataShards ?? DefaultFecDataShards, 1, 32);
        var fecP = Math.Clamp(extra.QfastFecParityShards ?? DefaultFecParityShards, 0, Math.Min(32, 48 - fecD));
        var flushMs = NormalizeOptionalRange(extra.QfastFecFlushMs, 1, 100);
        var smallThreshold = NormalizePositiveRange(extra.QfastFecSmallThreshold, DefaultFecSmallThreshold, 64, 600);
        var firstPktDup = extra.QfastFirstPktDup ?? true;
        var mtu = NormalizeOptionalRange(extra.QfastMtu, MinMtu, MaxMtu);
        var rw = Math.Max(0, extra.QfastReplayWindowSec ?? DefaultReplayWindowSec);
        var keepAlive = Math.Max(0, extra.QfastKeepAliveSec ?? DefaultKeepAliveSec);
        var idleTimeout = NormalizePositiveRange(extra.QfastIdleTimeoutSec, DefaultIdleTimeoutSec, 5, 3600);
        var udpIdleTimeout = NormalizePositiveRange(extra.QfastUdpIdleTimeoutSec, DefaultUdpIdleTimeoutSec, 5, 3600);
        var streamWinMb = NormalizeOptionalRange(extra.QfastStreamWindowMb, 8, 256);
        var connWinMb = NormalizeConnWindowMb(extra.QfastConnWindowMb, streamWinMb);

        var dicQuery = new Dictionary<string, string>();
        if (cipher != DefaultCipher)
        {
            dicQuery["cipher"] = cipher;
        }

        var inferredPriority = InferPriority(cc, fecMode, fecProfile);
        if (inferredPriority != null)
        {
            if (inferredPriority != DefaultPriority)
            {
                dicQuery["priority"] = inferredPriority;
            }
            if (up > 0)
            {
                dicQuery["up"] = up.ToString();
            }
            if (down > 0)
            {
                dicQuery["down"] = down.ToString();
            }
            if (fecMax != DefaultFecMaxOverhead)
            {
                dicQuery["fec_max"] = fecMax.ToString();
            }
        }
        else
        {
            dicQuery["cc"] = cc;
            if (cc == "bbr")
            {
                dicQuery["bbr"] = bbr;
            }
            if (up > 0)
            {
                dicQuery["up"] = up.ToString();
            }
            if (down > 0)
            {
                dicQuery["down"] = down.ToString();
            }
            if (lossComp)
            {
                dicQuery["loss_comp"] = "1";
            }
            switch (fecMode)
            {
                case "off":
                    dicQuery["fec"] = "off";
                    break;
                case "fixed":
                    dicQuery["fec"] = $"{fecD}:{fecP}";
                    break;
                default:
                    dicQuery["fec"] = "auto";
                    if (fecProfile != DefaultFecProfile)
                    {
                        dicQuery["fec_profile"] = fecProfile;
                    }
                    if (fecMax != DefaultFecMaxOverhead)
                    {
                        dicQuery["fec_max"] = fecMax.ToString();
                    }
                    break;
            }
        }

        if (fecMode != "off")
        {
            if (flushMs != DefaultFecFlushMs)
            {
                dicQuery["flush"] = flushMs.ToString();
            }
            if (smallThreshold != DefaultFecSmallThreshold)
            {
                dicQuery["small"] = smallThreshold.ToString();
            }
            if (!firstPktDup)
            {
                dicQuery["dup"] = "0";
            }
        }
        if (mtu != DefaultMtu)
        {
            dicQuery["mtu"] = mtu.ToString();
        }
        if (rw != DefaultReplayWindowSec)
        {
            dicQuery["rw"] = rw.ToString();
        }
        if (keepAlive != DefaultKeepAliveSec)
        {
            dicQuery["keepalive"] = keepAlive.ToString();
        }
        if (idleTimeout != DefaultIdleTimeoutSec)
        {
            dicQuery["idle"] = idleTimeout.ToString();
        }
        if (udpIdleTimeout != DefaultUdpIdleTimeoutSec)
        {
            dicQuery["udp_idle"] = udpIdleTimeout.ToString();
        }
        if (streamWinMb != DefaultStreamWindowMb)
        {
            dicQuery["swin"] = streamWinMb.ToString();
        }
        if (connWinMb != DefaultConnWindowMb)
        {
            dicQuery["cwin"] = connWinMb.ToString();
        }

        var remark = item.Remarks.IsNotEmpty() ? "#" + Utils.UrlEncode(item.Remarks) : string.Empty;
        return ToUri(EConfigType.QFast, item.Address, item.Port, item.Password, dicQuery, remark);
    }

    public static string? NormalizePriority(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "zero-retx" => DefaultPriority,
        "bandwidth" => PriorityBandwidth,
        _ => null,
    };

    public static string? InferPriority(string? cc, string? fecMode, string? fecProfile)
    {
        var normCc = NormalizeCongestion(cc);
        var normFec = NormalizeFecMode(fecMode);
        var normProf = NormalizeFecProfile(fecProfile);
        if (normFec != "auto")
        {
            return null;
        }
        if (normCc == CongestionAutoBandwidth && normProf == FecProfileBandwidth)
        {
            return PriorityBandwidth;
        }
        if (normCc == DefaultCongestion && normProf == DefaultFecProfile)
        {
            return DefaultPriority;
        }
        return null;
    }

    public static bool IsPurePriority(
        string? cc, int upMbps, int downMbps, bool lossComp,
        string? fecMode, string? fecProfile, int maxOh,
        int flushMs, int smallThreshold, bool firstPktDup)
    {
        return InferPriority(cc, fecMode, fecProfile) != null
            && upMbps <= 0
            && downMbps <= 0
            && !lossComp
            && maxOh <= 0
            && flushMs <= 0
            && (smallThreshold <= 0 || smallThreshold == DefaultFecSmallThreshold)
            && firstPktDup;
    }

    public static string NormalizeCipher(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "aes-128-gcm" => "aes-128-gcm",
        "aes-256-gcm" => "aes-256-gcm",
        "chacha20-poly1305" => "chacha20-poly1305",
        _ => DefaultCipher,
    };

    public static string NormalizeCongestion(string? v, string? priority = null) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "auto" => DefaultCongestion,
        "auto-bandwidth" or "dynamic-brutal" => CongestionAutoBandwidth,
        "brutal" => "brutal",
        "bbr" => "bbr",
        "reno" => "reno",
        _ => NormalizePriority(priority) == PriorityBandwidth ? CongestionAutoBandwidth : DefaultCongestion,
    };

    public static string NormalizeBbrProfile(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "standard" => "standard",
        "conservative" => "conservative",
        _ => DefaultBbrProfile,
    };

    public static string NormalizeFecMode(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "fixed" => "fixed",
        "off" => "off",
        _ => DefaultFecMode,
    };

    public static string NormalizeFecProfile(string? v, string? priority = null) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "bandwidth" => FecProfileBandwidth,
        "balanced" or "eco" => "balanced",
        "extreme" => "extreme",
        "zero-retx" => DefaultFecProfile,
        _ => NormalizePriority(priority) == PriorityBandwidth ? FecProfileBandwidth : DefaultFecProfile,
    };

    public static int NormalizeOptionalRange(int? raw, int min, int max)
    {
        if (raw is null || raw.Value <= 0)
        {
            return 0;
        }
        return Math.Clamp(raw.Value, min, max);
    }

    public static int NormalizeConnWindowMb(int? rawConn, int streamWinMb)
    {
        var cwin = NormalizeOptionalRange(rawConn, 20, 512);
        return cwin > 0 && streamWinMb > 0 ? Math.Max(streamWinMb, cwin) : cwin;
    }

    public static int NormalizePositiveRange(int? raw, int fallback, int min, int max)
    {
        if (raw is null || raw.Value <= 0)
        {
            return fallback;
        }
        return Math.Clamp(raw.Value, min, max);
    }

    private static int ParseNonNegInt(string? raw, int fallback)
    {
        return int.TryParse(raw, out var v) && v >= 0 ? v : fallback;
    }

    private static int ParsePosInt(string? raw, int fallback)
    {
        return int.TryParse(raw, out var v) && v >= 1 ? v : fallback;
    }
}
