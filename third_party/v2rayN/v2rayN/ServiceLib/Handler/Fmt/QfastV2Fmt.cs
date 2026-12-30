namespace ServiceLib.Handler.Fmt;

/// <summary>
/// Share URI codec for QFAST V2 (qfastv2://):
///   Concise default (aegis-128l + zero-retx priority + auto BBRv3-QFast + auto native In-QUIC FEC):
///     qfastv2://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;#Remark
///   Bandwidth priority:
///     qfastv2://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;?priority=bandwidth#Remark
///   Full tuning:
///     qfastv2://&lt;urlenc-psk&gt;@&lt;host&gt;:&lt;port&gt;?cipher=aes-256-gcm&amp;priority=bandwidth&amp;cc=brutal&amp;up=50&amp;down=200&amp;loss_comp=1&amp;fec_max=40&amp;max_mtu=1360#Remark
/// </summary>
public class QfastV2Fmt : BaseFmt
{
    public const string ProtocolName = "qfastv2";
    public const string DefaultCipher = "aegis-128l";
    public const string DefaultPriority = "zero-retx";
    public const string PriorityBandwidth = "bandwidth";
    public const string DefaultCongestion = "auto";
    public const string DefaultFecMode = "auto";
    public const int DefaultFecMaxOverhead = 0; // 0 = priority default, 1..100
    public const int DefaultMaxMtu = 0; // 0 = DPLPMTUD default ceiling (1452)
    public const int DefaultMaxMtuValue = 1452;
    public const int MinMaxMtu = 1200;
    public const int MaxMaxMtu = 1452;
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
        if (url == null || !string.Equals(url.Scheme, ProtocolName, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var item = new ProfileItem
        {
            ConfigType = EConfigType.QFastV2,
            CoreType = ECoreType.Xray,
            Address = url.IdnHost,
            Port = url.Port == -1 ? 443 : url.Port,
            Remarks = url.GetComponents(UriComponents.Fragment, UriFormat.Unescaped),
            Password = Utils.UrlDecode(url.UserInfo),
            Network = ProtocolName,
            StreamSecurity = "none",
        };
        if (item.Remarks.IsNullOrEmpty())
        {
            item.Remarks = ProtocolName;
        }
        if (item.Address.IsNullOrEmpty() || item.Port <= 0 || item.Port > 65535 || string.IsNullOrEmpty(item.Password))
        {
            return null;
        }

        var query = Utils.ParseQueryString(url.Query);
        var cipher = NormalizeCipher(GetQueryDecoded(query, "cipher"));
        var priority = NormalizePriority(GetQueryDecoded(query, "priority"));
        var cc = NormalizeCongestion(GetQueryDecoded(query, "cc"));
        var up = ParseNonNegInt(GetQueryValue(query, "up"), 0);
        var down = ParseNonNegInt(GetQueryValue(query, "down"), 0);
        var lossCompRaw = GetQueryValue(query, "loss_comp");
        var lossComp = cc == "brutal" && (lossCompRaw == "1" || string.Equals(lossCompRaw, "true", StringComparison.OrdinalIgnoreCase));
        var fecMode = NormalizeFecMode(GetQueryDecoded(query, "fec"));
        var fecMax = Math.Clamp(ParseNonNegInt(GetQueryValue(query, "fec_max"), DefaultFecMaxOverhead), 0, 100);
        var maxMtu = NormalizeMaxMtu(ParseNonNegInt(GetQueryValue(query, "max_mtu"), DefaultMaxMtu));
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
            QfastV2Cipher = cipher,
            QfastV2Priority = priority,
            QfastV2BrutalLossComp = lossComp,
            QfastV2FecMode = fecMode,
            QfastV2FecMaxOverhead = fecMax,
            QfastV2MaxMtu = maxMtu,
            QfastV2ReplayWindowSec = rw,
            QfastV2KeepAliveSec = keepAlive,
            QfastV2IdleTimeoutSec = idleTimeout,
            QfastV2UdpIdleTimeoutSec = udpIdleTimeout,
            QfastV2StreamWindowMb = streamWinMb,
            QfastV2ConnWindowMb = connWinMb,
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
        var cipher = NormalizeCipher(extra.QfastV2Cipher);
        var priority = NormalizePriority(extra.QfastV2Priority);
        var cc = NormalizeCongestion(extra.CongestionControl);
        var up = Math.Max(0, extra.UpMbps ?? 0);
        var down = Math.Max(0, extra.DownMbps ?? 0);
        var lossComp = cc == "brutal" && extra.QfastV2BrutalLossComp == true;
        var fecMode = NormalizeFecMode(extra.QfastV2FecMode);
        var fecMax = Math.Clamp(extra.QfastV2FecMaxOverhead ?? DefaultFecMaxOverhead, 0, 100);
        var maxMtu = NormalizeMaxMtu(extra.QfastV2MaxMtu);
        var rw = Math.Max(0, extra.QfastV2ReplayWindowSec ?? DefaultReplayWindowSec);
        var keepAlive = Math.Max(0, extra.QfastV2KeepAliveSec ?? DefaultKeepAliveSec);
        var idleTimeout = NormalizePositiveRange(extra.QfastV2IdleTimeoutSec, DefaultIdleTimeoutSec, 5, 3600);
        var udpIdleTimeout = NormalizePositiveRange(extra.QfastV2UdpIdleTimeoutSec, DefaultUdpIdleTimeoutSec, 5, 3600);
        var streamWinMb = NormalizeOptionalRange(extra.QfastV2StreamWindowMb, 8, 256);
        var connWinMb = NormalizeConnWindowMb(extra.QfastV2ConnWindowMb, streamWinMb);

        var dicQuery = new Dictionary<string, string>();
        if (cipher != DefaultCipher)
        {
            dicQuery["cipher"] = cipher;
        }
        if (priority != DefaultPriority)
        {
            dicQuery["priority"] = priority;
        }
        if (cc != DefaultCongestion)
        {
            dicQuery["cc"] = cc;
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
        if (fecMode == "off")
        {
            dicQuery["fec"] = "off";
        }
        else if (fecMax != DefaultFecMaxOverhead)
        {
            dicQuery["fec_max"] = fecMax.ToString();
        }
        if (maxMtu != DefaultMaxMtu && maxMtu != DefaultMaxMtuValue)
        {
            dicQuery["max_mtu"] = maxMtu.ToString();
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
        return ToUri(EConfigType.QFastV2, item.Address, item.Port, item.Password, dicQuery.Count > 0 ? dicQuery : null, remark);
    }

    public static string NormalizeCipher(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "aes-128-gcm" => "aes-128-gcm",
        "aes-256-gcm" => "aes-256-gcm",
        "chacha20-poly1305" => "chacha20-poly1305",
        _ => DefaultCipher,
    };

    public static string NormalizePriority(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "bandwidth" => PriorityBandwidth,
        _ => DefaultPriority,
    };

    public static string NormalizeCongestion(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "brutal" => "brutal",
        "reno" => "reno",
        _ => DefaultCongestion,
    };

    public static string NormalizeFecMode(string? v) => (v ?? string.Empty).Trim().ToLowerInvariant() switch
    {
        "off" => "off",
        _ => DefaultFecMode,
    };

    public static int NormalizeMaxMtu(int? raw)
    {
        if (raw is null || raw.Value <= 0)
        {
            return DefaultMaxMtu;
        }
        return Math.Clamp(raw.Value, MinMaxMtu, MaxMaxMtu);
    }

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
