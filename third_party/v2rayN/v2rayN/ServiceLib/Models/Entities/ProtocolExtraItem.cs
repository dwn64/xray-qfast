namespace ServiceLib.Models.Entities;

public record ProtocolExtraItem
{
    public bool? Uot { get; init; }
    public string? CongestionControl { get; init; }

    // http outbound
    public string? HttpHeaders { get; init; }

    // vmess
    public string? AlterId { get; init; }
    public string? VmessSecurity { get; init; }

    // vless
    public string? Flow { get; init; }
    public string? VlessEncryption { get; init; }
    //public string? VisionSeed { get; init; }

    // shadowsocks
    //public string? PluginArgs { get; init; }
    public string? SsMethod { get; init; }

    // wireguard
    public string? WgPublicKey { get; init; }
    public string? WgPresharedKey { get; init; }
    public string? WgInterfaceAddress { get; init; }
    public string? WgReserved { get; init; }
    public int? WgMtu { get; init; }
    public string? WgDns { get; init; }

    // hysteria2
    public string? SalamanderPass { get; init; }
    public int? UpMbps { get; init; }
    public int? DownMbps { get; init; }
    public string? Ports { get; init; }
    public string? HopInterval { get; init; }
    // realm://<token>@<rendezvous-host>[:port]/<realm-name>?stun=<stun-host>[:port]&stun=<stun-host>[:port]...
    // example:
    // realm://public@realm.hy2.io/57f9be7c-2810-4f5b-8cb9-260bc84d6c90?stun=example.stun:3478&stun=example2.stun:3478
    public string? Hy2RealmUrl { get; init; }
    public string? GeckoMinPacketSize { get; init; }
    public string? GeckoMaxPacketSize { get; init; }

    // naiveproxy
    public int? InsecureConcurrency { get; init; }
    public bool? NaiveQuic { get; init; }

    // MASQUE
    public string? MasquePath { get; init; }
    public string? MasqueHeaders { get; init; }
    public string? WarpPublicKey { get; init; }
    public string? WarpPrivateKey { get; init; }
    public string? WarpAddress { get; init; }

    // QFast (stateless 0-RTT + adaptive FEC; shares CongestionControl, UpMbps, DownMbps)
    public string? QfastCipher { get; init; }
    public string? QfastBbrProfile { get; init; }
    public bool? QfastBrutalLossComp { get; init; }
    public string? QfastFecMode { get; init; }
    public string? QfastFecProfile { get; init; }
    public int? QfastFecMaxOverhead { get; init; }
    public int? QfastFecDataShards { get; init; }
    public int? QfastFecParityShards { get; init; }
    public int? QfastFecFlushMs { get; init; }
    public int? QfastFecSmallThreshold { get; init; }
    public bool? QfastFirstPktDup { get; init; }
    public int? QfastMtu { get; init; }
    public int? QfastReplayWindowSec { get; init; }
    public int? QfastKeepAliveSec { get; init; }
    public int? QfastIdleTimeoutSec { get; init; }
    public int? QfastUdpIdleTimeoutSec { get; init; }
    public int? QfastStreamWindowMb { get; init; }
    public int? QfastConnWindowMb { get; init; }

    // QFast V2 (0-RTT PSK QUIC + native In-QUIC FEC; shares CongestionControl, UpMbps, DownMbps)
    public string? QfastV2Cipher { get; init; }
    public string? QfastV2Priority { get; init; }
    public bool? QfastV2BrutalLossComp { get; init; }
    public string? QfastV2FecMode { get; init; }
    public int? QfastV2FecMaxOverhead { get; init; }
    public int? QfastV2MaxMtu { get; init; }
    public int? QfastV2ReplayWindowSec { get; init; }
    public int? QfastV2KeepAliveSec { get; init; }
    public int? QfastV2IdleTimeoutSec { get; init; }
    public int? QfastV2UdpIdleTimeoutSec { get; init; }
    public int? QfastV2StreamWindowMb { get; init; }
    public int? QfastV2ConnWindowMb { get; init; }

    // group profile
    public string? GroupType { get; init; }
    public string? ChildItems { get; init; }
    public string? SubChildItems { get; init; }
    public string? Filter { get; init; }
    public EMultipleLoad? MultipleLoad { get; init; }

    // custom outbound
    public bool? IsSingboxEndpoint { get; init; }
}
