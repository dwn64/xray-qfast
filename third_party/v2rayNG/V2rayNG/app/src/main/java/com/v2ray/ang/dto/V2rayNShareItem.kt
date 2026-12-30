package com.v2ray.ang.dto

import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.QfastConfig
import com.v2ray.ang.dto.entities.QfastV2Config
import com.v2ray.ang.enums.BalancerStrategyType
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType

@Suppress("PropertyName")
data class V2rayNShareItem(
    val IndexId: String?,
    val ConfigType: Int?,
    // val CoreType: Int?,
    val ConfigVersion: Int?,
    val Subid: String?,
    val IsSub: Boolean?,
    val PreSocksPort: Int?,
    // val DisplayLog: Boolean?,
    val Remarks: String?,
    val Address: String?,
    val Port: Int?,
    val Password: String?,
    val Username: String?,
    val Network: String?,
    val StreamSecurity: String?,
    val AllowInsecure: String?,
    val Sni: String?,
    val Alpn: String?,
    val Fingerprint: String?,
    val PublicKey: String?,
    val ShortId: String?,
    val SpiderX: String?,
    val Mldsa65Verify: String?,
    // val Cert: String?,
    val CertSha: String?,
    val EchConfigList: String?,
    val VerifyPeerCertByName: String?,
    val Finalmask: String?,
    val ProtoExtraObj: V2rayNProtocolExtraShareItem?,
    val TransportExtraObj: V2rayNTransportExtraShareItem?,
    val MuxExtraObj: V2rayNMuxExtraShareItem?,
) {
    data class V2rayNProtocolExtraShareItem(
        val AlterId: Int?,
        val CongestionControl: String?,
        val VmessSecurity: String?,
        val Flow: String?,
        val VlessEncryption: String?,
        val SsMethod: String?,
        val WgPublicKey: String?,
        val WgPresharedKey: String?,
        val WgInterfaceAddress: String?,
        val WgReserved: String?,
        val WgMtu: Int?,
        val SalamanderPass: String?,
        val UpMbps: Int?,
        val DownMbps: Int?,
        val Ports: String?,
        val HopInterval: String?,
        val QfastCipher: String?,
        val QfastBbrProfile: String?,
        val QfastBrutalLossComp: Boolean?,
        val QfastFecMode: String?,
        val QfastFecProfile: String?,
        val QfastFecMaxOverhead: Int?,
        val QfastFecDataShards: Int?,
        val QfastFecParityShards: Int?,
        val QfastFecFlushMs: Int?,
        val QfastFecSmallThreshold: Int?,
        val QfastFirstPktDup: Boolean?,
        val QfastMtu: Int?,
        val QfastReplayWindowSec: Int?,
        val QfastKeepAliveSec: Int?,
        val QfastIdleTimeoutSec: Int?,
        val QfastUdpIdleTimeoutSec: Int?,
        val QfastStreamWindowMb: Int?,
        val QfastConnWindowMb: Int?,
        val QfastV2Cipher: String?,
        val QfastV2Priority: String?,
        val QfastV2BrutalLossComp: Boolean?,
        val QfastV2FecMode: String?,
        val QfastV2FecMaxOverhead: Int?,
        val QfastV2MaxMtu: Int?,
        val QfastV2ReplayWindowSec: Int?,
        val QfastV2KeepAliveSec: Int?,
        val QfastV2IdleTimeoutSec: Int?,
        val QfastV2UdpIdleTimeoutSec: Int?,
        val QfastV2StreamWindowMb: Int?,
        val QfastV2ConnWindowMb: Int?,
        val GroupType: String?,
        val ChildItems: String?,
        val SubChildItems: String?,
        val Filter: String?,
        val MultipleLoad: Int?,
    )

    data class V2rayNTransportExtraShareItem(
        val RawHeaderType: String?,
        val Host: String?,
        val Path: String?,
        val XhttpMode: String?,
        val XhttpExtra: String?,
        val GrpcAuthority: String?,
        val GrpcServiceName: String?,
        val GrpcMode: String?,
        val KcpHeaderType: String?,
        val KcpSeed: String?,
        val KcpMtu: Int?,
    )

    data class V2rayNMuxExtraShareItem(
        val Xray: Mux4Ray?,
    ) {
        data class Mux4Ray(
            val Enabled: Boolean?,
            val MaxInnerConns: Int?,
            val XudpMaxInnerConns: Int?,
            val XudpProxyUDP443: String?,
            val MaxReuseTimes: Int?,
            val XudpMaxReuseTimes: Int?,
        )
    }

    /**
     * Returns null for a ConfigType this app cannot represent, so the caller skips only that entry.
     */
    fun toProfileItem(): ProfileItem? {
        val configType = when (ConfigType) {
            1 -> EConfigType.VMESS
            2 -> EConfigType.CUSTOM
            3 -> EConfigType.SHADOWSOCKS
            4 -> EConfigType.SOCKS
            5 -> EConfigType.VLESS
            6 -> EConfigType.TROJAN
            7 -> EConfigType.HYSTERIA2
            // 8 -> EConfigType.TUIC
            9 -> EConfigType.WIREGUARD
            10 -> EConfigType.HTTP
            101 -> EConfigType.POLICYGROUP
            102 -> EConfigType.PROXYCHAIN
            901 -> EConfigType.QFAST
            902 -> EConfigType.QFASTV2
            else -> return null
        }
        val network = when (configType) {
            EConfigType.HYSTERIA2 -> "hysteria"
            EConfigType.QFAST -> NetworkType.QFAST.type
            EConfigType.QFASTV2 -> NetworkType.QFASTV2.type
            else -> when (Network) {
                "raw" -> "tcp"
                else -> NetworkType.fromString(Network).type
            }
        }
        val strategy = when (ProtoExtraObj?.MultipleLoad) {
            2 -> BalancerStrategyType.RANDOM
            3 -> BalancerStrategyType.ROUND_ROBIN
            4 -> BalancerStrategyType.LEAST_LOAD
            else -> BalancerStrategyType.LEAST_PING
        }
        val profile = ProfileItem(
            configType = configType,
            remarks = Remarks.orEmpty(),
            server = Address.orEmpty(),
            serverPort = Port.toString(),
            password = Password.orEmpty(),
            method = when (configType) {
                EConfigType.VMESS -> ProtoExtraObj?.VmessSecurity.orEmpty()
                EConfigType.SHADOWSOCKS -> ProtoExtraObj?.SsMethod.orEmpty()
                EConfigType.VLESS -> ProtoExtraObj?.VlessEncryption.orEmpty()
                else -> null
            },
            flow = ProtoExtraObj?.Flow.orEmpty(),
            username = Username.orEmpty(),
            muxEnabled = MuxExtraObj?.Xray?.Enabled,
            muxMaxInnerConns = MuxExtraObj?.Xray?.MaxInnerConns,
            muxXudpMaxInnerConns = MuxExtraObj?.Xray?.XudpMaxInnerConns,
            muxXudpProxyUDP443 = MuxExtraObj?.Xray?.XudpProxyUDP443,
            muxMaxReuseTimes = MuxExtraObj?.Xray?.MaxReuseTimes,
            muxXudpMaxReuseTimes = MuxExtraObj?.Xray?.XudpMaxReuseTimes,
            network = network,
            headerType = when (network) {
                NetworkType.TCP.type -> TransportExtraObj?.RawHeaderType
                NetworkType.KCP.type -> TransportExtraObj?.KcpHeaderType
                else -> null
            },
            host = TransportExtraObj?.Host,
            path = TransportExtraObj?.Path,
            seed = TransportExtraObj?.KcpSeed,
            kcpMtu = TransportExtraObj?.KcpMtu,
            mode = TransportExtraObj?.GrpcMode,
            serviceName = TransportExtraObj?.GrpcServiceName,
            authority = TransportExtraObj?.GrpcAuthority,
            xhttpMode = TransportExtraObj?.XhttpMode,
            xhttpExtra = TransportExtraObj?.XhttpExtra,
            finalMask = Finalmask,
            security = if (configType == EConfigType.QFAST || configType == EConfigType.QFASTV2) "none" else StreamSecurity,
            sni = Sni,
            alpn = Alpn,
            fingerPrint = Fingerprint,
            insecure = AllowInsecure?.toBoolean(),
            echConfigList = EchConfigList,
            verifyPeerCertByName = VerifyPeerCertByName,
            pinnedCA256 = CertSha,
            publicKey = PublicKey,
            shortId = ShortId,
            spiderX = SpiderX,
            mldsa65Verify = Mldsa65Verify,
            secretKey = if (configType == EConfigType.WIREGUARD) Password else null,
            preSharedKey = ProtoExtraObj?.WgPresharedKey,
            localAddress = ProtoExtraObj?.WgInterfaceAddress,
            reserved = ProtoExtraObj?.WgReserved,
            mtu = ProtoExtraObj?.WgMtu,
            obfsPassword = ProtoExtraObj?.SalamanderPass,
            portHopping = ProtoExtraObj?.Ports,
            portHoppingInterval = ProtoExtraObj?.HopInterval,
            bandwidthDown = if (configType == EConfigType.QFAST || configType == EConfigType.QFASTV2) {
                null
            } else {
                ProtoExtraObj?.DownMbps?.takeIf { it > 0 }?.let { "${it}Mbps" }
            },
            bandwidthUp = if (configType == EConfigType.QFAST || configType == EConfigType.QFASTV2) {
                null
            } else {
                ProtoExtraObj?.UpMbps?.takeIf { it > 0 }?.let { "${it}Mbps" }
            },
            qfast = if (configType == EConfigType.QFAST) {
                QfastConfig(
                    cipher = ProtoExtraObj?.QfastCipher ?: QfastConfig.DEFAULT_CIPHER,
                    congestion = ProtoExtraObj?.CongestionControl ?: QfastConfig.DEFAULT_CONGESTION,
                    bbrProfile = ProtoExtraObj?.QfastBbrProfile ?: QfastConfig.DEFAULT_BBR_PROFILE,
                    upMbps = ProtoExtraObj?.UpMbps ?: 0,
                    downMbps = ProtoExtraObj?.DownMbps ?: 0,
                    brutalLossComp = ProtoExtraObj?.QfastBrutalLossComp ?: false,
                    fecMode = ProtoExtraObj?.QfastFecMode ?: QfastConfig.DEFAULT_FEC_MODE,
                    fecProfile = ProtoExtraObj?.QfastFecProfile ?: QfastConfig.DEFAULT_FEC_PROFILE,
                    fecMaxOverhead = ProtoExtraObj?.QfastFecMaxOverhead ?: QfastConfig.DEFAULT_FEC_MAX_OVERHEAD,
                    fecDataShards = ProtoExtraObj?.QfastFecDataShards ?: QfastConfig.DEFAULT_FEC_DATA_SHARDS,
                    fecParityShards = ProtoExtraObj?.QfastFecParityShards ?: QfastConfig.DEFAULT_FEC_PARITY_SHARDS,
                    fecFlushMs = ProtoExtraObj?.QfastFecFlushMs ?: QfastConfig.DEFAULT_FEC_FLUSH_MS,
                    fecSmallThreshold = ProtoExtraObj?.QfastFecSmallThreshold ?: QfastConfig.DEFAULT_FEC_SMALL_THRESHOLD,
                    firstPktDup = ProtoExtraObj?.QfastFirstPktDup ?: true,
                    mtu = ProtoExtraObj?.QfastMtu ?: QfastConfig.DEFAULT_MTU,
                    replayWindowSec = ProtoExtraObj?.QfastReplayWindowSec ?: QfastConfig.DEFAULT_REPLAY_WINDOW_SEC,
                    keepAliveSec = ProtoExtraObj?.QfastKeepAliveSec ?: QfastConfig.DEFAULT_KEEP_ALIVE_SEC,
                    idleTimeoutSec = ProtoExtraObj?.QfastIdleTimeoutSec ?: QfastConfig.DEFAULT_IDLE_TIMEOUT_SEC,
                    udpIdleTimeoutSec = ProtoExtraObj?.QfastUdpIdleTimeoutSec ?: QfastConfig.DEFAULT_UDP_IDLE_TIMEOUT_SEC,
                    streamReceiveWindowMb = ProtoExtraObj?.QfastStreamWindowMb ?: QfastConfig.DEFAULT_STREAM_WINDOW_MB,
                    connReceiveWindowMb = ProtoExtraObj?.QfastConnWindowMb ?: QfastConfig.DEFAULT_CONN_WINDOW_MB,
                ).normalized()
            } else {
                null
            },
            qfastv2 = if (configType == EConfigType.QFASTV2) {
                QfastV2Config(
                    cipher = ProtoExtraObj?.QfastV2Cipher ?: QfastV2Config.DEFAULT_CIPHER,
                    priority = ProtoExtraObj?.QfastV2Priority ?: QfastV2Config.DEFAULT_PRIORITY,
                    maxMtu = ProtoExtraObj?.QfastV2MaxMtu ?: QfastV2Config.DEFAULT_MAX_MTU_UNSET,
                    congestion = ProtoExtraObj?.CongestionControl ?: QfastV2Config.DEFAULT_CONGESTION,
                    upMbps = ProtoExtraObj?.UpMbps ?: 0,
                    downMbps = ProtoExtraObj?.DownMbps ?: 0,
                    brutalLossComp = ProtoExtraObj?.QfastV2BrutalLossComp ?: false,
                    fecMode = ProtoExtraObj?.QfastV2FecMode ?: QfastV2Config.DEFAULT_FEC_MODE,
                    fecMaxOverhead = ProtoExtraObj?.QfastV2FecMaxOverhead ?: QfastV2Config.DEFAULT_FEC_MAX_OVERHEAD,
                    replayWindowSec = ProtoExtraObj?.QfastV2ReplayWindowSec ?: QfastV2Config.DEFAULT_REPLAY_WINDOW_SEC,
                    keepAliveSec = ProtoExtraObj?.QfastV2KeepAliveSec ?: QfastV2Config.DEFAULT_KEEP_ALIVE_SEC,
                    idleTimeoutSec = ProtoExtraObj?.QfastV2IdleTimeoutSec ?: QfastV2Config.DEFAULT_IDLE_TIMEOUT_SEC,
                    udpIdleTimeoutSec = ProtoExtraObj?.QfastV2UdpIdleTimeoutSec ?: QfastV2Config.DEFAULT_UDP_IDLE_TIMEOUT_SEC,
                    streamReceiveWindowMb = ProtoExtraObj?.QfastV2StreamWindowMb ?: QfastV2Config.DEFAULT_STREAM_WINDOW_MB,
                    connReceiveWindowMb = ProtoExtraObj?.QfastV2ConnWindowMb ?: QfastV2Config.DEFAULT_CONN_WINDOW_MB,
                ).normalized()
            } else {
                null
            },
            // Keep the previous value on ordinary profiles: duplicateIdentity includes this field.
            policyGroupType = if (configType == EConfigType.POLICYGROUP) strategy.policyGroupTypeValue else strategy.policyGroupType,
            // NOTE: not safe, suggest converting and rewriting
            // policyGroupSubscriptionId = ProtoExtraObj?.SubChildItems,
            policyGroupSubscriptionId = if (ProtoExtraObj?.SubChildItems == "self") "self" else null,
            policyGroupFilter = ProtoExtraObj?.Filter,
            // NOTE: proxyChainProfileList stores remarks, not IndexId
            // proxyChainProfileList = ProtoExtraObj?.ChildItems,
        )
        // profile.description =
        return profile
    }
}
