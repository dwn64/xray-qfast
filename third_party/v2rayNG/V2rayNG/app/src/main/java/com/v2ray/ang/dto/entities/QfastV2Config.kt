package com.v2ray.ang.dto.entities

/**
 * Per-profile settings for QFAST V2 (0-RTT PSK QUIC + native In-QUIC FEC + BBRv3-QFast).
 * Mirrors third_party/Xray-core/infra/conf/qfastv2.go schema.
 */
data class QfastV2Config(
    var cipher: String = DEFAULT_CIPHER,
    var priority: String = DEFAULT_PRIORITY,
    var maxMtu: Int = DEFAULT_MAX_MTU_UNSET,
    var congestion: String = DEFAULT_CONGESTION,
    var upMbps: Int = 0,
    var downMbps: Int = 0,
    var brutalLossComp: Boolean = false,
    var fecMode: String = DEFAULT_FEC_MODE,
    var fecMaxOverhead: Int = DEFAULT_FEC_MAX_OVERHEAD,
    var replayWindowSec: Int = DEFAULT_REPLAY_WINDOW_SEC,
    var keepAliveSec: Int = DEFAULT_KEEP_ALIVE_SEC,
    var idleTimeoutSec: Int = DEFAULT_IDLE_TIMEOUT_SEC,
    var udpIdleTimeoutSec: Int = DEFAULT_UDP_IDLE_TIMEOUT_SEC,
    var streamReceiveWindowMb: Int = DEFAULT_STREAM_WINDOW_MB,
    var connReceiveWindowMb: Int = DEFAULT_CONN_WINDOW_MB,
) {
    fun normalized(): QfastV2Config {
        val normCipher = normalizeCipher(cipher)
        val normPriority = normalizePriority(priority)
        val normCC = normalizeCongestion(congestion)
        val normFecMode = normalizeFecMode(fecMode)
        val normMaxMtu = if (maxMtu <= 0) DEFAULT_MAX_MTU_UNSET else maxMtu.coerceIn(MIN_MAX_MTU, DEFAULT_MAX_MTU)
        val idle = if (idleTimeoutSec <= 0) DEFAULT_IDLE_TIMEOUT_SEC else idleTimeoutSec.coerceIn(5, 3600)
        val udpIdle = if (udpIdleTimeoutSec <= 0) DEFAULT_UDP_IDLE_TIMEOUT_SEC else udpIdleTimeoutSec.coerceIn(5, 3600)
        val swin = if (streamReceiveWindowMb <= 0) 0 else streamReceiveWindowMb.coerceIn(8, 256)
        val rawCwin = if (connReceiveWindowMb <= 0) 0 else connReceiveWindowMb.coerceIn(20, 512)
        val cwin = if (rawCwin > 0 && swin > 0) rawCwin.coerceAtLeast(swin) else rawCwin
        return copy(
            cipher = normCipher,
            priority = normPriority,
            maxMtu = normMaxMtu,
            congestion = normCC,
            upMbps = upMbps.coerceAtLeast(0),
            downMbps = downMbps.coerceAtLeast(0),
            brutalLossComp = normCC == CONGESTION_BRUTAL && brutalLossComp,
            fecMode = normFecMode,
            fecMaxOverhead = if (normFecMode == FEC_MODE_OFF) 0 else fecMaxOverhead.coerceIn(0, 100),
            replayWindowSec = replayWindowSec.coerceAtLeast(0),
            keepAliveSec = keepAliveSec.coerceAtLeast(0),
            idleTimeoutSec = idle,
            udpIdleTimeoutSec = udpIdle,
            streamReceiveWindowMb = swin,
            connReceiveWindowMb = cwin,
        )
    }

    fun hasAdvancedOverrides(): Boolean {
        val norm = normalized()
        return norm.congestion != DEFAULT_CONGESTION ||
            norm.upMbps > 0 ||
            norm.downMbps > 0 ||
            norm.brutalLossComp ||
            norm.fecMode != DEFAULT_FEC_MODE ||
            norm.fecMaxOverhead != DEFAULT_FEC_MAX_OVERHEAD ||
            (norm.maxMtu != DEFAULT_MAX_MTU_UNSET && norm.maxMtu != DEFAULT_MAX_MTU) ||
            norm.replayWindowSec != DEFAULT_REPLAY_WINDOW_SEC ||
            norm.keepAliveSec != DEFAULT_KEEP_ALIVE_SEC ||
            norm.idleTimeoutSec != DEFAULT_IDLE_TIMEOUT_SEC ||
            norm.udpIdleTimeoutSec != DEFAULT_UDP_IDLE_TIMEOUT_SEC ||
            norm.streamReceiveWindowMb != DEFAULT_STREAM_WINDOW_MB ||
            norm.connReceiveWindowMb != DEFAULT_CONN_WINDOW_MB
    }

    companion object {
        const val DEFAULT_CIPHER = "aegis-128l"
        const val DEFAULT_PRIORITY = "zero-retx"
        const val PRIORITY_BANDWIDTH = "bandwidth"
        const val DEFAULT_CONGESTION = "auto"
        const val CONGESTION_BRUTAL = "brutal"
        const val CONGESTION_RENO = "reno"
        const val DEFAULT_FEC_MODE = "auto"
        const val FEC_MODE_OFF = "off"
        const val DEFAULT_FEC_MAX_OVERHEAD = 0 // 0 = priority default
        const val DEFAULT_MAX_MTU_UNSET = 0 // 0 = default DPLPMTUD QUIC payload ceiling (1452)
        const val MIN_MAX_MTU = 1200
        const val DEFAULT_MAX_MTU = 1452
        const val DEFAULT_REPLAY_WINDOW_SEC = 300
        const val DEFAULT_KEEP_ALIVE_SEC = 10
        const val DEFAULT_IDLE_TIMEOUT_SEC = 30
        const val DEFAULT_UDP_IDLE_TIMEOUT_SEC = 60
        const val DEFAULT_STREAM_WINDOW_MB = 0 // 0 = dynamic BDP auto-tuning (8 -> 64 MiB client)
        const val DEFAULT_CONN_WINDOW_MB = 0 // 0 = dynamic BDP auto-tuning (20 -> 160 MiB client)

        val CIPHER_OPTIONS = listOf("aegis-128l", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")
        val PRIORITY_OPTIONS = listOf(DEFAULT_PRIORITY, PRIORITY_BANDWIDTH)
        val CONGESTION_OPTIONS = listOf(DEFAULT_CONGESTION, CONGESTION_BRUTAL, CONGESTION_RENO)
        val FEC_MODE_OPTIONS = listOf(DEFAULT_FEC_MODE, FEC_MODE_OFF)

        fun normalizeCipher(raw: String?): String = when (raw.orEmpty().trim().lowercase()) {
            "aes-128-gcm" -> "aes-128-gcm"
            "aes-256-gcm" -> "aes-256-gcm"
            "chacha20-poly1305" -> "chacha20-poly1305"
            else -> DEFAULT_CIPHER
        }

        fun normalizePriority(raw: String?): String = when (raw.orEmpty().trim().lowercase()) {
            PRIORITY_BANDWIDTH -> PRIORITY_BANDWIDTH
            else -> DEFAULT_PRIORITY
        }

        fun normalizeCongestion(raw: String?): String = when (raw.orEmpty().trim().lowercase()) {
            CONGESTION_BRUTAL -> CONGESTION_BRUTAL
            CONGESTION_RENO -> CONGESTION_RENO
            else -> DEFAULT_CONGESTION
        }

        fun normalizeFecMode(raw: String?): String = when (raw.orEmpty().trim().lowercase()) {
            FEC_MODE_OFF -> FEC_MODE_OFF
            else -> DEFAULT_FEC_MODE
        }

        fun default(): QfastV2Config = QfastV2Config()
    }
}
