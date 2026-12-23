package com.v2ray.ang.dto.entities

/**
 * Per-profile settings for the qfast 0-RTT + adaptive FEC protocol.
 * Mirrors docs/QFAST.md schema across Xray-core, v2rayNG, and v2rayN.
 */
data class QfastConfig(
    var cipher: String = DEFAULT_CIPHER,
    var congestion: String = DEFAULT_CONGESTION,
    var bbrProfile: String = DEFAULT_BBR_PROFILE,
    var upMbps: Int = 0,
    var downMbps: Int = 0,
    var brutalLossComp: Boolean = false,
    var fecMode: String = DEFAULT_FEC_MODE,
    var fecProfile: String = DEFAULT_FEC_PROFILE,
    var fecMaxOverhead: Int = DEFAULT_FEC_MAX_OVERHEAD,
    var fecDataShards: Int = DEFAULT_FEC_DATA_SHARDS,
    var fecParityShards: Int = DEFAULT_FEC_PARITY_SHARDS,
    var fecFlushMs: Int = DEFAULT_FEC_FLUSH_MS,
    var fecSmallThreshold: Int = DEFAULT_FEC_SMALL_THRESHOLD,
    var firstPktDup: Boolean = true,
    var mtu: Int = DEFAULT_MTU,
    var replayWindowSec: Int = DEFAULT_REPLAY_WINDOW_SEC,
    var keepAliveSec: Int = DEFAULT_KEEP_ALIVE_SEC,
    var idleTimeoutSec: Int = DEFAULT_IDLE_TIMEOUT_SEC,
    var udpIdleTimeoutSec: Int = DEFAULT_UDP_IDLE_TIMEOUT_SEC,
    var streamReceiveWindowMb: Int = DEFAULT_STREAM_WINDOW_MB,
    var connReceiveWindowMb: Int = DEFAULT_CONN_WINDOW_MB,
) {
    fun normalized(priorityHint: String? = null): QfastConfig {
        val normPriority = normalizePriority(priorityHint)
        val normCipher = when (cipher.trim().lowercase()) {
            "aes-128-gcm" -> "aes-128-gcm"
            "aes-256-gcm" -> "aes-256-gcm"
            "chacha20-poly1305" -> "chacha20-poly1305"
            else -> DEFAULT_CIPHER
        }
        val normCC = normalizeCongestion(congestion, normPriority)
        val normBbr = when (bbrProfile.trim().lowercase()) {
            "standard" -> "standard"
            "conservative" -> "conservative"
            else -> DEFAULT_BBR_PROFILE
        }
        val normFecMode = when (fecMode.trim().lowercase()) {
            "fixed" -> "fixed"
            "off" -> "off"
            else -> DEFAULT_FEC_MODE
        }
        val normFecProfile = normalizeFecProfile(fecProfile, if (normFecMode == "auto") normPriority else null)
        val d = fecDataShards.coerceIn(1, 32)
        val p = fecParityShards.coerceIn(0, (48 - d).coerceAtMost(32))
        val flush = if (fecFlushMs <= 0) 0 else fecFlushMs.coerceIn(1, 100)
        val small = if (fecSmallThreshold <= 0) DEFAULT_FEC_SMALL_THRESHOLD else fecSmallThreshold.coerceIn(64, 600)
        val normMtu = if (mtu <= 0) 0 else mtu.coerceIn(MIN_MTU, MAX_MTU)
        val idle = if (idleTimeoutSec <= 0) DEFAULT_IDLE_TIMEOUT_SEC else idleTimeoutSec.coerceIn(5, 3600)
        val udpIdle = if (udpIdleTimeoutSec <= 0) DEFAULT_UDP_IDLE_TIMEOUT_SEC else udpIdleTimeoutSec.coerceIn(5, 3600)
        val swin = if (streamReceiveWindowMb <= 0) 0 else streamReceiveWindowMb.coerceIn(8, 256)
        val rawCwin = if (connReceiveWindowMb <= 0) 0 else connReceiveWindowMb.coerceIn(20, 512)
        val cwin = if (rawCwin > 0 && swin > 0) rawCwin.coerceAtLeast(swin) else rawCwin
        return copy(
            cipher = normCipher,
            congestion = normCC,
            bbrProfile = normBbr,
            upMbps = upMbps.coerceAtLeast(0),
            downMbps = downMbps.coerceAtLeast(0),
            brutalLossComp = normCC == "brutal" && brutalLossComp,
            fecMode = normFecMode,
            fecProfile = normFecProfile,
            fecMaxOverhead = fecMaxOverhead.coerceIn(0, 100),
            fecDataShards = d,
            fecParityShards = p,
            fecFlushMs = flush,
            fecSmallThreshold = small,
            mtu = normMtu,
            replayWindowSec = replayWindowSec.coerceAtLeast(0),
            keepAliveSec = keepAliveSec.coerceAtLeast(0),
            idleTimeoutSec = idle,
            udpIdleTimeoutSec = udpIdle,
            streamReceiveWindowMb = swin,
            connReceiveWindowMb = cwin,
        )
    }

    fun inferredPriority(): String? {
        val normCC = normalizeCongestion(congestion)
        val normMode = fecMode.trim().lowercase().ifEmpty { DEFAULT_FEC_MODE }
        val normProf = normalizeFecProfile(fecProfile)
        if (normMode != "auto") return null
        if (normCC == CONGESTION_AUTO_BANDWIDTH && normProf == FEC_PROFILE_BANDWIDTH) return PRIORITY_BANDWIDTH
        if (normCC == DEFAULT_CONGESTION && normProf == DEFAULT_FEC_PROFILE) return DEFAULT_PRIORITY
        return null
    }

    fun isPurePriority(): Boolean {
        val normCC = normalizeCongestion(congestion)
        val effLossComp = normCC == "brutal" && brutalLossComp
        return inferredPriority() != null &&
            upMbps <= 0 &&
            downMbps <= 0 &&
            !effLossComp &&
            fecMaxOverhead <= 0 &&
            fecFlushMs <= 0 &&
            (fecSmallThreshold <= 0 || fecSmallThreshold == DEFAULT_FEC_SMALL_THRESHOLD) &&
            firstPktDup
    }

    fun withPriority(priority: String): QfastConfig {
        val isBandwidth = normalizePriority(priority) == PRIORITY_BANDWIDTH
        val legacyWindows = streamReceiveWindowMb == 8 && connReceiveWindowMb == 20
        return copy(
            congestion = if (isBandwidth) CONGESTION_AUTO_BANDWIDTH else DEFAULT_CONGESTION,
            bbrProfile = DEFAULT_BBR_PROFILE,
            upMbps = 0,
            downMbps = 0,
            brutalLossComp = false,
            fecMode = DEFAULT_FEC_MODE,
            fecProfile = if (isBandwidth) FEC_PROFILE_BANDWIDTH else DEFAULT_FEC_PROFILE,
            fecMaxOverhead = DEFAULT_FEC_MAX_OVERHEAD,
            fecFlushMs = DEFAULT_FEC_FLUSH_MS,
            fecSmallThreshold = DEFAULT_FEC_SMALL_THRESHOLD,
            firstPktDup = true,
            streamReceiveWindowMb = if (legacyWindows) DEFAULT_STREAM_WINDOW_MB else streamReceiveWindowMb,
            connReceiveWindowMb = if (legacyWindows) DEFAULT_CONN_WINDOW_MB else connReceiveWindowMb,
        )
    }

    companion object {
        const val DEFAULT_CIPHER = "aegis-128l"
        const val DEFAULT_PRIORITY = "zero-retx"
        const val PRIORITY_BANDWIDTH = "bandwidth"
        const val DEFAULT_CONGESTION = "auto"
        const val CONGESTION_AUTO_BANDWIDTH = "auto-bandwidth"
        const val DEFAULT_BBR_PROFILE = "aggressive"
        const val DEFAULT_FEC_MODE = "auto"
        const val DEFAULT_FEC_PROFILE = "zero-retx"
        const val FEC_PROFILE_BANDWIDTH = "bandwidth"
        const val DEFAULT_FEC_MAX_OVERHEAD = 0 // 0 = continuous utility-solved dynamic overhead (no static cap)
        const val DEFAULT_FEC_DATA_SHARDS = 8
        const val DEFAULT_FEC_PARITY_SHARDS = 2
        const val DEFAULT_FEC_FLUSH_MS = 0 // 0 = dynamic RTT-proportional auto (3..12ms)
        const val DEFAULT_FEC_SMALL_THRESHOLD = 256
        const val DEFAULT_MTU = 0 // 0 = default static outer IP MTU (1280)
        const val DEFAULT_OUTER_MTU = 1280
        const val MIN_MTU = 860
        const val MAX_MTU = 1500
        const val DEFAULT_REPLAY_WINDOW_SEC = 300
        const val DEFAULT_KEEP_ALIVE_SEC = 10
        const val DEFAULT_IDLE_TIMEOUT_SEC = 30
        const val DEFAULT_UDP_IDLE_TIMEOUT_SEC = 60
        const val DEFAULT_STREAM_WINDOW_MB = 0 // 0 = dynamic BDP auto-tuning (8 -> 64 MiB client)
        const val DEFAULT_CONN_WINDOW_MB = 0 // 0 = dynamic BDP auto-tuning (20 -> 160 MiB client)

        val CIPHER_OPTIONS = listOf("aegis-128l", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")
        val CONGESTION_OPTIONS = listOf("auto", "auto-bandwidth", "brutal", "bbr", "reno")
        val BBR_PROFILE_OPTIONS = listOf("aggressive", "standard", "conservative")
        val FEC_MODE_OPTIONS = listOf("auto", "fixed", "off")
        val FEC_PROFILE_OPTIONS = listOf("zero-retx", "bandwidth", "balanced", "extreme")

        fun normalizePriority(raw: String?): String? = when (raw.orEmpty().trim().lowercase()) {
            "zero-retx" -> DEFAULT_PRIORITY
            "bandwidth" -> PRIORITY_BANDWIDTH
            else -> null
        }

        fun normalizeCongestion(raw: String?, priority: String? = null): String = when (raw.orEmpty().trim().lowercase()) {
            "auto" -> DEFAULT_CONGESTION
            "auto-bandwidth", "dynamic-brutal" -> CONGESTION_AUTO_BANDWIDTH
            "brutal" -> "brutal"
            "bbr" -> "bbr"
            "reno" -> "reno"
            else -> if (normalizePriority(priority) == PRIORITY_BANDWIDTH) CONGESTION_AUTO_BANDWIDTH else DEFAULT_CONGESTION
        }

        fun normalizeFecProfile(raw: String?, priority: String? = null): String = when (raw.orEmpty().trim().lowercase()) {
            "bandwidth" -> FEC_PROFILE_BANDWIDTH
            "balanced", "eco" -> "balanced"
            "extreme" -> "extreme"
            "zero-retx" -> DEFAULT_FEC_PROFILE
            else -> if (normalizePriority(priority) == PRIORITY_BANDWIDTH) FEC_PROFILE_BANDWIDTH else DEFAULT_FEC_PROFILE
        }

        fun default(): QfastConfig = QfastConfig()
    }
}
