package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.QfastConfig
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.idnHost
import com.v2ray.ang.util.Utils
import java.net.URI

/**
 * Share URI codec for qfast:// matching docs/QFAST.md:
 *   Concise zero-config (default aegis-128l + zero-retx priority):
 *     qfast://<urlenc-psk>@<host>:<port>#Remark
 *   Bandwidth priority (dynamic Brutal + lean dynamic FEC):
 *     qfast://<urlenc-psk>@<host>:<port>?priority=bandwidth#Remark
 *   Full manual tuning:
 *     qfast://<urlenc-psk>@<host>:<port>?cipher=aes-128-gcm&cc=brutal&up=50&down=200&fec=auto&fec_profile=extreme&flush=6&mtu=1180#Remark
 */
object QfastFmt : FmtBase() {

    private fun parseNonNegInt(raw: String?): Int? = raw?.toIntOrNull()?.takeIf { it >= 0 }

    fun parse(str: String): ProfileItem? {
        val trimmed = str.trim()
        if (!trimmed.startsWith(EConfigType.QFAST.protocolScheme, ignoreCase = true)) {
            return null
        }
        val uri = try {
            URI(Utils.fixIllegalUrl(trimmed))
        } catch (_: Exception) {
            return null
        }
        if (!uri.scheme.equals(EConfigType.QFAST.protocol, ignoreCase = true)) {
            return null
        }

        val config = ProfileItem.create(EConfigType.QFAST)

        val host = uri.idnHost
        val psk = Utils.decodeURIComponent(uri.rawUserInfo.orEmpty())
        if (host.isEmpty() || psk.isEmpty()) {
            return null
        }

        val port = if (uri.port == -1) AppConfig.DEFAULT_PORT else uri.port
        if (port !in 1..65535) {
            return null
        }
        config.remarks = Utils.decodeURIComponent(uri.rawFragment.orEmpty()).ifEmpty { "qfast" }
        config.server = host
        config.serverPort = port.toString()
        config.password = psk
        config.network = NetworkType.QFAST.type
        config.security = "none"

        val qf = QfastConfig.default()
        var priority: String? = null
        val rawQuery = uri.rawQuery
        if (!rawQuery.isNullOrEmpty()) {
            val q = parseSafeQuery(rawQuery)
            q["cipher"]?.takeIf { it.isNotBlank() }?.let { qf.cipher = it }
            priority = QfastConfig.normalizePriority(q["priority"])
            parseNonNegInt(q["up"])?.let { qf.upMbps = it }
            parseNonNegInt(q["down"])?.let { qf.downMbps = it }
            qf.congestion = QfastConfig.normalizeCongestion(q["cc"], priority)
            q["bbr"]?.takeIf { it.isNotBlank() }?.let { qf.bbrProfile = it }
            q["loss_comp"]?.let { qf.brutalLossComp = qf.congestion == "brutal" && (it == "1" || it.equals("true", true)) }
            var fecEcoAlias = false
            q["fec"]?.trim()?.lowercase()?.let { fecSpec ->
                when {
                    fecSpec == "auto" -> qf.fecMode = "auto"
                    fecSpec == "eco" -> {
                        qf.fecMode = "auto"
                        fecEcoAlias = true
                    }
                    fecSpec == "off" -> qf.fecMode = "off"
                    fecSpec.contains(":") -> {
                        val parts = fecSpec.split(":", limit = 2)
                        val d = parts[0].toIntOrNull()?.takeIf { it > 0 }
                        val p = parseNonNegInt(parts[1])
                        if (d != null && p != null) {
                            qf.fecMode = "fixed"
                            qf.fecDataShards = d
                            qf.fecParityShards = p
                        }
                    }
                }
            }
            val rawFecProfile = q["fec_profile"]?.takeIf { it.isNotBlank() }
            qf.fecProfile = if (rawFecProfile == null && fecEcoAlias) {
                "balanced"
            } else {
                QfastConfig.normalizeFecProfile(rawFecProfile, if (qf.fecMode == "auto") priority else null)
            }
            parseNonNegInt(q["fec_max"])?.let { qf.fecMaxOverhead = it }
            parseNonNegInt(q["flush"])?.let { qf.fecFlushMs = it }
            q["small"]?.toIntOrNull()?.takeIf { it >= 1 }?.let { qf.fecSmallThreshold = it }
            q["dup"]?.let { qf.firstPktDup = !(it == "0" || it.equals("false", true)) }
            parseNonNegInt(q["mtu"])?.let { qf.mtu = it }
            parseNonNegInt(q["rw"])?.let { qf.replayWindowSec = it }
            parseNonNegInt(q["keepalive"])?.let { qf.keepAliveSec = it }
            q["idle"]?.toIntOrNull()?.takeIf { it >= 1 }?.let { qf.idleTimeoutSec = it }
            q["udp_idle"]?.toIntOrNull()?.takeIf { it >= 1 }?.let { qf.udpIdleTimeoutSec = it }
            parseNonNegInt(q["swin"])?.let { qf.streamReceiveWindowMb = it }
            parseNonNegInt(q["cwin"])?.let { qf.connReceiveWindowMb = it }
        }
        config.qfast = qf.normalized(priority)
        return config
    }

    fun toUri(config: ProfileItem): String {
        val qf = (config.qfast ?: QfastConfig.default()).normalized()
        val dicQuery = LinkedHashMap<String, String>()
        if (qf.cipher != QfastConfig.DEFAULT_CIPHER) {
            dicQuery["cipher"] = qf.cipher
        }

        val inferredPriority = qf.inferredPriority()
        if (inferredPriority != null) {
            if (inferredPriority != QfastConfig.DEFAULT_PRIORITY) {
                dicQuery["priority"] = inferredPriority
            }
            if (qf.upMbps > 0) {
                dicQuery["up"] = qf.upMbps.toString()
            }
            if (qf.downMbps > 0) {
                dicQuery["down"] = qf.downMbps.toString()
            }
            if (qf.fecMaxOverhead != QfastConfig.DEFAULT_FEC_MAX_OVERHEAD) {
                dicQuery["fec_max"] = qf.fecMaxOverhead.toString()
            }
        } else {
            dicQuery["cc"] = qf.congestion
            if (qf.congestion == "bbr") {
                dicQuery["bbr"] = qf.bbrProfile
            }
            if (qf.upMbps > 0) {
                dicQuery["up"] = qf.upMbps.toString()
            }
            if (qf.downMbps > 0) {
                dicQuery["down"] = qf.downMbps.toString()
            }
            if (qf.congestion == "brutal" && qf.brutalLossComp) {
                dicQuery["loss_comp"] = "1"
            }
            when (qf.fecMode) {
                "off" -> dicQuery["fec"] = "off"
                "fixed" -> dicQuery["fec"] = "${qf.fecDataShards}:${qf.fecParityShards}"
                else -> {
                    dicQuery["fec"] = "auto"
                    if (qf.fecProfile != QfastConfig.DEFAULT_FEC_PROFILE) {
                        dicQuery["fec_profile"] = qf.fecProfile
                    }
                    if (qf.fecMaxOverhead != QfastConfig.DEFAULT_FEC_MAX_OVERHEAD) {
                        dicQuery["fec_max"] = qf.fecMaxOverhead.toString()
                    }
                }
            }
        }

        if (qf.fecMode != "off") {
            if (qf.fecFlushMs != QfastConfig.DEFAULT_FEC_FLUSH_MS) {
                dicQuery["flush"] = qf.fecFlushMs.toString()
            }
            if (qf.fecSmallThreshold != QfastConfig.DEFAULT_FEC_SMALL_THRESHOLD) {
                dicQuery["small"] = qf.fecSmallThreshold.toString()
            }
            if (!qf.firstPktDup) {
                dicQuery["dup"] = "0"
            }
        }
        if (qf.mtu != QfastConfig.DEFAULT_MTU) {
            dicQuery["mtu"] = qf.mtu.toString()
        }
        if (qf.replayWindowSec != QfastConfig.DEFAULT_REPLAY_WINDOW_SEC) {
            dicQuery["rw"] = qf.replayWindowSec.toString()
        }
        if (qf.keepAliveSec != QfastConfig.DEFAULT_KEEP_ALIVE_SEC) {
            dicQuery["keepalive"] = qf.keepAliveSec.toString()
        }
        if (qf.idleTimeoutSec != QfastConfig.DEFAULT_IDLE_TIMEOUT_SEC) {
            dicQuery["idle"] = qf.idleTimeoutSec.toString()
        }
        if (qf.udpIdleTimeoutSec != QfastConfig.DEFAULT_UDP_IDLE_TIMEOUT_SEC) {
            dicQuery["udp_idle"] = qf.udpIdleTimeoutSec.toString()
        }
        if (qf.streamReceiveWindowMb != QfastConfig.DEFAULT_STREAM_WINDOW_MB) {
            dicQuery["swin"] = qf.streamReceiveWindowMb.toString()
        }
        if (qf.connReceiveWindowMb != QfastConfig.DEFAULT_CONN_WINDOW_MB) {
            dicQuery["cwin"] = qf.connReceiveWindowMb.toString()
        }
        return toUri(config, config.password, HashMap(dicQuery))
    }

    private fun parseSafeQuery(rawQuery: String): Map<String, String> {
        val out = HashMap<String, String>()
        for (pair in rawQuery.split("&")) {
            if (pair.isEmpty()) continue
            val parts = pair.split("=", limit = 2)
            // Case-insensitive keys keeping first value (matches v2rayN Utils.ParseQueryString).
            val key = Utils.decodeURIComponent(parts[0]).lowercase()
            val value = if (parts.size == 2) Utils.decodeURIComponent(parts[1]) else ""
            if (!out.containsKey(key)) {
                out[key] = value
            }
        }
        return out
    }
}
