package com.v2ray.ang.fmt

import com.v2ray.ang.AppConfig
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.QfastV2Config
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.extension.idnHost
import com.v2ray.ang.util.Utils
import java.net.URI

/**
 * Share URI codec for QFAST V2 (`qfastv2://`):
 *   Concise zero-config (default aegis-128l + zero-retx priority + auto BBRv3-QFast + auto FEC):
 *     qfastv2://<urlenc-psk>@<host>:<port>#Remark
 *   Bandwidth priority:
 *     qfastv2://<urlenc-psk>@<host>:<port>?priority=bandwidth#Remark
 *   Manual tuning:
 *     qfastv2://<urlenc-psk>@<host>:<port>?cipher=aes-128-gcm&cc=brutal&up=50&down=200&loss_comp=1&fec_max=30&max_mtu=1360#Remark
 */
object QfastV2Fmt : FmtBase() {

    private fun parseNonNegInt(raw: String?): Int? = raw?.toIntOrNull()?.takeIf { it >= 0 }

    fun parse(str: String): ProfileItem? {
        val trimmed = str.trim()
        if (!trimmed.startsWith(EConfigType.QFASTV2.protocolScheme, ignoreCase = true)) {
            return null
        }
        val uri = try {
            URI(Utils.fixIllegalUrl(trimmed))
        } catch (_: Exception) {
            return null
        }
        if (!uri.scheme.equals(EConfigType.QFASTV2.protocol, ignoreCase = true)) {
            return null
        }

        val host = uri.idnHost
        val psk = Utils.decodeURIComponent(uri.rawUserInfo.orEmpty())
        if (host.isEmpty() || psk.isEmpty()) {
            return null
        }

        val port = if (uri.port == -1) AppConfig.DEFAULT_PORT else uri.port
        if (port !in 1..65535) {
            return null
        }

        val config = ProfileItem.create(EConfigType.QFASTV2)
        config.remarks = Utils.decodeURIComponent(uri.rawFragment.orEmpty()).ifEmpty { EConfigType.QFASTV2.protocol }
        config.server = host
        config.serverPort = port.toString()
        config.password = psk
        config.network = NetworkType.QFASTV2.type
        config.security = "none"

        val qf = QfastV2Config.default()
        val rawQuery = uri.rawQuery
        if (!rawQuery.isNullOrEmpty()) {
            val q = parseSafeQuery(rawQuery)
            q["cipher"]?.takeIf { it.isNotBlank() }?.let { qf.cipher = it }
            q["priority"]?.takeIf { it.isNotBlank() }?.let { qf.priority = it }
            q["cc"]?.takeIf { it.isNotBlank() }?.let { qf.congestion = it }
            q["fec"]?.takeIf { it.isNotBlank() }?.let { qf.fecMode = it }
            parseNonNegInt(q["fec_max"])?.let { qf.fecMaxOverhead = it }
            parseNonNegInt(q["max_mtu"])?.let { qf.maxMtu = it }
            parseNonNegInt(q["up"])?.let { qf.upMbps = it }
            parseNonNegInt(q["down"])?.let { qf.downMbps = it }
            q["loss_comp"]?.let { qf.brutalLossComp = it == "1" || it.equals("true", true) }
            parseNonNegInt(q["rw"])?.let { qf.replayWindowSec = it }
            parseNonNegInt(q["keepalive"])?.let { qf.keepAliveSec = it }
            q["idle"]?.toIntOrNull()?.takeIf { it >= 1 }?.let { qf.idleTimeoutSec = it }
            q["udp_idle"]?.toIntOrNull()?.takeIf { it >= 1 }?.let { qf.udpIdleTimeoutSec = it }
            parseNonNegInt(q["swin"])?.let { qf.streamReceiveWindowMb = it }
            parseNonNegInt(q["cwin"])?.let { qf.connReceiveWindowMb = it }
        }
        config.qfastv2 = qf.normalized()
        return config
    }

    fun toUri(config: ProfileItem): String {
        val qf = (config.qfastv2 ?: QfastV2Config.default()).normalized()
        val dicQuery = LinkedHashMap<String, String>()
        if (qf.cipher != QfastV2Config.DEFAULT_CIPHER) {
            dicQuery["cipher"] = qf.cipher
        }
        if (qf.priority != QfastV2Config.DEFAULT_PRIORITY) {
            dicQuery["priority"] = qf.priority
        }
        if (qf.congestion != QfastV2Config.DEFAULT_CONGESTION) {
            dicQuery["cc"] = qf.congestion
        }
        if (qf.fecMode != QfastV2Config.DEFAULT_FEC_MODE) {
            dicQuery["fec"] = qf.fecMode
        }
        if (qf.fecMode != QfastV2Config.FEC_MODE_OFF && qf.fecMaxOverhead != QfastV2Config.DEFAULT_FEC_MAX_OVERHEAD) {
            dicQuery["fec_max"] = qf.fecMaxOverhead.toString()
        }
        if (qf.maxMtu != QfastV2Config.DEFAULT_MAX_MTU_UNSET && qf.maxMtu != QfastV2Config.DEFAULT_MAX_MTU) {
            dicQuery["max_mtu"] = qf.maxMtu.toString()
        }
        if (qf.upMbps > 0) {
            dicQuery["up"] = qf.upMbps.toString()
        }
        if (qf.downMbps > 0) {
            dicQuery["down"] = qf.downMbps.toString()
        }
        if (qf.congestion == QfastV2Config.CONGESTION_BRUTAL && qf.brutalLossComp) {
            dicQuery["loss_comp"] = "1"
        }
        if (qf.replayWindowSec != QfastV2Config.DEFAULT_REPLAY_WINDOW_SEC) {
            dicQuery["rw"] = qf.replayWindowSec.toString()
        }
        if (qf.keepAliveSec != QfastV2Config.DEFAULT_KEEP_ALIVE_SEC) {
            dicQuery["keepalive"] = qf.keepAliveSec.toString()
        }
        if (qf.idleTimeoutSec != QfastV2Config.DEFAULT_IDLE_TIMEOUT_SEC) {
            dicQuery["idle"] = qf.idleTimeoutSec.toString()
        }
        if (qf.udpIdleTimeoutSec != QfastV2Config.DEFAULT_UDP_IDLE_TIMEOUT_SEC) {
            dicQuery["udp_idle"] = qf.udpIdleTimeoutSec.toString()
        }
        if (qf.streamReceiveWindowMb != QfastV2Config.DEFAULT_STREAM_WINDOW_MB) {
            dicQuery["swin"] = qf.streamReceiveWindowMb.toString()
        }
        if (qf.connReceiveWindowMb != QfastV2Config.DEFAULT_CONN_WINDOW_MB) {
            dicQuery["cwin"] = qf.connReceiveWindowMb.toString()
        }
        return toUri(config, config.password, dicQuery.takeIf { it.isNotEmpty() })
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
