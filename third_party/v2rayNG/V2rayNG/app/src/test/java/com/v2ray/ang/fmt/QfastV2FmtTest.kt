package com.v2ray.ang.fmt

import com.google.gson.JsonParser
import com.v2ray.ang.core.CoreOutboundBuilder
import com.v2ray.ang.dto.V2rayConfig
import com.v2ray.ang.dto.V2rayNShareItem
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.dto.entities.QfastConfig
import com.v2ray.ang.dto.entities.QfastV2Config
import com.v2ray.ang.enums.EConfigType
import com.v2ray.ang.enums.NetworkType
import com.v2ray.ang.ui.mobile.server.ServerUiState
import com.v2ray.ang.util.JsonUtil
import com.v2ray.ang.vm.normalizeOutboundProtocol
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class QfastV2FmtTest {

    @Test
    fun enforcesStrictSchemeIsolationBetweenV1AndV2() {
        assertNull(QfastV2Fmt.parse("qfast://secret@1.2.3.4:443#V1"))
        assertNull(QfastV2Fmt.parse("QFAST://secret@1.2.3.4:443#V1Upper"))
        assertNull(QfastV2Fmt.parse("vless://secret@1.2.3.4:443#Other"))

        assertNull(QfastFmt.parse("qfastv2://secret@1.2.3.4:443#V2"))
        assertNull(QfastFmt.parse("QFASTV2://secret@1.2.3.4:443#V2Upper"))
        assertNull(QfastFmt.parse("vless://secret@1.2.3.4:443#Other"))

        val v1 = requireNotNull(QfastFmt.parse("qfast://secret@1.2.3.4:443#V1"))
        assertEquals(EConfigType.QFAST, v1.configType)
        assertNotNull(v1.qfast)
        assertNull(v1.qfastv2)

        val v2 = requireNotNull(QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443#V2"))
        assertEquals(EConfigType.QFASTV2, v2.configType)
        assertNotNull(v2.qfastv2)
        assertNull(v2.qfast)
    }

    @Test
    fun protocolConstantsCoexistWithDistinctEnumValues() {
        assertEquals(901, EConfigType.QFAST.value)
        assertEquals("qfast://", EConfigType.QFAST.protocolScheme)
        assertEquals("qfast", EConfigType.QFAST.protocol)
        assertEquals("qfast", NetworkType.QFAST.type)
        assertEquals(EConfigType.QFAST, EConfigType.fromInt(901))

        assertEquals(902, EConfigType.QFASTV2.value)
        assertEquals("qfastv2://", EConfigType.QFASTV2.protocolScheme)
        assertEquals("qfastv2", EConfigType.QFASTV2.protocol)
        assertEquals("qfastv2", NetworkType.QFASTV2.type)
        assertEquals(EConfigType.QFASTV2, EConfigType.fromInt(902))
    }

    @Test
    fun bareUriUsesV2DefaultsAndOmitsQueryString() {
        val profile = QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443#Clean")
        assertNotNull(profile)
        assertEquals(EConfigType.QFASTV2, profile!!.configType)
        assertEquals("qfastv2", profile.network)
        assertEquals("none", profile.security)
        assertEquals("1.2.3.4", profile.server)
        assertEquals("443", profile.serverPort)
        assertEquals("secret", profile.password)
        assertEquals("Clean", profile.remarks)

        val qf = profile.qfastv2!!
        assertEquals("aegis-128l", qf.cipher)
        assertEquals("zero-retx", qf.priority)
        assertEquals("auto", qf.congestion)
        assertEquals("auto", qf.fecMode)
        assertEquals(0, qf.fecMaxOverhead)
        assertEquals(0, qf.maxMtu)
        assertEquals(0, qf.upMbps)
        assertEquals(0, qf.downMbps)
        assertFalse(qf.brutalLossComp)
        assertEquals(300, qf.replayWindowSec)
        assertEquals(10, qf.keepAliveSec)
        assertEquals(30, qf.idleTimeoutSec)
        assertEquals(60, qf.udpIdleTimeoutSec)
        assertEquals(0, qf.streamReceiveWindowMb)
        assertEquals(0, qf.connReceiveWindowMb)
        assertFalse(qf.hasAdvancedOverrides())

        val exported = EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(profile)
        assertEquals("qfastv2://secret@1.2.3.4:443#Clean", exported)
    }

    @Test
    fun priorityBandwidthAndCipherRoundTripConcisely() {
        val profile = QfastV2Fmt.parse("qfastv2://%20secret%20@qf.example.com:8443?cipher=aegis-128l&priority=bandwidth&dev=phone#Fast")
        assertNotNull(profile)
        assertEquals(" secret ", profile!!.password)
        val qf = profile.qfastv2!!
        assertEquals("aegis-128l", qf.cipher)
        assertEquals("bandwidth", qf.priority)
        assertEquals("auto", qf.congestion)
        assertEquals("auto", qf.fecMode)
        assertFalse(qf.hasAdvancedOverrides())

        val exported = EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(profile)
        assertEquals("qfastv2://%20secret%20@qf.example.com:8443?priority=bandwidth#Fast", exported)

        val reparsed = QfastV2Fmt.parse(exported)!!
        assertEquals(" secret ", reparsed.password)
        assertEquals("aegis-128l", reparsed.qfastv2!!.cipher)
        assertEquals("bandwidth", reparsed.qfastv2!!.priority)
        assertEquals("auto", reparsed.qfastv2!!.congestion)

        // Non-default ciphers must be explicitly emitted and preserved.
        for (cipher in listOf("aes-128-gcm", "aes-256-gcm", "chacha20-poly1305")) {
            val p = QfastV2Fmt.parse("qfastv2://secret@qf.example.com:443?cipher=$cipher")!!
            assertEquals(cipher, p.qfastv2!!.cipher)
            val uri = EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(p)
            assertTrue(uri.contains("cipher=$cipher"))
            assertEquals(cipher, QfastV2Fmt.parse(uri)!!.qfastv2!!.cipher)
        }
    }

    @Test
    fun brutalRenoFecMaxMtuAndTimeoutsRoundTrip() {
        val profile = QfastV2Fmt.parse(
            "qfastv2://p%40ss@1.2.3.4:8443?cipher=chacha20-poly1305&priority=bandwidth&cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_max=40&max_mtu=1360&rw=0&keepalive=0&idle=45&udp_idle=120&swin=48&cwin=20#Full"
        )!!
        val qf = profile.qfastv2!!
        assertEquals("chacha20-poly1305", qf.cipher)
        assertEquals("bandwidth", qf.priority)
        assertEquals("brutal", qf.congestion)
        assertEquals(50, qf.upMbps)
        assertEquals(200, qf.downMbps)
        assertTrue(qf.brutalLossComp)
        assertEquals("auto", qf.fecMode)
        assertEquals(40, qf.fecMaxOverhead)
        assertEquals(1360, qf.maxMtu)
        assertEquals(0, qf.replayWindowSec)
        assertEquals(0, qf.keepAliveSec)
        assertEquals(45, qf.idleTimeoutSec)
        assertEquals(120, qf.udpIdleTimeoutSec)
        assertEquals(48, qf.streamReceiveWindowMb)
        assertEquals(48, qf.connReceiveWindowMb)
        assertTrue(qf.hasAdvancedOverrides())

        val exported = EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(profile)
        assertTrue(exported.contains("cipher=chacha20-poly1305"))
        assertTrue(exported.contains("priority=bandwidth"))
        assertTrue(exported.contains("cc=brutal"))
        assertFalse(exported.contains("fec=auto"))
        assertTrue(exported.contains("fec_max=40"))
        assertTrue(exported.contains("max_mtu=1360"))
        assertTrue(exported.contains("up=50"))
        assertTrue(exported.contains("down=200"))
        assertTrue(exported.contains("loss_comp=1"))
        assertTrue(exported.contains("rw=0"))
        assertTrue(exported.contains("keepalive=0"))
        assertTrue(exported.contains("idle=45"))
        assertTrue(exported.contains("udp_idle=120"))
        assertTrue(exported.contains("swin=48"))
        assertTrue(exported.contains("cwin=48"))

        val reparsed = QfastV2Fmt.parse(exported)!!
        assertEquals(qf, reparsed.qfastv2)

        // Reno + FEC off strips brutalLossComp and fecMaxOverhead.
        val renoOff = QfastV2Fmt.parse(
            "qfastv2://secret@1.2.3.4:443?cc=reno&loss_comp=1&fec=off&fec_max=30#Reno"
        )!!
        assertEquals("reno", renoOff.qfastv2!!.congestion)
        assertFalse(renoOff.qfastv2!!.brutalLossComp)
        assertEquals("off", renoOff.qfastv2!!.fecMode)
        assertEquals(0, renoOff.qfastv2!!.fecMaxOverhead)
        val renoUri = EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(renoOff)
        assertEquals("qfastv2://secret@1.2.3.4:443?cc=reno&fec=off#Reno", renoUri)
    }

    @Test
    fun maxMtuClampingAndDefaultOmission() {
        assertEquals(1200, QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?max_mtu=900")!!.qfastv2!!.maxMtu)
        assertEquals(1452, QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?max_mtu=1600")!!.qfastv2!!.maxMtu)

        val explicitDefault = QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?max_mtu=1452#D")!!
        assertEquals(1452, explicitDefault.qfastv2!!.maxMtu)
        assertFalse(explicitDefault.qfastv2!!.hasAdvancedOverrides())
        assertEquals("qfastv2://secret@1.2.3.4:443#D", EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(explicitDefault))

        val explicitZero = QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?max_mtu=0#Z")!!
        assertEquals(0, explicitZero.qfastv2!!.maxMtu)
        assertEquals("qfastv2://secret@1.2.3.4:443#Z", EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(explicitZero))
    }

    @Test
    fun v1LegacyQueryParamsAndValuesAreIgnoredWithZeroCompat() {
        val profile = QfastV2Fmt.parse(
            "qfastv2://secret@1.2.3.4:443?cc=auto-bandwidth&bbr=standard&fec=8:2&fec_profile=extreme&flush=6&small=128&dup=0&mtu=1180#Clean"
        )!!
        val qf = profile.qfastv2!!
        assertEquals("zero-retx", qf.priority)
        assertEquals("auto", qf.congestion)
        assertEquals("auto", qf.fecMode)
        assertEquals(0, qf.maxMtu)
        assertEquals("qfastv2://secret@1.2.3.4:443#Clean", EConfigType.QFASTV2.protocolScheme + QfastV2Fmt.toUri(profile))

        assertEquals("auto", QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?cc=bbr")!!.qfastv2!!.congestion)
        assertEquals("auto", QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?cc=dynamic-brutal")!!.qfastv2!!.congestion)
        assertEquals("auto", QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?fec=fixed")!!.qfastv2!!.fecMode)
        assertEquals("auto", QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?fec=eco")!!.qfastv2!!.fecMode)
    }

    @Test
    fun coreOutboundBuilderEmitsIsolatedV1AndV2Json() {
        val v2Profile = QfastV2Fmt.parse(
            "qfastv2://secret@1.2.3.4:8443?cipher=aes-256-gcm&priority=bandwidth&cc=brutal&up=100&down=500&loss_comp=1&fec_max=25&max_mtu=1360&rw=0&keepalive=0&idle=60&udp_idle=90&swin=32&cwin=64#Node"
        )!!
        val v2Outbound = requireNotNull(CoreOutboundBuilder.convert(v2Profile))
        assertEquals("qfastv2", v2Outbound.protocol)

        val root = JsonParser.parseString(JsonUtil.toJson(v2Outbound)).asJsonObject
        assertEquals("qfastv2", root["protocol"].asString)
        val settings = root.getAsJsonObject("settings")
        assertEquals("1.2.3.4", settings["address"].asString)
        assertEquals(8443, settings["port"].asInt)
        assertEquals("secret", settings["psk"].asString)

        val stream = root.getAsJsonObject("streamSettings")
        assertEquals("qfastv2", stream["network"].asString)
        assertEquals("none", stream["security"].asString)
        assertFalse(stream.has("qfastSettings"))
        assertTrue(stream.has("qfastv2Settings"))

        val qfJson = stream.getAsJsonObject("qfastv2Settings")
        assertEquals("aes-256-gcm", qfJson["cipher"].asString)
        assertEquals("bandwidth", qfJson["priority"].asString)
        assertEquals(1360, qfJson["maxMTU"].asInt)
        assertEquals("brutal", qfJson["congestion"].asString)
        assertEquals(100, qfJson["upMbps"].asInt)
        assertEquals(500, qfJson["downMbps"].asInt)
        assertTrue(qfJson["brutalLossComp"].asBoolean)
        assertEquals(0, qfJson["replayWindowSec"].asInt)
        assertEquals(0, qfJson["keepAliveSec"].asInt)
        assertEquals(60, qfJson["idleTimeoutSec"].asInt)
        assertEquals(90, qfJson["udpIdleTimeoutSec"].asInt)
        assertEquals(32L * 1024L * 1024L, qfJson["streamReceiveWindow"].asLong)
        assertEquals(64L * 1024L * 1024L, qfJson["connReceiveWindow"].asLong)
        assertFalse(qfJson.has("mtu"))
        assertFalse(qfJson.has("bbrProfile"))

        val fec = qfJson.getAsJsonObject("fec")
        assertEquals("auto", fec["mode"].asString)
        assertEquals(25, fec["maxOverhead"].asInt)
        assertFalse(fec.has("profile"))
        assertFalse(fec.has("dataShards"))
        assertFalse(fec.has("parityShards"))
        assertFalse(fec.has("flushMs"))
        assertFalse(fec.has("smallThreshold"))
        assertFalse(fec.has("firstPktDup"))

        // Default V2 config omits optional overrides cleanly.
        val defaultOutbound = requireNotNull(CoreOutboundBuilder.convert(QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443#Def")!!))
        val defQf = JsonParser.parseString(JsonUtil.toJson(defaultOutbound)).asJsonObject
            .getAsJsonObject("streamSettings").getAsJsonObject("qfastv2Settings")
        assertEquals("aegis-128l", defQf["cipher"].asString)
        assertEquals("zero-retx", defQf["priority"].asString)
        assertFalse(defQf.has("maxMTU"))
        assertFalse(defQf.has("congestion"))
        assertFalse(defQf.has("fec"))
        assertFalse(defQf.has("replayWindowSec"))
        assertFalse(defQf.has("keepAliveSec"))

        // FEC off emits {"mode":"off"} without maxOverhead; swin > 160 lifts conn window.
        val offWinOutbound = requireNotNull(
            CoreOutboundBuilder.convert(QfastV2Fmt.parse("qfastv2://secret@1.2.3.4:443?fec=off&swin=200#OffWin")!!)
        )
        val offWinQf = JsonParser.parseString(JsonUtil.toJson(offWinOutbound)).asJsonObject
            .getAsJsonObject("streamSettings").getAsJsonObject("qfastv2Settings")
        assertEquals("off", offWinQf.getAsJsonObject("fec")["mode"].asString)
        assertFalse(offWinQf.getAsJsonObject("fec").has("maxOverhead"))
        assertEquals(200L * 1024L * 1024L, offWinQf["streamReceiveWindow"].asLong)
        assertEquals(200L * 1024L * 1024L, offWinQf["connReceiveWindow"].asLong)

        // V1 outbound remains 100% isolated with qfast + qfastSettings.
        val v1Profile = QfastFmt.parse("qfast://secret@1.2.3.4:443?priority=bandwidth&mtu=1180#V1Node")!!
        val v1Outbound = requireNotNull(CoreOutboundBuilder.convert(v1Profile))
        val v1Root = JsonParser.parseString(JsonUtil.toJson(v1Outbound)).asJsonObject
        assertEquals("qfast", v1Root["protocol"].asString)
        val v1Stream = v1Root.getAsJsonObject("streamSettings")
        assertEquals("qfast", v1Stream["network"].asString)
        assertTrue(v1Stream.has("qfastSettings"))
        assertFalse(v1Stream.has("qfastv2Settings"))
        assertEquals(1180, v1Stream.getAsJsonObject("qfastSettings")["mtu"].asInt)
    }

    @Test
    fun v2rayConfigMatchesBothQfastV1AndQfastV2Outbounds() {
        val v2Config = V2rayConfig(
            log = V2rayConfig.LogBean(),
            inbounds = arrayListOf(),
            outbounds = arrayListOf(
                V2rayConfig.OutboundBean(protocol = "qfast"),
                V2rayConfig.OutboundBean(protocol = "qfastv2"),
                V2rayConfig.OutboundBean(protocol = "freedom")
            ),
            routing = V2rayConfig.RoutingBean(domainStrategy = "AsIs", rules = arrayListOf())
        )
        assertEquals("qfast", v2Config.getProxyOutbound()?.protocol)
        assertEquals(listOf("qfast", "qfastv2"), v2Config.getAllProxyOutbound().map { it.protocol })

        val onlyV2Config = v2Config.copy(
            outbounds = arrayListOf(
                V2rayConfig.OutboundBean(protocol = "qfastv2"),
                V2rayConfig.OutboundBean(protocol = "freedom")
            )
        )
        assertEquals("qfastv2", onlyV2Config.getProxyOutbound()?.protocol)
        assertEquals(listOf("qfastv2"), onlyV2Config.getAllProxyOutbound().map { it.protocol })
    }

    @Test
    fun v2rayNShareItemMaps901ToV1And902ToV2() {
        val shareV1 = JsonUtil.fromJson(
            """{"ConfigType":901,"ConfigVersion":4,"Remarks":"qf1","Address":"1.2.3.4","Port":443,"Password":"psk","ProtoExtraObj":{"CongestionControl":"brutal","UpMbps":50,"DownMbps":100,"QfastCipher":"aes-128-gcm","QfastBrutalLossComp":true,"QfastMtu":1180}}""",
            V2rayNShareItem::class.java
        )
        val profileV1 = requireNotNull(shareV1?.toProfileItem())
        assertEquals(EConfigType.QFAST, profileV1.configType)
        assertEquals("qfast", profileV1.network)
        assertEquals("none", profileV1.security)
        assertNull(profileV1.qfastv2)
        assertNull(profileV1.bandwidthUp)
        assertEquals("aes-128-gcm", profileV1.qfast?.cipher)
        assertEquals("brutal", profileV1.qfast?.congestion)
        assertEquals(50, profileV1.qfast?.upMbps)
        assertEquals(100, profileV1.qfast?.downMbps)
        assertEquals(true, profileV1.qfast?.brutalLossComp)
        assertEquals(1180, profileV1.qfast?.mtu)

        val shareV2 = JsonUtil.fromJson(
            """{"ConfigType":902,"ConfigVersion":4,"Remarks":"qf2","Address":"1.2.3.4","Port":443,"Password":"psk","ProtoExtraObj":{"CongestionControl":"brutal","UpMbps":60,"DownMbps":200,"QfastV2Cipher":"chacha20-poly1305","QfastV2Priority":"bandwidth","QfastV2BrutalLossComp":true,"QfastV2FecMode":"auto","QfastV2FecMaxOverhead":35,"QfastV2MaxMtu":1360,"QfastV2ReplayWindowSec":120,"QfastV2KeepAliveSec":0,"QfastV2IdleTimeoutSec":45,"QfastV2UdpIdleTimeoutSec":90,"QfastV2StreamWindowMb":16,"QfastV2ConnWindowMb":48}}""",
            V2rayNShareItem::class.java
        )
        val profileV2 = requireNotNull(shareV2?.toProfileItem())
        assertEquals(EConfigType.QFASTV2, profileV2.configType)
        assertEquals("qfastv2", profileV2.network)
        assertEquals("none", profileV2.security)
        assertNull(profileV2.qfast)
        assertNull(profileV2.bandwidthDown)
        val q2 = requireNotNull(profileV2.qfastv2)
        assertEquals("chacha20-poly1305", q2.cipher)
        assertEquals("bandwidth", q2.priority)
        assertEquals("brutal", q2.congestion)
        assertEquals(60, q2.upMbps)
        assertEquals(200, q2.downMbps)
        assertEquals(true, q2.brutalLossComp)
        assertEquals("auto", q2.fecMode)
        assertEquals(35, q2.fecMaxOverhead)
        assertEquals(1360, q2.maxMtu)
        assertEquals(120, q2.replayWindowSec)
        assertEquals(0, q2.keepAliveSec)
        assertEquals(45, q2.idleTimeoutSec)
        assertEquals(90, q2.udpIdleTimeoutSec)
        assertEquals(16, q2.streamReceiveWindowMb)
        assertEquals(48, q2.connReceiveWindowMb)
    }

    @Test
    fun serverUiStateAndNormalizeOutboundProtocolKeepV1AndV2Isolated() {
        val v2Initial = QfastV2Fmt.parse("qfastv2://psk@1.2.3.4:443?priority=bandwidth&max_mtu=1360#V2")!!
        val v2State = ServerUiState.from(v2Initial)
        val v2Saved = v2State.toProfileItem(v2Initial)
        assertEquals(EConfigType.QFASTV2, v2Saved.configType)
        assertNull(v2Saved.qfast)
        assertEquals("bandwidth", v2Saved.qfastv2?.priority)
        assertEquals(1360, v2Saved.qfastv2?.maxMtu)

        val v1Initial = QfastFmt.parse("qfast://psk@1.2.3.4:443?priority=bandwidth&mtu=1180#V1")!!
        val v1State = ServerUiState.from(v1Initial)
        val v1Saved = v1State.toProfileItem(v1Initial)
        assertEquals(EConfigType.QFAST, v1Saved.configType)
        assertNull(v1Saved.qfastv2)
        assertEquals(1180, v1Saved.qfast?.mtu)

        val rawV2 = ProfileItem.create(EConfigType.QFASTV2).apply {
            qfastv2 = QfastV2Config(congestion = "reno", brutalLossComp = true, fecMode = "off", fecMaxOverhead = 50)
        }
        assertNull(normalizeOutboundProtocol(rawV2))
        assertEquals("qfastv2", rawV2.network)
        assertEquals("none", rawV2.security)
        assertFalse(rawV2.qfastv2!!.brutalLossComp)
        assertEquals(0, rawV2.qfastv2!!.fecMaxOverhead)

        val rawV1 = ProfileItem.create(EConfigType.QFAST).apply {
            qfast = QfastConfig(mtu = 700)
        }
        assertNull(normalizeOutboundProtocol(rawV1))
        assertEquals("qfast", rawV1.network)
        assertEquals("none", rawV1.security)
        assertEquals(860, rawV1.qfast!!.mtu)
    }

    @Test
    fun optionListsExposeOnlyQfastV2Values() {
        assertEquals(listOf("aegis-128l", "aes-128-gcm", "aes-256-gcm", "chacha20-poly1305"), QfastV2Config.CIPHER_OPTIONS)
        assertEquals(listOf("zero-retx", "bandwidth"), QfastV2Config.PRIORITY_OPTIONS)
        assertEquals(listOf("auto", "brutal", "reno"), QfastV2Config.CONGESTION_OPTIONS)
        assertEquals(listOf("auto", "off"), QfastV2Config.FEC_MODE_OPTIONS)
    }
}
