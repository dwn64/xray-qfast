package com.v2ray.ang.fmt

import com.v2ray.ang.dto.entities.QfastConfig
import com.v2ray.ang.enums.EConfigType
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class QfastFmtTest {

    @Test
    fun bareUriUsesAutoDefaultsAndOmitsRedundantQueryParams() {
        val profile = QfastFmt.parse("qfast://secret@1.2.3.4:443#Clean")
        assertNotNull(profile)
        assertEquals(EConfigType.QFAST, profile!!.configType)
        val qf = profile.qfast!!
        assertEquals("aegis-128l", qf.cipher)
        assertEquals("auto", qf.congestion)
        assertEquals("auto", qf.fecMode)
        assertEquals("zero-retx", qf.fecProfile)
        assertEquals(0, qf.mtu)
        assertEquals(0, qf.fecFlushMs)
        assertEquals(0, qf.streamReceiveWindowMb)
        assertEquals(0, qf.connReceiveWindowMb)
        assertEquals("zero-retx", qf.inferredPriority())
        assertTrue(qf.isPurePriority())

        val exported = "qfast://${QfastFmt.toUri(profile)}"
        assertFalse(exported.contains("cipher="))
        assertFalse(exported.contains("priority="))
        assertFalse(exported.contains("cc="))
        assertFalse(exported.contains("fec="))
        assertFalse(exported.contains("mtu="))
        assertFalse(exported.contains("flush="))
        assertFalse(exported.contains("swin="))
        assertFalse(exported.contains("cwin="))
    }

    @Test
    fun priorityBandwidthAndAegis128LRoundTripConcisely() {
        val profile = QfastFmt.parse("qfast://%20secret%20@qf.example.com:8443?cipher=aegis-128l&priority=bandwidth&dev=phone#Fast")
        assertNotNull(profile)
        assertEquals(" secret ", profile!!.password)
        val qf = profile.qfast!!
        assertEquals("aegis-128l", qf.cipher)
        assertEquals("auto-bandwidth", qf.congestion)
        assertEquals("auto", qf.fecMode)
        assertEquals("bandwidth", qf.fecProfile)
        assertEquals("bandwidth", qf.inferredPriority())
        assertTrue(qf.isPurePriority())

        val exported = "qfast://${QfastFmt.toUri(profile)}"
        assertFalse(exported.contains("cipher="))
        assertTrue(exported.contains("priority=bandwidth"))
        assertFalse(exported.contains("dev="))
        assertFalse(exported.contains("cc="))
        assertFalse(exported.contains("fec_profile="))

        val reparsed = QfastFmt.parse(exported)!!
        assertEquals(" secret ", reparsed.password)
        assertEquals("aegis-128l", reparsed.qfast!!.cipher)
        assertEquals("auto-bandwidth", reparsed.qfast!!.congestion)
        assertEquals("bandwidth", reparsed.qfast!!.fecProfile)

        // Non-default aes-128-gcm must be explicitly emitted and preserved.
        val aes = QfastFmt.parse("qfast://secret@qf.example.com:443?cipher=aes-128-gcm")!!
        assertEquals("aes-128-gcm", aes.qfast!!.cipher)
        val aesUri = "qfast://${QfastFmt.toUri(aes)}"
        assertTrue(aesUri.contains("cipher=aes-128-gcm"))
        assertEquals("aes-128-gcm", QfastFmt.parse(aesUri)!!.qfast!!.cipher)
    }

    @Test
    fun priorityWithOptionalCeilingAndDynamicBrutalAliasRoundTrip() {
        val capped = QfastFmt.parse("qfast://secret@qf.example.com:443?priority=bandwidth&down=400&fec_max=20")!!
        assertEquals("bandwidth", capped.qfast!!.inferredPriority())
        assertFalse(capped.qfast!!.isPurePriority())
        val exported = "qfast://${QfastFmt.toUri(capped)}"
        assertTrue(exported.contains("priority=bandwidth"))
        assertTrue(exported.contains("down=400"))
        assertTrue(exported.contains("fec_max=20"))

        val alias = QfastFmt.parse("qfast://secret@qf.example.com:443?cc=dynamic-brutal&fec=eco")!!.qfast!!
        assertEquals("auto-bandwidth", alias.congestion)
        assertEquals("auto", alias.fecMode)
        assertEquals("balanced", alias.fecProfile)
        assertNull(alias.inferredPriority())
    }

    @Test
    fun manualBrutalAndWindowClampingPreserved() {
        val profile = QfastFmt.parse(
            "qfast://p%40ss@qf.example.com:443?cc=brutal&up=50&down=200&loss_comp=1&fec=auto&fec_profile=extreme&fec_max=40&flush=6&dup=0&mtu=1180&swin=48&cwin=20"
        )!!
        val qf = profile.qfast!!
        assertEquals("brutal", qf.congestion)
        assertEquals(50, qf.upMbps)
        assertEquals(200, qf.downMbps)
        assertTrue(qf.brutalLossComp)
        assertEquals("extreme", qf.fecProfile)
        assertEquals(40, qf.fecMaxOverhead)
        assertEquals(6, qf.fecFlushMs)
        assertFalse(qf.firstPktDup)
        assertEquals(1180, qf.mtu)
        assertEquals(48, qf.streamReceiveWindowMb)
        assertEquals(48, qf.connReceiveWindowMb)

        // Switching priority unlocks legacy 8/20 windows while preserving explicit static MTU.
        val legacy = QfastConfig(congestion = "brutal", upMbps = 100, mtu = 1400, streamReceiveWindowMb = 8, connReceiveWindowMb = 20)
        val upgraded = legacy.withPriority(QfastConfig.PRIORITY_BANDWIDTH)
        assertEquals("auto-bandwidth", upgraded.congestion)
        assertEquals("bandwidth", upgraded.fecProfile)
        assertEquals(0, upgraded.upMbps)
        assertEquals(1400, upgraded.mtu)
        assertEquals(0, upgraded.streamReceiveWindowMb)
        assertEquals(0, upgraded.connReceiveWindowMb)
        assertTrue(upgraded.isPurePriority())

        // Outer IP MTU clamps into [860..1500] when explicitly configured.
        assertEquals(860, QfastFmt.parse("qfast://secret@qf.example.com:443?mtu=700")!!.qfast!!.mtu)
        assertEquals(1500, QfastFmt.parse("qfast://secret@qf.example.com:443?mtu=1600")!!.qfast!!.mtu)

        // Deliberate custom MTU (e.g. 1120) is preserved when switching priority.
        val customMtu = QfastConfig(mtu = 1120, streamReceiveWindowMb = 32, connReceiveWindowMb = 64)
            .withPriority(QfastConfig.PRIORITY_BANDWIDTH)
        assertEquals(1120, customMtu.mtu)
        assertEquals(32, customMtu.streamReceiveWindowMb)
        assertEquals(64, customMtu.connReceiveWindowMb)
    }

    @Test
    fun optionListsIncludeAegisAndDynamicBrutal() {
        assertEquals("aegis-128l", QfastConfig.CIPHER_OPTIONS.first())
        assertTrue(QfastConfig.CIPHER_OPTIONS.contains("aes-128-gcm"))
        assertTrue(QfastConfig.CONGESTION_OPTIONS.contains("auto"))
        assertTrue(QfastConfig.CONGESTION_OPTIONS.contains("auto-bandwidth"))
        assertTrue(QfastConfig.FEC_PROFILE_OPTIONS.contains("bandwidth"))
    }
}
