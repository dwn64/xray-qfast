package com.v2ray.ang.core

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Regression tests for the daemon lifecycle decisions extracted from [CoreServiceManager].
 *
 * Scenario mapping from the service guide: start dispatch/deduplication (cold start, two
 * equivalent consecutive start commands), a stop racing a start, and network handover
 * reload with its failure retry schedule.
 */
class LifecyclePolicyTest {

    // ---------------------------------------------------------------------
    // Start dispatch and deduplication
    // ---------------------------------------------------------------------

    @Test
    fun `cold start runs the core`() {
        val action = decide(isRunning = false, sameTunnelInterface = false, startInFlight = false, stopping = false)

        assertEquals(CoreStartAction.START, action)
        assertTrue(CoreStartPolicy.isAccepted(action))
    }

    @Test
    fun `two equivalent consecutive start commands leave one core`() {
        // First command accepted and its start job is in flight.
        val first = decide(isRunning = false, sameTunnelInterface = false, startInFlight = false, stopping = false)
        assertEquals(CoreStartAction.START, first)

        // Second, equivalent command arrives while the first start runs.
        val second = decide(isRunning = false, sameTunnelInterface = false, startInFlight = true, stopping = false)
        assertEquals(CoreStartAction.ALREADY_STARTING, second)
        assertTrue(CoreStartPolicy.isAccepted(second))

        // Third command arrives once the core is up: also an accepted no-op.
        val third = decide(isRunning = true, sameTunnelInterface = true, startInFlight = false, stopping = false)
        assertEquals(CoreStartAction.ALREADY_RUNNING, third)
        assertTrue(CoreStartPolicy.isAccepted(third))
    }

    @Test
    fun `running core on the same tunnel is never torn down by a duplicate command`() {
        val action = decide(isRunning = true, sameTunnelInterface = true, startInFlight = false, stopping = false)

        assertTrue(CoreStartPolicy.isAccepted(action))
        assertEquals(CoreStartAction.ALREADY_RUNNING, action)
    }

    @Test
    fun `running core started for another tunnel interface is refused`() {
        // A system restart command can carry a descriptor established after the core started;
        // adopting it would start a second core, so the command is refused and the caller
        // releases its own setup.
        val action = decide(isRunning = true, sameTunnelInterface = false, startInFlight = false, stopping = false)

        assertEquals(CoreStartAction.REJECTED_RUNNING_OTHER_TUNNEL, action)
        assertFalse(CoreStartPolicy.isAccepted(action))
    }

    @Test
    fun `stop racing a start rejects new work`() {
        val action = decide(isRunning = false, sameTunnelInterface = false, startInFlight = true, stopping = true)

        assertEquals(CoreStartAction.REJECTED_STOPPING, action)
        assertFalse(CoreStartPolicy.isAccepted(action))
    }

    @Test
    fun `missing daemon service is refused`() {
        val action = decide(hasService = false, isRunning = false, sameTunnelInterface = false, startInFlight = false, stopping = false)

        assertEquals(CoreStartAction.REJECTED_NO_SERVICE, action)
        assertFalse(CoreStartPolicy.isAccepted(action))
    }

    @Test
    fun `a running core is reported as running before an in-flight start`() {
        val action = decide(isRunning = true, sameTunnelInterface = true, startInFlight = true, stopping = false)

        assertEquals(CoreStartAction.ALREADY_RUNNING, action)
    }

    // ---------------------------------------------------------------------
    // Start gate: a cancelled predecessor must not hide its replacement
    // ---------------------------------------------------------------------

    @Test
    fun `start gate is clear until a start begins`() {
        val gate = CoreStartGate()

        assertFalse(gate.isInFlight())
        gate.begin()
        assertTrue(gate.isInFlight())
    }

    @Test
    fun `finishing the current start clears the gate`() {
        val gate = CoreStartGate()
        val token = gate.begin()

        gate.finish(token)

        assertFalse(gate.isInFlight())
    }

    @Test
    fun `a cancelled start cannot clear the gate of its replacement`() {
        val gate = CoreStartGate()
        val cancelled = gate.begin()
        gate.cancelAll()
        val replacement = gate.begin()

        // The cancelled job resumes after teardown and finishes last.
        gate.finish(cancelled)

        assertTrue(gate.isInFlight(), "stale token must not clear the newer start")
        gate.finish(replacement)
        assertFalse(gate.isInFlight())
    }

    @Test
    fun `teardown clears the gate even when a start is still running`() {
        val gate = CoreStartGate()
        gate.begin()

        gate.cancelAll()

        assertFalse(gate.isInFlight())
    }

    // ---------------------------------------------------------------------
    // Network handover reload
    // ---------------------------------------------------------------------

    @Test
    fun `handover reloads only the monitor the manager still owns`() {
        assertTrue(CoreReloadPolicy.shouldApplyHandover(monitorIsCurrent = true, isRunning = true, stopping = false))

        assertFalse(CoreReloadPolicy.shouldApplyHandover(monitorIsCurrent = false, isRunning = true, stopping = false))
        assertFalse(CoreReloadPolicy.shouldApplyHandover(monitorIsCurrent = true, isRunning = false, stopping = false))
        assertFalse(CoreReloadPolicy.shouldApplyHandover(monitorIsCurrent = true, isRunning = true, stopping = true))
    }

    @Test
    fun `failed reload preparation is retried with backoff and then gives up`() {
        assertEquals(2_000L, CoreReloadPolicy.retryDelayMillis(1) ?: -1L)
        assertEquals(4_000L, CoreReloadPolicy.retryDelayMillis(2) ?: -1L)
        assertEquals(8_000L, CoreReloadPolicy.retryDelayMillis(3) ?: -1L)

        // The last allowed attempt reports the failure instead of sleeping again.
        assertNull(CoreReloadPolicy.retryDelayMillis(CoreReloadPolicy.MAX_PREPARE_ATTEMPTS))
        assertNull(CoreReloadPolicy.retryDelayMillis(CoreReloadPolicy.MAX_PREPARE_ATTEMPTS + 1))
        assertNull(CoreReloadPolicy.retryDelayMillis(0))
        assertNull(CoreReloadPolicy.retryDelayMillis(-1))
    }

    private fun decide(
        hasService: Boolean = true,
        isRunning: Boolean,
        sameTunnelInterface: Boolean,
        startInFlight: Boolean,
        stopping: Boolean,
    ): CoreStartAction = CoreStartPolicy.decide(
        hasService = hasService,
        isRunning = isRunning,
        sameTunnelInterface = sameTunnelInterface,
        startInFlight = startInFlight,
        stopping = stopping,
    )
}
