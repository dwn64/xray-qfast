package com.v2ray.ang.core

import java.util.concurrent.atomic.AtomicInteger

/**
 * Pure lifecycle decisions for the daemon core.
 *
 * [CoreServiceManager] is the shared lifecycle owner of the VPN, proxy-only and root run
 * modes, so the rules that decide whether a start command runs, duplicates or is refused
 * live here, away from Android and native state, and are covered by JVM tests.
 */

/** What a start command reaching [CoreServiceManager.startCoreLoop] must do. */
enum class CoreStartAction {
    /** Start a new core; the caller observes [CoreServiceManager.awaitCoreStart]. */
    START,

    /** The same core is already running: idempotent no-op, reported as accepted. */
    ALREADY_RUNNING,

    /** A start or a handover reload is in flight: idempotent no-op, reported as accepted. */
    ALREADY_STARTING,

    /** Teardown is in progress: never start a core into a service that is being released. */
    REJECTED_STOPPING,

    /** A core started for another tunnel/mode is running: refuse instead of adopting it. */
    REJECTED_RUNNING_OTHER_TUNNEL,

    /** No service instance in this process: nothing to start. */
    REJECTED_NO_SERVICE,
}

object CoreStartPolicy {

    /**
     * Decides what a start command must do.
     *
     * A second equivalent command is an accepted no-op because it must leave exactly one
     * core, tunnel and notification loop. A command that does not describe the running
     * core (another run mode, or a tunnel interface established after the core started) is
     * refused: adopting it would leave the old interface and the new core handed to the
     * caller's failure handling.
     *
     * @param hasService A service instance (one of the three run modes) exists.
     * @param isRunning The native core is running.
     * @param sameTunnelInterface The requested descriptor is the one the running core owns.
     * @param startInFlight A start or reload job is already queued or running.
     * @param stopping Teardown of the service and core is in progress.
     */
    fun decide(
        hasService: Boolean,
        isRunning: Boolean,
        sameTunnelInterface: Boolean,
        startInFlight: Boolean,
        stopping: Boolean,
    ): CoreStartAction = when {
        !hasService -> CoreStartAction.REJECTED_NO_SERVICE
        stopping -> CoreStartAction.REJECTED_STOPPING
        isRunning && !sameTunnelInterface -> CoreStartAction.REJECTED_RUNNING_OTHER_TUNNEL
        isRunning -> CoreStartAction.ALREADY_RUNNING
        startInFlight -> CoreStartAction.ALREADY_STARTING
        else -> CoreStartAction.START
    }

    /** True when the daemon owns, or is about to own, the core for this command. */
    fun isAccepted(action: CoreStartAction): Boolean = when (action) {
        CoreStartAction.START,
        CoreStartAction.ALREADY_RUNNING,
        CoreStartAction.ALREADY_STARTING,
        -> true

        CoreStartAction.REJECTED_STOPPING,
        CoreStartAction.REJECTED_RUNNING_OTHER_TUNNEL,
        CoreStartAction.REJECTED_NO_SERVICE,
        -> false
    }
}

/**
 * Gate around the asynchronous core start.
 *
 * The start runs on a job so network preparation never blocks the main thread, so a
 * cancelled start can still be executing when its replacement is accepted. Clearing the
 * in-flight flag from [finish] unconditionally would let that stale job hide the new one
 * from [CoreStartPolicy] and admit a third, concurrent start; the generation token makes
 * only the current owner able to clear it.
 */
class CoreStartGate {
    private val generation = AtomicInteger(0)

    @Volatile
    private var inFlight = false

    /** Marks a start as in flight and returns the token that must be passed to [finish]. */
    fun begin(): Int {
        val token = generation.incrementAndGet()
        inFlight = true
        return token
    }

    /** Clears the flag only when [token] still owns the gate. */
    fun finish(token: Int) {
        if (generation.get() == token) inFlight = false
    }

    /** Invalidates the in-flight job and clears the gate; a later [finish] is a no-op. */
    fun cancelAll() {
        generation.incrementAndGet()
        inFlight = false
    }

    fun isInFlight(): Boolean = inFlight
}

/** Bounded retry schedule for a network handover whose reload preparation failed. */
object CoreReloadPolicy {

    /** Attempts (including the first one) before the reload gives up and keeps the core. */
    const val MAX_PREPARE_ATTEMPTS = 4

    private const val BASE_DELAY_MS = 2_000L
    private const val MAX_DELAY_MS = 30_000L

    /**
     * True only for the handover the manager still owns and can act on. A handover that
     * arrives after the monitor was unregistered must not reload a core that teardown is
     * about to release.
     */
    fun shouldApplyHandover(
        monitorIsCurrent: Boolean,
        isRunning: Boolean,
        stopping: Boolean,
    ): Boolean = monitorIsCurrent && isRunning && !stopping

    /**
     * Delay before retrying after [attempt] failed to prepare the next core, or null when
     * [attempt] was the last allowed one. Retries keep the running core alive: a handover
     * that cannot rebuild its config must not turn a working tunnel into a stopped one.
     */
    fun retryDelayMillis(attempt: Int): Long? = when {
        attempt < 1 -> null
        attempt >= MAX_PREPARE_ATTEMPTS -> null
        else -> (BASE_DELAY_MS shl (attempt - 1)).coerceAtMost(MAX_DELAY_MS)
    }
}
