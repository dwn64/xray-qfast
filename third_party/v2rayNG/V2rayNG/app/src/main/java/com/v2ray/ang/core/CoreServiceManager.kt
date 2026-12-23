package com.v2ray.ang.core

import android.app.Activity
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.ConnectivityManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import androidx.core.content.ContextCompat
import com.v2ray.ang.AppConfig
import com.v2ray.ang.contracts.IDialerService
import com.v2ray.ang.contracts.ServiceControl
import com.v2ray.ang.dto.ConnectionTestResult
import com.v2ray.ang.dto.OutboundTrafficStat
import com.v2ray.ang.dto.entities.ProfileItem
import com.v2ray.ang.enums.BrowserDialerMode
import com.v2ray.ang.extension.delay
import com.v2ray.ang.extension.isNotNullEmpty
import com.v2ray.ang.handler.MmkvManager
import com.v2ray.ang.handler.NotificationManager
import com.v2ray.ang.handler.SettingsManager
import com.v2ray.ang.handler.SpeedtestManager
import com.v2ray.ang.helper.MessageHelper
import com.v2ray.ang.service.DialerNativeService
import com.v2ray.ang.service.DialerWebviewService
import com.v2ray.ang.service.NetworkMonitor
import com.v2ray.ang.util.LogUtil
import com.v2ray.ang.util.Utils
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import libv2ray.CoreCallbackHandler
import libv2ray.CoreController
import libv2ray.ProcessFinder
import java.lang.ref.SoftReference
import java.net.InetSocketAddress
import java.util.concurrent.atomic.AtomicLong
import kotlin.coroutines.coroutineContext

object CoreServiceManager {

    private val coreController: CoreController = CoreNativeManager.newCoreController(CoreCallback())
    private val mMsgReceive = ReceiveMessageHandler()
    private var currentConfig: ProfileItem? = null
    private var processFinder: XrayProcessFinder? = null
    private var browserDialer: IDialerService? = null
    private var networkMonitor: NetworkMonitor? = null
    private val connectionTestScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    /**
     * Owns every coroutine this manager starts: the asynchronous core start, the handover
     * reload and its retries. The manager is the shared lifecycle owner of all three run
     * modes, so the scope lives here, and [stopCoreLoop] cancels its children before the
     * core is released so no queued start or reload can re-enter after teardown. Jobs that
     * must touch Android service state run on the main thread; the blocking config build
     * and DNS lookups hop to [Dispatchers.IO].
     */
    private val lifecycleScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val startGate = CoreStartGate()
    private var startJob: Job? = null
    private var reloadJob: Job? = null
    private var pendingReloadMonitor: NetworkMonitor? = null
    /** Guards [networkMonitor], [browserDialer], and [pendingReloadMonitor], which teardown and start/reload jobs share. */
    private val lifecycleLock = Any()

    /**
     * Serializes native core transitions (`stopLoop`, `startLoop`, browser dialer
     * reconcile) and pairs with [nativeGeneration] so a cancelled [installCore] can never stop a
     * newly started core or race with [stopCoreLoop].
     */
    private val nativeLock = Any()
    private val nativeGeneration = AtomicLong(0L)

    /** Set for the whole of [stopCoreLoop], so a start or reload never applies into teardown. */
    @Volatile
    private var isStopping = false

    @Volatile
    private var isReloading = false

    /** Whether [mMsgReceive] is currently registered by [ensureServiceReceiver]. */
    @Volatile
    private var receiverRegistered = false

    /** Tun descriptor the core was started with, null in the proxy only and root run modes. */
    private var currentVpnInterface: ParcelFileDescriptor? = null

    var serviceControl: SoftReference<ServiceControl>? = null
        set(value) {
            field = value
            val service = value?.get()?.getService()
            CoreNativeManager.initCoreEnv(service)
            if (service != null && processFinder == null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                processFinder = XrayProcessFinder(service)
                coreController.registerProcessFinder(processFinder)
            }
        }

    /**
     * Checks if the V2Ray service is running.
     * @return True if the service is running, false otherwise.
     */
    fun isRunning() = coreController.isRunning

    /**
     * True while a start or a handover reload is queued or running.
     *
     * The core start is asynchronous because config preparation may resolve domains on the
     * network, so the caller cannot infer "started" from [isRunning] alone. Services
     * use this to tell "a start is already in flight" from "a stale start lock".
     */
    fun isStartInFlight() = startGate.isInFlight() || isReloading

    /**
     * Gets the name of the currently running server.
     * @return The name of the running server.
     */
    fun getRunningServerName() = currentConfig?.remarks.orEmpty()

    /**
     * Refer to the official documentation for [registerReceiver](https://developer.android.com/reference/androidx/core/content/ContextCompat#registerReceiver(android.content.Context,android.content.BroadcastReceiver,android.content.IntentFilter,int):
     * `registerReceiver(Context, BroadcastReceiver, IntentFilter, int)`.
     * Starts the V2Ray core service.
     *
     * The command is accepted here and executed by a manager-owned job: building the config
     * and resolving outbound domains may block on the network, which must not happen on the
     * daemon main thread (it blocks `onStartCommand` and can ANR). A duplicate command is an
     * accepted no-op.
     *
     * @return True when the daemon owns, or is about to own, the core. False when this
     *   process cannot start it; the calling service then releases its own resources.
     */
    fun startCoreLoop(vpnInterface: ParcelFileDescriptor?): Boolean {
        val service = getService()
        val action = CoreStartPolicy.decide(
            hasService = service != null,
            isRunning = isRunning(),
            sameTunnelInterface = sameTunnelInterface(vpnInterface),
            startInFlight = isStartInFlight(),
            stopping = isStopping,
        )
        if (action != CoreStartAction.START) {
            if (action == CoreStartAction.REJECTED_NO_SERVICE) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Service is null")
            } else {
                LogUtil.i(AppConfig.TAG, "StartCore-Manager: Start command handled as $action")
            }
            return CoreStartPolicy.isAccepted(action)
        }
        service ?: return false

        // Main-thread prologue: the cheap Android state that must stay serialized with
        // stopCoreLoop(), which runs on the main thread as part of every service teardown.
        val token = startGate.begin()
        val expectedGeneration = nativeGeneration.get()
        currentVpnInterface = vpnInterface
        ensureServiceReceiver(service)
        startJob = lifecycleScope.launch {
            try {
                startCoreNow(service, vpnInterface, expectedGeneration)
            } catch (e: CancellationException) {
                // A stop/takeover cancelled this start; the new owner reports the outcome.
                throw e
            } catch (e: Exception) {
                onStartFailure(service, e)
            } finally {
                startGate.finish(token)
            }
        }
        return true
    }

    /**
     * Suspends until the accepted start settles and reports whether the core is running.
     *
     * Root mode installs its routing rules only after the core owns its listener, and the
     * core start is asynchronous, so it awaits this instead of assuming the old synchronous
     * ordering.
     */
    suspend fun awaitCoreStart(): Boolean {
        val job = startJob
        if (job != null && job != coroutineContext[Job]) {
            job.join()
        }
        return isRunning()
    }

    /**
     * Runs the start far enough that the core owns its listener.
     *
     * Nothing after [prepareCore] may run before it returns.
     */
    @Throws(Exception::class)
    private suspend fun startCoreNow(
        service: Service,
        vpnInterface: ParcelFileDescriptor?,
        expectedGeneration: Long,
    ) {
        coroutineContext.ensureActive()
        val plan = withContext(Dispatchers.IO) { prepareCore(service, vpnInterface) }
        // Teardown may have started while the plan was built.
        coroutineContext.ensureActive()
        installCore(service, plan, expectedGeneration)
        coroutineContext.ensureActive()
        // Post-start bookkeeping only: the core is already running, so a failure here is
        // logged instead of being reported as a start failure that would stop the tunnel.
        try {
            startNetworkMonitor(service)
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_SUCCESS, "")
            NotificationManager.startSpeedNotification()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to finish core start bookkeeping", e)
        }
        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core started successfully")
    }

    /**
     * Builds everything the native start needs.
     *
     * Blocking by design and only called on an IO dispatcher: building the config may
     * resolve outbound server domains.
     */
    @Throws(Exception::class)
    private fun prepareCore(service: Service, vpnInterface: ParcelFileDescriptor?): CoreStartPlan {
        val guid = MmkvManager.getSelectServer() ?: error("No server selected")
        val config = MmkvManager.decodeServerConfig(guid) ?: error("Failed to decode server config")

        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Preparing core loop for ${config.remarks}")
        val result = CoreConfigManager.getV2rayConfig(service, guid)
        LogUtil.d(AppConfig.TAG, result.content)
        if (!result.status) {
            error(result.errorMessage.ifBlank { "Failed to get V2Ray config" })
        }

        var tunFd = vpnInterface?.fd ?: 0
        if (SettingsManager.isUsingHevTun()) {
            tunFd = 0
        }
        val dialerMode = BrowserDialerMode.from(config.browserDialerMode)
        val dialerAddr = if (dialerMode != null) {
            "127.0.0.1:${Utils.findRandomFreePort()}"
        } else {
            ""
        }

        return CoreStartPlan(config, result.content, tunFd, dialerMode, dialerAddr)
    }

    /**
     * Applies [plan] to the native core and the notification.
     *
     * The native swap runs on IO, wrapped in [NonCancellable] so a teardown that cancels the
     * job cannot interrupt `stopLoop`/`startLoop` half way. If the job was cancelled while
     * the swap was running, the started core is stopped again instead of being leaked to a
     * service that is already gone.
     */
    @Throws(Exception::class)
    private suspend fun installCore(service: Service, plan: CoreStartPlan, expectedGeneration: Long) {
        currentConfig = plan.config
        // Foreground notification with the profile title before any native work.
        NotificationManager.showNotification(plan.config)

        val owner = coroutineContext[Job]
        withContext(NonCancellable + Dispatchers.IO) {
            synchronized(nativeLock) {
                if ((owner != null && !owner.isActive) || isStopping || nativeGeneration.get() != expectedGeneration) {
                    throw CancellationException("core start cancelled before native swap")
                }
                if (plan.dialerAddr.isNotNullEmpty()) {
                    CoreNativeManager.reconcileBrowserDialer(plan.dialerAddr)
                }
                coreController.stopLoop()
                coreController.startLoop(plan.configContent, plan.tunFd)
                if ((owner != null && !owner.isActive) || isStopping || nativeGeneration.get() != expectedGeneration) {
                    LogUtil.w(AppConfig.TAG, "StartCore-Manager: Start cancelled during native start, stopping the core again")
                    coreController.stopLoop()
                    throw CancellationException("core start cancelled by teardown")
                }
            }
        }

        if (!isRunning()) {
            error("Core failed to start")
        }

        val previousDialer = synchronized(lifecycleLock) {
            browserDialer?.also { browserDialer = null }
        }
        previousDialer?.stop()
        when (plan.dialerMode) {
            BrowserDialerMode.OKHTTP -> {
                val dialer = DialerNativeService()
                synchronized(lifecycleLock) { browserDialer = dialer }
                dialer.start(service, plan.dialerAddr)
            }

            BrowserDialerMode.WEBVIEW -> {
                val dialer = DialerWebviewService()
                synchronized(lifecycleLock) { browserDialer = dialer }
                dialer.start(service, plan.dialerAddr)
            }

            else -> {}
        }

    }

    /**
     * Stops the V2Ray core service.
     * Unregisters broadcast receivers, stops notifications, and shuts down plugins.
     * @return True if the core was stopped successfully, false otherwise.
     */
    fun stopCoreLoop(): Boolean {
        isStopping = true
        nativeGeneration.incrementAndGet()
        try {
            // Prevent new work before releasing dependencies: a job suspended in network
            // preparation must not apply its plan after teardown, and a cancelled native swap
            // stops its core again before releasing nativeLock.
            startGate.cancelAll()
            lifecycleScope.coroutineContext.cancelChildren()
            connectionTestScope.coroutineContext.cancelChildren()

            val service = getService() ?: return false

            synchronized(lifecycleLock) {
                pendingReloadMonitor = null
                networkMonitor?.unregister()
                networkMonitor = null
            }
            currentVpnInterface = null

            synchronized(nativeLock) {
                if (isRunning()) {
                    // Stop synchronously: a still-running old core would otherwise be moved
                    // onto the next profile's landing/chain by the new configuration.
                    try {
                        coreController.stopLoop()
                    } catch (e: Exception) {
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to stop V2Ray loop", e)
                    }
                }

                // Close existing browser dialer
                CoreNativeManager.reconcileBrowserDialer("")
            }
            val dialer = synchronized(lifecycleLock) {
                browserDialer?.also { browserDialer = null }
            }
            dialer?.stop()

            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_STOP_SUCCESS, "")
            NotificationManager.cancelNotification()

            unregisterServiceReceiver(service)

            return true
        } finally {
            isStopping = false
        }
    }

    /**
     * Subscribes to upstream network changes for whichever run mode is active.
     * All three services share this manager, so the tunnel recovers from a handover in proxy only
     * and root mode as well, not just behind the VPN interface.
     */
    private fun startNetworkMonitor(service: Service) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return

        val connectivity = service.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        synchronized(lifecycleLock) {
            if (networkMonitor != null || isStopping) return
            networkMonitor = NetworkMonitor(
                connectivity = connectivity,
                onUnderlyingNetworksChanged = { networks -> serviceControl?.get()?.setUnderlyingNetworks(networks) },
                onHandover = { monitor -> requestReload(monitor) },
            ).also { it.register() }
        }
    }

    /**
     * Queues a handover reload, one at a time: if a handover arrives while a reload is active,
     * coalesce it into [pendingReloadMonitor] so the latest network switch is applied once the
     * in-flight reload settles.
     */
    private fun requestReload(monitor: NetworkMonitor) {
        synchronized(lifecycleLock) {
            if (isStopping || networkMonitor !== monitor) return
            if (reloadJob?.isActive == true) {
                pendingReloadMonitor = monitor
                return
            }
            pendingReloadMonitor = null
            reloadJob = lifecycleScope.launch {
                try {
                    var currentMonitor: NetworkMonitor? = monitor
                    while (currentMonitor != null) {
                        reloadCore(currentMonitor)
                        currentMonitor = synchronized(lifecycleLock) {
                            val next = pendingReloadMonitor
                            pendingReloadMonitor = null
                            if (next != null && !isStopping && networkMonitor === next) next else null
                        }
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // The old core is already stopped once the swap starts, so a failed native
                    // start must tear down the foreground service / VPN interface instead of
                    // leaving a zombie TUN blackholing all traffic.
                    val service = getService()
                    if (service != null && !isRunning()) {
                        onStartFailure(service, e)
                    } else {
                        val message = e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
                        LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to reload core: $message", e)
                        if (service != null) {
                            MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
                        }
                    }
                }
            }
        }
    }

    /**
     * Restarts the core in place after the upstream network changed: the service, the notification
     * and the VPN interface all stay up, so nothing of this is visible.
     *
     * The config is rebuilt on purpose, outbound server domains are resolved while building it and
     * an address resolved on a network that is gone can be unusable on the new one.
     *
     * The next config is prepared *before* the running core is stopped:
     * a handover that cannot rebuild its config (no usable network) must
     * keep the working tunnel instead of leaving the VPN interface and notification up with a
     * stopped core, which is what the user sees as the VPN turning itself off. Preparation is
     * retried with backoff while the old core keeps running.
     */
    private suspend fun reloadCore(monitor: NetworkMonitor) {
        if (!CoreReloadPolicy.shouldApplyHandover(
                monitorIsCurrent = synchronized(lifecycleLock) { networkMonitor === monitor },
                isRunning = isRunning(),
                stopping = isStopping,
            )
        ) {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Dropped stale or stopped handover reload")
            return
        }
        if (isReloading) return
        val service = getService() ?: return
        val expectedGeneration = nativeGeneration.get()

        isReloading = true
        try {
            connectionTestScope.coroutineContext.cancelChildren()
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core reload start...")

            var attempt = 0
            while (true) {
                attempt++
                val plan = try {
                    withContext(Dispatchers.IO) { prepareCore(service, currentVpnInterface) }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    val message = e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
                    val retryIn = CoreReloadPolicy.retryDelayMillis(attempt)
                    if (retryIn == null || !isRunning() || isStopping) {
                        // Keep whatever is running: a failed refresh must not stop the tunnel.
                        LogUtil.e(
                            AppConfig.TAG,
                            "StartCore-Manager: Failed to prepare core reload (attempt $attempt), keeping the running core: $message",
                            e,
                        )
                        return
                    }
                    LogUtil.w(
                        AppConfig.TAG,
                        "StartCore-Manager: Reload attempt $attempt failed, retrying in ${retryIn}ms: $message",
                    )
                    delay(retryIn)
                    coroutineContext.ensureActive()
                    if (!CoreReloadPolicy.shouldApplyHandover(
                            monitorIsCurrent = synchronized(lifecycleLock) { networkMonitor === monitor },
                            isRunning = isRunning(),
                            stopping = isStopping,
                        )
                    ) {
                        LogUtil.i(AppConfig.TAG, "StartCore-Manager: Reload cancelled while retrying")
                        return
                    }
                    continue
                }

                // The next config is ready: only now may the old core be replaced.
                installCore(service, plan, expectedGeneration)
                NotificationManager.startSpeedNotification()
                LogUtil.i(AppConfig.TAG, "StartCore-Manager: Core reload finished")
                return
            }
        } finally {
            isReloading = false
        }
    }

    /**
     * Reports a failed asynchronous start and releases the service that started it.
     *
     * The setup already established the run mode's resources (VPN interface, foreground
     * notification), so a failure has to stop that instance instead of leaving it with no
     * core. The explicit stop also cancels the platform's sticky restart, so a failed start
     * cannot loop.
     */
    private fun onStartFailure(service: Service, e: Exception) {
        val message = e.message?.takeUnless { it.isBlank() } ?: e.javaClass.simpleName
        LogUtil.e(AppConfig.TAG, "StartCore-Manager: Core start failed: $message", e)
        MessageHelper.sendMsg2UI(service, AppConfig.MSG_STATE_START_FAILURE, message)
        NotificationManager.cancelNotification()

        val control = serviceControl?.get()
        if (control != null && control.getService() === service) {
            control.stopService()
        } else {
            service.stopSelf()
        }
    }

    /**
     * Queries and resets all outbound traffic counters in one core call.
     * Go side format: tag,direction,value;tag,direction,value;
     */
    fun queryAllOutboundTrafficStats(): List<OutboundTrafficStat> {
        // The stats manager is gone once the core stops, querying it then reaches into freed state.
        if (!isRunning()) return emptyList()

        val payload = coreController.queryAllOutboundTrafficStats()

        val result = ArrayList<OutboundTrafficStat>()

        payload.split(';').forEach { entry ->
            if (entry.isBlank()) return@forEach

            val parts = entry.split(',', limit = 3)
            if (parts.size != 3) return@forEach

            val value = parts[2].toLongOrNull() ?: return@forEach

            result.add(
                OutboundTrafficStat(
                    tag = parts[0],
                    direction = parts[1],
                    value = value,
                )
            )
        }
//        LogUtil.d(AppConfig.TAG, "Queried outbound traffic stats: $result")
        return result
    }

    /**
     * Measures the connection delay for the current V2Ray configuration.
     * Tests with primary URL first, then falls back to alternative URL if needed.
     * Also fetches remote IP information if the delay test was successful.
     */
    private fun measureV2rayDelay(requestId: String) {
        val service = getService() ?: return
        if (!isRunning() || isReloading) {
            MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
            return
        }

        connectionTestScope.coroutineContext.cancelChildren()
        connectionTestScope.launch {
            var time = -1L
            var errorStr = ""

            try {
                time = coreController.measureDelay(SettingsManager.getDelayTestUrl())
            } catch (e: Exception) {
                LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                errorStr = e.message?.substringAfter("\":").orEmpty()
            }
            if (time == -1L) {
                ensureActive()
                try {
                    time = coreController.measureDelay(SettingsManager.getDelayTestUrl(true))
                } catch (e: Exception) {
                    LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to measure delay", e)
                    errorStr = e.message?.substringAfter("\":").orEmpty()
                }
            }

            ensureActive()
            val initialResult = ConnectionTestResult(
                delayMillis = time,
                errorMessage = errorStr,
                country = null,
                ipAddress = null,
            )
            withContext(Dispatchers.Main.immediate) {
                if (isRunning()) {
                    MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_RESULT, initialResult, requestId)
                } else {
                    MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
                    return@withContext
                }
            }

            if (time >= 0) {
                val endpoint = SpeedtestManager.getRemoteIPInfo()
                if (endpoint != null && (endpoint.country != null || endpoint.ipAddress != null)) {
                    ensureActive()
                    val fullResult = ConnectionTestResult(
                        delayMillis = time,
                        errorMessage = errorStr,
                        country = endpoint.country,
                        ipAddress = endpoint.ipAddress,
                    )
                    withContext(Dispatchers.Main.immediate) {
                        if (isRunning()) {
                            MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_RESULT, fullResult, requestId)
                        }
                    }
                }
            }
        }.invokeOnCompletion { cause ->
            if (cause is CancellationException) {
                MessageHelper.sendMsg2UI(service, AppConfig.MSG_MEASURE_DELAY_CANCEL, "", requestId)
            }
        }
    }

    /**
     * True when [requested] is the tunnel descriptor the running core was started with.
     *
     * Both are null in proxy-only and root mode. The VPN service passes the descriptor it
     * established; a re-established interface is a different descriptor, so a command that
     * carries it must not be treated as a duplicate of the running core.
     */
    private fun sameTunnelInterface(requested: ParcelFileDescriptor?): Boolean {
        val running = currentVpnInterface
        if (requested == null || running == null) return requested == null && running == null
        return requested === running
    }

    private fun ensureServiceReceiver(service: Service) {
        if (receiverRegistered) return
        val mFilter = IntentFilter(AppConfig.BROADCAST_ACTION_SERVICE)
        mFilter.addAction(Intent.ACTION_SCREEN_ON)
        mFilter.addAction(Intent.ACTION_SCREEN_OFF)
        mFilter.addAction(Intent.ACTION_USER_PRESENT)
        ContextCompat.registerReceiver(service, mMsgReceive, mFilter, Utils.receiverFlags())
        receiverRegistered = true
    }

    private fun unregisterServiceReceiver(service: Service) {
        if (!receiverRegistered) return
        receiverRegistered = false
        try {
            service.unregisterReceiver(mMsgReceive)
        } catch (e: Exception) {
            LogUtil.e(AppConfig.TAG, "StartCore-Manager: Failed to unregister receiver", e)
        }
    }

    /**
     * Gets the current service instance.
     * @return The current service instance, or null if not available.
     */
    private fun getService(): Service? {
        return serviceControl?.get()?.getService()
    }

    /** Everything a core start needs, produced off the main thread because it may hit the network. */
    private class CoreStartPlan(
        val config: ProfileItem,
        val configContent: String,
        val tunFd: Int,
        val dialerMode: BrowserDialerMode?,
        val dialerAddr: String,
    )

    /**
     * Core callback handler implementation for handling V2Ray core events.
     * Handles startup, shutdown, socket protection, and status emission.
     */
    private class CoreCallback : CoreCallbackHandler {
        /**
         * Called when V2Ray core starts up.
         * @return 0 for success, any other value for failure.
         */
        override fun startup(): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback startup")
            return 0
        }

        /**
         * Called when V2Ray core shuts down.
         * @return 0 for success, any other value for failure.
         */
        override fun shutdown(): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback shutdown")
            return 0
        }

        /**
         * Called when V2Ray core emits status information.
         * @param l Status code.
         * @param s Status message.
         * @return Always returns 0.
         */
        override fun onEmitStatus(l: Long, s: String?): Long {
            LogUtil.i(AppConfig.TAG, "StartCore-Manager: CoreCallback onEmitStatus $s")
            return 0
        }
    }

    /**
     * Process finder implementation for Xray core.
     * Uses ConnectivityManager to find the owning UID of a connection based on network parameters.
     */
    private class XrayProcessFinder(context: Context) : ProcessFinder {
        private val cm: ConnectivityManager? = context.getSystemService(ConnectivityManager::class.java)

        override fun findProcessByConnection(network: String, srcIP: String, srcPort: Long, destIP: String, destPort: Long): Long {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1L
            if (cm == null) return -1L
            val proto = when (network) {
                "tcp" -> OsConstants.IPPROTO_TCP
                "udp" -> OsConstants.IPPROTO_UDP
                else -> return -1L
            }

            if (destIP.isBlank() || destPort == 0L) {
                LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to :$destPort, (no dest)")
                return -1L
            }

            return try {
                val uid = cm.getConnectionOwnerUid(
                    proto,
                    InetSocketAddress(srcIP, srcPort.toInt()),
                    InetSocketAddress(destIP, destPort.toInt())
                ).toLong()
                LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to $destIP:$destPort, uid=$uid")
                //LogUtil.d(AppConfig.TAG, "ProcessFinder: Find $network connection from $srcIP:$srcPort to $destIP:$destPort, uid=$uid,${PackageUidResolver.uidToPackageName(uid.toString())}")

                uid
            } catch (_: Exception) {
                -1L
            }
        }
    }

    /**
     * Broadcast receiver for handling messages sent to the service.
     * Handles registration, service control, and screen events.
     */
    private class ReceiveMessageHandler : BroadcastReceiver() {
        /**
         * Handles received broadcast messages.
         * Processes service control messages and screen state changes.
         * @param ctx The context in which the receiver is running.
         * @param intent The intent being received.
         */
        override fun onReceive(ctx: Context?, intent: Intent?) {
            val serviceControl = serviceControl?.get() ?: return
            when (intent?.getIntExtra("key", 0)) {
                AppConfig.MSG_REGISTER_CLIENT -> {
                    if (isRunning()) {
                        MessageHelper.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_RUNNING, "")
                    } else {
                        MessageHelper.sendMsg2UI(serviceControl.getService(), AppConfig.MSG_STATE_NOT_RUNNING, "")
                    }
                }

                AppConfig.MSG_UNREGISTER_CLIENT -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_START -> {
                    // nothing to do
                }

                AppConfig.MSG_STATE_STOP -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Stop service")
                    serviceControl.stopService()
                }

                AppConfig.MSG_STATE_RESTART -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Restart service")
                    // The UI and daemon run in separate processes, so acknowledge the active
                    // daemon before stopping it instead of relying on possibly stale UI state.
                    if (isOrderedBroadcast) resultCode = Activity.RESULT_OK

                    val pendingResult = goAsync()
                    CoroutineScope(Dispatchers.Main).launch {
                        try {
                            serviceControl.stopService()
                            delay(500L)
                            LauncherManager.startService(serviceControl.getService())
                        } finally {
                            pendingResult.finish()
                        }
                    }
                }

                AppConfig.MSG_MEASURE_DELAY -> {
                    if (isOrderedBroadcast) resultCode = Activity.RESULT_OK
                    measureV2rayDelay(intent.getStringExtra("content").orEmpty())
                }
            }

            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen off")
                    NotificationManager.stopSpeedNotification()
                }

                Intent.ACTION_SCREEN_ON -> {
                    LogUtil.i(AppConfig.TAG, "StartCore-Manager: Screen on")
                    NotificationManager.startSpeedNotification()
                }
            }
        }
    }
}
