package cn.mcloud.mclash.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.provider.Settings
import android.util.Log
import androidx.core.content.ContextCompat
import cn.mcloud.mclash.core.CoreNative
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class MclashVpnService : VpnService() {
    private var foreground = false
    private val bindFailureLogged = AtomicBoolean(false)
    private val connectivity by lazy { getSystemService(ConnectivityManager::class.java) }
    private val physicalCaps = HashMap<Network, NetworkCapabilities>()
    private val losingUntil = HashMap<Network, Long>()
    private val handler = Handler(Looper.getMainLooper())

    @Volatile
    private var preferredNetwork: Network? = null
    private var lastPhysical: Network? = null
    @Volatile
    private var preferredLost = false

    /// 网络切换后的重连延迟：等系统完成 make-before-break 再关闭旧连接。
    private val networkReset = Runnable {
        if (CoreNative.stateOf(CoreNative.vpnStatus()) == "running") {
            val result = CoreNative.resetNetwork()
            val json = runCatching { JSONObject(result) }.getOrNull()
            Log.i(
                TAG,
                "vpn_network_reset ok=${json?.optBoolean("ok", false)} " +
                    "closed=${json?.optInt("closed", 0)} " +
                    "udp_cleared=${json?.optBoolean("udp_cleared", false)}",
            )
        }
    }

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            Log.i(TAG, "vpn_network_available")
            refreshUnderlying("available")
        }

        override fun onLosing(network: Network, maxMsToLive: Int) {
            Log.i(TAG, "vpn_network_losing ms=$maxMsToLive")
            synchronized(physicalCaps) {
                losingUntil[network] = SystemClock.elapsedRealtime() + maxMsToLive
            }
            refreshUnderlying("losing")
        }

        override fun onLost(network: Network) {
            Log.i(TAG, "vpn_network_lost")
            if (network == preferredNetwork) {
                preferredLost = true
            }
            synchronized(physicalCaps) {
                physicalCaps.remove(network)
                losingUntil.remove(network)
            }
            refreshUnderlying("lost")
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            synchronized(physicalCaps) { physicalCaps[network] = caps }
            refreshUnderlying("capabilities")
        }
    }

    override fun onCreate() {
        super.onCreate()
        currentInstance = this
        ensureChannel()
        logSystemFlags("create")
        VpnProtector.bind(this)
        runCatching {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_FOREGROUND)
                .build()
            connectivity.registerNetworkCallback(request, networkCallback)
        }
    }

    internal fun protectFd(fd: Int): Boolean {
        val protected = runCatching { protect(fd) }.getOrDefault(false)
        if (!protected) {
            return false
        }
        val network = preferredNetwork ?: return true
        val bound = runCatching {
            val pfd = ParcelFileDescriptor.adoptFd(fd)
            try {
                network.bindSocket(pfd.fileDescriptor)
            } finally {
                pfd.detachFd()
            }
        }
        if (bound.isFailure && bindFailureLogged.compareAndSet(false, true)) {
            Log.i(TAG, "vpn_bind_network_fail ${bound.exceptionOrNull()?.javaClass?.simpleName}")
        }
        return true
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopRequested = true
                lifecycle.execute { stopVpnInternal(true) }
                return START_NOT_STICKY
            }
            else -> {
                val systemRestart = intent == null || intent.action == SERVICE_INTERFACE
                Log.i(TAG, "vpn_start_request system=$systemRestart")
                logSystemFlags("start_command")
                if (CoreNative.stateOf(CoreNative.vpnStatus()) == "running") {
                    CoreBootstrap.setVpnDesired(this, true)
                    startForegroundCompat()
                    return START_STICKY
                }
                if (!startForegroundCompat()) {
                    synchronized(resultLock) {
                        lastStartFailure = failureJson("foreground")
                    }
                    stopSelf()
                    return START_NOT_STICKY
                }
                if (!starting) {
                    starting = true
                    stopRequested = false
                    synchronized(resultLock) { lastStartFailure = null }
                    lifecycle.execute { startVpnInternal() }
                }
                return START_STICKY
            }
        }
    }

    private fun startVpnInternal() {
        var coreStartedByUs = false
        try {
            if (stopRequested) {
                failStart("cancelled")
                return
            }
            if (CoreNative.stateOf(CoreNative.vpnStatus()) == "running") {
                CoreBootstrap.setVpnDesired(this, true)
                return
            }
            if (prepare(this) != null) {
                failStart("consent_required")
                return
            }
            // Debug-only：拉长启动窗口，用于验证 starting 中 stopCore/logout 的竞态。
            if (BuildConfig.DEBUG && File(filesDir, "delay_vpn_start").isFile) {
                Log.i(TAG, "vpn_start_delay")
                Thread.sleep(3_000)
            }
            if (stopRequested) {
                failStart("cancelled")
                return
            }
            val coreWasRunning = CoreBootstrap.isRunning()
            val coreCode = ensureCoreCode()
            if (coreCode != null) {
                // no_profile 等原始 code 透传给 UI，便于显示“请先登录并同步订阅”。
                failStart(coreCode)
                return
            }
            coreStartedByUs = !coreWasRunning && CoreBootstrap.isRunning()
            if (CoreBootstrap.failureInjected(this, "vpn_start")) {
                failStart("injected", coreStartedByUs)
                return
            }
            if (stopRequested) {
                failStart("cancelled", coreStartedByUs)
                return
            }
            val builder = Builder()
                .setSession("Mclash")
                .setMtu(MTU)
                .addAddress(TUN_IP, 32)
                .addRoute("0.0.0.0", 1)
                .addRoute("128.0.0.0", 1)
                .addAddress(TUN_IP6, 64)
                // IPv6 全域路由进 TUN：栈当前只终结 IPv4，v6 包在此被丢弃，
                // 避免应用绕过 VPN 直连 IPv6 造成泄漏（Happy Eyeballs 会回落 IPv4）。
                .addRoute("::", 0)
                .addDnsServer(DNS_IP)
            runCatching { builder.addDisallowedApplication(packageName) }
                .onFailure { Log.i(TAG, "vpn_exclude_self_fail") }
            val pfd: ParcelFileDescriptor? = runCatching { builder.establish() }.getOrNull()
            if (pfd == null) {
                failStart("establish", coreStartedByUs)
                return
            }
            if (stopRequested) {
                runCatching { pfd.close() }
                failStart("cancelled", coreStartedByUs)
                return
            }
            val fd = pfd.detachFd()
            val result = CoreNative.startVpn(fd)
            val json = runCatching { JSONObject(result) }.getOrNull()
            val ok = json?.optBoolean("ok", false) == true
            if (!ok) {
                val code = json?.optString("code", "start").orEmpty()
                if (code == "already_running") {
                    CoreBootstrap.setVpnDesired(this, true)
                    return
                }
                failStart(if (code.isEmpty()) "start" else code, coreStartedByUs)
                return
            }
            CoreBootstrap.setVpnDesired(this, true)
            synchronized(resultLock) { lastStartFailure = null }
            refreshUnderlying("start")
            logSystemFlags("started")
            Log.i(TAG, "vpn_start_ok mtu=$MTU")
        } catch (error: Throwable) {
            Log.i(TAG, "vpn_start_exception ${error.javaClass.simpleName}")
            failStart("exception", coreStartedByUs)
        } finally {
            starting = false
        }
    }

    /// 返回 null 表示核心已就绪；否则返回失败 code（no_profile/injected/...）。
    private fun ensureCoreCode(): String? {
        val result = CoreBootstrap.ensureRunning(this)
        val json = runCatching { JSONObject(result) }.getOrNull()
        if (json?.optBoolean("ok", false) == true) {
            return null
        }
        val code = json?.optString("code", "").orEmpty().ifEmpty { "core_not_ready" }
        Log.i(TAG, "vpn_core_start_fail code=$code")
        return code
    }

    private fun failStart(code: String, stopCore: Boolean = false) {
        synchronized(resultLock) { lastStartFailure = failureJson(code) }
        CoreBootstrap.setVpnDesired(this, false)
        preferredNetwork = null
        lastPhysical = null
        preferredLost = false
        runCatching { setUnderlyingNetworks(null) }
        if (foreground) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            foreground = false
        }
        if (stopCore) {
            runCatching { CoreNative.stopCore() }
        }
        Log.i(TAG, "vpn_start_fail code=$code")
        stopSelf()
    }

    private fun logSystemFlags(reason: String) {
        val (alwaysOn, lockdown) = systemFlags()
        Log.i(TAG, "vpn_system_flags reason=$reason always_on=$alwaysOn lockdown=$lockdown")
    }

    private fun stopVpnInternal(explicit: Boolean): Boolean {
        handler.removeCallbacks(networkReset)
        val result = CoreNative.stopVpn()
        val json = runCatching { JSONObject(result) }.getOrNull()
        val ok = json?.optBoolean("ok", false) == true
        val code = json?.optString("code", "").orEmpty()
        val stopped = ok || code == "not_running"
        Log.i(TAG, if (stopped) "vpn_stop_ok" else "vpn_stop_fail code=$code")
        if (!stopped) {
            synchronized(resultLock) { lastStopFailure = failureJson(code.ifEmpty { "stop" }) }
            return false
        }
        if (explicit) {
            CoreBootstrap.setVpnDesired(this, false)
        }
        preferredNetwork = null
        lastPhysical = null
        preferredLost = false
        runCatching { setUnderlyingNetworks(null) }
        if (foreground) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            foreground = false
        }
        if (explicit) {
            // VpnService.isAlwaysOn() 是系统公开 API，不依赖 secure setting 读取权限。
            val forced = BuildConfig.DEBUG && File(filesDir, "failure_force_always_on").isFile
            notifyAlwaysOnConflict(this, isAlwaysOn() || forced)
        }
        stopSelf()
        return true
    }

    override fun onRevoke() {
        Log.i(TAG, "vpn_revoked")
        stopRequested = true
        runCatching {
            lifecycle.execute {
                val stopped = stopVpnInternal(true)
                if (stopped) {
                    val core = CoreNative.stopCore()
                    val ok = runCatching { JSONObject(core).optBoolean("ok", false) }.getOrDefault(false)
                    Log.i(TAG, "vpn_revoke_core_stopped ok=$ok")
                }
            }
        }
    }

    override fun onDestroy() {
        handler.removeCallbacks(networkReset)
        runCatching { connectivity.unregisterNetworkCallback(networkCallback) }
        val isCurrent = currentInstance === this
        if (isCurrent) {
            // 摘除实例与清零缓存由 clearSystemFlags 在同一把锁内原子完成，
            // 避免并发 systemFlags 读取在清零后回写 stale true。
            clearSystemFlags("destroy")
            stopRequested = true
            runCatching {
                lifecycle.execute { stopVpnInternal(false) }
            }.onFailure { Log.i(TAG, "vpn_destroy_cleanup_fail ${it.javaClass.simpleName}") }
            VpnProtector.bind(null)
        } else {
            Log.i(TAG, "vpn_destroy_stale_instance")
        }
        super.onDestroy()
    }

    private fun refreshUnderlying(event: String) {
        val chosen = choosePhysicalNetwork()
        val label = synchronized(physicalCaps) {
            chosen?.let { network ->
                when {
                    physicalCaps[network]?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true -> "wifi"
                    physicalCaps[network]?.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) == true -> "ethernet"
                    physicalCaps[network]?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true -> "cellular"
                    else -> "other"
                }
            } ?: "none"
        }
        runCatching {
            if (chosen != null) setUnderlyingNetworks(arrayOf(chosen)) else setUnderlyingNetworks(null)
        }
        preferredNetwork = chosen
        if (chosen != null) {
            val previous = lastPhysical
            val returned = preferredLost
            lastPhysical = chosen
            preferredLost = false
            if ((previous != null && previous != chosen) || returned) {
                handler.removeCallbacks(networkReset)
                handler.postDelayed(networkReset, HANDOVER_DEBOUNCE_MS)
                Log.i(TAG, "vpn_network_handover")
            }
        }
        Log.i(
            TAG,
            "vpn_underlying event=$event transport=$label " +
                "count=${synchronized(physicalCaps) { physicalCaps.size }}",
        )
    }

    private fun choosePhysicalNetwork(): Network? {
        var pick: Network? = null
        var pickRank = Int.MIN_VALUE
        val now = SystemClock.elapsedRealtime()
        synchronized(physicalCaps) {
            for ((network, caps) in physicalCaps) {
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                    continue
                }
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
                    continue
                }
                val baseRank = when {
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 3
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 2
                    caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 1
                    else -> 0
                }
                val losing = (losingUntil[network] ?: 0L) > now
                val rank = baseRank - if (losing) 10 else 0
                if (rank > pickRank) {
                    pickRank = rank
                    pick = network
                }
            }
        }
        if (pick != null) {
            return pick
        }
        val active = connectivity.activeNetwork ?: return null
        val caps = connectivity.getNetworkCapabilities(active) ?: return null
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        ) {
            return null
        }
        return active
    }

    private fun startForegroundCompat(): Boolean {
        if (foreground) {
            return true
        }
        val notification = buildNotification()
        val result = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED,
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        }
        result.onFailure { Log.i(TAG, "vpn_foreground_fail") }
        foreground = result.isSuccess
        return foreground
    }

    private fun buildNotification(): Notification {
        val alwaysOn = runCatching { isAlwaysOn() }.getOrDefault(false)
        val lockdown = runCatching { isLockdownEnabled() }.getOrDefault(false)
        val systemManaged = alwaysOn || lockdown
        val managedText = when {
            lockdown -> "由系统管理（Lockdown）"
            alwaysOn -> "由系统管理（Always-on）"
            else -> "代理已连接"
        }
        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Mclash")
            .setContentText(managedText)
            .setSmallIcon(R.drawable.ic_mclash_tile)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setShowWhen(false)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
        packageManager.getLaunchIntentForPackage(packageName)?.let { launch ->
            launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val pending = PendingIntent.getActivity(
                this,
                0,
                launch,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.setContentIntent(pending)
        }
        if (systemManaged) {
            val settingsIntent = Intent(Settings.ACTION_VPN_SETTINGS)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            val settingsPending = PendingIntent.getActivity(
                this,
                2,
                settingsIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_manage),
                    "系统设置",
                    settingsPending,
                ).build(),
            )
        } else {
            val stop = Intent(this, MclashVpnService::class.java).setAction(ACTION_STOP)
            val stopPending = PendingIntent.getService(
                this,
                1,
                stop,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(this, android.R.drawable.ic_menu_close_clear_cancel),
                    "断开",
                    stopPending,
                ).build(),
            )
        }
        return builder.build()
    }

    internal fun refreshNotification() {
        if (!foreground) {
            return
        }
        runCatching {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, buildNotification())
        }
    }

    private fun ensureChannel() {
        val manager = getSystemService(NotificationManager::class.java)
        val channel = NotificationChannel(CHANNEL_ID, "VPN 连接", NotificationManager.IMPORTANCE_LOW)
        channel.description = "Mclash 代理连接状态"
        channel.setShowBadge(false)
        manager.createNotificationChannel(channel)
    }

    companion object {
        private const val TAG = "MCLASH_TEST"
        private const val CHANNEL_ID = "mclash-vpn"
        private const val NOTIFICATION_ID = 1001
        private const val ALWAYS_ON_NOTIFICATION_ID = 1002
        private const val TUN_IP = "10.99.0.1"
        private const val TUN_IP6 = "fd00:1::1"
        private const val DNS_IP = "10.99.0.2"
        private const val MTU = 1500
        private const val HANDOVER_DEBOUNCE_MS = 1000L
        private const val ACTION_START = "cn.mcloud.mclash.action.VPN_START"
        private const val ACTION_STOP = "cn.mcloud.mclash.action.VPN_STOP"
        const val START_TIMEOUT_MS = 20_000L
        const val STOP_TIMEOUT_MS = 20_000L

        /// 进程级单 worker：跨 Service 实例复用，避免每次 start/stop 新建线程。
        private val lifecycle = Executors.newSingleThreadExecutor { runnable ->
            Thread(runnable, "mclash-vpn-lifecycle")
        }

        /// 缓存与实例引用由同一把锁保护：onDestroy 在锁内原子地摘除实例并清零缓存；
        /// systemFlags 在锁外做系统 binder 读取，回写前在锁内复核 currentInstance
        /// 仍是本次读取的实例，销毁后的并发读取因此不会再写回 stale true。
        /// @Volatile 仅用于无锁读取（onCreate/isAlwaysOn）的可见性，缓存一致性以锁为准。
        private val flagsLock = Any()

        @Volatile
        private var currentInstance: MclashVpnService? = null

        @Volatile
        private var cachedAlwaysOn = false

        @Volatile
        private var cachedLockdown = false

        /// :core 同进程读取系统 Always-on/Lockdown。UI 不直接跨进程读实例；
        /// CoreService 合并进 vpnStatus JSON，tile 使用同一缓存。
        /// 仅由当前实例的 onDestroy 调用（Service 回调在主线程，实例摘除与缓存清零原子）。
        fun clearSystemFlags(reason: String = "destroy") {
            synchronized(flagsLock) {
                currentInstance = null
                cachedAlwaysOn = false
                cachedLockdown = false
            }
            Log.i(TAG, "vpn_system_flags_cleared reason=$reason")
        }

        fun systemFlags(): Pair<Boolean, Boolean> {
            val service = synchronized(flagsLock) { currentInstance }
                ?: return synchronized(flagsLock) { cachedAlwaysOn to cachedLockdown }
            // 系统 binder 读取不持锁，避免阻塞 onDestroy 的清理。
            val fallback = synchronized(flagsLock) { cachedAlwaysOn to cachedLockdown }
            // W7 debug-only：允许测试注入“系统读到 true”的场景（release 由编译器剔除）。
            // 与 w7_stale_probe 配合，证明守卫丢弃 stale true 且不回写缓存。
            val forcedTrue = BuildConfig.DEBUG && File(service.filesDir, "w7_force_stale_true").isFile
            val alwaysOn = if (forcedTrue) true else runCatching { service.isAlwaysOn() }.getOrDefault(fallback.first)
            val lockdown = if (forcedTrue) true else runCatching { service.isLockdownEnabled() }.getOrDefault(fallback.second)
            // W7 debug-only：在系统 binder 读取后、锁内复核前确定性销毁当前实例，
            // 复现 stale-read 窗口。release（BuildConfig.DEBUG=false）由编译器剔除，
            // 不新增 release 开关/入口（与 failure_force_always_on 同模式）。
            if (BuildConfig.DEBUG) {
                val w7Probe = File(service.filesDir, "w7_stale_probe")
                if (w7Probe.isFile) {
                    w7Probe.delete()
                    Log.i(TAG, "w7_stale_probe_fired")
                    clearSystemFlags("w7-probe")
                }
            }
            // 锁内只做“身份复核 + 比较 + 回写”，任何 system binder 调用都不得持锁。
            val changed = synchronized(flagsLock) {
                if (currentInstance !== service) {
                    null // 销毁/替换：丢弃本次结果，绝不回写 stale true
                } else {
                    val diff = alwaysOn != cachedAlwaysOn || lockdown != cachedLockdown
                    cachedAlwaysOn = alwaysOn
                    cachedLockdown = lockdown
                    diff
                }
            }
            if (changed == null) {
                Log.i(TAG, "vpn_system_flags_stale_read always_on=$alwaysOn lockdown=$lockdown")
                if (BuildConfig.DEBUG) {
                    // W7 debug-only：证明 stale 分支返回 false/false 且未回写 stale true。
                    Log.i(
                        TAG,
                        "vpn_system_flags_stale_result returned=false/false " +
                            "cached_always_on=$cachedAlwaysOn cached_lockdown=$cachedLockdown",
                    )
                }
                return false to false
            }
            if (changed) {
                // refreshNotification -> buildNotification 内仍有 isAlwaysOn()/
                // isLockdownEnabled() 与 NotificationManager.notify 等 system binder 调用，
                // 必须在锁外执行；释放锁后用短锁二次复核实例仍为本次读取的实例，
                // 避免在已销毁/替换的实例上刷新通知。
                val stillCurrent = synchronized(flagsLock) { currentInstance === service }
                if (stillCurrent) {
                    Log.i(TAG, "vpn_system_flags always_on=$alwaysOn lockdown=$lockdown")
                    service.refreshNotification()
                }
            }
            return alwaysOn to lockdown
        }

        @Volatile
        internal var starting = false

        @Volatile
        internal var stopRequested = false

        @Volatile
        private var lastStartFailure: String? = null

        @Volatile
        private var lastStopFailure: String? = null

        private val resultLock = Any()

        fun start(context: Context) {
            val intent = Intent(context, MclashVpnService::class.java).setAction(ACTION_START)
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, MclashVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }

        /// 发送 start 并等待真实 running/failure，避免“发请求即 ok”。
        fun startAndWait(context: Context, timeoutMs: Long = START_TIMEOUT_MS): String {
            if (CoreNative.stateOf(CoreNative.vpnStatus()) == "running") {
                CoreBootstrap.setVpnDesired(context, true)
                return okJson()
            }
            synchronized(resultLock) { lastStartFailure = null }
            val sent = runCatching { start(context) }
            if (sent.isFailure) {
                Log.i(TAG, "vpn_start_request_fail ${sent.exceptionOrNull()?.javaClass?.simpleName}")
                return failureJson("start_request")
            }
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            while (SystemClock.elapsedRealtime() < deadline) {
                if (CoreNative.stateOf(CoreNative.vpnStatus()) == "running") {
                    CoreBootstrap.setVpnDesired(context, true)
                    return okJson()
                }
                val failure = synchronized(resultLock) { lastStartFailure }
                if (failure != null) {
                    return failure
                }
                Thread.sleep(100)
            }
            return failureJson("start_timeout")
        }

        /// 发送 stop 并等待 VPN 真正停止；starting 中也会取消/等待，超时走完整 stop 兜底。
        fun stopAndWait(context: Context, timeoutMs: Long = STOP_TIMEOUT_MS): String {
            if (CoreNative.stateOf(CoreNative.vpnStatus()) != "running" && !starting) {
                CoreBootstrap.setVpnDesired(context, false)
                return okJson()
            }
            stopRequested = true
            val sent = runCatching { stop(context) }
            if (sent.isFailure) {
                Log.i(TAG, "vpn_stop_request_fail ${sent.exceptionOrNull()?.javaClass?.simpleName}")
            }
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            while (SystemClock.elapsedRealtime() < deadline) {
                if (CoreNative.stateOf(CoreNative.vpnStatus()) != "running" && !starting) {
                    CoreBootstrap.setVpnDesired(context, false)
                    return okJson()
                }
                Thread.sleep(100)
            }
            val direct = CoreNative.stopVpn()
            val directJson = runCatching { JSONObject(direct) }.getOrNull()
            val directOk = directJson?.optBoolean("ok", false) == true ||
                directJson?.optString("code", "") == "not_running"
            if (directOk) {
                runCatching {
                    context.stopService(Intent(context, MclashVpnService::class.java))
                }
                CoreBootstrap.setVpnDesired(context, false)
                notifyAlwaysOnConflict(context)
                Log.i(TAG, "vpn_stop_fallback_ok")
                return """{"ok":true,"fallback":true,"always_on":${isAlwaysOn(context)}}"""
            }
            synchronized(resultLock) { lastStopFailure = failureJson("stop_timeout") }
            Log.i(TAG, "vpn_stop_fallback_fail")
            return lastStopFailure ?: failureJson("stop_timeout")
        }

        fun isAlwaysOn(context: Context): Boolean {
            // 单一来源：系统 VpnService.isAlwaysOn()。不做 Secure setting 读取，
            // 避免权限/多实现导致与系统实际状态不一致。
            val service = currentInstance ?: (context as? MclashVpnService)
            return runCatching { service?.isAlwaysOn() == true }.getOrDefault(false)
        }

        /// 用户停止时若本应用是 Always-on，给出非阻塞提示；系统随后可能重新拉起。
        fun notifyAlwaysOnConflict(context: Context, knownAlwaysOn: Boolean? = null) {
            val alwaysOn = knownAlwaysOn ?: isAlwaysOn(context)
            if (!alwaysOn) {
                return
            }
            Log.i(TAG, "always_on_stop_conflict")
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                ContextCompat.checkSelfPermission(
                    context,
                    android.Manifest.permission.POST_NOTIFICATIONS,
                ) != android.content.pm.PackageManager.PERMISSION_GRANTED
            ) {
                // 权限被拒时 notify() 可能静默丢弃，也可能抛 SecurityException；
                // 提示失败不得影响用户停止 VPN。
                Log.i(TAG, "always_on_notify_denied")
                return
            }
            runCatching {
                val manager = context.getSystemService(NotificationManager::class.java)
                val channel = NotificationChannel(
                    CHANNEL_ID,
                    "VPN 连接",
                    NotificationManager.IMPORTANCE_LOW,
                )
                manager.createNotificationChannel(channel)
                val builder = Notification.Builder(context, CHANNEL_ID)
                    .setContentTitle("Mclash")
                    .setContentText("系统 Always-on 已开启，可能自动重连；请到系统设置关闭 Always-on")
                    .setSmallIcon(R.drawable.ic_mclash_tile)
                    .setAutoCancel(true)
                context.packageManager.getLaunchIntentForPackage(context.packageName)?.let { launch ->
                    launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    builder.setContentIntent(
                        PendingIntent.getActivity(
                            context,
                            0,
                            launch,
                            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                        ),
                    )
                }
                manager.notify(ALWAYS_ON_NOTIFICATION_ID, builder.build())
            }.onFailure { Log.i(TAG, "always_on_notify_fail ${it.javaClass.simpleName}") }
        }

        private fun okJson(): String = """{"ok":true}"""

        private fun failureJson(code: String): String =
            """{"ok":false,"code":"$code","message":"代理启动/停止失败"}"""
    }
}
