package cn.mcloud.mclash.service

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import cn.mcloud.mclash.core.CoreNative
import cn.mcloud.mclash.core.PanelNative
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors

class MclashCoreService : Service() {
    private val store by lazy { SecretStore(this) }
    private val worker = Executors.newSingleThreadExecutor()
    /// 串行化 start/stop/logout：避免 startVpn 请求尚未到达服务时 stopCore 先返回。
    private val lifecycleLock = Any()

    private val binder = object : IMclashCore.Stub() {
        override fun version(): String = CoreNative.version()

        override fun ping(): Int = 1

        override fun login(email: String, password: String, remember: Boolean): String {
            val result = PanelNative.login(email, password)
            val ok = parseOk(result)
            if (ok) {
                if (remember) {
                    store.save(email, password)
                } else {
                    store.clear()
                }
                AccountCache.json = extractAccount(result)
                Log.i(TAG, "login_ok cache=${AccountCache.json != null} keys=${jsonKeys(result)}")
                worker.execute { syncSubscriptionInternal() }
            } else {
                Log.i(TAG, "login_fail code=${parseCode(result)}")
            }
            return result
        }

        override fun autoLogin(): String {
            val saved = store.load() ?: return NO_SAVED_JSON
            val result = PanelNative.login(saved.first, saved.second)
            if (parseOk(result)) {
                AccountCache.json = extractAccount(result)
            }
            Log.i(
                TAG,
                if (parseOk(result)) "auto_login_ok" else "auto_login_fail code=${parseCode(result)}",
            )
            if (parseOk(result)) {
                worker.execute { syncSubscriptionInternal() }
            }
            return result
        }

        override fun account(): String {
            val cached = AccountCache.json
            if (cached != null) {
                Log.i(TAG, "account_cached")
                return "{\"ok\":true,\"account\":$cached}"
            }
            Log.i(TAG, "account_request")
            val result = PanelNative.account()
            if (parseOk(result)) {
                AccountCache.json = extractAccount(result)
            }
            return result
        }

        override fun syncSubscription(): String = syncSubscriptionInternal()

        override fun startCore(): String = synchronized(lifecycleLock) { startCoreInternal() }

        override fun stopCore(): String = synchronized(lifecycleLock) {
            val vpn = stopVpnForCoreStop("core_stop")
            if (!parseOk(vpn)) {
                Log.i(TAG, "core_stop_blocked vpn_code=${parseCode(vpn)}")
                return@synchronized combinedFailure("vpn_stop_failed", vpn, null)
            }
            val result = CoreNative.stopCore()
            val coreOk = parseOk(result) || parseCode(result) == "not_running"
            CoreBootstrap.setVpnDesired(this@MclashCoreService, false)
            Log.i(TAG, if (coreOk) "core_stop_ok" else "core_stop_fail code=${parseCode(result)}")
            result
        }

        override fun coreStatus(): String = CoreNative.coreStatus()

        override fun startVpn(): String = synchronized(lifecycleLock) { startVpnInternal() }

        override fun stopVpn(): String = synchronized(lifecycleLock) {
            val result = MclashVpnService.stopAndWait(
                this@MclashCoreService,
                MclashVpnService.STOP_TIMEOUT_MS,
            )
            Log.i(
                TAG,
                if (parseOk(result)) "vpn_stop_ok" else "vpn_stop_fail code=${parseCode(result)}",
            )
            result
        }

        override fun vpnStatus(): String {
            if (CoreBootstrap.failureInjected(this@MclashCoreService, "vpn_status")) {
                Log.i(TAG, "vpn_status_injected_invalid")
                return """{"state":"invalid"""
            }
            val base = CoreNative.vpnStatus()
            val (alwaysOn, lockdown) = MclashVpnService.systemFlags()
            return runCatching {
                JSONObject(base)
                    .put("alwaysOn", alwaysOn)
                    .put("lockdown", lockdown)
                    .toString()
            }.getOrDefault(base)
        }

        override fun nodes(): String {
            val result = CoreNative.nodes()
            val ok = parseOk(result)
            val groups = runCatching {
                JSONObject(result).optJSONArray("groups")?.length() ?: 0
            }.getOrDefault(0)
            Log.i(TAG, if (ok) "nodes_ok groups=$groups" else "nodes_fail code=${parseCode(result)}")
            return result
        }

        override fun connections(): String {
            val result = CoreNative.connections()
            val count = runCatching {
                JSONObject(result).optJSONArray("connections")?.length() ?: 0
            }.getOrDefault(0)
            Log.i(TAG, "connections_ok n=$count")
            return result
        }

        override fun selectNode(group: String, node: String): String {
            val result = CoreNative.selectNode(group, node)
            Log.i(
                TAG,
                if (parseOk(result)) "select_ok" else "select_fail code=${parseCode(result)}",
            )
            return result
        }

        override fun refreshAccount(): String {
            Log.i(TAG, "account_refresh")
            val result = PanelNative.account()
            if (parseOk(result)) {
                AccountCache.json = extractAccount(result)
            }
            return result
        }

        override fun logout(): String = synchronized(lifecycleLock) {
            // 先本地 fail-closed。VPN 未停住时不能停 core：TUN 仍持有数据面，
            // 停 core 会造成全机断网；保留 TUN→core 让用户可继续操作/重试。
            val vpn = stopVpnForCoreStop("logout")
            if (!parseOk(vpn)) {
                Log.i(TAG, "logout_blocked vpn=false core=skipped")
                return@synchronized combinedFailure(
                    "vpn_stop_failed",
                    vpn,
                    null,
                    coreCode = "core_skipped",
                )
            }
            val coreResult = CoreNative.stopCore()
            val coreOk = parseOk(coreResult) || parseCode(coreResult) == "not_running"
            if (!coreOk) {
                Log.i(TAG, "logout_blocked vpn=true core=false")
                return@synchronized combinedFailure("core_stop_failed", vpn, coreResult)
            }
            val panel = PanelNative.logout()
            if (!parseOk(panel)) {
                Log.i(TAG, "logout_panel_fail code=${parseCode(panel)}")
                return@synchronized panel
            }
            CoreBootstrap.setVpnDesired(this@MclashCoreService, false)
            File(noBackupFilesDir, CoreBootstrap.PROFILE_NAME).delete()
            File(noBackupFilesDir, "subscription.yaml").delete()
            store.clear()
            AccountCache.json = null
            Log.i(TAG, "logout vpn_stopped=true core_ok=true")
            panel
        }

        override fun savedEmail(): String = store.savedEmail().orEmpty()
    }

    override fun onCreate() {
        super.onCreate()
        maybeRestoreVpn()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onDestroy() {
        worker.shutdown()
        super.onDestroy()
    }

    /// :core 进程意外死亡后，系统重建进程并恢复 UI 的服务绑定；
    /// 若 VPN 之前处于运行状态，用同一 profile 自动恢复 TUN。
    /// 用户显式打开 App / force-stop 后重启时，GateActivity 会留下标记，
    /// 此时清除 desired，不静默拉起 VPN。
    private fun maybeRestoreVpn() = synchronized(lifecycleLock) {
        val vpnRunning = CoreNative.stateOf(CoreNative.vpnStatus()) == "running"
        if (vpnRunning || MclashVpnService.starting) {
            // Always-on 系统拉起 / VPN 启动中：打开 App 不得清 desired。
            CoreBootstrap.setVpnDesired(this, true)
            Log.i(TAG, "vpn_restore_keep_running starting=${MclashVpnService.starting}")
            return@synchronized
        }
        if (CoreBootstrap.consumeExplicitLaunch(this)) {
            CoreBootstrap.setVpnDesired(this, false)
            Log.i(TAG, "vpn_restore_skipped_explicit_launch")
            return@synchronized
        }
        if (!CoreBootstrap.vpnDesired(this)) {
            return@synchronized
        }
        Log.i(TAG, "vpn_restore_request")
        runCatching { MclashVpnService.start(this) }
            .onFailure { Log.i(TAG, "vpn_restore_fail ${it.javaClass.simpleName}") }
    }

    /// 先停 VPN 并等待 TUN 真正关闭，再允许停内核；超时由 stopAndWait 做完整兜底。
    private fun stopVpnForCoreStop(injectKey: String): String {
        if (CoreBootstrap.failureInjected(this, injectKey)) {
            Log.i(TAG, "vpn_stop_injected key=$injectKey")
            return """{"ok":false,"code":"injected","message":"已注入 VPN 停止失败"}"""
        }
        val result = MclashVpnService.stopAndWait(this, MclashVpnService.STOP_TIMEOUT_MS)
        Log.i(
            TAG,
            if (parseOk(result)) "core_stop_vpn_ok" else "core_stop_vpn_fail code=${parseCode(result)}",
        )
        return result
    }

    private fun syncSubscriptionInternal(): String {
        val path = File(noBackupFilesDir, "subscription.yaml").absolutePath
        val result = PanelNative.subscribe(path)
        val ok = parseOk(result)
        val code = parseCode(result)
        val proxies = runCatching { JSONObject(result).optInt("proxies", 0) }.getOrDefault(0)
        Log.i(
            TAG,
            if (ok) "subscription_ok proxies=$proxies" else "subscription_fail code=$code",
        )
        if (!ok) {
            return result
        }
        val converted = convertProfile(path)
        if (!parseOk(converted)) {
            Log.i(TAG, "subscription_profile_fail code=${parseCode(converted)}")
            return converted
        }
        return converted
    }

    private fun convertProfile(yamlPath: String): String {
        if (CoreBootstrap.failureInjected(this, "convert")) {
            Log.i(TAG, "profile_injected_fail")
            return """{"ok":false,"code":"injected","message":"已注入订阅转换失败"}"""
        }
        val jsonPath = CoreBootstrap.profileFile(this).absolutePath
        val converted = CoreNative.convertSubscription(yamlPath, jsonPath)
        if (parseOk(converted)) {
            val value = runCatching { JSONObject(converted) }.getOrNull()
            Log.i(
                TAG,
                "profile_ok proxies=${value?.optInt("proxies", 0)} " +
                    "groups=${value?.optInt("groups", 0)} rules=${value?.optInt("rules", 0)}",
            )
        } else {
            Log.i(TAG, "profile_fail code=${parseCode(converted)}")
        }
        return converted
    }

    private fun startCoreInternal(): String {
        if (!CoreBootstrap.profileFile(this).isFile) {
            Log.i(TAG, "core_start_fail code=no_profile")
            return MISSING_PROFILE_JSON
        }
        val result = CoreBootstrap.start(this)
        Log.i(
            TAG,
            if (parseOk(result)) "core_start_ok listen=${CoreBootstrap.LISTEN}"
            else "core_start_fail code=${parseCode(result)}",
        )
        return result
    }

    private fun startVpnInternal(): String {
        // consent 是授权流程，不是错误：只返回结构化状态，由前台 Activity/Tile 发起系统授权。
        val prepare = runCatching { android.net.VpnService.prepare(this) }.getOrNull()
        if (prepare != null) {
            Log.i(TAG, "vpn_consent_required")
            return """{"ok":false,"code":"consent_required","consent_required":true,"message":"需要 VPN 授权"}"""
        }
        val result = MclashVpnService.startAndWait(this, MclashVpnService.START_TIMEOUT_MS)
        Log.i(
            TAG,
            if (parseOk(result)) "vpn_start_ok" else "vpn_start_fail code=${parseCode(result)}",
        )
        return result
    }

    private fun jsonKeys(json: String): String = runCatching {
        JSONObject(json).keys().asSequence().joinToString(",")
    }.getOrDefault("invalid")

    private fun extractAccount(json: String): String? = runCatching {
        JSONObject(json).optJSONObject("account")?.toString()
    }.getOrNull()

    private fun parseOk(json: String): Boolean = runCatching {
        JSONObject(json).optBoolean("ok", false)
    }.getOrDefault(false)

    private fun parseCode(json: String): String = runCatching {
        JSONObject(json).optString("code", "error")
    }.getOrDefault("error")

    private fun combinedFailure(
        code: String,
        vpn: String?,
        core: String?,
        coreCode: String? = null,
    ): String {
        val root = JSONObject()
            .put("ok", false)
            .put("code", code)
            .put("message", "操作未完成，代理状态未完全停止")
        if (vpn != null) {
            root.put("vpn_code", parseCode(vpn))
        }
        if (coreCode != null) {
            root.put("core_code", coreCode)
        } else if (core != null) {
            root.put("core_code", parseCode(core))
        }
        return root.toString()
    }

    private companion object {
        const val TAG = "MCLASH_TEST"
        const val NO_SAVED_JSON =
            "{\"ok\":false,\"code\":\"no_saved\",\"message\":\"请先登录\"}"
        const val MISSING_PROFILE_JSON =
            "{\"ok\":false,\"code\":\"no_profile\",\"message\":\"请先登录并同步订阅\"}"
    }
}
