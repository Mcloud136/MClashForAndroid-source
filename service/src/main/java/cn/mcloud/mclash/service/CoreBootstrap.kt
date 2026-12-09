package cn.mcloud.mclash.service

import android.content.Context
import android.util.Log
import cn.mcloud.mclash.core.CoreNative
import java.io.File

/// 内核启动的共享入口：UI 绑定服务与 VPN 进程重启恢复都走同一套路径，
/// 避免两处各拼一份 profile/geo/log 路径而漂移。
object CoreBootstrap {
    const val PROFILE_NAME = "profile.json"
    const val LISTEN = "127.0.0.1:7890"

    fun profileFile(context: Context): File = File(context.noBackupFilesDir, PROFILE_NAME)

    fun isRunning(): Boolean = CoreNative.stateOf(CoreNative.coreStatus()) == "running"

    /// 启动内核；已有实例时返回 `already_running`（[ensureRunning] 会归一为成功）。
    fun start(context: Context): String {
        if (failureInjected(context, "core_start")) {
            Log.i(TAG, "core_bootstrap_injected_fail")
            return """{"ok":false,"code":"injected","message":"已注入内核启动失败"}"""
        }
        val profile = profileFile(context)
        if (!profile.isFile) {
            Log.i(TAG, "core_bootstrap_no_profile")
            return """{"ok":false,"code":"no_profile","message":"请先登录并同步订阅"}"""
        }
        val geoDir = File(context.filesDir, "geo")
        copyAsset(context, "geo/geoip-cn.txt", File(geoDir, "geoip-cn.txt"))
        copyAsset(context, "geo/geosite-cn.txt", File(geoDir, "geosite-cn.txt"))
        val logDir = File(context.filesDir, "logs").apply { mkdirs() }
        return CoreNative.startCore(
            LISTEN,
            profile.absolutePath,
            logDir.absolutePath,
            geoDir.absolutePath,
        )
    }

    /// VPN 服务被系统重启（intent 为 null）时，进程内的内核也已丢失；
    /// 这里按持久化 profile 自愈，失败则调用方必须停止服务避免重启死循环。
    @Synchronized
    fun ensureRunning(context: Context): String {
        if (isRunning()) {
            return """{"ok":true,"already":true}"""
        }
        val result = start(context)
        val parsed = runCatching { org.json.JSONObject(result) }.getOrNull()
        return if (parsed?.optBoolean("ok", false) == true ||
            parsed?.optString("code", "") == "already_running"
        ) {
            Log.i(TAG, "core_bootstrap_running")
            """{"ok":true}"""
        } else {
            result
        }
    }

    /// 记录“VPN 处于运行状态”。仅在 :core 进程意外重启、而 UI 仍持有服务绑定时，
    /// 由 CoreService 按此标记自愈；用户显式打开 App 时由 GateActivity 清除，
    /// 避免 force-stop 后自动拉起 VPN。
    fun setVpnDesired(context: Context, desired: Boolean) {
        runCatching {
            val marker = File(context.filesDir, VPN_DESIRED_FILE)
            if (desired) {
                // 多进程可见性：先写临时文件再原子 rename，避免读到半文件。
                val tmp = File(context.filesDir, "$VPN_DESIRED_FILE.tmp")
                tmp.writeText("1")
                if (!tmp.renameTo(marker)) {
                    marker.delete()
                    if (!tmp.renameTo(marker)) {
                        Log.i(TAG, "vpn_desired_write_fail")
                    }
                }
            } else {
                marker.delete()
                File(context.filesDir, "$VPN_DESIRED_FILE.tmp").delete()
            }
        }
    }

    fun vpnDesired(context: Context): Boolean =
        File(context.filesDir, VPN_DESIRED_FILE).isFile

    /// Debug-only 失败注入：release 中 BuildConfig.DEBUG 为常量 false，文件检查被剔除。
    fun failureInjected(context: Context, key: String): Boolean =
        BuildConfig.DEBUG && File(context.filesDir, "failure_$key").isFile

    /// 用户显式打开 App（GateActivity）时打标。CoreService 在新建时消费该标记：
    /// 有标记说明是整进程/force-stop 后的人类启动，不应静默恢复 VPN；无标记
    /// 才是 :core 意外死亡后由 UI 绑定触发的系统重建。
    fun markExplicitLaunch(context: Context) {
        runCatching { File(context.filesDir, EXPLICIT_LAUNCH_FILE).writeText("1") }
    }

    /// 读取并删除显式启动标记，返回本次 CoreService 创建前是否存在。
    fun consumeExplicitLaunch(context: Context): Boolean {
        val marker = File(context.filesDir, EXPLICIT_LAUNCH_FILE)
        val exists = marker.isFile
        marker.delete()
        return exists
    }

    private fun copyAsset(context: Context, name: String, target: File) {
        if (target.isFile) {
            return
        }
        runCatching {
            target.parentFile?.mkdirs()
            context.assets.open(name).use { input ->
                target.outputStream().use { output -> input.copyTo(output) }
            }
        }.onFailure { Log.i(TAG, "asset_fail name=$name") }
    }

    private const val TAG = "MCLASH_TEST"
    private const val VPN_DESIRED_FILE = "vpn_desired"
    private const val EXPLICIT_LAUNCH_FILE = "vpn_explicit_launch"
}
