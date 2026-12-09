package cn.mcloud.mclash.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import cn.mcloud.mclash.core.CoreNative
import java.io.File

/// Debug-only 指标导出：把内核 connection_snapshot 写到 files/metrics_snapshot.json。
/// 广播接收器只存在于 debug APK（service/src/debug），release 无入口。
class DebugMetricsReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action == RESET_ACTION) {
            val result = CoreNative.resetNetwork()
            Log.i(TAG, "debug_reset_network result=${result.take(240)}")
            return
        }
        if (intent.action == STOP_SERVICE_ACTION) {
            val stopped = context.stopService(Intent(context, MclashVpnService::class.java))
            Log.i(TAG, "debug_stop_vpn_service stopped=$stopped")
            return
        }
        // W7 debug-only：stale-read 守卫确定性注入控制面（release 无此 receiver）。
        if (intent.action == W7_ARM_ACTION || intent.action == W7_ARM_START_ACTION) {
            val armed = runCatching {
                File(context.filesDir, W7_PROBE_FILE).writeText("1")
            }.isSuccess
            // W7 debug-only：强制系统读值 true（仅测试用，release 无此 receiver/file 路径）。
            val forced = runCatching {
                File(context.filesDir, W7_FORCE_FILE).writeText("1")
            }.isSuccess
            Log.i(TAG, "w7_stale_probe_armed ok=$armed forced=$forced action=${intent.action}")
            if (intent.action == W7_ARM_START_ACTION) {
                runCatching { MclashVpnService.start(context) }
                    .onFailure { Log.i(TAG, "w7_stale_probe_start_fail ${it.javaClass.simpleName}") }
            }
            return
        }
        if (intent.action == W7_STATUS_ACTION) {
            val flags = MclashVpnService.systemFlags()
            Log.i(TAG, "w7_stale_probe_status always_on=${flags.first} lockdown=${flags.second}")
            return
        }
        if (intent.action == W7_CLEAR_ACTION) {
            val deleted = File(context.filesDir, W7_PROBE_FILE).delete()
            File(context.filesDir, W7_FORCE_FILE).delete()
            MclashVpnService.clearSystemFlags("w7-clear")
            Log.i(TAG, "w7_stale_probe_cleared probe_deleted=$deleted")
            return
        }
        if (intent.action != ACTION) {
            return
        }
        val result = runCatching { DebugMetrics.nativeMetrics() }
            .getOrElse { """{"error":"native","message":"${it.javaClass.simpleName}"}""" }
        runCatching {
            File(context.filesDir, FILE_NAME).writeText(result)
        }.onFailure {
            Log.i(TAG, "metrics_write_fail ${it.javaClass.simpleName}")
        }
        Log.i(TAG, "metrics_snapshot bytes=${result.length} file=$FILE_NAME")
    }

    companion object {
        const val ACTION = "cn.mcloud.mclash.DEBUG_METRICS"
        const val RESET_ACTION = "cn.mcloud.mclash.DEBUG_RESET_NETWORK"
        const val STOP_SERVICE_ACTION = "cn.mcloud.mclash.DEBUG_STOP_VPN_SERVICE"
        const val W7_ARM_ACTION = "cn.mcloud.mclash.DEBUG_W7_STALE_PROBE_ARM"
        const val W7_ARM_START_ACTION = "cn.mcloud.mclash.DEBUG_W7_STALE_PROBE_ARM_START"
        const val W7_STATUS_ACTION = "cn.mcloud.mclash.DEBUG_W7_STALE_PROBE_STATUS"
        const val W7_CLEAR_ACTION = "cn.mcloud.mclash.DEBUG_W7_STALE_PROBE_CLEAR"
        private const val W7_PROBE_FILE = "w7_stale_probe"
        private const val W7_FORCE_FILE = "w7_force_stale_true"
        private const val FILE_NAME = "metrics_snapshot.json"
        private const val TAG = "MCLASH_METRICS"
    }
}
