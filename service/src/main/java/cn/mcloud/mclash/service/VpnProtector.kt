package cn.mcloud.mclash.service

import android.util.Log
import cn.mcloud.mclash.service.BuildConfig
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

/// Rust 出站 socket 的 VpnService.protect 桥；未连接 VPN 时返回 true（无需保护）。
object VpnProtector {
    @Volatile
    private var service: MclashVpnService? = null
    private val logged = AtomicBoolean(false)
    private var failFlag: File? = null

    internal fun bind(instance: MclashVpnService?) {
        service = instance
        failFlag = instance?.let { File(it.filesDir, "protect_fail") }
    }

    @JvmStatic
    fun protect(fd: Int): Boolean {
        val instance = service ?: return true
        // DEBUG-only 负向注入：文件存在时强制拒绝，验证内核 fail-closed。
        if (BuildConfig.DEBUG && failFlag?.exists() == true) {
            Log.i("MCLASH_TEST", "vpn_protect_forced_fail")
            return false
        }
        val result = instance.protectFd(fd)
        if (logged.compareAndSet(false, true)) {
            Log.i("MCLASH_TEST", "vpn_protect_first ok=$result")
        }
        return result
    }
}
