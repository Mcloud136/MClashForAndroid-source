package cn.mcloud.mclash.service

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import android.widget.Toast
import org.json.JSONObject
import java.util.concurrent.Executors

/// VPN 授权中间 Activity：Tile/Settings 等入口在需要 consent 时启动。
/// 用户同意后通过 :core 进程的 MclashCoreService.startVpn() 启动（native 状态在 :core），
/// 按返回 code 显示中文提示；拒绝/取消同样中文提示。配置变更不重建（configChanges）。
class VpnConsentActivity : Activity() {
    private var core: IMclashCore? = null
    private var bound = false
    private var finished = false
    private var requesting = false
    private val worker = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())
    private val bindTimeout = Runnable {
        if (!finished) {
            Log.i(TAG, "vpn_consent_bind_timeout")
            toast(R.string.service_vpn_consent_start_failed)
            finishOnce()
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            if (finished) {
                return
            }
            core = IMclashCore.Stub.asInterface(service)
            handler.removeCallbacks(bindTimeout)
            startVpnViaCore()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // configChanges 已接管旋转/尺寸变化；若系统仍重建，按当前授权状态继续。
        requestConsentOrStart()
    }

    override fun onNewIntent(intent: Intent?) {
        super.onNewIntent(intent)
        // launchMode=singleTop：重复点击 Tile 时不再叠开授权页。
        requestConsentOrStart()
    }

    private fun requestConsentOrStart() {
        if (finished || requesting) {
            return
        }
        val prepare = runCatching { VpnService.prepare(this) }.getOrNull()
        if (prepare == null) {
            startVpn()
            return
        }
        requesting = true
        Log.i(TAG, "vpn_consent_activity_request")
        @Suppress("DEPRECATION")
        runCatching { startActivityForResult(prepare, REQUEST_CONSENT) }
            .onFailure {
                requesting = false
                Log.i(TAG, "vpn_consent_activity_launch_fail ${it.javaClass.simpleName}")
                toast(R.string.service_vpn_consent_start_failed)
                finishOnce()
            }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode != REQUEST_CONSENT) {
            return
        }
        requesting = false
        if (resultCode == RESULT_OK) {
            Log.i(TAG, "vpn_consent_activity_granted")
            startVpn()
        } else {
            Log.i(TAG, "vpn_consent_activity_denied")
            toast(R.string.service_vpn_consent_denied)
            finishOnce()
        }
    }

    private fun startVpn() {
        if (finished || bound) {
            return
        }
        val intent = Intent(this, MclashCoreService::class.java)
        bound = runCatching {
            bindService(intent, connection, Context.BIND_AUTO_CREATE)
        }.getOrDefault(false)
        if (!bound) {
            Log.i(TAG, "vpn_consent_bind_fail")
            toast(R.string.service_vpn_consent_start_failed)
            finishOnce()
            return
        }
        handler.postDelayed(bindTimeout, BIND_TIMEOUT_MS)
    }

    private fun startVpnViaCore() {
        val service = core
        if (service == null) {
            toast(R.string.service_vpn_consent_start_failed)
            finishOnce()
            return
        }
        worker.execute {
            val result = runCatching { service.startVpn() }.getOrNull().orEmpty()
            val json = runCatching { JSONObject(result) }.getOrNull()
            val ok = json?.optBoolean("ok", false) == true
            val code = json?.optString("code", "").orEmpty()
            Log.i(TAG, "vpn_consent_start ok=$ok code=$code")
            runOnUiThread {
                if (!finished) {
                    if (!ok) {
                        toastText(
                            getString(R.string.service_vpn_start_failed, consentErrorText(code)),
                        )
                    }
                    finishOnce()
                }
            }
        }
    }

    private fun consentErrorText(code: String): String = when (code) {
        "no_profile" -> getString(R.string.service_vpn_error_no_profile)
        "core_not_ready" -> getString(R.string.service_vpn_error_core)
        "establish" -> getString(R.string.service_vpn_error_establish)
        "start_timeout" -> getString(R.string.service_vpn_error_start_timeout)
        "start_request" -> getString(R.string.service_vpn_error_start_request)
        "exception" -> getString(R.string.service_vpn_error_exception)
        "cancelled" -> getString(R.string.service_vpn_error_cancelled)
        "foreground" -> getString(R.string.service_vpn_error_foreground)
        "injected" -> getString(R.string.service_vpn_error_injected)
        "consent_required" -> getString(R.string.service_vpn_consent_retry)
        else -> getString(R.string.service_vpn_error_generic)
    }

    private fun toast(resId: Int) {
        toastText(getString(resId))
    }

    private fun toastText(text: String) {
        Toast.makeText(this, text, Toast.LENGTH_LONG).show()
    }

    private fun finishOnce() {
        if (finished) {
            return
        }
        finished = true
        handler.removeCallbacks(bindTimeout)
        if (bound) {
            runCatching { unbindService(connection) }
            bound = false
        }
        core = null
        worker.shutdownNow()
        finish()
    }

    override fun onDestroy() {
        finished = true
        handler.removeCallbacks(bindTimeout)
        if (bound) {
            runCatching { unbindService(connection) }
            bound = false
        }
        core = null
        worker.shutdownNow()
        super.onDestroy()
    }

    private companion object {
        const val REQUEST_CONSENT = 41
        const val BIND_TIMEOUT_MS = 8_000L
        const val TAG = "MCLASH_TEST"
    }
}
