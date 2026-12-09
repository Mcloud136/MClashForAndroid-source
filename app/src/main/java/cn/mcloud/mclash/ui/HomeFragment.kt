package cn.mcloud.mclash.ui

import android.Manifest
import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.provider.Settings
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.TextView
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.AppSession
import cn.mcloud.mclash.BuildConfig
import cn.mcloud.mclash.R
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import kotlin.concurrent.thread
import org.json.JSONObject

class HomeFragment : Fragment(R.layout.fragment_home) {
    private var core: IMclashCore? = null
    private var bound = false
    private var debugAutoStarted = false
    private var systemManaged = false
    private var lastLockdown = false
    private var pendingVpnStartAfterConsent = false

    private val vpnConsentLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            Log.i("MCLASH_TEST", "vpn_consent_granted")
            pendingVpnStartAfterConsent = true
            startVpnService(afterConsent = true)
        } else {
            Log.i("MCLASH_TEST", "vpn_consent_denied")
            pendingVpnStartAfterConsent = false
            Toast.makeText(requireContext(), getString(R.string.vpn_consent_denied), Toast.LENGTH_LONG)
                .show()
            updateStatus()
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            if (BuildConfig.DEBUG) {
                Log.i("MCLASH_TEST", "core=${runCatching { core?.version() }.getOrNull()}")
            }
            updateStatus()
            if (pendingVpnStartAfterConsent) {
                startVpnService(afterConsent = true)
            }
            maybeDebugAutoStart()
            maybeDebugStop()
            maybeDebugVpn()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
            updateStatus()
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        view.findViewById<Button>(R.id.core_toggle)?.setOnClickListener { toggleCore() }
        view.findViewById<Button>(R.id.vpn_toggle).setOnClickListener { toggleVpn() }
        view.findViewById<TextView>(R.id.notification_banner)?.setOnClickListener {
            openNotificationSettings()
        }
        updateStatus()
    }

    override fun onResume() {
        super.onResume()
        updateStatus()
    }

    override fun onStart() {
        super.onStart()
        bound = requireContext().bindService(
            Intent(requireContext(), MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
    }

    override fun onStop() {
        if (bound) {
            requireContext().unbindService(connection)
            bound = false
        }
        core = null
        super.onStop()
    }

    private fun toggleCore() {
        if (systemManaged) {
            openVpnSettings()
            return
        }
        val service = core ?: return
        thread {
            val before = runCatching { service.coreStatus() }.getOrNull().orEmpty()
            val running = runCatching { JSONObject(before).optString("state") }
                .getOrDefault("") == "running"
            val result = runCatching {
                if (running) service.stopCore() else service.startCore()
            }.getOrNull().orEmpty()
            val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
            val code = runCatching { JSONObject(result).optString("code", "") }.getOrDefault("")
            Log.i(
                "MCLASH_TEST",
                if (running) "core_stop_ok=$ok code=$code" else "core_start_ok=$ok code=$code",
            )
            if (!ok) {
                activity?.runOnUiThread {
                    Toast.makeText(
                        requireContext(),
                        getString(R.string.core_toggle_failed, code.ifEmpty { "error" }),
                        Toast.LENGTH_LONG,
                    ).show()
                }
            }
            activity?.runOnUiThread { updateStatus() }
        }
    }

    private fun toggleVpn() {
        if (systemManaged) {
            openVpnSettings()
            return
        }
        val service = core ?: return
        thread {
            val vpnState = runCatching { service.vpnStatus() }.getOrNull().orEmpty()
            val running = runCatching { JSONObject(vpnState).optString("state") }
                .getOrDefault("") == "running"
            if (running) {
                val result = runCatching { service.stopVpn() }.getOrNull().orEmpty()
                val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
                val code = runCatching { JSONObject(result).optString("code", "") }.getOrDefault("")
                Log.i("MCLASH_TEST", "vpn_toggle stop ok=$ok code=$code")
                if (!ok) {
                    activity?.runOnUiThread {
                        Toast.makeText(
                            requireContext(),
                            getString(R.string.vpn_stop_failed, vpnStopErrorText(code)),
                            Toast.LENGTH_LONG,
                        ).show()
                    }
                }
            } else {
                activity?.runOnUiThread { requestConsentOrStart() }
            }
            activity?.runOnUiThread { updateStatus() }
        }
    }

    private fun requestConsentOrStart(fromConsentRequired: Boolean = false) {
        val prepare = runCatching { VpnService.prepare(requireContext()) }.getOrNull()
        if (prepare != null) {
            Log.i("MCLASH_TEST", "vpn_consent_request")
            runCatching { vpnConsentLauncher.launch(prepare) }.onFailure {
                Log.i("MCLASH_TEST", "vpn_consent_launch_fail ${it.javaClass.simpleName}")
                Toast.makeText(
                    requireContext(),
                    getString(R.string.vpn_consent_required),
                    Toast.LENGTH_LONG,
                ).show()
            }
            return
        }
        // 来自 consent_required 的补授权只允许一次自动重试；失败后提示 vpn_consent_retry。
        startVpnService(afterConsent = fromConsentRequired)
    }

    private fun startVpnService(afterConsent: Boolean) {
        val service = core
        if (service == null) {
            // 授权返回时服务可能尚未重绑；onServiceConnected 会消费 pending 标记。
            Log.i("MCLASH_TEST", "vpn_start_deferred core_unbound after_consent=$afterConsent")
            return
        }
        if (afterConsent) {
            pendingVpnStartAfterConsent = false
        }
        thread {
            val result = runCatching { service.startVpn() }.getOrNull().orEmpty()
            val json = runCatching { JSONObject(result) }.getOrNull()
            val ok = json?.optBoolean("ok", false) == true
            val code = json?.optString("code", "").orEmpty()
            Log.i("MCLASH_TEST", "vpn_toggle start ok=$ok code=$code after_consent=$afterConsent")
            if (ok) {
                activity?.runOnUiThread { updateStatus() }
                return@thread
            }
            if (code == "consent_required" && !afterConsent) {
                activity?.runOnUiThread { requestConsentOrStart(fromConsentRequired = true) }
                return@thread
            }
            activity?.runOnUiThread {
                val text = if (code == "consent_required") {
                    getString(R.string.vpn_consent_retry)
                } else {
                    getString(R.string.vpn_start_failed, vpnErrorText(code))
                }
                Toast.makeText(requireContext(), text, Toast.LENGTH_LONG).show()
                updateStatus()
            }
        }
    }

    private fun vpnErrorText(code: String): String = when (code) {
        "no_profile" -> getString(R.string.vpn_error_no_profile)
        "core_not_ready" -> getString(R.string.vpn_error_core)
        "establish" -> getString(R.string.vpn_error_establish)
        "start_timeout" -> getString(R.string.vpn_error_start_timeout)
        "start_request" -> getString(R.string.vpn_error_start_request)
        "exception" -> getString(R.string.vpn_error_exception)
        "cancelled" -> getString(R.string.vpn_error_cancelled)
        "foreground" -> getString(R.string.vpn_error_foreground)
        "injected" -> getString(R.string.vpn_error_injected)
        else -> getString(R.string.vpn_error_generic)
    }

    private fun vpnStopErrorText(code: String): String = when (code) {
        "stop_timeout" -> getString(R.string.vpn_error_stop_timeout)
        "vpn_running" -> getString(R.string.vpn_error_stop_vpn_running)
        else -> getString(R.string.vpn_error_generic)
    }

    private fun maybeDebugVpn() {
        if (!BuildConfig.DEBUG) {
            return
        }
        val service = core ?: return
        if (AppSession.debugStopVpn) {
            AppSession.debugStopVpn = false
            thread {
                service.stopVpn()
                Log.i("MCLASH_TEST", "debug_vpn_stop")
                activity?.runOnUiThread { updateStatus() }
            }
        }
        if (AppSession.debugStartVpn) {
            AppSession.debugStartVpn = false
            thread {
                var attempts = 0
                while (attempts < 20) {
                    val coreResult = runCatching { service.startCore() }.getOrNull().orEmpty()
                    val code = runCatching { JSONObject(coreResult).optString("code", "") }
                        .getOrDefault("")
                    val ok = runCatching { JSONObject(coreResult).optBoolean("ok", false) }
                        .getOrDefault(false)
                    if (ok || code != "no_profile") {
                        break
                    }
                    attempts += 1
                    Thread.sleep(500)
                }
                val result = runCatching { service.startVpn() }.getOrNull().orEmpty()
                val code = runCatching { JSONObject(result).optString("code", "") }
                    .getOrDefault("")
                Log.i("MCLASH_TEST", "debug_vpn_start code=$code")
                activity?.runOnUiThread { updateStatus() }
            }
        }
    }

    private fun maybeDebugAutoStart() {
        if (!BuildConfig.DEBUG || debugAutoStarted || !AppSession.debugAutoStartCore) {
            return
        }
        debugAutoStarted = true
        AppSession.debugAutoStartCore = false
        val service = core ?: return
        thread {
            var attempts = 0
            while (attempts < 20) {
                val result = runCatching { service.startCore() }.getOrNull().orEmpty()
                val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
                val code = runCatching { JSONObject(result).optString("code", "") }.getOrDefault("")
                Log.i("MCLASH_TEST", "debug_core_start ok=$ok code=$code attempt=$attempts")
                if (ok || code != "no_profile") {
                    break
                }
                attempts += 1
                Thread.sleep(500)
            }
            activity?.runOnUiThread { updateStatus() }
        }
    }

    private fun maybeDebugStop() {
        if (!BuildConfig.DEBUG || !AppSession.debugStopCore) {
            return
        }
        AppSession.debugStopCore = false
        val service = core ?: return
        thread {
            val result = runCatching { service.stopCore() }.getOrNull().orEmpty()
            val ok = runCatching { JSONObject(result).optBoolean("ok", false) }.getOrDefault(false)
            Log.i("MCLASH_TEST", "debug_core_stop ok=$ok")
            activity?.runOnUiThread { updateStatus() }
        }
    }

    private fun openVpnSettings() {
        runCatching {
            startActivity(Intent(Settings.ACTION_VPN_SETTINGS))
        }
    }

    private fun openNotificationSettings() {
        runCatching {
            val intent = Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, requireContext().packageName)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            startActivity(intent)
        }
    }

    private fun updateNotificationBanner() {
        val banner = view?.findViewById<TextView>(R.id.notification_banner) ?: return
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            banner.visibility = View.GONE
            return
        }
        val granted = ContextCompat.checkSelfPermission(
            requireContext(),
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
        banner.visibility = if (granted) View.GONE else View.VISIBLE
    }

    private fun updateStatus() {
        val status = view?.findViewById<TextView>(R.id.core_status) ?: return
        val toggle = view?.findViewById<Button>(R.id.core_toggle)
        val version = runCatching { core?.version() }.getOrNull() ?: getString(R.string.core_connecting)
        val state = runCatching { core?.coreStatus() }.getOrNull().orEmpty()
        val stateName = if (state.isEmpty()) {
            getString(R.string.core_state_unknown)
        } else {
            runCatching { JSONObject(state).optString("state", "unknown") }
                .getOrDefault("unknown")
        }
        val vpnState = runCatching { core?.vpnStatus() }.getOrNull().orEmpty()
        val vpnJson = runCatching { JSONObject(vpnState) }.getOrNull()
        val vpnStateOk = vpnJson != null
        if (!vpnStateOk) {
            Log.i("MCLASH_TEST", "home_vpn_status_parse_fail state=${vpnState.take(80)}")
        }
        val vpnName = vpnJson?.optString("state", "unknown") ?: if (vpnState.isEmpty()) {
            getString(R.string.core_state_unknown)
        } else {
            "unknown"
        }
        val alwaysOn = vpnJson?.optBoolean("alwaysOn", false) == true
        val lockdown = vpnJson?.optBoolean("lockdown", false) == true
        if (vpnStateOk) {
            systemManaged = alwaysOn || lockdown
            lastLockdown = lockdown
        }
        val baseStatus = getString(R.string.home_core_state, version, stateName, vpnName)
        status.text = if (systemManaged) {
            baseStatus + "\n" + getString(
                R.string.home_system_managed,
                if (lastLockdown) "Lockdown" else "Always-on",
            )
        } else {
            baseStatus
        }
        updateNotificationBanner()
        val running = stateName == "running"
        if (toggle != null) {
            // 正常界面不显示内核开关；debug 保留入口用于自动化/排障。
            toggle.visibility = if (BuildConfig.DEBUG) View.VISIBLE else View.GONE
            toggle.text = getString(if (running) R.string.core_stop else R.string.core_start)
            toggle.isEnabled = core != null && !systemManaged && vpnStateOk
        }
        val vpnToggle = view?.findViewById<Button>(R.id.vpn_toggle) ?: return
        val vpnRunning = vpnName == "running"
        vpnToggle.text = getString(
            if (systemManaged) R.string.proxy_system_managed
            else if (vpnRunning) R.string.proxy_stop
            else R.string.proxy_start,
        )
        vpnToggle.isEnabled = core != null && vpnStateOk
    }
}
