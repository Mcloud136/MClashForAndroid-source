package cn.mcloud.mclash.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Bundle
import android.os.IBinder
import android.provider.Settings
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.AppSession
import cn.mcloud.mclash.BuildConfig
import cn.mcloud.mclash.DisclaimerActivity
import cn.mcloud.mclash.GateActivity
import cn.mcloud.mclash.R
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import cn.mcloud.mclash.service.VpnConsentActivity
import cn.mcloud.mclash.update.CheckResult
import cn.mcloud.mclash.update.DownloadResult
import cn.mcloud.mclash.update.InstallResult
import cn.mcloud.mclash.update.UpdateInstallStore
import cn.mcloud.mclash.update.UpdateManager
import cn.mcloud.mclash.update.UpdateManifest
import org.json.JSONObject
import kotlin.concurrent.thread

class SettingsFragment : Fragment(R.layout.fragment_settings) {
    private var core: IMclashCore? = null
    private var bound = false
    private val updateManager by lazy { UpdateManager(requireContext()) }
    private var availableUpdate: UpdateManifest? = null

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            render()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        view.findViewById<Button>(R.id.settings_sync_subscription).setOnClickListener {
            syncSubscription()
        }
        view.findViewById<Button>(R.id.settings_disclaimer).setOnClickListener {
            startActivity(Intent(requireContext(), DisclaimerActivity::class.java))
        }
        view.findViewById<Button>(R.id.settings_homepage).setOnClickListener {
            runCatching {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse("https://www.wxmuma.cn")))
            }
        }
        view.findViewById<Button>(R.id.settings_logout).setOnClickListener {
            logout()
        }
        view.findViewById<Button>(R.id.settings_check_update).setOnClickListener {
            checkUpdate()
        }
        view.findViewById<Button>(R.id.settings_update_download).setOnClickListener {
            downloadUpdate()
        }
        render()
    }

    override fun onStart() {
        super.onStart()
        bound = requireContext().bindService(
            Intent(requireContext(), MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
    }

    override fun onResume() {
        super.onResume()
        renderInstallStatus()
        thread {
            runCatching { updateManager.reconcilePendingInstall() }
            activity?.runOnUiThread { renderInstallStatus() }
        }
    }

    private fun renderInstallStatus() {
        val view = view ?: return
        val status = view.findViewById<TextView>(R.id.settings_update_status)
        val download = view.findViewById<Button>(R.id.settings_update_download)
        val snapshot = updateManager.installSnapshot()
        val text = when (snapshot.status) {
            UpdateInstallStore.STATUS_INSTALLING -> getString(R.string.settings_update_installing)
            UpdateInstallStore.STATUS_PENDING_USER -> getString(R.string.settings_update_install_pending)
            UpdateInstallStore.STATUS_SUCCESS -> getString(R.string.settings_update_install_success)
            UpdateInstallStore.STATUS_FAILED -> getString(
                R.string.settings_update_install_failed,
                snapshot.code.ifEmpty { "error" },
            )
            UpdateInstallStore.STATUS_ABORTED -> getString(R.string.settings_update_install_aborted)
            else -> null
        }
        if (text != null) {
            status.visibility = View.VISIBLE
            status.text = text
        }
        if (snapshot.status == UpdateInstallStore.STATUS_SUCCESS) {
            availableUpdate = null
            download.visibility = View.GONE
        }
    }

    override fun onStop() {
        if (bound) {
            requireContext().unbindService(connection)
            bound = false
        }
        core = null
        super.onStop()
    }

    private fun render() {
        val view = view ?: return
        val info = view.findViewById<TextView>(R.id.settings_info)
        thread {
            val version = runCatching { core?.version() }.getOrNull() ?: "-"
            val coreState = stateOf(runCatching { core?.coreStatus() }.getOrNull())
            val vpnState = stateOf(runCatching { core?.vpnStatus() }.getOrNull())
            activity?.runOnUiThread {
                info.text = getString(
                    R.string.settings_info,
                    BuildConfig.VERSION_NAME,
                    version,
                    coreState,
                    vpnState,
                )
                Log.i("MCLASH_TEST", "settings_loaded core=$coreState vpn=$vpnState")
            }
        }
    }

    private fun stateOf(json: String?): String {
        val value = json ?: return "unknown"
        return runCatching { JSONObject(value).optString("state", "unknown") }
            .getOrDefault("unknown")
    }

    private fun checkUpdate() {
        val view = view ?: return
        val check = view.findViewById<Button>(R.id.settings_check_update)
        val download = view.findViewById<Button>(R.id.settings_update_download)
        val status = view.findViewById<TextView>(R.id.settings_update_status)
        check.isEnabled = false
        download.visibility = View.GONE
        status.visibility = View.VISIBLE
        status.text = getString(R.string.settings_update_checking)
        thread {
            val result = runCatching { updateManager.check() }
                .getOrElse { CheckResult.Rejected("internal") }
            activity?.runOnUiThread {
                check.isEnabled = true
                when (result) {
                    is CheckResult.Available -> {
                        availableUpdate = result.manifest
                        status.text = getString(
                            R.string.settings_update_available,
                            result.manifest.version,
                            result.manifest.versionCode,
                            humanSize(result.manifest.size),
                            sourceLabel(result.source.id),
                        )
                        download.visibility = View.VISIBLE
                        Log.i(
                            "MCLASH_UPDATE",
                            "update_ui check=available versionCode=${result.manifest.versionCode} " +
                                "source=${result.source.id}",
                        )
                    }
                    is CheckResult.UpToDate -> {
                        availableUpdate = null
                        status.text = getString(R.string.settings_update_latest)
                        Log.i("MCLASH_UPDATE", "update_ui check=up_to_date")
                    }
                    is CheckResult.Rejected -> {
                        availableUpdate = null
                        status.text = failureText(result.code)
                        Log.i("MCLASH_UPDATE", "update_ui check=rejected code=${result.code}")
                    }
                }
            }
        }
    }

    private fun downloadUpdate() {
        val view = view ?: return
        if (availableUpdate == null) {
            return
        }
        val check = view.findViewById<Button>(R.id.settings_check_update)
        val download = view.findViewById<Button>(R.id.settings_update_download)
        val status = view.findViewById<TextView>(R.id.settings_update_status)
        check.isEnabled = false
        download.isEnabled = false
        status.visibility = View.VISIBLE
        status.text = getString(R.string.settings_update_downloading)
        thread {
            val result = runCatching { updateManager.download() }
                .getOrElse { DownloadResult.Failure("internal") }
            when (result) {
                is DownloadResult.Failure -> activity?.runOnUiThread {
                    status.text = failureText(result.code)
                    check.isEnabled = true
                    download.isEnabled = true
                    Log.i("MCLASH_UPDATE", "update_ui download=fail code=${result.code}")
                }
                is DownloadResult.Success -> {
                    activity?.runOnUiThread {
                        status.text = getString(R.string.settings_update_downloaded)
                    }
                    val install = runCatching { updateManager.install() }
                        .getOrElse { InstallResult.Failed("internal") }
                    activity?.runOnUiThread {
                        check.isEnabled = true
                        when (install) {
                            is InstallResult.Started -> {
                                status.text = getString(R.string.settings_update_install_started)
                                download.visibility = View.GONE
                                Log.i("MCLASH_UPDATE", "update_ui install=started")
                            }
                            is InstallResult.UnknownSourcesRequired -> {
                                status.text = getString(R.string.settings_update_unknown_sources)
                                download.isEnabled = true
                                openUnknownSourcesSettings()
                                Log.i("MCLASH_UPDATE", "update_ui install=unknown_sources")
                            }
                            is InstallResult.Failed -> {
                                status.text = failureText(install.code)
                                download.isEnabled = true
                                Log.i("MCLASH_UPDATE", "update_ui install=fail code=${install.code}")
                            }
                        }
                    }
                }
            }
        }
    }

    private fun openUnknownSourcesSettings() {
        runCatching {
            startActivity(
                Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${requireContext().packageName}"),
                ),
            )
        }
    }

    private fun failureText(code: String): String = when (code) {
        "pin_missing", "cert_mismatch", "cert_count", "package_mismatch",
        "version_mismatch", "minsdk_mismatch", "abi_mismatch", "not_upgrade",
        "apk_corrupt", "sha_or_size", "bad_json", "signature", "key_id",
        "schema", "package", "url", "abi", "too_large", "rollback",
        -> getString(R.string.settings_update_verify_failed)
        else -> getString(R.string.settings_update_failed, code)
    }

    private fun sourceLabel(id: String): String = when (id) {
        "gitee" -> "Gitee"
        "github" -> "GitHub"
        else -> id
    }

    private fun humanSize(bytes: Long): String {
        if (bytes < 1024) {
            return "$bytes B"
        }
        val units = listOf("KB", "MB", "GB")
        var value = bytes.toDouble() / 1024
        var unit = 0
        while (value >= 1024 && unit < units.lastIndex) {
            value /= 1024
            unit += 1
        }
        return "%.1f %s".format(value, units[unit])
    }

    private fun syncSubscription() {
        val service = core ?: return
        val button = view?.findViewById<Button>(R.id.settings_sync_subscription) ?: return
        button.isEnabled = false
        thread {
            val vpnWasRunning = stateOf(runCatching { service.vpnStatus() }.getOrNull()) == "running"
            val result = runCatching { service.syncSubscription() }.getOrNull().orEmpty()
            val parsed = runCatching { JSONObject(result) }.getOrNull()
            val ok = parsed?.optBoolean("ok", false) ?: false
            val proxies = parsed?.optInt("proxies", 0) ?: 0
            val code = parsed?.optString("code", "") ?: ""
            var uiCode = code
            var reloaded = false
            var vpnRestarted = false
            var consentNeeded = false
            if (ok) {
                val state = runCatching {
                    JSONObject(service.coreStatus()).optString("state", "")
                }.getOrDefault("")
                if (state == "running") {
                    // stopCore 内部先停 VPN 并等待 TUN 关闭（互锁），避免黑洞。
                    val stop = runCatching { JSONObject(service.stopCore()) }.getOrNull()
                    if (stop?.optBoolean("ok", false) != true) {
                        uiCode = stop?.optString("code", "vpn_running") ?: "vpn_running"
                    } else {
                        val core = runCatching { JSONObject(service.startCore()) }.getOrNull()
                        reloaded = core?.optBoolean("ok", false) == true
                        if (!reloaded) {
                            uiCode = core?.optString("code", "core_start_failed")
                                ?: "core_start_failed"
                        } else if (vpnWasRunning) {
                            val vpn = runCatching { JSONObject(service.startVpn()) }.getOrNull()
                            vpnRestarted = vpn?.optBoolean("ok", false) == true
                            if (!vpnRestarted) {
                                val vpnCode = vpn?.optString("code", "vpn_start_failed")
                                    ?: "vpn_start_failed"
                                if (vpnCode == "consent_required") {
                                    // 授权流程不是订阅失败；由 VpnConsentActivity 完成后自动重开。
                                    consentNeeded = true
                                } else {
                                    uiCode = vpnCode
                                }
                            }
                        }
                    }
                }
            }
            Log.i(
                "MCLASH_TEST",
                "settings_sync_subscription ok=$ok proxies=$proxies code=$code " +
                    "ui_code=$uiCode reloaded=$reloaded vpn_restarted=$vpnRestarted",
            )
            activity?.runOnUiThread {
                button.isEnabled = true
                val text = if (ok && uiCode.isEmpty()) {
                    getString(R.string.settings_sync_done, proxies)
                } else {
                    getString(R.string.settings_sync_failed, uiCode.ifEmpty { "error" })
                }
                android.widget.Toast.makeText(requireContext(), text, android.widget.Toast.LENGTH_SHORT)
                    .show()
                if (ok && uiCode.isEmpty() && consentNeeded) {
                    runCatching {
                        startActivity(Intent(requireContext(), VpnConsentActivity::class.java))
                    }.onFailure {
                        Log.i("MCLASH_TEST", "settings_consent_launch_fail ${it.javaClass.simpleName}")
                    }
                }
            }
        }
    }

    private fun logout() {
        val service = core ?: return
        thread {
            val result = runCatching { service.logout() }.getOrNull().orEmpty()
            val json = runCatching { JSONObject(result) }.getOrNull()
            val ok = json?.optBoolean("ok", false) == true
            val code = json?.optString("code", "error").orEmpty()
            Log.i("MCLASH_TEST", "settings_logout ok=$ok code=$code")
            if (!ok) {
                activity?.runOnUiThread {
                    android.widget.Toast.makeText(
                        requireContext(),
                        getString(R.string.settings_logout_failed, code.ifEmpty { "error" }),
                        android.widget.Toast.LENGTH_LONG,
                    ).show()
                }
                return@thread
            }
            AppSession.accountJson = null
            activity?.runOnUiThread {
                val intent = Intent(requireContext(), GateActivity::class.java)
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                startActivity(intent)
                activity?.finish()
            }
        }
    }
}
