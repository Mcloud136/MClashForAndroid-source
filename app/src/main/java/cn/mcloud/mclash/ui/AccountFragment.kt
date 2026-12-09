package cn.mcloud.mclash.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.text.format.Formatter
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.TextView
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.AppSession
import cn.mcloud.mclash.BuildConfig
import cn.mcloud.mclash.LoginActivity
import cn.mcloud.mclash.R
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import org.json.JSONObject
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors

class AccountFragment : Fragment(R.layout.fragment_account) {
    private val executor = Executors.newSingleThreadExecutor()
    private var core: IMclashCore? = null
    private var bound = false
    private lateinit var emailView: TextView
    private lateinit var planView: TextView
    private lateinit var trafficView: TextView
    private lateinit var expiryView: TextView
    private lateinit var devicesView: TextView
    private lateinit var balanceView: TextView

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            Log.i("MCLASH_TEST", "account_service_connected")
            core = IMclashCore.Stub.asInterface(service)
            loadAccount()
            if (BuildConfig.DEBUG && AppSession.debugRefreshAccount) {
                AppSession.debugRefreshAccount = false
                loadAccount(refresh = true)
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        emailView = view.findViewById(R.id.account_email)
        planView = view.findViewById(R.id.account_plan)
        trafficView = view.findViewById(R.id.account_traffic)
        expiryView = view.findViewById(R.id.account_expiry)
        devicesView = view.findViewById(R.id.account_devices)
        balanceView = view.findViewById(R.id.account_balance)
        view.findViewById<Button>(R.id.account_refresh).setOnClickListener { loadAccount(refresh = true) }
        view.findViewById<Button>(R.id.account_logout).setOnClickListener { logout() }
    }

    override fun onStart() {
        super.onStart()
        Log.i("MCLASH_TEST", "account_bind")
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

    override fun onDestroy() {
        executor.shutdown()
        super.onDestroy()
    }

    private fun loadAccount(refresh: Boolean = false) {
        if (!refresh) {
            val cached = AppSession.accountJson
            if (cached != null) {
                Log.i("MCLASH_TEST", "account_loaded from_cache=true")
                renderAccount(runCatching { JSONObject(cached) }.getOrNull())
                return
            }
        }
        val core = core ?: return
        Log.i("MCLASH_TEST", "account_load_start refresh=$refresh")
        executor.execute {
            val result = runCatching { if (refresh) core.refreshAccount() else core.account() }
                .getOrNull().orEmpty()
            val json = runCatching { JSONObject(result) }.getOrNull()
            val account = json?.optJSONObject("account")
            val ok = json?.optBoolean("ok", false) == true && account != null
            val code = json?.optString("code", "").orEmpty()
            Log.i("MCLASH_TEST", "account_load_done refresh=$refresh ok=$ok code=$code")
            activity?.runOnUiThread {
                val view = view ?: return@runOnUiThread
                if (!ok) {
                    view.findViewById<TextView>(R.id.account_status).text =
                        getString(R.string.account_unavailable)
                    return@runOnUiThread
                }
                view.findViewById<TextView>(R.id.account_status).text = ""
                emailView.text = account.optString("emailMasked", "—")
                planView.text = account.optString("planName", "—").ifEmpty { "—" }
                val used = account.optLong("upload", 0) + account.optLong("download", 0)
                val total = account.optLong("transferEnable", 0)
                trafficView.text = if (total > 0) {
                    "${formatBytes(used)} / ${formatBytes(total)}"
                } else {
                    formatBytes(used)
                }
                val expiredAt = account.optLong("expiredAt", 0)
                expiryView.text = if (expiredAt > 0) {
                    SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date(expiredAt * 1000))
                } else {
                    getString(R.string.account_never_expire)
                }
                devicesView.text = account.optLong("aliveIp", 0).toString()
                balanceView.text = String.format(Locale.ROOT, "¥%.2f", account.optDouble("balance", 0.0))
            }
        }
    }

    private fun logout() {
        val core = core ?: return
        val context = requireContext().applicationContext
        val activity = requireActivity()
        executor.execute {
            val result = runCatching { core.logout() }.getOrNull().orEmpty()
            val json = runCatching { JSONObject(result) }.getOrNull()
            val ok = json?.optBoolean("ok", false) == true
            val code = json?.optString("code", "error").orEmpty()
            Log.i("MCLASH_TEST", "account_logout ok=$ok code=$code")
            if (!ok) {
                activity.runOnUiThread {
                    android.widget.Toast.makeText(
                        context,
                        context.getString(R.string.settings_logout_failed, code.ifEmpty { "error" }),
                        android.widget.Toast.LENGTH_LONG,
                    ).show()
                }
                return@execute
            }
            AppSession.accountJson = null
            activity.runOnUiThread {
                val intent = Intent(context, LoginActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK)
                }
                context.startActivity(intent)
                activity.finish()
            }
        }
    }

    private fun renderAccount(account: JSONObject?) {
        val view = view ?: return
        if (account == null) {
            view.findViewById<TextView>(R.id.account_status).text =
                getString(R.string.account_unavailable)
            return
        }
        view.findViewById<TextView>(R.id.account_status).text = ""
        emailView.text = account.optString("emailMasked", "—")
        planView.text = account.optString("planName", "—").ifEmpty { "—" }
        val used = account.optLong("upload", 0) + account.optLong("download", 0)
        val total = account.optLong("transferEnable", 0)
        trafficView.text = if (total > 0) {
            "${formatBytes(used)} / ${formatBytes(total)}"
        } else {
            formatBytes(used)
        }
        val expiredAt = account.optLong("expiredAt", 0)
        expiryView.text = if (expiredAt > 0) {
            SimpleDateFormat("yyyy-MM-dd", Locale.getDefault()).format(Date(expiredAt * 1000))
        } else {
            getString(R.string.account_never_expire)
        }
        devicesView.text = account.optLong("aliveIp", 0).toString()
        balanceView.text = String.format(Locale.ROOT, "¥%.2f", account.optDouble("balance", 0.0))
    }

    private fun formatBytes(bytes: Long): String =
        Formatter.formatFileSize(requireContext(), bytes.coerceAtLeast(0))
}
