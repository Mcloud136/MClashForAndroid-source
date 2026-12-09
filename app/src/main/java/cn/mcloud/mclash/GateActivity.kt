package cn.mcloud.mclash

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import cn.mcloud.mclash.service.CoreBootstrap
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import cn.mcloud.mclash.service.SecretStore
import org.json.JSONObject
import java.util.concurrent.Executors
import java.net.URL
import javax.net.ssl.HttpsURLConnection

class GateActivity : AppCompatActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var core: IMclashCore? = null
    private var bound = false

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            // CoreService 已存在时 onCreate 不会再消费标记，这里清掉，避免之后
            // :core 意外死亡时把“本次人工启动”误判成自愈场景。
            CoreBootstrap.consumeExplicitLaunch(applicationContext)
            executor.execute {
                val result = runCatching { core?.autoLogin() }.getOrNull()
                val json = result?.let { runCatching { JSONObject(it) }.getOrNull() }
                val ok = json?.optBoolean("ok", false) == true
                if (ok) {
                    AppSession.accountJson = json?.optJSONObject("account")?.toString()
                }
                runOnUiThread { route(ok) }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
            route(false)
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_gate)
        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.gate_root)) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }

        val prefs = getSharedPreferences(AppPrefs.NAME, MODE_PRIVATE)
        if (BuildConfig.DEBUG && intent.getBooleanExtra("debug_http_test", false)) {
            executor.execute {
                fun code(url: String): Int = runCatching {
                    val connection = URL(url).openConnection() as HttpsURLConnection
                    connection.connectTimeout = 5000
                    connection.readTimeout = 5000
                    connection.requestMethod = "GET"
                    val result = connection.responseCode
                    connection.disconnect()
                    result
                }.getOrDefault(-1)
                Log.i(
                    "MCLASH_TEST",
                    "http_test example=${code("https://example.com/")} panel=${code("https://app.wxmuma.cn/")} node=${code("https://ip.skk.moe/")}",
                )
            }
        }
        if (BuildConfig.DEBUG && intent.getBooleanExtra("debug_secret_test", false)) {
            val store = SecretStore(applicationContext)
            store.save("selftest@example.invalid", "selftest-password")
            val loaded = store.load()
            val match = loaded?.first == "selftest@example.invalid" &&
                loaded.second == "selftest-password"
            store.clear()
            Log.i("MCLASH_TEST", "secret_test loaded=${loaded != null} match=$match")
        }
        if (BuildConfig.DEBUG && intent.getBooleanExtra("debug_accept_disclaimer", false)) {
            prefs.edit()
                .putInt(AppPrefs.KEY_DISCLAIMER_VERSION, AppPrefs.DISCLAIMER_VERSION)
                .apply()
        }
        if (prefs.getInt(AppPrefs.KEY_DISCLAIMER_VERSION, 0) != AppPrefs.DISCLAIMER_VERSION) {
            startActivity(Intent(this, DisclaimerActivity::class.java))
            finish()
            return
        }

        // 记录“本次是用户显式打开 App”。CoreService 新建时据此清除 desired，
        // 避免 force-stop 后在下次启动静默拉起 VPN；VPN 运行中打开 App 时
        // 由 onServiceConnected 消费标记，不触碰 desired。
        runCatching { CoreBootstrap.markExplicitLaunch(applicationContext) }
        bound = bindService(
            Intent(this, MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
        if (!bound) {
            CoreBootstrap.consumeExplicitLaunch(applicationContext)
            route(false)
        }
    }

    override fun onDestroy() {
        if (bound) {
            unbindService(connection)
            bound = false
        }
        executor.shutdown()
        super.onDestroy()
    }

    private fun route(loggedIn: Boolean) {
        if (isFinishing || isDestroyed) {
            return
        }
        Log.i("MCLASH_TEST", "route logged_in=$loggedIn")
        val target = if (loggedIn) MainActivity::class.java else LoginActivity::class.java
        val next = Intent(this, target)
        if (BuildConfig.DEBUG) {
            if (!loggedIn) {
                for (key in listOf("debug_email", "debug_password")) {
                    intent.getStringExtra(key)?.let { next.putExtra(key, it) }
                }
                if (intent.getBooleanExtra("debug_auto_login", false)) {
                    next.putExtra("debug_auto_login", true)
                }
                if (intent.getBooleanExtra("debug_remember", false)) {
                    next.putExtra("debug_remember", true)
                }
            }
            for (key in listOf(
                "debug_start_core",
                "debug_stop_core",
                "debug_start_vpn",
                "debug_stop_vpn",
                "debug_refresh_account",
            )) {
                if (intent.getBooleanExtra(key, false)) {
                    next.putExtra(key, true)
                }
            }
        }
        startActivity(next)
        finish()
    }
}
