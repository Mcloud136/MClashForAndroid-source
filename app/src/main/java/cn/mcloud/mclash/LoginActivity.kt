package cn.mcloud.mclash

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.net.Uri
import android.os.Bundle
import android.os.IBinder
import android.util.Log
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.CheckBox
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import com.google.android.material.textfield.TextInputEditText
import com.google.android.material.textfield.TextInputLayout
import org.json.JSONObject
import java.util.concurrent.Executors

class LoginActivity : AppCompatActivity() {
    private val executor = Executors.newSingleThreadExecutor()
    private var core: IMclashCore? = null
    private var bound = false
    private var busy = false
    private var autoSubmitted = false
    private var debugAutoLogin = false
    private var debugStartCore = false
    private var debugStopCore = false
    private var debugStartVpn = false
    private var debugStopVpn = false
    private var debugRefreshAccount = false

    private lateinit var emailLayout: TextInputLayout
    private lateinit var passwordLayout: TextInputLayout
    private lateinit var emailInput: TextInputEditText
    private lateinit var passwordInput: TextInputEditText
    private lateinit var rememberCheck: CheckBox
    private lateinit var loginButton: Button
    private lateinit var errorView: TextView

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            loginButton.isEnabled = true
            if (BuildConfig.DEBUG && debugAutoLogin && !autoSubmitted) {
                autoSubmitted = true
                submit()
            }
            executor.execute {
                val saved = runCatching { core?.savedEmail() }.getOrNull().orEmpty()
                if (saved.isNotEmpty()) {
                    runOnUiThread {
                        if (emailInput.text.isNullOrEmpty()) {
                            emailInput.setText(saved)
                        }
                        rememberCheck.isChecked = true
                    }
                }
            }
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        setContentView(R.layout.activity_login)

        emailLayout = findViewById(R.id.login_email_layout)
        passwordLayout = findViewById(R.id.login_password_layout)
        emailInput = findViewById(R.id.login_email)
        passwordInput = findViewById(R.id.login_password)
        rememberCheck = findViewById(R.id.login_remember)
        loginButton = findViewById(R.id.login_button)
        errorView = findViewById(R.id.login_error)

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.login_root)) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }

        loginButton.isEnabled = false
        loginButton.setOnClickListener { submit() }
        findViewById<View>(R.id.login_register).setOnClickListener {
            openUrl("https://www.wxmuma.cn/#/register")
        }
        findViewById<View>(R.id.login_forgot).setOnClickListener {
            openUrl("https://www.wxmuma.cn/#/reset")
        }

        if (BuildConfig.DEBUG) {
            debugAutoLogin = intent.getBooleanExtra("debug_auto_login", false)
            debugStartCore = intent.getBooleanExtra("debug_start_core", false)
            debugStopCore = intent.getBooleanExtra("debug_stop_core", false)
            debugStartVpn = intent.getBooleanExtra("debug_start_vpn", false)
            debugStopVpn = intent.getBooleanExtra("debug_stop_vpn", false)
            debugRefreshAccount = intent.getBooleanExtra("debug_refresh_account", false)
            if (debugAutoLogin) {
                emailInput.setText(intent.getStringExtra("debug_email").orEmpty())
                passwordInput.setText(intent.getStringExtra("debug_password").orEmpty())
                rememberCheck.isChecked = intent.getBooleanExtra("debug_remember", false)
            }
        }

        bound = bindService(
            Intent(this, MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
    }

    override fun onDestroy() {
        if (bound) {
            unbindService(connection)
            bound = false
        }
        executor.shutdown()
        super.onDestroy()
    }

    private fun submit() {
        if (busy) {
            return
        }
        val email = emailInput.text?.toString()?.trim().orEmpty()
        val password = passwordInput.text?.toString().orEmpty()
        var valid = true
        if (!email.contains('@') || email.length < 3) {
            emailLayout.error = getString(R.string.login_email_invalid)
            valid = false
        } else {
            emailLayout.error = null
        }
        if (password.isEmpty()) {
            passwordLayout.error = getString(R.string.login_password_empty)
            valid = false
        } else {
            passwordLayout.error = null
        }
        if (!valid) {
            return
        }
        val core = core ?: run {
            errorView.text = getString(R.string.login_service_unavailable)
            return
        }
        Log.i("MCLASH_TEST", "login_attempt")
        setBusy(true)
        errorView.text = ""
        executor.execute {
            val result = runCatching { core.login(email, password, rememberCheck.isChecked) }
                .getOrNull()
                .orEmpty()
            val resultJson = runCatching { JSONObject(result) }.getOrNull()
            val ok = resultJson?.optBoolean("ok", false) == true
            if (ok) {
                AppSession.accountJson = resultJson?.optJSONObject("account")?.toString()
                // 不在登录线程预热内核：订阅同步可能仍在写 profile；VPN 启动内部 ensure 已覆盖自动启动。
            }
            val code = runCatching { JSONObject(result).optString("code", "") }.getOrDefault("")
            Log.i("MCLASH_TEST", "login_result ok=$ok code=$code")
            val message = runCatching {
                JSONObject(result).optString("message", getString(R.string.login_failed))
            }.getOrDefault(getString(R.string.login_failed))
            runOnUiThread {
                setBusy(false)
                if (ok) {
                    val next = Intent(this, MainActivity::class.java)
                    if (BuildConfig.DEBUG && debugStartCore) {
                        next.putExtra("debug_start_core", true)
                    }
                    if (BuildConfig.DEBUG && debugStopCore) {
                        next.putExtra("debug_stop_core", true)
                    }
                    if (BuildConfig.DEBUG && debugStartVpn) {
                        next.putExtra("debug_start_vpn", true)
                    }
                    if (BuildConfig.DEBUG && debugStopVpn) {
                        next.putExtra("debug_stop_vpn", true)
                    }
                    if (BuildConfig.DEBUG && debugRefreshAccount) {
                        next.putExtra("debug_refresh_account", true)
                    }
                    startActivity(next)
                    finish()
                } else {
                    errorView.text = message
                }
            }
        }
    }

    private fun setBusy(value: Boolean) {
        busy = value
        loginButton.isEnabled = !value
        loginButton.text = if (value) {
            getString(R.string.login_signing_in)
        } else {
            getString(R.string.login_button)
        }
    }

    private fun openUrl(url: String) {
        runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url))) }
            .onFailure { errorView.text = getString(R.string.login_browser_unavailable) }
    }
}
