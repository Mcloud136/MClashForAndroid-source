package cn.mcloud.mclash

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.util.Log
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.ui.AccountFragment
import cn.mcloud.mclash.update.UpdateManager
import cn.mcloud.mclash.ui.HomeFragment
import cn.mcloud.mclash.ui.ConnectionsFragment
import cn.mcloud.mclash.ui.ProxiesFragment
import cn.mcloud.mclash.ui.SettingsFragment
import com.google.android.material.bottomnavigation.BottomNavigationView
import kotlin.concurrent.thread

class MainActivity : AppCompatActivity() {
    private val tabTags = mapOf(
        R.id.nav_home to "home",
        R.id.nav_proxies to "proxies",
        R.id.nav_connections to "connections",
        R.id.nav_account to "account",
        R.id.nav_settings to "settings",
    )
    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            Log.i(TAG, "notification_permission granted=$granted")
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContentView(R.layout.activity_main)
        requestNotificationPermissionOnce()
        thread {
            runCatching { UpdateManager(applicationContext).reconcilePendingInstall() }
        }

        val bottomNav = findViewById<BottomNavigationView>(R.id.bottom_nav)
        bottomNav.setOnItemSelectedListener { item ->
            showTab(item.itemId)
            true
        }

        if (BuildConfig.DEBUG) {
            Log.i(TAG, "start")
            if (intent.getBooleanExtra("debug_start_core", false)) {
                AppSession.debugAutoStartCore = true
            }
            if (intent.getBooleanExtra("debug_stop_core", false)) {
                AppSession.debugStopCore = true
            }
            if (intent.getBooleanExtra("debug_start_vpn", false)) {
                AppSession.debugStartVpn = true
            }
            if (intent.getBooleanExtra("debug_stop_vpn", false)) {
                AppSession.debugStopVpn = true
            }
            if (intent.getBooleanExtra("debug_refresh_account", false)) {
                AppSession.debugRefreshAccount = true
            }
        }

        if (savedInstanceState == null) {
            bottomNav.selectedItemId = R.id.nav_home
        }

        if (BuildConfig.DEBUG) {
            debugTab(intent)?.let { bottomNav.selectedItemId = it }
        }

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(R.id.root)) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        if (!BuildConfig.DEBUG) {
            return
        }
        var debugAction = false
        if (intent.getBooleanExtra("debug_stop_core", false)) {
            AppSession.debugStopCore = true
            debugAction = true
        }
        if (intent.getBooleanExtra("debug_start_core", false)) {
            AppSession.debugAutoStartCore = true
            debugAction = true
        }
        if (intent.getBooleanExtra("debug_start_vpn", false)) {
            AppSession.debugStartVpn = true
            debugAction = true
        }
        if (intent.getBooleanExtra("debug_stop_vpn", false)) {
            AppSession.debugStopVpn = true
            debugAction = true
        }
        if (intent.getBooleanExtra("debug_refresh_account", false)) {
            AppSession.debugRefreshAccount = true
        }
        debugTab(intent)?.let { findViewById<BottomNavigationView>(R.id.bottom_nav).selectedItemId = it }
        if (debugAction) {
            supportFragmentManager.beginTransaction()
                .replace(R.id.fragment_container, HomeFragment(), "home")
                .commit()
            findViewById<BottomNavigationView>(R.id.bottom_nav).selectedItemId = R.id.nav_home
        }
    }

    private fun debugTab(intent: Intent): Int? = when (intent.getStringExtra("debug_tab")) {
        "proxies" -> R.id.nav_proxies
        "connections" -> R.id.nav_connections
        "account" -> R.id.nav_account
        "settings" -> R.id.nav_settings
        else -> null
    }

    /// 通知权限被拒时，前台服务的“断开”操作在通知栏不可见；
    /// 只在首次进入主界面询问一次，之后交给系统设置管理。
    private fun requestNotificationPermissionOnce() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            return
        }
        if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val prefs = getSharedPreferences(AppPrefs.NAME, MODE_PRIVATE)
        if (prefs.getBoolean(AppPrefs.KEY_NOTIFICATION_PROMPTED, false)) {
            return
        }
        prefs.edit().putBoolean(AppPrefs.KEY_NOTIFICATION_PROMPTED, true).apply()
        notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
    }

    private fun showTab(itemId: Int) {
        val tag = tabTags[itemId] ?: return
        val existing = supportFragmentManager.findFragmentByTag(tag)
        val fragment = existing ?: createFragment(itemId)
        supportFragmentManager.beginTransaction()
            .replace(R.id.fragment_container, fragment, tag)
            .commit()
        if (BuildConfig.DEBUG) {
            Log.i(TAG, "tab=$tag")
        }
    }

    private fun createFragment(itemId: Int): Fragment = when (itemId) {
        R.id.nav_home -> HomeFragment()
        R.id.nav_proxies -> ProxiesFragment()
        R.id.nav_connections -> ConnectionsFragment()
        R.id.nav_account -> AccountFragment()
        R.id.nav_settings -> SettingsFragment()
        else -> error("Unknown tab: $itemId")
    }

    private companion object {
        const val TAG = "MCLASH_TEST"
    }
}
