package cn.mcloud.mclash.spike

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Build
import android.os.Bundle
import android.os.IBinder
import android.view.Gravity
import android.widget.TextView
import androidx.activity.enableEdgeToEdge
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import java.util.Locale

class MainActivity : AppCompatActivity() {
    private lateinit var infoView: TextView

    private var corePing: ICorePing? = null
    private var binderMeasured = false

    private val pingConnection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            corePing = ICorePing.Stub.asInterface(service)
            measureBinder()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            corePing = null
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        infoView = TextView(this).apply {
            gravity = Gravity.CENTER
            textSize = 16f
            text = buildInfo(null)
        }
        setContentView(infoView)

        ViewCompat.setOnApplyWindowInsetsListener(findViewById(android.R.id.content)) { view, insets ->
            val bars = insets.getInsets(WindowInsetsCompat.Type.systemBars())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    override fun onStart() {
        super.onStart()
        bindService(
            Intent(this, CorePingService::class.java),
            pingConnection,
            Context.BIND_AUTO_CREATE,
        )
    }

    override fun onStop() {
        unbindService(pingConnection)
        corePing = null
        super.onStop()
    }

    private fun measureBinder() {
        if (binderMeasured) {
            return
        }
        val ping = corePing ?: return
        val iterations = 1_000
        val start = System.nanoTime()
        repeat(iterations) {
            ping.ping()
        }
        val nsPerCall = (System.nanoTime() - start) / iterations
        binderMeasured = true
        infoView.text = buildInfo(nsPerCall)
    }

    private fun buildInfo(binderNsPerCall: Long?): String {
        val jniIterations = 200_000
        var checksum = 0
        val jniStart = System.nanoTime()
        repeat(jniIterations) {
            checksum += NativeBridge.noop()
        }
        val jniNsPerCall = (System.nanoTime() - jniStart) / jniIterations

        val callbackIterations = 50_000
        val callbackTotal = NativeBridge.benchCallback(callbackIterations)
        val callbackNsPerCall = if (callbackTotal > 0) callbackTotal / callbackIterations else -1

        return buildString {
            appendLine("Mclash Android toolchain OK")
            appendLine("SDK ${Build.VERSION.SDK_INT}")
            appendLine("ABI ${Build.SUPPORTED_ABIS.joinToString()}")
            appendLine("Page ${android.system.Os.sysconf(android.system.OsConstants._SC_PAGESIZE)}")
            appendLine(
                runCatching { NativeBridge.version() }
                    .getOrElse { "native error: ${it.javaClass.simpleName}" },
            )
            appendLine(String.format(Locale.ROOT, "JNI noop: %d ns/call (sum %d)", jniNsPerCall, checksum))
            appendLine(String.format(Locale.ROOT, "JNI callback: %d ns/call", callbackNsPerCall))
            appendLine(
                binderNsPerCall?.let { String.format(Locale.ROOT, "Binder ping: %d ns/call", it) }
                    ?: "Binder ping: measuring...",
            )
        }
    }
}
