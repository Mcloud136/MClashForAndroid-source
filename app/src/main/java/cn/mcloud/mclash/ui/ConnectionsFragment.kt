package cn.mcloud.mclash.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Bundle
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log
import android.view.View
import android.widget.ArrayAdapter
import android.widget.ListView
import android.widget.TextView
import androidx.fragment.app.Fragment
import cn.mcloud.mclash.R
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import org.json.JSONObject
import java.util.Locale
import kotlin.concurrent.thread

class ConnectionsFragment : Fragment(R.layout.fragment_connections) {
    private var core: IMclashCore? = null
    private var bound = false
    private var refreshing = false
    private val handler = Handler(Looper.getMainLooper())
    private val tick = object : Runnable {
        override fun run() {
            refresh()
            handler.postDelayed(this, 2000)
        }
    }

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
            core = IMclashCore.Stub.asInterface(service)
            refresh()
        }

        override fun onServiceDisconnected(name: ComponentName?) {
            core = null
        }
    }

    override fun onStart() {
        super.onStart()
        bound = requireContext().bindService(
            Intent(requireContext(), MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
        handler.post(tick)
    }

    override fun onStop() {
        handler.removeCallbacks(tick)
        if (bound) {
            requireContext().unbindService(connection)
            bound = false
        }
        core = null
        super.onStop()
    }

    private fun refresh() {
        val service = core ?: return
        if (refreshing) {
            return
        }
        refreshing = true
        thread {
            val result = runCatching { service.connections() }.getOrNull().orEmpty()
            activity?.runOnUiThread {
                refreshing = false
                render(result)
            }
        }
    }

    private fun render(json: String) {
        val root = runCatching { JSONObject(json) }.getOrNull() ?: return
        if (!root.optBoolean("ok", false)) {
            return
        }
        val view = view ?: return
        val list = view.findViewById<ListView>(R.id.connection_list)
        val status = view.findViewById<TextView>(R.id.connections_status)
        val array = root.optJSONArray("connections")
        val rows = mutableListOf<String>()
        if (array != null) {
            for (i in 0 until array.length()) {
                val item = array.optJSONObject(i) ?: continue
                rows.add(
                    "%s · %s · %s  ↑%s ↓%s".format(
                        Locale.US,
                        item.optString("host"),
                        item.optString("chain"),
                        item.optString("rule"),
                        human(item.optLong("up")),
                        human(item.optLong("down")),
                    ),
                )
            }
        }
        list.adapter = ArrayAdapter(requireContext(), android.R.layout.simple_list_item_1, rows)
        status.text = getString(
            R.string.connections_status,
            human(root.optLong("up")),
            human(root.optLong("down")),
            array?.length() ?: 0,
        )
        if (rows.isNotEmpty()) {
            Log.i("MCLASH_TEST", "connections_loaded n=${rows.size}")
        }
    }

    private fun human(bytes: Long): String {
        val units = arrayOf("B", "KB", "MB", "GB")
        var value = bytes.toDouble()
        var unit = 0
        while (value >= 1024 && unit < units.lastIndex) {
            value /= 1024
            unit += 1
        }
        return "%.1f%s".format(Locale.US, value, units[unit])
    }
}
