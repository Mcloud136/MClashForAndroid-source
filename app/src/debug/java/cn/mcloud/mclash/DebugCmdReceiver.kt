package cn.mcloud.mclash

import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.IBinder
import android.util.Log
import cn.mcloud.mclash.service.IMclashCore
import cn.mcloud.mclash.service.MclashCoreService
import cn.mcloud.mclash.update.UpdateDebugRunner
import org.json.JSONObject
import java.io.File

class DebugCmdReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (!BuildConfig.DEBUG) return
        val pending = goAsync()
        val op = intent.getStringExtra("op") ?: "status"
        val group = intent.getStringExtra("group").orEmpty()
        val node = intent.getStringExtra("node").orEmpty()
        val app = context.applicationContext
        if (op.startsWith("update_")) {
            Thread {
                try {
                    when (op) {
                        "update_config" -> UpdateDebugRunner.configure(app, intent)
                        "update_clear_config" -> UpdateDebugRunner.clearConfig(app)
                        "update_check" -> UpdateDebugRunner.check(app, intent)
                        "update_manifest" -> UpdateDebugRunner.verifyManifestFile(app, intent)
                        "update_download" -> UpdateDebugRunner.download(app, intent)
                        "update_install" -> UpdateDebugRunner.install(app)
                    }
                } catch (t: Throwable) {
                    Log.i("MCLASH_UPDATE", "update_debug_error op=$op ${t.javaClass.simpleName}")
                } finally {
                    pending.finish()
                }
            }.start()
            return
        }
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, service: IBinder?) {
                val core = IMclashCore.Stub.asInterface(service)
                Thread {
                    try {
                        when (op) {
                            "nodes" -> {
                                val raw = runCatching { core.nodes() }.getOrNull().orEmpty()
                                val root = runCatching { JSONObject(raw) }.getOrNull()
                                val groups = root?.optJSONArray("groups")
                                val nodes = root?.optJSONArray("nodes")
                                var health = 0
                                val sample = StringBuilder()
                                if (nodes != null) {
                                    for (i in 0 until nodes.length()) {
                                        val n = nodes.optJSONObject(i) ?: continue
                                        if (n.has("health_ms")) {
                                            health++
                                            if (sample.length < 240) {
                                                sample.append(n.optString("name"))
                                                    .append("=").append(n.optInt("health_ms")).append("ms ")
                                            }
                                        }
                                    }
                                }
                                Log.i(
                                    "MCLASH_TEST",
                                    "debug_nodes groups=${groups?.length() ?: -1} " +
                                        "nodes=${nodes?.length() ?: -1} health=$health sample=$sample",
                                )
                            }
                            "select" -> {
                                val raw = runCatching { core.selectNode(group, node) }.getOrNull().orEmpty()
                                val ok = runCatching { JSONObject(raw).optBoolean("ok", false) }
                                    .getOrDefault(false)
                                val after = runCatching { core.nodes() }.getOrNull().orEmpty()
                                var selected = ""
                                runCatching {
                                    val gs = JSONObject(after).optJSONArray("groups")
                                    if (gs != null) {
                                        for (i in 0 until gs.length()) {
                                            val g = gs.optJSONObject(i) ?: continue
                                            if (g.optString("name") == group) {
                                                selected = g.optString("selected")
                                            }
                                        }
                                    }
                                }
                                Log.i(
                                    "MCLASH_TEST",
                                    "debug_select ok=$ok group=$group node=$node selected=$selected",
                                )
                            }
                            "sync" -> {
                                val raw = runCatching { core.syncSubscription() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_sync result=${raw.take(160)}")
                            }
                            "connections" -> {
                                val raw = runCatching { core.connections() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_connections result=${raw.take(240)}")
                            }
                            "start_core" -> {
                                val raw = runCatching { core.startCore() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_start_core result=${raw.take(240)}")
                            }
                            "stop_core" -> {
                                val raw = runCatching { core.stopCore() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_stop_core result=${raw.take(240)}")
                            }
                            "start_vpn" -> {
                                val raw = runCatching { core.startVpn() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_start_vpn result=${raw.take(240)}")
                            }
                            "stop_vpn" -> {
                                val raw = runCatching { core.stopVpn() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_stop_vpn result=${raw.take(240)}")
                            }
                            "logout" -> {
                                val raw = runCatching { core.logout() }.getOrNull().orEmpty()
                                Log.i("MCLASH_TEST", "debug_logout result=${raw.take(240)}")
                            }
                            "inject_failure" -> {
                                val key = intent.getStringExtra("key").orEmpty()
                                if (key.isNotEmpty()) {
                                    File(app.filesDir, "failure_$key").writeText("1")
                                    Log.i("MCLASH_TEST", "debug_inject_failure key=$key")
                                }
                            }
                            "stress_cycles" -> {
                                val count = intent.getStringExtra("count")?.toIntOrNull()
                                    ?.coerceIn(1, 100) ?: 5
                                var ok = 0
                                for (index in 0 until count) {
                                    val stop = runCatching { core.stopVpn() }.getOrNull().orEmpty()
                                    Thread.sleep(1_000)
                                    val start = runCatching { core.startVpn() }.getOrNull().orEmpty()
                                    Thread.sleep(1_000)
                                    val stopOk = runCatching {
                                        JSONObject(stop).optBoolean("ok", false)
                                    }.getOrDefault(false)
                                    val startOk = runCatching {
                                        JSONObject(start).optBoolean("ok", false)
                                    }.getOrDefault(false)
                                    if (stopOk && startOk) {
                                        ok += 1
                                    }
                                    Log.i(
                                        "MCLASH_TEST",
                                        "debug_stress_cycle i=$index stop=$stopOk start=$startOk",
                                    )
                                }
                                Log.i("MCLASH_TEST", "debug_stress_done ok=$ok/$count")
                            }
                            "stop_core_service" -> {
                                val stopped = app.stopService(
                                    Intent(app, MclashCoreService::class.java),
                                )
                                Log.i("MCLASH_TEST", "debug_stop_core_service stopped=$stopped")
                            }

                            "clear_failures" -> {
                                app.filesDir.listFiles()
                                    ?.filter { it.name.startsWith("failure_") }
                                    ?.forEach { it.delete() }
                                Log.i("MCLASH_TEST", "debug_clear_failures")
                            }
                            "status" -> {
                                Log.i(
                                    "MCLASH_TEST",
                                    "debug_status core=${core.coreStatus()} vpn=${core.vpnStatus()}",
                                )
                            }
                        }
                    } catch (t: Throwable) {
                        Log.i("MCLASH_TEST", "debug_error op=$op ${t.javaClass.simpleName}")
                    } finally {
                        runCatching { app.unbindService(this) }
                        pending.finish()
                    }
                }.start()
            }

            override fun onServiceDisconnected(name: ComponentName?) {
                pending.finish()
            }
        }
        val bound = app.bindService(
            Intent(app, MclashCoreService::class.java),
            connection,
            Context.BIND_AUTO_CREATE,
        )
        if (!bound) {
            Log.i("MCLASH_TEST", "debug_bind_fail op=$op")
            pending.finish()
        }
    }
}
