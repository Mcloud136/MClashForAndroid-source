package cn.mcloud.mclash.probe

import android.app.Activity
import android.os.Bundle
import android.util.Log
import java.net.HttpURLConnection
import java.net.URL
import kotlin.concurrent.thread

class ProbeActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent.getStringExtra("url")?.takeIf { it.isNotBlank() } ?: "https://example.com/"
        val speedBytes = intent.getStringExtra("speed_bytes")?.toLongOrNull() ?: 2_000_000L
        val count = intent.getStringExtra("count")?.toIntOrNull()?.coerceIn(1, 200) ?: 1
        val throttleBps = intent.getStringExtra("throttle_bps")?.toLongOrNull() ?: 0L
        Log.i(TAG, "probe_start url=$url count=$count")
        thread {
            for (index in 0 until count) {
                val result = runCatching { httpGet(url) }
                    .getOrElse { "error=${it.javaClass.simpleName}:${it.message}" }
                Log.i(TAG, "probe_result i=$index url=$url $result")
            }
            if (speedBytes > 0) {
                Log.i(TAG, "probe_speed_start")
                val speed = runCatching { speedTest(speedBytes, throttleBps) }
                    .getOrElse { "error=${it.javaClass.simpleName}:${it.message}" }
                Log.i(TAG, "probe_speed $speed")
            } else {
                Log.i(TAG, "probe_speed skipped")
            }
            runOnUiThread { finish() }
        }
    }

    private fun speedTest(bytes: Long, throttleBps: Long): String {
        val url = "https://speed.cloudflare.com/__down?bytes=$bytes"
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 10_000
        // 长连接夹具：readTimeout 必须覆盖 throttle 后的总时长。
        connection.readTimeout = if (throttleBps > 0) 120_000 else 30_000
        val started = System.nanoTime()
        var total = 0L
        connection.inputStream.use { input ->
            val buffer = ByteArray(64 * 1024)
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                total += read
                if (throttleBps > 0) {
                    val targetMs = total * 1000 / throttleBps
                    val elapsedMs = (System.nanoTime() - started) / 1_000_000
                    if (targetMs > elapsedMs) Thread.sleep(targetMs - elapsedMs)
                }
            }
        }
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        connection.disconnect()
        val mbps = if (elapsedMs > 0) total * 8.0 / elapsedMs / 1000.0 else 0.0
        return "bytes=$total ms=$elapsedMs mbps=%.2f".format(mbps)
    }

    private fun httpGet(url: String): String {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = 10_000
        connection.readTimeout = 10_000
        connection.requestMethod = "GET"
        connection.useCaches = false
        // 基准测试需要“每次一个新的代理连接”，禁止 HttpURLConnection 复用。
        connection.setRequestProperty("Connection", "close")
        val started = System.nanoTime()
        val code = connection.responseCode
        val elapsedMs = (System.nanoTime() - started) / 1_000_000
        val server = connection.getHeaderField("Server").orEmpty()
        val cf = connection.getHeaderField("cf-cache-status").orEmpty()
        connection.inputStream.close()
        connection.disconnect()
        return "status=$code ms=$elapsedMs server=$server cf=$cf"
    }

    private companion object {
        const val TAG = "MCLASH_TEST"
    }
}
