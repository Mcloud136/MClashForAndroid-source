package cn.mcloud.mclash.spike

import android.app.Service
import android.content.Intent
import android.os.IBinder

class CorePingService : Service() {
    private val binder = object : ICorePing.Stub() {
        override fun ping(): Int = 1
    }

    override fun onBind(intent: Intent?): IBinder = binder
}
