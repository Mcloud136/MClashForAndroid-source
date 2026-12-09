package cn.mcloud.mclash.service

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.provider.Settings
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.util.Log
import cn.mcloud.mclash.core.CoreNative

class MclashTileService : TileService() {
    override fun onStartListening() {
        updateTile()
    }

    override fun onClick() {
        val (alwaysOn, lockdown) = MclashVpnService.systemFlags()
        if (alwaysOn || lockdown) {
            Log.i(TAG, "tile_system_managed always_on=$alwaysOn lockdown=$lockdown")
            openSystemVpnSettings()
            return
        }
        val running = CoreNative.stateOf(CoreNative.vpnStatus()) == "running"
        if (running) {
            MclashVpnService.stop(this)
        } else {
            val prepare = runCatching { android.net.VpnService.prepare(this) }.getOrNull()
            if (prepare != null) {
                Log.i(TAG, "tile_consent_required")
                launchConsent()
                return
            }
            MclashVpnService.start(this)
        }
        Log.i(TAG, if (running) "tile_stop" else "tile_start")
        updateTile()
    }

    private fun launchConsent() {
        val intent = Intent(this, VpnConsentActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val result = if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                4,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            runCatching { startActivityAndCollapse(pending) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { startActivityAndCollapse(intent) }
        }
        result.onFailure { Log.i(TAG, "tile_consent_fail ${it.javaClass.simpleName}") }
    }

    private fun openSystemVpnSettings() {
        val intent = Intent(Settings.ACTION_VPN_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val result = if (Build.VERSION.SDK_INT >= 34) {
            val pending = PendingIntent.getActivity(
                this,
                3,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            runCatching { startActivityAndCollapse(pending) }
        } else {
            @Suppress("DEPRECATION")
            runCatching { startActivityAndCollapse(intent) }
        }
        result.onFailure { Log.i(TAG, "tile_settings_fail ${it.javaClass.simpleName}") }
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val running = CoreNative.stateOf(CoreNative.vpnStatus()) == "running"
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "Mclash"
        runCatching { tile.updateTile() }
    }

    private companion object {
        const val TAG = "MCLASH_TEST"
    }
}
