package cn.mcloud.mclash.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.util.Log

/**
 * Receives PackageInstaller status, persists the result for UI/next-start reconcile and
 * cleans up the temporary APK on terminal outcomes (success/failure/abort).
 */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val session = intent.getIntExtra(EXTRA_SESSION, -1)
        val status = intent.getIntExtra(PackageInstaller.EXTRA_STATUS, Int.MIN_VALUE)
        val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE).orEmpty()
        val fillIn = intent.getParcelableExtra(Intent.EXTRA_INTENT) as? Intent
        val event = InstallEventPolicy.map(
            action = intent.action,
            sessionId = session,
            status = status,
            hasUserActionIntent = fillIn != null,
        ) ?: return
        val phase = event.phase
        val code = event.code
        UpdateInstallStore.setStatus(context, phase, code, event.sessionId)
        Log.i(TAG, "update_install_result session=${event.sessionId} phase=$phase code=$code")

        when (phase) {
            UpdateInstallStore.STATUS_PENDING_USER -> {
                if (event.needsUserAction && fillIn != null) {
                    fillIn.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    runCatching { context.startActivity(fillIn) }
                }
            }
            UpdateInstallStore.STATUS_SUCCESS -> {
                UpdateInstallStore.clearPending(
                    context,
                    deleteApk = InstallEventPolicy.shouldDeleteApk(phase),
                    status = UpdateInstallStore.STATUS_SUCCESS,
                    code = code,
                )
            }
            UpdateInstallStore.STATUS_ABORTED,
            UpdateInstallStore.STATUS_FAILED,
            -> {
                if (event.sessionId >= 0 && InstallEventPolicy.shouldAbandonSession(phase)) {
                    runCatching {
                        context.packageManager.packageInstaller.abandonSession(event.sessionId)
                    }
                }
                UpdateInstallStore.clearPending(
                    context,
                    deleteApk = InstallEventPolicy.shouldDeleteApk(phase),
                    status = phase,
                    code = code,
                )
                Log.i(TAG, "update_install_result message=${message.take(80)}")
            }
        }
    }

    companion object {
        const val ACTION_STATUS = InstallEventPolicy.ACTION_STATUS
        const val EXTRA_SESSION = "session"
        private const val TAG = "MCLASH_UPDATE"
    }
}
