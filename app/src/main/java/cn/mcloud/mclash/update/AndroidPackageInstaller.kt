package cn.mcloud.mclash.update

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import java.io.File

/** PackageInstaller session based installer; unknown-sources gating is enforced by the caller/UI. */
class AndroidPackageInstaller(private val context: Context) : UpdateInstaller {
    override fun install(apk: File, packageName: String): InstallResult {
        if (!context.packageManager.canRequestPackageInstalls()) {
            return InstallResult.UnknownSourcesRequired
        }
        val installer = context.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            .apply { setAppPackageName(packageName) }
        var sessionId = -1
        return try {
            sessionId = installer.createSession(params)
            val status = Intent(context, UpdateInstallReceiver::class.java)
                .setAction(UpdateInstallReceiver.ACTION_STATUS)
                .putExtra(UpdateInstallReceiver.EXTRA_SESSION, sessionId)
            val pending = PendingIntent.getBroadcast(
                context,
                sessionId,
                status,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            // Persist before commit so the result receiver can clean up even if the
            // process dies while the system installer is in front.
            UpdateInstallStore.setPending(context, sessionId, apk.absolutePath, -1L)
            installer.openSession(sessionId).use { session ->
                session.openWrite("base.apk", 0, apk.length()).use { output ->
                    apk.inputStream().use { input -> input.copyTo(output) }
                    session.fsync(output)
                }
                session.commit(pending.intentSender)
            }
            InstallResult.Started(sessionId)
        } catch (error: Throwable) {
            if (sessionId >= 0) {
                runCatching { installer.abandonSession(sessionId) }
            }
            UpdateInstallStore.clearPending(
                context,
                deleteApk = false,
                status = UpdateInstallStore.STATUS_FAILED,
                code = error.javaClass.simpleName.lowercase(),
            )
            InstallResult.Failed(error.javaClass.simpleName.lowercase())
        }
    }
}
