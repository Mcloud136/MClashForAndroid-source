package cn.mcloud.mclash.update

import android.content.Context
import java.io.File

/**
 * Persistent install session/status store shared by UpdateManager, the installer and the
 * PackageInstaller result receiver (survives process death for next-start reconcile).
 */
object UpdateInstallStore {
    const val STATUS_IDLE = "idle"
    const val STATUS_INSTALLING = "installing"
    const val STATUS_PENDING_USER = "pending_user"
    const val STATUS_SUCCESS = "success"
    const val STATUS_FAILED = "failed"
    const val STATUS_ABORTED = "aborted"

    private const val PREFS = "mclash_update"
    private const val KEY_STATUS = "install_status"
    private const val KEY_CODE = "install_code"
    private const val KEY_SESSION = "install_session"
    private const val KEY_APK = "install_apk"
    private const val KEY_VERSION = "install_version"

    data class Snapshot(
        val status: String,
        val code: String,
        val sessionId: Int,
        val apkPath: String?,
        val versionCode: Long,
    )

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun snapshot(context: Context): Snapshot {
        val p = prefs(context)
        val record = InstallStateCodec.decode(
            status = p.getString(KEY_STATUS, null),
            code = p.getString(KEY_CODE, null),
            sessionId = p.getInt(KEY_SESSION, -1),
            apkPath = p.getString(KEY_APK, null),
            versionCode = p.getLong(KEY_VERSION, 0L),
        )
        return Snapshot(
            status = record.status,
            code = record.code,
            sessionId = record.sessionId,
            apkPath = record.apkPath,
            versionCode = record.versionCode,
        )
    }

    fun setStatus(context: Context, status: String, code: String = "", sessionId: Int = -1) {
        prefs(context).edit()
            .putString(KEY_STATUS, status)
            .putString(KEY_CODE, code)
            .putInt(KEY_SESSION, sessionId)
            .apply()
    }

    fun setPending(context: Context, sessionId: Int, apkPath: String, versionCode: Long) {
        prefs(context).edit()
            .putString(KEY_STATUS, STATUS_INSTALLING)
            .putString(KEY_CODE, "")
            .putInt(KEY_SESSION, sessionId)
            .putString(KEY_APK, apkPath)
            .putLong(KEY_VERSION, versionCode)
            .apply()
    }

    fun setPendingVersion(context: Context, versionCode: Long) {
        prefs(context).edit().putLong(KEY_VERSION, versionCode).apply()
    }

    /** Clears pending keys; deletes the temporary APK when [deleteApk] is true. */
    fun clearPending(context: Context, deleteApk: Boolean, status: String? = null, code: String? = null) {
        val path = prefs(context).getString(KEY_APK, null)
        if (deleteApk && !path.isNullOrEmpty()) {
            runCatching { File(path).delete() }
        }
        prefs(context).edit()
            .remove(KEY_SESSION)
            .remove(KEY_APK)
            .remove(KEY_VERSION)
            .apply()
        val editor = prefs(context).edit()
        if (status != null) editor.putString(KEY_STATUS, status)
        if (code != null) editor.putString(KEY_CODE, code)
        editor.apply()
    }
}
