package cn.mcloud.mclash.update

/**
 * Pure install/reconcile logic (no Android API calls) so JVM tests can cover the decision
 * table; Android glue (prefs, PackageInstaller, UI) stays thin.
 */
object InstallStatusMapper {
    // Values mirror android.content.pm.PackageInstaller.STATUS_* (asserted in JVM tests).
    const val STATUS_SUCCESS = 0
    const val STATUS_FAILURE = 1
    const val STATUS_FAILURE_BLOCKED = 2
    const val STATUS_FAILURE_ABORTED = 3
    const val STATUS_FAILURE_INVALID = 4
    const val STATUS_FAILURE_CONFLICT = 5
    const val STATUS_FAILURE_STORAGE = 6
    const val STATUS_FAILURE_INCOMPATIBLE = 7
    const val STATUS_FAILURE_TIMEOUT = 8
    const val STATUS_PENDING_USER_ACTION = -1

    fun phase(status: Int): String = when (status) {
        STATUS_PENDING_USER_ACTION -> UpdateInstallStore.STATUS_PENDING_USER
        STATUS_SUCCESS -> UpdateInstallStore.STATUS_SUCCESS
        STATUS_FAILURE_ABORTED -> UpdateInstallStore.STATUS_ABORTED
        else -> UpdateInstallStore.STATUS_FAILED
    }

    fun code(status: Int): String = when (status) {
        STATUS_SUCCESS -> "success"
        STATUS_FAILURE_ABORTED -> "aborted"
        STATUS_FAILURE_BLOCKED -> "blocked"
        STATUS_FAILURE_CONFLICT -> "conflict"
        STATUS_FAILURE_INCOMPATIBLE -> "incompatible"
        STATUS_FAILURE_INVALID -> "invalid"
        STATUS_FAILURE_STORAGE -> "storage"
        STATUS_FAILURE_TIMEOUT -> "timeout"
        STATUS_PENDING_USER_ACTION -> "pending_user"
        STATUS_FAILURE -> "failure"
        else -> "unknown"
    }
}

object InstallEventPolicy {
    const val ACTION_STATUS = "cn.mcloud.mclash.UPDATE_INSTALL_STATUS"

    data class Event(
        val phase: String,
        val code: String,
        val sessionId: Int,
        val needsUserAction: Boolean,
    )

    /** Maps a receiver intent (action + extras) to a persisted-state event, or null to ignore. */
    fun map(
        action: String?,
        sessionId: Int,
        status: Int,
        hasUserActionIntent: Boolean,
    ): Event? {
        if (action != ACTION_STATUS) {
            return null
        }
        val phase = InstallStatusMapper.phase(status)
        return Event(
            phase = phase,
            code = InstallStatusMapper.code(status),
            sessionId = sessionId,
            needsUserAction = phase == UpdateInstallStore.STATUS_PENDING_USER && hasUserActionIntent,
        )
    }

    fun shouldAbandonSession(phase: String): Boolean =
        phase == UpdateInstallStore.STATUS_FAILED || phase == UpdateInstallStore.STATUS_ABORTED

    fun shouldDeleteApk(phase: String): Boolean =
        phase == UpdateInstallStore.STATUS_SUCCESS || shouldAbandonSession(phase)
}

/** Persisted install record codec/migration (SharedPreferences is the thin Android glue). */
object InstallStateCodec {
    data class Record(
        val status: String,
        val code: String,
        val sessionId: Int,
        val apkPath: String?,
        val versionCode: Long,
    )

    private val knownStatuses = setOf(
        UpdateInstallStore.STATUS_IDLE,
        UpdateInstallStore.STATUS_INSTALLING,
        UpdateInstallStore.STATUS_PENDING_USER,
        UpdateInstallStore.STATUS_SUCCESS,
        UpdateInstallStore.STATUS_FAILED,
        UpdateInstallStore.STATUS_ABORTED,
    )

    fun decode(
        status: String?,
        code: String?,
        sessionId: Int,
        apkPath: String?,
        versionCode: Long,
    ): Record = Record(
        status = status?.takeIf { it in knownStatuses } ?: UpdateInstallStore.STATUS_IDLE,
        code = code.orEmpty(),
        sessionId = if (sessionId >= 0) sessionId else -1,
        apkPath = apkPath?.takeIf { it.isNotBlank() },
        versionCode = versionCode.coerceAtLeast(0L),
    )
}

/** Decision table for next-start reconcile; no Android calls. */
object ReconcilePlanner {
    enum class Action {
        SUCCESS_CLEANUP,
        KEEP_INSTALLING,
        KEEP_PENDING_USER,
        SESSION_LOST_FAILED,
        CLEANUP_ONLY,
    }

    data class Decision(val action: Action, val code: String = "")

    fun decide(
        status: String,
        sessionId: Int,
        sessionExists: Boolean,
        installedVersionCode: Long,
        expectedVersionCode: Long,
    ): Decision {
        val installedReached = expectedVersionCode > 0 && installedVersionCode >= expectedVersionCode
        if (sessionId >= 0 && sessionExists) {
            return when {
                installedReached -> Decision(Action.SUCCESS_CLEANUP, "reconciled_installed")
                status == UpdateInstallStore.STATUS_PENDING_USER -> Decision(Action.KEEP_PENDING_USER)
                else -> Decision(Action.KEEP_INSTALLING)
            }
        }
        if (installedReached && sessionId >= 0) {
            return Decision(Action.SUCCESS_CLEANUP, "reconciled_installed")
        }
        return when (status) {
            UpdateInstallStore.STATUS_INSTALLING,
            UpdateInstallStore.STATUS_PENDING_USER,
            -> Decision(
                Action.SESSION_LOST_FAILED,
                if (sessionId >= 0) "session_lost" else "session_missing",
            )
            else -> Decision(Action.CLEANUP_ONLY)
        }
    }
}

/** Temporary APK cleanup decision: keep only the file referenced by an active install. */
object CleanupPolicy {
    fun targets(files: List<String>, keepPath: String?): List<String> =
        files.filter { it != keepPath }
}
