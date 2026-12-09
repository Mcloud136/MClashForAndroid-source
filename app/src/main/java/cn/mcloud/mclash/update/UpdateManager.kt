package cn.mcloud.mclash.update

import android.content.Context
import android.content.pm.PackageInstaller
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import cn.mcloud.mclash.BuildConfig
import java.io.File
import java.security.MessageDigest
import java.util.UUID

object AndroidUpdateLogger : UpdateLogger {
    override fun log(line: String) {
        Log.i("MCLASH_UPDATE", line)
    }
}

/**
 * App-level orchestration for the update chain. Release always uses the embedded public key
 * and production URL policies; BuildConfig.DEBUG additionally accepts a test-only config
 * written by the debug broadcast receiver (fake sources/test key for AVD smoke).
 */
class UpdateManager(
    context: Context,
    private val logger: UpdateLogger = AndroidUpdateLogger,
) {
    companion object {
        val MANIFEST_POLICY = UrlPolicy(
            requireHttps = true,
            allowedHosts = setOf("gitee.com", "raw.githubusercontent.com"),
        )
        val APK_POLICY = UrlPolicy(
            requireHttps = true,
            allowedHosts = setOf(
                "gitee.com",
                "github.com",
                "objects.githubusercontent.com",
                "release-assets.githubusercontent.com",
            ),
            allowedHostSuffixes = listOf(".githubusercontent.com"),
        )
        /** Debug-only local fake sources (10.0.2.2 / adb reverse). Never used in release. */
        val DEBUG_TEST_POLICY = UrlPolicy(
            requireHttps = false,
            allowedHosts = setOf("127.0.0.1", "10.0.2.2", "localhost"),
        )
        val DEFAULT_SOURCES = listOf(
            SourceConfig(
                UpdateSource.GITEE,
                "https://gitee.com/wxbns/MClashForAndroid/raw/main/updater/android/latest.json",
            ),
            SourceConfig(
                UpdateSource.GITHUB,
                "https://raw.githubusercontent.com/Mcloud136/MClashForAndroid/main/updater/android/latest.json",
            ),
        )
        private const val PREFS = "mclash_update"
        private const val KEY_ROLLBACK = "rollback_guard"
        private const val KEY_LAST_CHECK = "last_check_at"
        private const val KEY_DEBUG_PUBKEY = "update_debug_pubkey"
        private const val KEY_DEBUG_SOURCES = "update_debug_sources"
    }

    private data class RuntimeConfig(
        val pubkeyHex: String,
        val sources: List<SourceConfig>,
        val manifestPolicy: UrlPolicy,
        val apkPolicy: UrlPolicy,
    )

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val packageManager = appContext.packageManager
    private val inspector = AndroidApkInspector(packageManager)
    private val installer = AndroidPackageInstaller(appContext)

    @Volatile
    var lastManifest: UpdateManifest? = null
        private set

    @Volatile
    var lastDownload: File? = null
        private set

    val installedVersionCode: Long = BuildConfig.VERSION_CODE.toLong()

    fun check(): CheckResult {
        val config = runtimeConfig()
        val stored = prefs.getLong(KEY_ROLLBACK, 0L)
        val client = UpdateClient(
            verifier = NativeManifestVerifier(),
            inspector = inspector,
            logger = logger,
            manifestPolicy = config.manifestPolicy,
            apkPolicy = config.apkPolicy,
        )
        val result = client.check(
            sources = config.sources,
            pubkeyHex = config.pubkeyHex,
            installedVersionCode = installedVersionCode,
            storedGuard = stored,
        )
        prefs.edit().putLong(KEY_LAST_CHECK, System.currentTimeMillis()).apply()
        if (result is CheckResult.Available) {
            lastManifest = result.manifest
            lastDownload?.delete()
            lastDownload = null
            val nextGuard = maxOf(stored, result.manifest.rollbackGuard)
            prefs.edit().putLong(KEY_ROLLBACK, nextGuard).apply()
        } else {
            // N2: UpToDate/Rejected 不保留上一次清单或临时 APK。
            lastManifest = null
            lastDownload?.delete()
            lastDownload = null
        }
        return result
    }

    fun download(): DownloadResult = downloadWithPin(pinnedCertSha256())

    /** Debug-only: download with an explicit cert pin (test APK fingerprint). */
    fun downloadForDebug(pin: String): DownloadResult {
        return if (BuildConfig.DEBUG) downloadWithPin(pin) else DownloadResult.Failure("debug_only")
    }

    private fun downloadWithPin(pin: String): DownloadResult {
        val manifest = lastManifest ?: return DownloadResult.Failure("no_manifest")
        val config = runtimeConfig()
        val client = UpdateClient(
            verifier = NativeManifestVerifier(),
            inspector = inspector,
            logger = logger,
            manifestPolicy = config.manifestPolicy,
            apkPolicy = config.apkPolicy,
        )
        val dir = File(appContext.cacheDir, "update").apply { mkdirs() }
        val target = File(dir, "update-${UUID.randomUUID()}.apk")
        val result = client.downloadAndVerify(
            manifest = manifest,
            target = target,
            installedVersionCode = installedVersionCode,
            pinnedCertSha256 = pin,
        )
        if (result is DownloadResult.Success) {
            lastDownload = result.file
        }
        return result
    }

    /** Debug-only: accept a manifest verified from a local file (automation). */
    fun acceptVerifiedManifest(manifest: UpdateManifest) {
        if (!BuildConfig.DEBUG) {
            return
        }
        lastManifest = manifest
        lastDownload?.delete()
        lastDownload = null
    }

    fun install(): InstallResult {
        val apk = lastDownload ?: return InstallResult.Failed("no_apk")
        val manifestVersion = lastManifest?.versionCode ?: 0L
        val result = installer.install(apk, appContext.packageName)
        when (result) {
            is InstallResult.Started -> {
                UpdateInstallStore.setPendingVersion(appContext, manifestVersion)
            }
            is InstallResult.Failed -> {
                apk.delete()
                lastDownload = null
            }
            is InstallResult.UnknownSourcesRequired -> {
                // 保留临时 APK，用户授权未知来源后可重试。
            }
        }
        return result
    }

    fun installSnapshot(): UpdateInstallStore.Snapshot = UpdateInstallStore.snapshot(appContext)

    /**
     * Next-start reconcile: query the pending PackageInstaller session, settle the persisted
     * status, abandon dead sessions and delete temporary/obsolete APK files.
     */
    fun reconcilePendingInstall() {
        val snapshot = UpdateInstallStore.snapshot(appContext)
        val sessionExists = snapshot.sessionId >= 0 && runCatching {
            packageManager.packageInstaller.getSessionInfo(snapshot.sessionId) != null
        }.getOrDefault(false)
        // SDK 37 公开 API 未暴露 SessionInfo.stage；纯决策表用会话存在 + 已装 versionCode 收敛。
        val decision = ReconcilePlanner.decide(
            status = snapshot.status,
            sessionId = snapshot.sessionId,
            sessionExists = sessionExists,
            installedVersionCode = currentVersionCode(),
            expectedVersionCode = snapshot.versionCode,
        )
        when (decision.action) {
            ReconcilePlanner.Action.SUCCESS_CLEANUP -> UpdateInstallStore.clearPending(
                appContext,
                deleteApk = true,
                status = UpdateInstallStore.STATUS_SUCCESS,
                code = decision.code,
            )
            ReconcilePlanner.Action.KEEP_INSTALLING -> UpdateInstallStore.setStatus(
                appContext,
                UpdateInstallStore.STATUS_INSTALLING,
                "",
                snapshot.sessionId,
            )
            ReconcilePlanner.Action.KEEP_PENDING_USER -> UpdateInstallStore.setStatus(
                appContext,
                UpdateInstallStore.STATUS_PENDING_USER,
                "",
                snapshot.sessionId,
            )
            ReconcilePlanner.Action.SESSION_LOST_FAILED -> {
                if (snapshot.sessionId >= 0) {
                    runCatching {
                        packageManager.packageInstaller.abandonSession(snapshot.sessionId)
                    }
                }
                UpdateInstallStore.clearPending(
                    appContext,
                    deleteApk = true,
                    status = UpdateInstallStore.STATUS_FAILED,
                    code = decision.code,
                )
            }
            ReconcilePlanner.Action.CLEANUP_ONLY -> Unit
        }
        cleanupUpdateCache()
    }

    private fun currentVersionCode(): Long = runCatching {
        @Suppress("DEPRECATION")
        packageManager.getPackageInfo(appContext.packageName, 0).longVersionCode
    }.getOrDefault(installedVersionCode)

    private fun cleanupUpdateCache() {
        val keep = UpdateInstallStore.snapshot(appContext).apkPath
        val files = File(appContext.cacheDir, "update")
            .listFiles()
            ?.map { it.absolutePath }
            ?: emptyList()
        CleanupPolicy.targets(files, keep).forEach { path ->
            runCatching { File(path).delete() }
        }
    }

    fun pinnedCertSha256(): String {
        val configured = BuildConfig.PINNED_CERT_SHA256
        if (configured.isNotEmpty()) {
            return configured
        }
        // Debug/test convenience: pin to the debug build's own signing certificate.
        if (BuildConfig.DEBUG) {
            return ownCertSha256() ?: ""
        }
        return ""
    }

    fun debugSetConfig(pubkeyHex: String?, source1: String?, source2: String?) {
        if (!BuildConfig.DEBUG) {
            return
        }
        val entries = listOfNotNull(
            source1?.takeIf { it.isNotBlank() }?.let { "${UpdateSource.GITEE.id}|$it" },
            source2?.takeIf { it.isNotBlank() }?.let { "${UpdateSource.GITHUB.id}|$it" },
        )
        prefs.edit()
            .putString(KEY_DEBUG_PUBKEY, pubkeyHex?.takeIf { it.isNotBlank() })
            .putString(KEY_DEBUG_SOURCES, entries.joinToString(";").takeIf { it.isNotEmpty() })
            .apply()
        logger.log("update_debug_config sources=${entries.size} pubkey_override=${!pubkeyHex.isNullOrBlank()}")
    }

    fun debugClearConfig() {
        if (!BuildConfig.DEBUG) {
            return
        }
        prefs.edit().remove(KEY_DEBUG_PUBKEY).remove(KEY_DEBUG_SOURCES).apply()
    }

    private fun runtimeConfig(): RuntimeConfig {
        val defaultPubkey = BuildConfig.UPDATE_PUBLIC_KEY_HEX
        if (!BuildConfig.DEBUG) {
            return RuntimeConfig(defaultPubkey, DEFAULT_SOURCES, MANIFEST_POLICY, APK_POLICY)
        }
        val debugSources = prefs.getString(KEY_DEBUG_SOURCES, null)
        if (debugSources.isNullOrBlank()) {
            return RuntimeConfig(defaultPubkey, DEFAULT_SOURCES, MANIFEST_POLICY, APK_POLICY)
        }
        val parsed = debugSources.split(';').mapNotNull { entry ->
            val parts = entry.split('|', limit = 2)
            if (parts.size != 2) return@mapNotNull null
            val source = when (parts[0]) {
                UpdateSource.GITEE.id -> UpdateSource.GITEE
                UpdateSource.GITHUB.id -> UpdateSource.GITHUB
                else -> return@mapNotNull null
            }
            SourceConfig(source, parts[1])
        }
        if (parsed.isEmpty()) {
            return RuntimeConfig(defaultPubkey, DEFAULT_SOURCES, MANIFEST_POLICY, APK_POLICY)
        }
        val pubkey = prefs.getString(KEY_DEBUG_PUBKEY, null) ?: defaultPubkey
        return RuntimeConfig(pubkey, parsed, DEBUG_TEST_POLICY, DEBUG_TEST_POLICY)
    }

    private fun ownCertSha256(): String? = runCatching {
        val flag = PackageManager.GET_SIGNING_CERTIFICATES
        val info = if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageInfo(
                appContext.packageName,
                PackageManager.PackageInfoFlags.of(flag.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageInfo(appContext.packageName, flag)
        }
        val signers = info.signingInfo?.apkContentsSigners ?: return null
        if (signers.size != 1) return null
        MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray())
            .joinToString("") { "%02x".format(it) }
    }.getOrNull()
}
