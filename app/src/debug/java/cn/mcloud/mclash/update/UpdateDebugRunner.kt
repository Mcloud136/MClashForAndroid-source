package cn.mcloud.mclash.update

import android.content.Context
import android.content.Intent
import android.util.Log
import cn.mcloud.mclash.BuildConfig
import java.io.File

/**
 * Debug-only automation for the update chain (app/src/debug, never in release).
 * Every log line avoids full URLs/tokens.
 */
object UpdateDebugRunner {
    private const val TAG = "MCLASH_UPDATE"

    fun configure(context: Context, intent: Intent) {
        val manager = UpdateManager(context)
        manager.debugSetConfig(
            pubkeyHex = intent.getStringExtra("pubkeyHex"),
            source1 = intent.getStringExtra("source1"),
            source2 = intent.getStringExtra("source2"),
        )
    }

    fun clearConfig(context: Context) {
        UpdateManager(context).debugClearConfig()
    }

    fun check(context: Context, intent: Intent) {
        val manager = UpdateManager(context)
        if (intent.hasExtra("source1") || intent.hasExtra("source2") || intent.hasExtra("pubkeyHex")) {
            manager.debugSetConfig(
                pubkeyHex = intent.getStringExtra("pubkeyHex"),
                source1 = intent.getStringExtra("source1"),
                source2 = intent.getStringExtra("source2"),
            )
        }
        val started = System.nanoTime()
        val result = runCatching { manager.check() }
            .getOrElse { CheckResult.Rejected("internal") }
        val elapsed = (System.nanoTime() - started) / 1_000_000
        when (result) {
            is CheckResult.Available -> Log.i(
                TAG,
                "update_debug_check status=available source=${result.source.id} " +
                    "version=${result.manifest.version} versionCode=${result.manifest.versionCode} " +
                    "size=${result.manifest.size} elapsed_ms=$elapsed",
            )
            is CheckResult.UpToDate -> Log.i(
                TAG,
                "update_debug_check status=up_to_date source=${result.source.id} elapsed_ms=$elapsed",
            )
            is CheckResult.Rejected -> Log.i(
                TAG,
                "update_debug_check status=rejected code=${result.code} elapsed_ms=$elapsed",
            )
        }
    }

    fun verifyManifestFile(context: Context, intent: Intent) {
        val path = intent.getStringExtra("path").orEmpty()
        val pubkey = intent.getStringExtra("pubkeyHex") ?: BuildConfig.UPDATE_PUBLIC_KEY_HEX
        val bytes = runCatching { File(path).readBytes() }.getOrElse {
            Log.i(TAG, "update_debug_manifest status=fail code=read")
            return
        }
        when (val result = NativeManifestVerifier().verify(bytes, pubkey)) {
            is VerifyResult.Verified -> {
                UpdateManager(context).acceptVerifiedManifest(result.manifest)
                Log.i(
                    TAG,
                    "update_debug_manifest status=ok versionCode=${result.manifest.versionCode} " +
                        "keyId=${result.manifest.keyId.take(8)}…",
                )
            }
            is VerifyResult.Rejected -> Log.i(
                TAG,
                "update_debug_manifest status=reject code=${result.code}",
            )
        }
    }

    fun download(context: Context, intent: Intent) {
        val manager = UpdateManager(context)
        if (intent.hasExtra("path")) {
            val bytes = runCatching {
                File(intent.getStringExtra("path").orEmpty()).readBytes()
            }.getOrNull()
            val pubkey = intent.getStringExtra("pubkeyHex") ?: BuildConfig.UPDATE_PUBLIC_KEY_HEX
            if (bytes != null) {
                val verified = NativeManifestVerifier().verify(bytes, pubkey)
                if (verified is VerifyResult.Verified) {
                    manager.acceptVerifiedManifest(verified.manifest)
                }
            }
        }
        val pin = intent.getStringExtra("pinnedCertSha256") ?: manager.pinnedCertSha256()
        val result = runCatching { manager.downloadForDebug(pin) }
            .getOrElse { DownloadResult.Failure("internal") }
        when (result) {
            is DownloadResult.Success -> Log.i(
                TAG,
                "update_debug_download status=ok versionCode=${result.manifest.versionCode}",
            )
            is DownloadResult.Failure -> Log.i(
                TAG,
                "update_debug_download status=fail code=${result.code}",
            )
        }
    }

    fun install(context: Context) {
        val result = runCatching { UpdateManager(context).install() }
            .getOrElse { InstallResult.Failed("internal") }
        when (result) {
            is InstallResult.Started -> Log.i(TAG, "update_debug_install status=started")
            is InstallResult.UnknownSourcesRequired -> Log.i(
                TAG,
                "update_debug_install status=unknown_sources",
            )
            is InstallResult.Failed -> Log.i(
                TAG,
                "update_debug_install status=fail code=${result.code}",
            )
        }
    }
}
