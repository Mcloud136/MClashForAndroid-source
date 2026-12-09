package cn.mcloud.mclash.update

/** Verified update manifest (schema v2). Signature is not carried past verification. */
data class UpdateManifest(
    val schema: Int,
    val packageName: String,
    val version: String,
    val versionCode: Long,
    val minSdk: Int,
    val abi: List<String>,
    val sha256: String,
    val size: Long,
    val urls: List<String>,
    val notes: String,
    val rollbackGuard: Long,
    val keyId: String,
) {
    fun abiSet(): Set<String> = abi.toSet()
}

sealed class VerifyResult {
    data class Verified(val manifest: UpdateManifest) : VerifyResult()
    data class Rejected(val code: String, val message: String = "") : VerifyResult()
}

fun interface ManifestVerifier {
    fun verify(bytes: ByteArray, pubkeyHex: String): VerifyResult
}

enum class UpdateSource(val id: String) {
    GITEE("gitee"),
    GITHUB("github"),
}

data class SourceConfig(val source: UpdateSource, val url: String)

sealed class CheckResult {
    data class Available(val manifest: UpdateManifest, val source: UpdateSource) : CheckResult()
    data class UpToDate(val installedVersionCode: Long, val source: UpdateSource) : CheckResult()
    data class Rejected(val code: String) : CheckResult()
}

sealed class DownloadResult {
    data class Success(val file: java.io.File, val manifest: UpdateManifest) : DownloadResult()
    data class Failure(val code: String, val message: String = "") : DownloadResult()
}

sealed class InstallResult {
    data class Started(val sessionId: Int) : InstallResult()
    object UnknownSourcesRequired : InstallResult()
    data class Failed(val code: String) : InstallResult()
}

data class ApkFacts(
    val packageName: String,
    val versionCode: Long,
    val minSdk: Int,
    val abis: Set<String>,
    val certSha256: String,
    val signerCount: Int,
)

fun interface ApkInspector {
    /** Throws on unreadable APK. */
    fun inspect(apk: java.io.File): ApkFacts
}

fun interface UpdateInstaller {
    fun install(apk: java.io.File, packageName: String): InstallResult
}

fun interface UpdateLogger {
    fun log(line: String)
}

/** Minimal URL policy used for manifest sources and APK URLs/redirects. */
data class UrlPolicy(
    val requireHttps: Boolean,
    val allowedHosts: Set<String>,
    val allowedHostSuffixes: List<String> = emptyList(),
) {
    fun allows(raw: String): Boolean {
        val uri = runCatching { java.net.URI(raw) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase() ?: return false
        if (requireHttps && scheme != "https") {
            return false
        }
        if (scheme != "https" && scheme != "http") {
            return false
        }
        if (!uri.userInfo.isNullOrEmpty()) {
            return false
        }
        val host = uri.host?.lowercase() ?: return false
        if (allowedHosts.contains(host)) {
            return true
        }
        return allowedHostSuffixes.any { host.endsWith(it) && host.length > it.length }
    }
}
