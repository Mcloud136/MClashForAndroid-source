package cn.mcloud.mclash.update

import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile

/** Reads package facts and the single signing certificate of an archive APK. */
class AndroidApkInspector(private val packageManager: PackageManager) : ApkInspector {
    override fun inspect(apk: File): ApkFacts {
        val info = archiveInfo(apk) ?: throw IllegalStateException("archive unreadable")
        val app = info.applicationInfo ?: throw IllegalStateException("no application info")
        val abis = runCatching {
            ZipFile(apk).use { zip ->
                zip.entries().asSequence()
                    .mapNotNull { entry ->
                        val name = entry.name
                        if (name.startsWith("lib/")) name.split('/').getOrNull(1) else null
                    }
                    .filter { it.isNotEmpty() }
                    .toSet()
            }
        }.getOrElse { throw IllegalStateException("zip unreadable") }
        val signers = info.signingInfo?.apkContentsSigners ?: emptyArray()
        val certSha = if (signers.size == 1) sha256Hex(signers[0].toByteArray()) else ""
        return ApkFacts(
            packageName = info.packageName ?: "",
            versionCode = info.longVersionCode,
            minSdk = app.minSdkVersion,
            abis = abis,
            certSha256 = certSha,
            signerCount = signers.size,
        )
    }

    private fun archiveInfo(apk: File): PackageInfo? {
        val flag = PackageManager.GET_SIGNING_CERTIFICATES
        return if (Build.VERSION.SDK_INT >= 33) {
            packageManager.getPackageArchiveInfo(
                apk.absolutePath,
                PackageManager.PackageInfoFlags.of(flag.toLong()),
            )
        } else {
            @Suppress("DEPRECATION")
            packageManager.getPackageArchiveInfo(apk.absolutePath, flag)
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it) }
}
