package cn.mcloud.mclash.update

import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URI
import java.security.MessageDigest

/**
 * Client side of the Android update chain: dual-source manifest fetch (Gitee -> GitHub),
 * Ed25519 verification via injected verifier, APK streaming download with SHA-256/size,
 * and strict identity/pin checks before installation.
 *
 * Logs never contain full URLs, query strings, tokens or account data.
 */
class UpdateClient(
    private val verifier: ManifestVerifier,
    private val inspector: ApkInspector,
    private val logger: UpdateLogger,
    private val manifestPolicy: UrlPolicy,
    private val apkPolicy: UrlPolicy,
    private val connectTimeoutMs: Int = 5_000,
    private val readTimeoutCapMs: Int = 5_000,
    private val sourceDeadlineMs: Long = 10_000,
    private val maxManifestBytes: Int = 64 * 1024,
    private val apkConnectTimeoutMs: Int = 10_000,
    private val apkReadTimeoutMs: Int = 30_000,
    private val apkDeadlineMs: Long = 10 * 60 * 1000,
    private val maxApkBytes: Long = 200L * 1024 * 1024,
    private val maxRedirects: Int = 3,
    private val clock: () -> Long = { System.nanoTime() },
) {
    private class FetchFailure(val code: String) : Exception(code)

    private data class FetchOk(val bytes: ByteArray)

    fun check(
        sources: List<SourceConfig>,
        pubkeyHex: String,
        installedVersionCode: Long,
        storedGuard: Long,
    ): CheckResult {
        var last = "all_sources_failed"
        for (config in sources) {
            val started = clock()
            val fetched = try {
                fetchWithinDeadline(config.url, manifestPolicy, maxManifestBytes.toLong(), sourceDeadlineMs)
            } catch (error: FetchFailure) {
                log(
                    "update_fetch source=${config.source.id} phase=manifest status=fail " +
                        "error=${error.code} elapsed_ms=${elapsedMs(started)}",
                )
                last = error.code
                continue
            } catch (error: Exception) {
                log(
                    "update_fetch source=${config.source.id} phase=manifest status=fail " +
                        "error=io elapsed_ms=${elapsedMs(started)}",
                )
                last = "io"
                continue
            }
            val verified = verifier.verify(fetched.bytes, pubkeyHex)
            if (verified is VerifyResult.Rejected) {
                log(
                    "update_verify source=${config.source.id} status=reject code=${verified.code} " +
                        "elapsed_ms=${elapsedMs(started)}",
                )
                last = verified.code
                continue
            }
            val manifest = (verified as VerifyResult.Verified).manifest
            if (manifest.rollbackGuard < storedGuard) {
                log("update_check source=${config.source.id} status=reject code=rollback")
                last = "rollback"
                continue
            }
            log(
                "update_fetch source=${config.source.id} phase=manifest status=ok " +
                    "elapsed_ms=${elapsedMs(started)} versionCode=${manifest.versionCode}",
            )
            return if (manifest.versionCode <= installedVersionCode) {
                CheckResult.UpToDate(installedVersionCode, config.source)
            } else {
                CheckResult.Available(manifest, config.source)
            }
        }
        log("update_check status=reject code=$last")
        return CheckResult.Rejected(last)
    }

    fun downloadAndVerify(
        manifest: UpdateManifest,
        target: File,
        installedVersionCode: Long,
        pinnedCertSha256: String,
    ): DownloadResult {
        if (!isLowerHex(pinnedCertSha256, 64)) {
            log("update_download status=fail code=pin_missing")
            return DownloadResult.Failure("pin_missing")
        }
        var last = "download_failed"
        // 设计 §4：APK 下载整体 10min，跨两个 URL 共用一个 deadline。
        val deadline = clock() + apkDeadlineMs * 1_000_000
        for ((index, url) in manifest.urls.withIndex()) {
            target.delete()
            val started = clock()
            val downloaded = try {
                downloadOne(url, target, manifest, apkPolicy, deadline)
            } catch (error: FetchFailure) {
                log(
                    "update_download url_index=${index + 1} status=fail error=${error.code} " +
                        "elapsed_ms=${elapsedMs(started)}",
                )
                target.delete()
                last = error.code
                continue
            } catch (error: Exception) {
                log(
                    "update_download url_index=${index + 1} status=fail error=io " +
                        "elapsed_ms=${elapsedMs(started)}",
                )
                target.delete()
                last = "io"
                continue
            }
            if (!downloaded) {
                log("update_download url_index=${index + 1} status=fail error=sha_or_size")
                target.delete()
                last = "sha_or_size"
                continue
            }
            val facts = runCatching { inspector.inspect(target) }.getOrNull()
            if (facts == null) {
                target.delete()
                log("update_apk status=reject code=apk_corrupt")
                return DownloadResult.Failure("apk_corrupt")
            }
            val identity = identityError(manifest, facts, installedVersionCode, pinnedCertSha256)
            if (identity != null) {
                target.delete()
                log("update_apk status=reject code=$identity")
                return DownloadResult.Failure(identity)
            }
            log(
                "update_download url_index=${index + 1} status=ok " +
                    "elapsed_ms=${elapsedMs(started)} versionCode=${manifest.versionCode}",
            )
            return DownloadResult.Success(target, manifest)
        }
        return DownloadResult.Failure(last)
    }

    /** APK facts checker; also used by unit tests directly. */
    fun identityError(
        manifest: UpdateManifest,
        facts: ApkFacts,
        installedVersionCode: Long,
        pinnedCertSha256: String,
    ): String? {
        if (manifest.versionCode <= installedVersionCode) {
            return "not_upgrade"
        }
        if (facts.packageName != manifest.packageName) {
            return "package_mismatch"
        }
        if (facts.versionCode != manifest.versionCode) {
            return "version_mismatch"
        }
        if (facts.minSdk != manifest.minSdk) {
            return "minsdk_mismatch"
        }
        if (facts.abis != manifest.abiSet()) {
            return "abi_mismatch"
        }
        if (facts.signerCount != 1) {
            return "cert_count"
        }
        if (!facts.certSha256.equals(pinnedCertSha256, ignoreCase = true)) {
            return "cert_mismatch"
        }
        return null
    }

    private fun downloadOne(
        url: String,
        target: File,
        manifest: UpdateManifest,
        policy: UrlPolicy,
        deadline: Long,
    ): Boolean {
        var hops = 0
        var current = url
        while (true) {
            if (clock() > deadline) {
                throw FetchFailure("timeout")
            }
            val uri = validateHop(current, policy)
            val connection = open(uri, deadline, apkConnectTimeoutMs, apkReadTimeoutMs)
                ?: throw FetchFailure("connect")
            try {
                val status = connection.responseCode
                if (status in 300..399) {
                    val location = connection.getHeaderField("Location")
                        ?: throw FetchFailure("redirect_no_location")
                    if (hops >= maxRedirects) {
                        throw FetchFailure("too_many_redirects")
                    }
                    hops += 1
                    current = uri.resolve(location).toString()
                    continue
                }
                if (status != 200) {
                    throw FetchFailure("http_$status")
                }
                val digest = MessageDigest.getInstance("SHA-256")
                var total = 0L
                FileOutputStream(target).use { output ->
                    connection.inputStream.use { input ->
                        val buffer = ByteArray(8192)
                        while (true) {
                            if (clock() > deadline) {
                                throw FetchFailure("timeout")
                            }
                            val read = input.read(buffer)
                            if (read < 0) {
                                break
                            }
                            if (read == 0) {
                                continue
                            }
                            total += read
                            if (total > maxApkBytes) {
                                throw FetchFailure("too_large")
                            }
                            digest.update(buffer, 0, read)
                            output.write(buffer, 0, read)
                        }
                    }
                }
                if (total != manifest.size) {
                    return false
                }
                val sha = digest.digest().joinToString("") { "%02x".format(it) }
                return sha == manifest.sha256
            } finally {
                connection.disconnect()
            }
        }
    }

    private fun fetchWithinDeadline(
        url: String,
        policy: UrlPolicy,
        maxBytes: Long,
        deadlineMs: Long,
    ): FetchOk {
        val deadline = clock() + deadlineMs * 1_000_000
        var hops = 0
        var current = url
        while (true) {
            val uri = validateHop(current, policy)
            val connection = open(uri, deadline, connectTimeoutMs, readTimeoutCapMs)
                ?: throw FetchFailure("connect")
            try {
                val status = connection.responseCode
                if (status in 300..399) {
                    val location = connection.getHeaderField("Location")
                        ?: throw FetchFailure("redirect_no_location")
                    if (hops >= maxRedirects) {
                        throw FetchFailure("too_many_redirects")
                    }
                    hops += 1
                    current = uri.resolve(location).toString()
                    continue
                }
                if (status != 200) {
                    throw FetchFailure("http_$status")
                }
                val out = java.io.ByteArrayOutputStream()
                connection.inputStream.use { input ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        if (clock() > deadline) {
                            throw FetchFailure("timeout")
                        }
                        val read = input.read(buffer)
                        if (read < 0) {
                            break
                        }
                        if (out.size() + read > maxBytes) {
                            throw FetchFailure("too_large")
                        }
                        out.write(buffer, 0, read)
                    }
                }
                return FetchOk(out.toByteArray())
            } finally {
                connection.disconnect()
            }
        }
    }

    private fun validateHop(raw: String, policy: UrlPolicy): URI {
        val uri = runCatching { URI(raw) }.getOrNull() ?: throw FetchFailure("bad_url")
        if (!policy.allows(raw)) {
            throw FetchFailure("url_not_allowed")
        }
        return uri
    }

    private fun open(uri: URI, deadline: Long, connectMs: Int, readMs: Int): HttpURLConnection? {
        val remainingMs = ((deadline - clock()) / 1_000_000).toInt()
        if (remainingMs <= 0) {
            throw FetchFailure("timeout")
        }
        val connection = runCatching {
            uri.toURL().openConnection() as HttpURLConnection
        }.getOrNull() ?: throw FetchFailure("open")
        connection.instanceFollowRedirects = false
        connection.connectTimeout = minOf(connectMs, remainingMs).coerceAtLeast(1)
        connection.readTimeout = minOf(readMs, remainingMs).coerceAtLeast(1)
        connection.useCaches = false
        connection.setRequestProperty("Cache-Control", "no-cache")
        return connection
    }

    private fun elapsedMs(started: Long): Long = (clock() - started) / 1_000_000

    private fun isLowerHex(value: String, length: Int): Boolean =
        value.length == length &&
            value.all { it in '0'..'9' || it.lowercaseChar() in 'a'..'f' }

    private fun log(line: String) {
        runCatching { logger.log(line) }
    }
}
