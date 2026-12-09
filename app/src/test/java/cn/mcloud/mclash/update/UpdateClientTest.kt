package cn.mcloud.mclash.update

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.ServerSocket
import java.util.UUID

class UpdateClientTest {
    private val key = TestKey()
    private val apkBytes = ByteArray(2048) { (it % 251).toByte() }
    private val pin = "ab".repeat(32)

    private fun facts(m: UpdateManifest): ApkFacts = ApkFacts(
        packageName = m.packageName,
        versionCode = m.versionCode,
        minSdk = m.minSdk,
        abis = m.abiSet(),
        certSha256 = pin,
        signerCount = 1,
    )

    private fun newClient(
        inspector: ApkInspector,
        logger: UpdateLogger = FakeLogger(),
        verifier: ManifestVerifier = JvmVerifier(key),
        sourceDeadlineMs: Long = 10_000,
        readCapMs: Int = 5_000,
        apkPolicy: UrlPolicy = UrlPolicy(false, setOf("127.0.0.1")),
        apkReadMs: Int = 30_000,
        apkDeadlineMs: Long = 10 * 60 * 1000,
        clock: () -> Long = { System.nanoTime() },
    ): UpdateClient = UpdateClient(
        verifier = verifier,
        inspector = inspector,
        logger = logger,
        manifestPolicy = UrlPolicy(false, setOf("127.0.0.1")),
        apkPolicy = apkPolicy,
        connectTimeoutMs = 1_000,
        readTimeoutCapMs = readCapMs,
        sourceDeadlineMs = sourceDeadlineMs,
        apkConnectTimeoutMs = 1_000,
        apkReadTimeoutMs = apkReadMs,
        apkDeadlineMs = apkDeadlineMs,
        clock = clock,
    )

    private fun legacyManifest(
        server: TestServer,
        versionCode: Long = 2,
        guard: Long = versionCode,
    ): UpdateManifest = manifest(
        urls = listOf(server.url("/apk1"), server.url("/apk2")),
        sha256 = sha256Hex(apkBytes),
        size = apkBytes.size.toLong(),
        versionCode = versionCode,
        rollbackGuard = guard,
    )

    private fun tempApk(): File = File(
        System.getProperty("java.io.tmpdir"),
        "w1-${UUID.randomUUID()}.apk",
    )

    private fun sources(server: TestServer) = listOf(
        SourceConfig(UpdateSource.GITEE, server.url("/m1")),
        SourceConfig(UpdateSource.GITHUB, server.url("/m2")),
    )

    @Test
    fun giteeValidNewerDoesNotFallBack() {
        TestServer().use { server ->
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server), key))
            val inspector = FakeInspector()
            val result = newClient(inspector).check(sources(server), key.pubkeyHex, 1, 0)
            assertTrue(result is CheckResult.Available)
            assertEquals(UpdateSource.GITEE, (result as CheckResult.Available).source)
            assertEquals(0, server.hit("/m2"))
        }
    }

    @Test
    fun giteeFailuresFallBackToGithub() {
        val cases = listOf<Pair<String, (TestServer) -> Unit>>(
            "403" to { s -> s.respond("/m1", 403, ByteArray(0)) },
            "404" to { s -> s.respond("/m1", 404, ByteArray(0)) },
            "408" to { s -> s.respond("/m1", 408, ByteArray(0)) },
            "429" to { s -> s.respond("/m1", 429, ByteArray(0)) },
            "500" to { s -> s.respond("/m1", 500, ByteArray(0)) },
            "empty" to { s -> s.respond("/m1", 200, ByteArray(0)) },
            "invalid_json" to { s -> s.respondText("/m1", 200, "{not json") },
            "oversized" to { s -> s.respond("/m1", 200, ByteArray(70_000) { ' '.code.toByte() }) },
            "verify_fail" to { s ->
                s.respond("/m1", 200, signedManifestBytes(legacyManifest(s), TestKey()))
            },
            "key_id" to { s ->
                s.respond("/m1", 200, signedManifestBytes(legacyManifest(s), key, "f".repeat(64)))
            },
            "schema" to { s ->
                val bad = legacyManifest(s).copy(schema = 3)
                s.respond("/m1", 200, signedManifestBytes(bad, key))
            },
        )
        for ((name, setup) in cases) {
            TestServer().use { server ->
                setup(server)
                server.respond("/m2", 200, signedManifestBytes(legacyManifest(server), key))
                val result = newClient(FakeInspector()).check(sources(server), key.pubkeyHex, 1, 0)
                assertTrue("case $name should fall back", result is CheckResult.Available)
                assertEquals("case $name source", UpdateSource.GITHUB, (result as CheckResult.Available).source)
                assertEquals("case $name github hits", 1, server.hit("/m2"))
            }
        }
    }

    @Test
    fun slowManifestDeadlineFallsBackWithoutWallClock() {
        TestServer().use { server ->
            // 64KiB body is available immediately; a fake clock crosses the 300ms deadline
            // during the read loop, so no Thread.sleep / real-time dependency is needed.
            server.respond("/m1", 200, ByteArray(64 * 1024) { 'x'.code.toByte() })
            server.respond("/m2", 200, signedManifestBytes(legacyManifest(server), key))
            var nowNs = 0L
            val fakeClock = {
                nowNs += 100_000_000L
                nowNs
            }
            val result = newClient(
                FakeInspector(),
                sourceDeadlineMs = 300,
                readCapMs = 5_000,
                clock = fakeClock,
            ).check(sources(server), key.pubkeyHex, 1, 0)
            assertTrue(result is CheckResult.Available)
            assertEquals(UpdateSource.GITHUB, (result as CheckResult.Available).source)
            assertEquals(1, server.hit("/m1"))
        }
    }

    @Test
    fun bothSourcesInvalidAreRejected() {
        TestServer().use { server ->
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server), TestKey()))
            server.respond("/m2", 200, signedManifestBytes(legacyManifest(server), TestKey()))
            val result = newClient(FakeInspector()).check(sources(server), key.pubkeyHex, 1, 0)
            assertTrue(result is CheckResult.Rejected)
        }
    }

    @Test
    fun bothSourcesUnreachableAreRejected() {
        val port = ServerSocket(0).use { it.localPort }
        val unreachable = listOf(
            SourceConfig(UpdateSource.GITEE, "http://127.0.0.1:$port/m1"),
            SourceConfig(UpdateSource.GITHUB, "http://127.0.0.1:$port/m2"),
        )
        val result = newClient(FakeInspector()).check(unreachable, key.pubkeyHex, 1, 0)
        assertTrue(result is CheckResult.Rejected)
    }

    @Test
    fun equalVersionIsUpToDateWithoutFallback() {
        TestServer().use { server ->
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server, versionCode = 1), key))
            val result = newClient(FakeInspector()).check(sources(server), key.pubkeyHex, 1, 0)
            assertTrue(result is CheckResult.UpToDate)
            assertEquals(0, server.hit("/m2"))
        }
    }

    @Test
    fun rollbackGuardBelowStoredIsRejected() {
        TestServer().use { server ->
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server, versionCode = 2), key))
            server.respond("/m2", 200, signedManifestBytes(legacyManifest(server, versionCode = 2), key))
            val result = newClient(FakeInspector()).check(sources(server), key.pubkeyHex, 1, 5)
            assertTrue(result is CheckResult.Rejected)
            assertEquals("rollback", (result as CheckResult.Rejected).code)
        }
    }

    @Test
    fun firstApkUrlFailsSecondSucceeds() {
        TestServer().use { server ->
            server.respond("/apk1", 403, ByteArray(0))
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server)
            val inspector = FakeInspector().apply { facts = facts(m) }
            val target = tempApk()
            val result = newClient(inspector).downloadAndVerify(m, target, 1, pin)
            assertTrue(result is DownloadResult.Success)
            assertTrue(target.exists())
            assertEquals(1, server.hit("/apk2"))
            target.delete()
        }
    }

    @Test
    fun shaMismatchTriesNextUrlOnce() {
        TestServer().use { server ->
            server.respond("/apk1", 200, ByteArray(apkBytes.size) { 7 })
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server)
            val inspector = FakeInspector().apply { facts = facts(m) }
            val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Success)
            assertEquals(1, server.hit("/apk1"))
            assertEquals(1, server.hit("/apk2"))
            (result as DownloadResult.Success).file.delete()
        }
    }

    @Test
    fun bothApkUrlsFail() {
        TestServer().use { server ->
            server.respond("/apk1", 404, ByteArray(0))
            server.respond("/apk2", 500, ByteArray(0))
            val m = legacyManifest(server)
            val result = newClient(FakeInspector()).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Failure)
        }
    }

    @Test
    fun identityMismatchHardRejectsWithoutNextUrl() {
        data class Case(val name: String, val code: String, val mutate: (ApkFacts, UpdateManifest) -> ApkFacts)
        val cases = listOf(
            Case("package", "package_mismatch") { f, _ -> f.copy(packageName = "evil") },
            Case("version", "version_mismatch") { f, _ -> f.copy(versionCode = 99) },
            Case("minsdk", "minsdk_mismatch") { f, _ -> f.copy(minSdk = 30) },
            Case("abi", "abi_mismatch") { f, _ -> f.copy(abis = setOf("arm64-v8a")) },
            Case("cert", "cert_mismatch") { f, _ -> f.copy(certSha256 = "cd".repeat(32)) },
            Case("signers", "cert_count") { f, _ -> f.copy(signerCount = 2) },
        )
        for (case in cases) {
            TestServer().use { server ->
                server.respond("/apk1", 200, apkBytes)
                server.respond("/apk2", 200, apkBytes)
                val m = legacyManifest(server)
                val inspector = FakeInspector().apply { facts = case.mutate(facts(m), m) }
                val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
                assertTrue("case ${case.name}", result is DownloadResult.Failure)
                assertEquals("case ${case.name} code", case.code, (result as DownloadResult.Failure).code)
                assertEquals("case ${case.name} no retry", 0, server.hit("/apk2"))
                assertEquals("case ${case.name} one inspect", 1, inspector.calls)
            }
        }
    }

    @Test
    fun notUpgradeIsRejectedAtDownload() {
        TestServer().use { server ->
            server.respond("/apk1", 200, apkBytes)
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server, versionCode = 1)
            val inspector = FakeInspector().apply { facts = facts(m) }
            val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
            assertEquals("not_upgrade", (result as DownloadResult.Failure).code)
        }
    }

    @Test
    fun missingPinFailsBeforeDownload() {
        TestServer().use { server ->
            val m = legacyManifest(server)
            val result = newClient(FakeInspector()).downloadAndVerify(m, tempApk(), 1, "")
            assertEquals("pin_missing", (result as DownloadResult.Failure).code)
            assertEquals(0, server.hit("/apk1"))
        }
    }

    @Test
    fun corruptApkIsRejected() {
        TestServer().use { server ->
            server.respond("/apk1", 200, apkBytes)
            server.respond("/apk2", 200, apkBytes)
            val inspector = FakeInspector().apply { throwOnInspect = true }
            val result = newClient(inspector).downloadAndVerify(legacyManifest(server), tempApk(), 1, pin)
            assertEquals("apk_corrupt", (result as DownloadResult.Failure).code)
        }
    }

    @Test
    fun sizeMismatchFailsAllUrls() {
        TestServer().use { server ->
            server.respond("/apk1", 200, apkBytes)
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server).copy(size = apkBytes.size.toLong() + 1)
            val result = newClient(FakeInspector()).downloadAndVerify(m, tempApk(), 1, pin)
            assertEquals("sha_or_size", (result as DownloadResult.Failure).code)
        }
    }

    @Test
    fun redirectChainWithinLimitSucceeds() {
        TestServer().use { server ->
            server.respond("/apk2", 200, apkBytes)
            server.redirect("/r1", "/r2")
            server.redirect("/r2", "/r3")
            server.redirect("/r3", "/apk2")
            val m = legacyManifest(server).copy(urls = listOf(server.url("/r1"), server.url("/apk2")))
            val inspector = FakeInspector().apply { facts = facts(m) }
            val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Success)
            (result as DownloadResult.Success).file.delete()
        }
    }

    @Test
    fun fourthRedirectIsRejectedThenNextUrlUsed() {
        TestServer().use { server ->
            server.respond("/apk2", 200, apkBytes)
            server.redirect("/r1", "/r2")
            server.redirect("/r2", "/r3")
            server.redirect("/r3", "/r4")
            server.redirect("/r4", "/apk2")
            val m = legacyManifest(server).copy(urls = listOf(server.url("/r1"), server.url("/apk2")))
            val inspector = FakeInspector().apply { facts = facts(m) }
            val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Success)
            assertEquals(1, server.hit("/apk2"))
        }
    }

    @Test
    fun redirectOutsideAllowlistIsRejectedThenNextUrlUsed() {
        TestServer().use { server ->
            server.respond("/apk2", 200, apkBytes)
            server.redirect("/evil", "http://localhost:${server.port}/apk2")
            val m = legacyManifest(server).copy(urls = listOf(server.url("/evil"), server.url("/apk2")))
            val inspector = FakeInspector().apply { facts = facts(m) }
            val result = newClient(inspector).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Success)
        }
    }

    @Test
    fun urlPolicyStrictness() {
        val policy = UrlPolicy(
            requireHttps = true,
            allowedHosts = setOf("gitee.com", "github.com"),
            allowedHostSuffixes = listOf(".githubusercontent.com"),
        )
        assertTrue(policy.allows("https://gitee.com/x"))
        assertTrue(policy.allows("https://release-assets.githubusercontent.com/x"))
        assertFalse(policy.allows("http://gitee.com/x"))
        assertFalse(policy.allows("https://evil.example/x"))
        assertFalse(policy.allows("https://githubusercontent.com.evil/x"))
        assertFalse(policy.allows("https://user:pass@gitee.com/x"))
    }

    @Test
    fun logsNeverContainUrlsOrTokens() {
        TestServer().use { server ->
            server.respond("/apk1", 200, apkBytes)
            server.respond("/apk2", 200, apkBytes)
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server), key))
            val logger = FakeLogger()
            val m = legacyManifest(server)
            val inspector = FakeInspector().apply { facts = facts(m) }
            val client = newClient(inspector, logger)
            client.check(sources(server), key.pubkeyHex, 1, 0)
            client.downloadAndVerify(m, tempApk(), 1, pin).let {
                (it as DownloadResult.Success).file.delete()
            }
            assertTrue(logger.lines.isNotEmpty())
            for (line in logger.lines) {
                assertFalse("url leak: $line", line.contains("http"))
                assertFalse("url leak: $line", line.contains("://"))
                assertFalse("token leak: $line", line.contains("token", ignoreCase = true))
            }
        }
    }

    @Test
    fun canonicalMatchesRustFixedVector() {
        val aManifest = UpdateManifest(
            schema = 2,
            packageName = "cn.mcloud.mclash",
            version = "1.0.0",
            versionCode = 10000,
            minSdk = 31,
            abi = listOf("arm64-v8a", "x86_64"),
            sha256 = "a".repeat(64),
            size = 12345678,
            urls = listOf(
                "https://gitee.com/wxbns/MClashForAndroid/releases/download/v1.0.0/MClash-1.0.0.apk",
                "https://github.com/Mcloud136/MClashForAndroid/releases/download/v1.0.0/MClash-1.0.0.apk",
            ),
            notes = "W1 fixed test vector\n第二行\r\nend  ",
            rollbackGuard = 10000,
            keyId = "3adc29e12c4c52cd798a9e32252855c3f43ccc28351f78c8865955f32c561aa7",
        )
        val expected =
            "6d636c6173682d616e64726f69642d7570646174652d76320a0000000200000010636e2e6d636c6f75642e6d636c61736800000005312e302e300000001061726d36342d7638612c7838365f36340000000000002710000000000000001f0000000000bc614e0000000000002710000000020000005268747470733a2f2f67697465652e636f6d2f7778626e732f4d436c617368466f72416e64726f69642f72656c65617365732f646f776e6c6f61642f76312e302e302f4d436c6173682d312e302e302e61706b0000005768747470733a2f2f6769746875622e636f6d2f4d636c6f75643133362f4d436c617368466f72416e64726f69642f72656c65617365732f646f776e6c6f61642f76312e302e302f4d436c6173682d312e302e302e61706b00000040616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161610000004033616463323965313263346335326364373938613965333232353238353563336634336363633238333531663738633838363539353566333263353631616137000000225731206669786564207465737420766563746f72e7acace4ba8ce8a18c656e642020"
        assertEquals(expected, CanonicalV2.build(aManifest).joinToString("") { "%02x".format(it) })
    }

    @Test
    fun verifierRejectsSignatureFromOtherKey() {
        val other = TestKey()
        val m = manifest(
            urls = listOf("https://gitee.com/x.apk", "https://github.com/x.apk"),
            sha256 = "a".repeat(64),
            size = 1,
        )
        val bytes = signedManifestBytes(m, other)
        val result = JvmVerifier(key).verify(bytes, key.pubkeyHex)
        assertTrue(result is VerifyResult.Rejected)
    }

    @Test
    fun availabilityRequiresNewerVersionCode() {
        TestServer().use { server ->
            server.respond("/m1", 200, signedManifestBytes(legacyManifest(server, versionCode = 2), key))
            val result = newClient(FakeInspector()).check(sources(server), key.pubkeyHex, 2, 0)
            assertTrue(result is CheckResult.UpToDate)
        }
    }

    @Test
    fun apkReadTimeoutUsesConfiguredValueAndTriesNextUrl() {
        TestServer().use { server ->
            val release = java.util.concurrent.CountDownLatch(1)
            server.stall("/apk1", ByteArray(16), release)
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server)
            val inspector = FakeInspector().apply { facts = facts(m) }
            try {
                val result = newClient(inspector, apkReadMs = 100)
                    .downloadAndVerify(m, tempApk(), 1, pin)
                assertTrue(result is DownloadResult.Success)
                assertEquals(1, server.hit("/apk1"))
                assertEquals(1, server.hit("/apk2"))
            } finally {
                release.countDown()
            }
        }
    }

    @Test
    fun apkOverallDeadlineSharedAcrossUrlsSkipsSecondUrl() {
        TestServer().use { server ->
            server.respond("/apk1", 404, ByteArray(0))
            server.respond("/apk2", 200, apkBytes)
            val m = legacyManifest(server)
            // 共享 deadline：URL1 失败后 fake clock 已越过 1000ms 截止，
            // URL2 必须在 open 阶段超时且不得发出请求（若每 URL 独立 deadline 则会 hit apk2）。
            val fakeClock = {
                if (server.hit("/apk1") > 0) 2_000_000_000L else 0L
            }
            val result = newClient(
                FakeInspector(),
                apkReadMs = 5_000,
                apkDeadlineMs = 1_000,
                clock = fakeClock,
            ).downloadAndVerify(m, tempApk(), 1, pin)
            assertTrue(result is DownloadResult.Failure)
            assertEquals("timeout", (result as DownloadResult.Failure).code)
            assertEquals(1, server.hit("/apk1"))
            assertEquals("second APK URL must not be requested", 0, server.hit("/apk2"))
        }
    }

    @Test
    fun failureDeletesTemporaryApk() {
        TestServer().use { server ->
            server.respond("/apk1", 404, ByteArray(0))
            server.respond("/apk2", 500, ByteArray(0))
            val target = tempApk()
            val result = newClient(FakeInspector()).downloadAndVerify(
                legacyManifest(server), target, 1, pin,
            )
            assertTrue(result is DownloadResult.Failure)
            assertFalse("temp apk must be deleted", target.exists())
        }
    }

    @Test
    fun identityFailureDeletesTemporaryApk() {
        TestServer().use { server ->
            server.respond("/apk1", 200, apkBytes)
            val m = legacyManifest(server)
            val target = tempApk()
            val inspector = FakeInspector().apply { facts = facts(m).copy(packageName = "evil") }
            val result = newClient(inspector).downloadAndVerify(m, target, 1, pin)
            assertEquals("package_mismatch", (result as DownloadResult.Failure).code)
            assertFalse("temp apk must be deleted", target.exists())
        }
    }

    @Test
    fun installStatusMapping() {
        assertEquals(
            cn.mcloud.mclash.update.UpdateInstallStore.STATUS_SUCCESS,
            cn.mcloud.mclash.update.InstallStatusMapper.phase(
                android.content.pm.PackageInstaller.STATUS_SUCCESS,
            ),
        )
        assertEquals(
            cn.mcloud.mclash.update.UpdateInstallStore.STATUS_ABORTED,
            cn.mcloud.mclash.update.InstallStatusMapper.phase(
                android.content.pm.PackageInstaller.STATUS_FAILURE_ABORTED,
            ),
        )
        assertEquals(
            cn.mcloud.mclash.update.UpdateInstallStore.STATUS_FAILED,
            cn.mcloud.mclash.update.InstallStatusMapper.phase(
                android.content.pm.PackageInstaller.STATUS_FAILURE_BLOCKED,
            ),
        )
        assertEquals(
            cn.mcloud.mclash.update.UpdateInstallStore.STATUS_PENDING_USER,
            cn.mcloud.mclash.update.InstallStatusMapper.phase(
                android.content.pm.PackageInstaller.STATUS_PENDING_USER_ACTION,
            ),
        )
        assertEquals(
            "timeout",
            cn.mcloud.mclash.update.InstallStatusMapper.code(
                android.content.pm.PackageInstaller.STATUS_FAILURE_TIMEOUT,
            ),
        )
    }

    @Test
    fun installStatusConstantsMatchAndroid() {
        assertEquals(android.content.pm.PackageInstaller.STATUS_SUCCESS, InstallStatusMapper.STATUS_SUCCESS)
        assertEquals(android.content.pm.PackageInstaller.STATUS_FAILURE, InstallStatusMapper.STATUS_FAILURE)
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_BLOCKED,
            InstallStatusMapper.STATUS_FAILURE_BLOCKED,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_ABORTED,
            InstallStatusMapper.STATUS_FAILURE_ABORTED,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_INVALID,
            InstallStatusMapper.STATUS_FAILURE_INVALID,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_CONFLICT,
            InstallStatusMapper.STATUS_FAILURE_CONFLICT,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_STORAGE,
            InstallStatusMapper.STATUS_FAILURE_STORAGE,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_INCOMPATIBLE,
            InstallStatusMapper.STATUS_FAILURE_INCOMPATIBLE,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_FAILURE_TIMEOUT,
            InstallStatusMapper.STATUS_FAILURE_TIMEOUT,
        )
        assertEquals(
            android.content.pm.PackageInstaller.STATUS_PENDING_USER_ACTION,
            InstallStatusMapper.STATUS_PENDING_USER_ACTION,
        )
    }

    @Test
    fun installStateCodecMigratesMissingAndUnknownValues() {
        val migrated = InstallStateCodec.decode(
            status = "legacy_unknown",
            code = null,
            sessionId = -5,
            apkPath = "   ",
            versionCode = -2,
        )
        assertEquals(UpdateInstallStore.STATUS_IDLE, migrated.status)
        assertEquals("", migrated.code)
        assertEquals(-1, migrated.sessionId)
        assertEquals(null, migrated.apkPath)
        assertEquals(0L, migrated.versionCode)

        val kept = InstallStateCodec.decode(
            status = UpdateInstallStore.STATUS_PENDING_USER,
            code = "pending_user",
            sessionId = 7,
            apkPath = "/cache/update/x.apk",
            versionCode = 2,
        )
        assertEquals(UpdateInstallStore.STATUS_PENDING_USER, kept.status)
        assertEquals(7, kept.sessionId)
        assertEquals("/cache/update/x.apk", kept.apkPath)
        assertEquals(2L, kept.versionCode)
    }

    @Test
    fun installEventPolicyMapsIntentAndCleanup() {
        val wrong = InstallEventPolicy.map("other", 1, InstallStatusMapper.STATUS_SUCCESS, false)
        assertEquals(null, wrong)
        val success = InstallEventPolicy.map(
            InstallEventPolicy.ACTION_STATUS,
            3,
            InstallStatusMapper.STATUS_SUCCESS,
            false,
        )!!
        assertEquals(UpdateInstallStore.STATUS_SUCCESS, success.phase)
        assertEquals(3, success.sessionId)
        assertFalse(success.needsUserAction)
        assertTrue(InstallEventPolicy.shouldDeleteApk(success.phase))
        assertFalse(InstallEventPolicy.shouldAbandonSession(success.phase))

        val pending = InstallEventPolicy.map(
            InstallEventPolicy.ACTION_STATUS,
            4,
            InstallStatusMapper.STATUS_PENDING_USER_ACTION,
            true,
        )!!
        assertTrue(pending.needsUserAction)
        assertFalse(InstallEventPolicy.shouldDeleteApk(pending.phase))

        val aborted = InstallEventPolicy.map(
            InstallEventPolicy.ACTION_STATUS,
            5,
            InstallStatusMapper.STATUS_FAILURE_ABORTED,
            false,
        )!!
        assertTrue(InstallEventPolicy.shouldAbandonSession(aborted.phase))
        assertTrue(InstallEventPolicy.shouldDeleteApk(aborted.phase))
    }

    @Test
    fun reconcileDecisionTable() {
        fun decide(
            status: String,
            session: Int,
            exists: Boolean,
            installed: Long,
            expected: Long,
        ) = ReconcilePlanner.decide(status, session, exists, installed, expected)

        assertEquals(
            ReconcilePlanner.Action.SUCCESS_CLEANUP,
            decide(UpdateInstallStore.STATUS_INSTALLING, 1, true, 2, 2).action,
        )
        assertEquals(
            ReconcilePlanner.Action.KEEP_INSTALLING,
            decide(UpdateInstallStore.STATUS_INSTALLING, 1, true, 1, 2).action,
        )
        assertEquals(
            ReconcilePlanner.Action.KEEP_PENDING_USER,
            decide(UpdateInstallStore.STATUS_PENDING_USER, 1, true, 1, 2).action,
        )
        assertEquals(
            ReconcilePlanner.Action.SUCCESS_CLEANUP,
            decide(UpdateInstallStore.STATUS_INSTALLING, 1, false, 2, 2).action,
        )
        assertEquals(
            ReconcilePlanner.Action.SESSION_LOST_FAILED,
            decide(UpdateInstallStore.STATUS_INSTALLING, 1, false, 1, 2).action,
        )
        assertEquals(
            "session_lost",
            decide(UpdateInstallStore.STATUS_INSTALLING, 1, false, 1, 2).code,
        )
        assertEquals(
            "session_missing",
            decide(UpdateInstallStore.STATUS_PENDING_USER, -1, false, 1, 2).code,
        )
        assertEquals(
            ReconcilePlanner.Action.CLEANUP_ONLY,
            decide(UpdateInstallStore.STATUS_SUCCESS, -1, false, 2, 2).action,
        )
        assertEquals(
            ReconcilePlanner.Action.CLEANUP_ONLY,
            decide(UpdateInstallStore.STATUS_IDLE, -1, false, 1, 2).action,
        )
    }

    @Test
    fun cleanupPolicyKeepsOnlyActiveApk() {
        val files = listOf("/c/update/a.apk", "/c/update/b.apk", "/c/update/c.apk")
        assertEquals(
            listOf("/c/update/a.apk", "/c/update/c.apk"),
            CleanupPolicy.targets(files, "/c/update/b.apk"),
        )
        assertEquals(files, CleanupPolicy.targets(files, null))
    }
}
