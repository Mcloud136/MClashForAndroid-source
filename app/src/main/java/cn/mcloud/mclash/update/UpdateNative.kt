package cn.mcloud.mclash.update

/**
 * JNI bridge for the Android-only update verifier (`libmclash_update.so`).
 * Canonicalization and Ed25519 verification stay in Rust; Kotlin only forwards bytes.
 */
object UpdateNative {
    private val loaded = runCatching { System.loadLibrary("mclash_update") }.isSuccess

    fun verifyManifest(bytes: ByteArray, pubkeyHex: String): String {
        if (!loaded) {
            return """{"ok":false,"code":"native_missing","message":"更新校验组件缺失"}"""
        }
        return runCatching { nativeVerifyUpdateManifest(bytes, pubkeyHex) }
            .getOrElse { """{"ok":false,"code":"native","message":"更新校验失败"}""" }
    }

    fun version(): String {
        if (!loaded) {
            return "native missing"
        }
        return runCatching { nativeVersion() }.getOrDefault("native error")
    }

    private external fun nativeVerifyUpdateManifest(bytes: ByteArray, pubkeyHex: String): String

    private external fun nativeVersion(): String
}
