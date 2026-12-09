package cn.mcloud.mclash.core

import org.json.JSONObject

object CoreNative {
    private val loaded = runCatching { System.loadLibrary("mclash_core") }.isSuccess

    fun version(): String {
        if (!loaded) {
            return "native scaffold"
        }
        return runCatching { nativeVersion() }
            .getOrElse { "native error: ${it.javaClass.simpleName}" }
    }

    fun convertSubscription(yamlPath: String, jsonPath: String): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeConvertSubscription(yamlPath, jsonPath) }
            .getOrElse { failure("native", it) }
    }

    fun startCore(listen: String, profilePath: String, logDir: String, geoDir: String): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeStartCore(listen, profilePath, logDir, geoDir) }
            .getOrElse { failure("native", it) }
    }

    fun stopCore(): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeStopCore() }
            .getOrElse { failure("native", it) }
    }

    fun coreStatus(): String {
        if (!loaded) {
            return """{"state":"native_missing"}"""
        }
        return runCatching { nativeCoreStatus() }
            .getOrElse { """{"state":"error"}""" }
    }

    fun stateOf(json: String): String = runCatching {
        JSONObject(json).optString("state", "unknown")
    }.getOrDefault("unknown")

    fun startVpn(fd: Int): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeStartVpn(fd) }
            .getOrElse { failure("native", it) }
    }

    fun stopVpn(): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeStopVpn() }
            .getOrElse { failure("native", it) }
    }

    fun nodes(): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeNodeSnapshot() }
            .getOrElse { failure("native", it) }
    }

    fun selectNode(group: String, node: String): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeSelectNode(group, node) }
            .getOrElse { failure("native", it) }
    }

    fun connections(): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeConnections() }
            .getOrElse { failure("native", it) }
    }

    fun vpnStatus(): String {
        if (!loaded) {
            return """{"state":"native_missing"}"""
        }
        return runCatching { nativeVpnStatus() }
            .getOrElse { """{"state":"error"}""" }
    }

    /// 物理网络切换后关闭已登记中继，促使应用立即重连。
    fun resetNetwork(): String {
        if (!loaded) {
            return missing()
        }
        return runCatching { nativeResetNetwork() }
            .getOrElse { failure("native", it) }
    }

    private fun missing(): String =
        """{"ok":false,"code":"native_missing","message":"内核库未加载"}"""

    private fun failure(code: String, error: Throwable): String = JSONObject()
        .put("ok", false)
        .put("code", code)
        .put("message", error.javaClass.simpleName)
        .toString()

    private external fun nativeVersion(): String

    private external fun nativeConvertSubscription(yamlPath: String, jsonPath: String): String

    private external fun nativeStartCore(
        listen: String,
        profilePath: String,
        logDir: String,
        geoDir: String,
    ): String

    private external fun nativeStopCore(): String

    private external fun nativeCoreStatus(): String

    private external fun nativeStartVpn(fd: Int): String

    private external fun nativeStopVpn(): String

    private external fun nativeVpnStatus(): String

    private external fun nativeNodeSnapshot(): String

    private external fun nativeSelectNode(group: String, node: String): String

    private external fun nativeConnections(): String

    private external fun nativeResetNetwork(): String
}
