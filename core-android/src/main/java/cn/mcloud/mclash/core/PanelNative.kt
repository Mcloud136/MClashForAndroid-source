package cn.mcloud.mclash.core

object PanelNative {
    private const val ERROR_JSON = "{\"ok\":false,\"code\":\"error\",\"message\":\"操作失败，请重试\"}"
    private const val NATIVE_MISSING_JSON =
        "{\"ok\":false,\"code\":\"native_missing\",\"message\":\"登录组件未加载\"}"

    private val loaded = runCatching { System.loadLibrary("mclash_panel") }.isSuccess

    fun login(email: String, password: String): String = call { nativeLogin(email, password) }

    fun account(): String = call { nativeAccount() }

    fun logout(): String = call { nativeLogout() }

    fun subscribe(path: String): String = call { nativeSubscribe(path) }

    private fun call(block: () -> String): String {
        if (!loaded) {
            return NATIVE_MISSING_JSON
        }
        return runCatching(block).getOrElse { ERROR_JSON }
    }

    private external fun nativeLogin(email: String, password: String): String

    private external fun nativeAccount(): String

    private external fun nativeLogout(): String

    private external fun nativeSubscribe(path: String): String
}
