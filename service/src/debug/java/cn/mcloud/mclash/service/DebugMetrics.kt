package cn.mcloud.mclash.service

/// Debug-only JNI bridge：release 源集不包含本类/接收器。
object DebugMetrics {
    init {
        System.loadLibrary("mclash_core")
    }

    external fun nativeMetrics(): String
}
