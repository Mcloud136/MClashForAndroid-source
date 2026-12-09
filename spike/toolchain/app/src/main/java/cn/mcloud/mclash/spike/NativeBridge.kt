package cn.mcloud.mclash.spike

object NativeBridge {
    init {
        System.loadLibrary("mclash_spike")
    }

    external fun version(): String

    external fun noop(): Int

    external fun benchCallback(count: Int): Long

    fun onProtectCallback(fd: Int) {
        require(fd >= 0) { "fd must be non-negative" }
    }
}
