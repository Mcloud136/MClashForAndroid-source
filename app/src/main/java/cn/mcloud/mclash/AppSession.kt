package cn.mcloud.mclash

object AppSession {
    @Volatile
    var accountJson: String? = null

    @Volatile
    var debugAutoStartCore: Boolean = false

    @Volatile
    var debugStopCore: Boolean = false

    @Volatile
    var debugStartVpn: Boolean = false

    @Volatile
    var debugStopVpn: Boolean = false

    @Volatile
    var debugRefreshAccount: Boolean = false
}
