package cn.mcloud.mclash.service

object AccountCache {
    @Volatile
    var json: String? = null
}
