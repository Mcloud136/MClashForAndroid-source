package cn.mcloud.mclash.update

import org.json.JSONObject

/** Production verifier: Rust canonicalization + Ed25519, JSON parsed with org.json. */
class NativeManifestVerifier : ManifestVerifier {
    override fun verify(bytes: ByteArray, pubkeyHex: String): VerifyResult {
        val raw = UpdateNative.verifyManifest(bytes, pubkeyHex)
        val root = runCatching { JSONObject(raw) }.getOrNull()
            ?: return VerifyResult.Rejected("bad_native")
        if (!root.optBoolean("ok", false)) {
            return VerifyResult.Rejected(
                root.optString("code", "verify"),
                root.optString("message", ""),
            )
        }
        val obj = root.optJSONObject("manifest")
            ?: return VerifyResult.Rejected("bad_manifest")
        return runCatching {
            val abi = obj.getJSONArray("abi")
            val urls = obj.getJSONArray("urls")
            VerifyResult.Verified(
                UpdateManifest(
                    schema = obj.getInt("schema"),
                    packageName = obj.getString("package"),
                    version = obj.getString("version"),
                    versionCode = obj.getLong("versionCode"),
                    minSdk = obj.getInt("minSdk"),
                    abi = List(abi.length()) { abi.getString(it) },
                    sha256 = obj.getString("sha256"),
                    size = obj.getLong("size"),
                    urls = List(urls.length()) { urls.getString(it) },
                    notes = obj.optString("notes", ""),
                    rollbackGuard = obj.getLong("rollbackGuard"),
                    keyId = obj.getString("keyId"),
                ),
            )
        }.getOrElse { VerifyResult.Rejected("bad_manifest") }
    }
}
