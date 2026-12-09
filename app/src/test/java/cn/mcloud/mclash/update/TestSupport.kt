package cn.mcloud.mclash.update

import java.io.ByteArrayInputStream
import java.io.File
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.concurrent.ConcurrentHashMap
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpServer

/** Minimal JSON reader for test manifests (objects, arrays, strings, numbers, bool, null). */
object MiniJson {
    fun parse(text: String): Map<String, Any?> {
        val parser = Parser(text)
        val value = parser.value()
        @Suppress("UNCHECKED_CAST")
        return value as Map<String, Any?>
    }

    private class Parser(val text: String) {
        var index = 0
        fun value(): Any? {
            skip()
            return when (text[index]) {
                '{' -> obj()
                '[' -> array()
                '"' -> string()
                't' -> { expect("true"); true }
                'f' -> { expect("false"); false }
                'n' -> { expect("null"); null }
                else -> number()
            }
        }

        fun obj(): Map<String, Any?> {
            index++
            val map = LinkedHashMap<String, Any?>()
            skip()
            if (text[index] == '}') { index++; return map }
            while (true) {
                skip()
                val key = string()
                skip()
                require(text[index] == ':') { "colon" }
                index++
                map[key] = value()
                skip()
                when (text[index]) {
                    ',' -> index++
                    '}' -> { index++; return map }
                    else -> error("obj")
                }
            }
        }

        fun array(): List<Any?> {
            index++
            val list = ArrayList<Any?>()
            skip()
            if (text[index] == ']') { index++; return list }
            while (true) {
                list.add(value())
                skip()
                when (text[index]) {
                    ',' -> index++
                    ']' -> { index++; return list }
                    else -> error("array")
                }
            }
        }

        fun string(): String {
            require(text[index] == '"')
            index++
            val sb = StringBuilder()
            while (true) {
                val c = text[index++]
                when (c) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        when (val esc = text[index++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                val hex = text.substring(index, index + 4)
                                index += 4
                                sb.append(hex.toInt(16).toChar())
                            }
                            else -> error("escape $esc")
                        }
                    }
                    else -> sb.append(c)
                }
            }
        }

        fun number(): Long {
            val start = index
            while (index < text.length && (text[index].isDigit() || text[index] in "-+.eE")) index++
            val raw = text.substring(start, index)
            return raw.toLong()
        }

        fun expect(prefix: String) {
            require(text.startsWith(prefix, index)); index += prefix.length
        }

        fun skip() {
            while (index < text.length && text[index].isWhitespace()) index++
        }
    }
}

/** Kotlin mirror of the Rust canonical v2 builder (must stay byte-identical). */
object CanonicalV2 {
    fun build(m: UpdateManifest): ByteArray {
        val abi = listOf("arm64-v8a", "x86_64").filter { m.abi.contains(it) }.joinToString(",")
        val notes = m.notes.filter { it != '\r' && it != '\n' }
        val out = java.io.ByteArrayOutputStream()
        out.write("mclash-android-update-v2\n".toByteArray())
        out.write(u32(m.schema))
        out.write(lp(m.packageName))
        out.write(lp(m.version))
        out.write(lp(abi))
        out.write(u64(m.versionCode))
        out.write(u64(m.minSdk.toLong()))
        out.write(u64(m.size))
        out.write(u64(m.rollbackGuard))
        out.write(u32(m.urls.size))
        m.urls.forEach { out.write(lp(it)) }
        out.write(lp(m.sha256))
        out.write(lp(m.keyId))
        out.write(lp(notes))
        return out.toByteArray()
    }

    private fun lp(value: String): ByteArray {
        val body = value.toByteArray()
        val out = java.io.ByteArrayOutputStream()
        out.write(u32(body.size))
        out.write(body)
        return out.toByteArray()
    }

    private fun u32(value: Int): ByteArray =
        ByteBuffer.allocate(4).order(ByteOrder.BIG_ENDIAN).putInt(value).array()

    private fun u64(value: Long): ByteArray =
        ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(value).array()
}

fun sha256Hex(bytes: ByteArray): String =
    MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

class TestKey {
    val pair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val publicRaw: ByteArray = pair.public.encoded.let { it.copyOfRange(it.size - 32, it.size) }
    val pubkeyHex: String = publicRaw.joinToString("") { "%02x".format(it) }
    val keyId: String = sha256Hex(publicRaw)

    fun sign(bytes: ByteArray): ByteArray {
        val signature = Signature.getInstance("Ed25519")
        signature.initSign(pair.private)
        signature.update(bytes)
        return signature.sign()
    }

    fun verify(bytes: ByteArray, signature: ByteArray): Boolean {
        val publicKey = KeyFactory.getInstance("Ed25519")
            .generatePublic(X509EncodedKeySpec(pair.public.encoded))
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(publicKey)
        verifier.update(bytes)
        return runCatching { verifier.verify(signature) }.getOrDefault(false)
    }
}

fun manifest(
    urls: List<String>,
    sha256: String,
    size: Long,
    versionCode: Long = 2,
    minSdk: Int = 31,
    abi: List<String> = listOf("arm64-v8a", "x86_64"),
    notes: String = "test notes",
    rollbackGuard: Long = versionCode,
    keyId: String = "0".repeat(64),
): UpdateManifest = UpdateManifest(
    schema = 2,
    packageName = "cn.mcloud.mclash",
    version = "1.0.${versionCode}",
    versionCode = versionCode,
    minSdk = minSdk,
    abi = abi,
    sha256 = sha256,
    size = size,
    urls = urls,
    notes = notes,
    rollbackGuard = rollbackGuard,
    keyId = keyId,
)

fun manifestJson(m: UpdateManifest, signatureHex: String): String {
    fun esc(value: String) = value
        .replace("\\", "\\\\").replace("\"", "\\\"")
        .replace("\n", "\\n").replace("\r", "\\r")
    val abi = m.abi.joinToString(",") { "\"$it\"" }
    val urls = m.urls.joinToString(",") { "\"${esc(it)}\"" }
    return """{"schema":${m.schema},"package":"${esc(m.packageName)}","version":"${esc(m.version)}","versionCode":${m.versionCode},"minSdk":${m.minSdk},"abi":[$abi],"sha256":"${m.sha256}","size":${m.size},"urls":[$urls],"notes":"${esc(m.notes)}","rollbackGuard":${m.rollbackGuard},"keyId":"${m.keyId}","signature":"$signatureHex"}"""
}

fun signedManifestBytes(m: UpdateManifest, key: TestKey, keyId: String = key.keyId): ByteArray {
    val unsigned = m.copy(keyId = keyId)
    val signature = key.sign(CanonicalV2.build(unsigned))
    return manifestJson(unsigned, signature.joinToString("") { "%02x".format(it) }).toByteArray()
}

/** JDK Ed25519 verifier mirroring the Rust semantic order for fallback tests. */
class JvmVerifier(private val key: TestKey, private val expectedKeyId: String = key.keyId) :
    ManifestVerifier {
    override fun verify(bytes: ByteArray, pubkeyHex: String): VerifyResult {
        val text = runCatching { String(bytes) }.getOrNull()
            ?: return VerifyResult.Rejected("bad_json")
        val root = runCatching { MiniJson.parse(text) }.getOrNull()
            ?: return VerifyResult.Rejected("bad_json")
        val schema = (root["schema"] as? Long)?.toInt() ?: return VerifyResult.Rejected("bad_json")
        if (schema != 2) return VerifyResult.Rejected("schema")
        if (root["package"] != "cn.mcloud.mclash") return VerifyResult.Rejected("package")
        val keyId = root["keyId"] as? String ?: return VerifyResult.Rejected("bad_json")
        if (keyId != expectedKeyId) return VerifyResult.Rejected("key_id")
        val signatureHex = root["signature"] as? String ?: return VerifyResult.Rejected("bad_json")
        val signature = runCatching {
            signatureHex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        }.getOrNull() ?: return VerifyResult.Rejected("bad_signature")
        val abi = (root["abi"] as? List<*>)?.map { it as? String ?: "" } ?: emptyList()
        val urls = (root["urls"] as? List<*>)?.map { it as? String ?: "" } ?: emptyList()
        val m = UpdateManifest(
            schema = schema,
            packageName = root["package"] as? String ?: "",
            version = root["version"] as? String ?: "",
            versionCode = root["versionCode"] as? Long ?: 0,
            minSdk = (root["minSdk"] as? Long)?.toInt() ?: 0,
            abi = abi,
            sha256 = root["sha256"] as? String ?: "",
            size = root["size"] as? Long ?: 0,
            urls = urls,
            notes = root["notes"] as? String ?: "",
            rollbackGuard = root["rollbackGuard"] as? Long ?: 0,
            keyId = keyId,
        )
        if (!key.verify(CanonicalV2.build(m), signature)) {
            return VerifyResult.Rejected("signature")
        }
        return VerifyResult.Verified(m)
    }
}

class FakeInspector : ApkInspector {
    var calls = 0
    var facts: ApkFacts? = null
    var throwOnInspect = false
    override fun inspect(apk: File): ApkFacts {
        calls += 1
        if (throwOnInspect) throw IllegalStateException("corrupt")
        return facts ?: error("facts not set")
    }
}

class FakeLogger : UpdateLogger {
    val lines = java.util.Collections.synchronizedList(ArrayList<String>())
    override fun log(line: String) {
        lines.add(line)
    }
}

class TestServer : java.io.Closeable {
    val server: HttpServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
    val hits = ConcurrentHashMap<String, Int>()
    val port: Int get() = server.address.port

    init {
        server.executor = java.util.concurrent.Executors.newFixedThreadPool(4) { runnable ->
            Thread(runnable).apply { isDaemon = true }
        }
        server.start()
    }

    fun url(path: String): String = "http://127.0.0.1:$port$path"

    fun handler(path: String, handler: HttpHandler) {
        server.createContext(path) { exchange ->
            hits.merge(path, 1, Int::plus)
            try {
                handler.handle(exchange)
            } finally {
                exchange.close()
            }
        }
    }

    fun respond(path: String, status: Int, body: ByteArray) {
        handler(path) { exchange ->
            exchange.sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
            if (body.isNotEmpty()) exchange.responseBody.use { it.write(body) }
        }
    }

    fun respondText(path: String, status: Int, body: String) = respond(path, status, body.toByteArray())

    fun redirect(path: String, location: String, status: Int = 302) {
        handler(path) { exchange ->
            exchange.responseHeaders.add("Location", location)
            exchange.sendResponseHeaders(status, -1)
        }
    }

    /** Sends a first chunk then blocks on a latch (no wall-clock sleep in tests). */
    fun stall(path: String, firstChunk: ByteArray, release: java.util.concurrent.CountDownLatch) {
        handler(path) { exchange ->
            exchange.sendResponseHeaders(200, 0)
            val out = exchange.responseBody
            try {
                if (firstChunk.isNotEmpty()) {
                    out.write(firstChunk)
                    out.flush()
                }
                release.await(5, java.util.concurrent.TimeUnit.SECONDS)
            } catch (_: Throwable) {
                // client aborted
            }
        }
    }

    fun hit(path: String): Int = hits[path] ?: 0

    override fun close() {
        server.stop(0)
    }
}
