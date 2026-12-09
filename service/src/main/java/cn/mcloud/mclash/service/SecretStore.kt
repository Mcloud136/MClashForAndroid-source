package cn.mcloud.mclash.service

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecretStore(context: Context) {
    private val file = File(context.noBackupFilesDir, "panel-secret.bin")

    @Synchronized
    fun save(email: String, password: String) {
        runCatching {
            val plain = "$email\n$password".toByteArray(Charsets.UTF_8)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key())
            cipher.updateAAD(AAD)
            val cipherText = cipher.doFinal(plain)
            val iv = cipher.iv
            val output = ByteArray(1 + iv.size + cipherText.size)
            output[0] = FORMAT_VERSION
            iv.copyInto(output, destinationOffset = 1)
            cipherText.copyInto(output, destinationOffset = 1 + iv.size)
            file.writeBytes(output)
            Log.i(TAG, "secret_store_saved")
        }.onFailure {
            Log.w(TAG, "secret_store_save_error=${it.javaClass.simpleName}")
        }
    }

    @Synchronized
    fun load(): Pair<String, String>? {
        if (!file.exists()) {
            return null
        }
        return runCatching {
            val blob = file.readBytes()
            if (blob.size <= 1 + IV_LEN || blob[0] != FORMAT_VERSION) {
                return null
            }
            val iv = blob.copyOfRange(1, 1 + IV_LEN)
            val cipherText = blob.copyOfRange(1 + IV_LEN, blob.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, iv))
            cipher.updateAAD(AAD)
            val plain = cipher.doFinal(cipherText).toString(Charsets.UTF_8)
            val separator = plain.indexOf('\n')
            if (separator <= 0 || separator == plain.lastIndex) {
                return null
            }
            val email = plain.substring(0, separator)
            val password = plain.substring(separator + 1)
            Log.i(TAG, "secret_store_loaded")
            email to password
        }.getOrElse {
            Log.w(TAG, "secret_store_load_error=${it.javaClass.simpleName}")
            null
        }
    }

    @Synchronized
    fun savedEmail(): String? = load()?.first

    @Synchronized
    fun clear() {
        runCatching { file.delete() }
            .onSuccess { Log.i(TAG, "secret_store_cleared") }
            .onFailure { Log.w(TAG, "secret_store_clear_error=${it.javaClass.simpleName}") }
    }

    private fun key(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }
        (keyStore.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private companion object {
        const val TAG = "MCLASH_TEST"
        const val KEYSTORE = "AndroidKeyStore"
        const val KEY_ALIAS = "mclash.secretstore.v1"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val FORMAT_VERSION: Byte = 1
        const val IV_LEN = 12
        val AAD = "cn.mcloud.mclash|secret|v1".toByteArray(Charsets.UTF_8)
    }
}
