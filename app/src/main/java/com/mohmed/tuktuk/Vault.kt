package com.mohmed.tuktuk

import java.security.MessageDigest

/**
 * The AES key is never stored as one literal. It is assembled at run time from
 * four masked shards and hashed, so the bytes that decrypt the packaged game
 * files only exist in memory while they are being used.
 */
internal object Vault {

    private val MASK = intArrayOf(0x5D, 0x2B, 0x91, 0xE4, 0x17, 0x6C, 0xA3, 0x38)

    private fun unmask(encoded: String, salt: Int): ByteArray {
        val raw = android.util.Base64.decode(encoded, android.util.Base64.NO_WRAP)
        val out = ByteArray(raw.size)
        for (i in raw.indices) {
            out[i] = (raw[i].toInt() xor MASK[(i + salt) % MASK.size] xor (salt * 7 + i * 31)).toByte()
        }
        return out
    }

    fun key(): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(unmask(SHARD_A, 1))
        digest.update(unmask(SHARD_B, 2))
        digest.update(unmask(SHARD_C, 3))
        digest.update(unmask(SHARD_D, 4))
        return digest.digest()
    }

    private const val SHARD_A = "malciPnIC74="
    private const val SHARD_B = "6rt4LBGiwLU="
    private const val SHARD_C = "7rcXa430ZXk="
    private const val SHARD_D = "WAOvssgxlYc="
}
