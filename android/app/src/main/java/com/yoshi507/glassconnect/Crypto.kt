package com.yoshi507.glassconnect

import java.util.Base64
import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/** Protocol v1 crypto — must match docs/test-vectors.json (Rust desktop). */
object Crypto {
    fun b64(data: ByteArray): String = Base64.getEncoder().encodeToString(data)
    fun unb64(s: String): ByteArray = Base64.getDecoder().decode(s)
    fun randomBytes(n: Int): ByteArray = ByteArray(n).also { SecureRandom().nextBytes(it) }
    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    // ---- X25519 (RFC 7748, pure Kotlin so minSdk 28 works) ----
    private val P: BigInteger = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val A24: BigInteger = BigInteger.valueOf(121665)

    private fun decodeLE(bytes: ByteArray): BigInteger {
        val rev = bytes.reversedArray()
        return BigInteger(1, rev)
    }
    private fun encodeLE(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        for (i in be.indices) {
            val idx = be.size - 1 - i
            if (idx in 0 until 32) out[i] = be[idx]
        }
        return out
    }

    /** X25519(scalar, u). Scalar is clamped inside, per RFC 7748. */
    fun x25519(scalar: ByteArray, uBytes: ByteArray): ByteArray {
        require(scalar.size == 32 && uBytes.size == 32)
        val k = scalar.copyOf()
        k[0] = (k[0].toInt() and 248).toByte()
        k[31] = ((k[31].toInt() and 127) or 64).toByte()
        val uMasked = uBytes.copyOf()
        uMasked[31] = (uMasked[31].toInt() and 127).toByte()
        val x1 = decodeLE(uMasked)
        var x2 = BigInteger.ONE
        var z2 = BigInteger.ZERO
        var x3 = x1
        var z3 = BigInteger.ONE
        var swap = 0
        fun mod(v: BigInteger) = v.mod(P)
        for (t in 254 downTo 0) {
            val byteIdx = t / 8
            val bit = (k[byteIdx].toInt() ushr (t % 8)) and 1
            swap = swap xor bit
            if (swap == 1) {
                var tmp = x2; x2 = x3; x3 = tmp
                tmp = z2; z2 = z3; z3 = tmp
            }
            swap = bit
            val a = mod(x2 + z2); val aa = mod(a * a)
            val b = mod(x2 - z2); val bb = mod(b * b)
            val e = mod(aa - bb)
            val c = mod(x3 + z3); val d = mod(x3 - z3)
            val da = mod(d * a); val cb = mod(c * b)
            x3 = mod((da + cb).let { it * it })
            z3 = mod(x1 * mod((da - cb).let { it * it }))
            x2 = mod(aa * bb)
            z2 = mod(e * mod(aa + mod(A24 * e)))
        }
        if (swap == 1) {
            var tmp = x2; x2 = x3; x3 = tmp
            tmp = z2; z2 = z3; z3 = tmp
        }
        val result = mod(x2 * z2.modPow(P.subtract(BigInteger.TWO), P))
        return encodeLE(result)
    }

    fun publicKey(secret: ByteArray): ByteArray {
        val base = ByteArray(32); base[0] = 9
        return x25519(secret, base)
    }

    // ---- HKDF-SHA256 ----
    fun hkdf(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        fun hmac(key: ByteArray, data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        }
        val prk = hmac(if (salt.isEmpty()) ByteArray(32) else salt, ikm)
        var t = ByteArray(0)
        val out = mutableListOf<Byte>()
        var counter = 1
        while (out.size < length) {
            t = hmac(prk, t + info + byteArrayOf(counter.toByte()))
            out.addAll(t.toList())
            counter++
        }
        return out.take(length).toByteArray()
    }

    fun deriveSessionKey(shared: ByteArray, nonceInit: ByteArray, nonceResp: ByteArray): ByteArray =
        hkdf(shared, nonceInit + nonceResp, "glassconnect-v1".toByteArray(Charsets.UTF_8), 32)

    fun pairingCode(sessionKey: ByteArray): String {
        val d = MessageDigest.getInstance("SHA-256").digest(sessionKey + "pair-code".toByteArray())
        val v = ((d[0].toInt() and 0xff) shl 24) or ((d[1].toInt() and 0xff) shl 16) or
            ((d[2].toInt() and 0xff) shl 8) or (d[3].toInt() and 0xff)
        return "%06d".format((v.toLong() and 0xffffffffL) % 1_000_000)
    }

    /**
     * One direction of a session. Send: counter from 0, strictly ordered
     * by the caller's per-connection lock. Receive: reorder-tolerant
     * window (PROTOCOL.md §7, mirrors Rust) — frames may arrive out of
     * order/gapped within 1024 of the smallest unseen counter; replays,
     * wrong direction, beyond-window and auth failures are rejected and
     * a failed frame does not consume its counter.
     */
    class Half(private val key: ByteArray, private val direction: Int) {
        private var counter: Long = 0
        private var smallestUnseen: Long = 0
        private val seen = HashSet<Long>()
        private fun nonceFor(c: Long): ByteArray {
            val n = ByteArray(12)
            n[0] = (direction ushr 24).toByte(); n[1] = (direction ushr 16).toByte()
            n[2] = (direction ushr 8).toByte(); n[3] = direction.toByte()
            for (i in 0 until 8) n[4 + i] = (c ushr (56 - 8 * i)).toByte()
            return n
        }
        @Synchronized
        fun encrypt(plain: ByteArray): ByteArray {
            val n = nonceFor(counter)
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(n))
            val ct = cipher.doFinal(plain)
            counter++
            return n + ct
        }
        @Synchronized
        fun decrypt(wire: ByteArray): ByteArray {
            require(wire.size >= 12) { "frame too short" }
            val nonce = wire.copyOfRange(0, 12)
            val dir = ((nonce[0].toInt() and 0xff) shl 24) or
                ((nonce[1].toInt() and 0xff) shl 16) or
                ((nonce[2].toInt() and 0xff) shl 8) or (nonce[3].toInt() and 0xff)
            require(dir == direction) { "wrong direction tag" }
            var c = 0L
            for (i in 0 until 8) c = (c shl 8) or (nonce[4 + i].toLong() and 0xff)
            require(c >= smallestUnseen) { "replay/below window counter $c" }
            require(c < smallestUnseen + WINDOW) { "counter $c beyond reorder window" }
            require(c !in seen) { "replay counter $c" }
            val cipher = Cipher.getInstance("ChaCha20-Poly1305")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "ChaCha20"), IvParameterSpec(nonce))
            val pt = cipher.doFinal(wire.copyOfRange(12, wire.size)) // auth fail: counter not consumed
            seen.add(c)
            while (seen.remove(smallestUnseen)) smallestUnseen++
            return pt
        }
        companion object { const val WINDOW = 1024L }
    }

    // ---- framing: 4-byte BE length + payload, max 64 MiB ----
    const val MAX_FRAME = 64 * 1024 * 1024
    fun writeFrame(out: DataOutputStream, payload: ByteArray) {
        require(payload.size <= MAX_FRAME) { "frame too large" }
        synchronized(out) {
            out.writeInt(payload.size)
            out.write(payload)
            out.flush()
        }
    }
    fun readFrame(inp: DataInputStream): ByteArray {
        val n = inp.readInt()
        require(n in 0..MAX_FRAME) { "frame too large: $n" }
        val buf = ByteArray(n)
        inp.readFully(buf)
        return buf
    }
}
