package com.alohomora.protocol

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.subtle.X25519
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import com.squareup.moshi.Moshi
import com.squareup.wire.Message
import com.squareup.wire.WireJsonAdapterFactory
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.encodeUtf8
import okio.ByteString.Companion.toByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.zip.Deflater
import java.util.zip.Inflater
import javax.crypto.Cipher
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

/** The generated types, the loader and the libraries an app would use, against fixtures/ and vectors/. */
class ConformanceTest {
    private val keys = vectors<Keys>("keys.json")

    // ---- What the schema describes in comments ----

    private fun join(vararg parts: ByteString): ByteString =
        Buffer().apply { parts.forEach { write(it) } }.readByteString()

    /** HKDF-SHA256 with an empty salt and one block of output, which is all the protocol uses. */
    private fun hkdf(
        ikm: ByteString,
        info: String,
    ): ByteString =
        join(info.encodeUtf8(), byteArrayOf(1).toByteString()).hmacSha256(ikm.hmacSha256(ByteArray(32).toByteString()))

    /** The part of the plaintext after the first byte, if that byte and the length are right. */
    private fun body(
        kind: Kind,
        plaintext: ByteString,
        length: Int,
    ): ByteString? = plaintext.takeIf { it.size == 1 + length && it[0] == kind.firstByte }?.substring(1)

    /** What the phone returns of what its fingerprint key opened. */
    private fun returned(
        kind: Kind,
        opened: ByteString,
        requestHash: ByteString,
    ): ByteString? =
        when (kind) {
            Kind.RELEASE, Kind.NEW_PASSWORD -> body(Kind.RELEASE, opened, 60)
            Kind.DECISION -> body(kind, opened, 64)?.takeIf { it.endsWith(requestHash) }?.substring(0, 32)
        }

    private fun oaep(
        mode: Int,
        key: java.security.Key,
    ): Cipher =
        Cipher.getInstance("RSA/ECB/OAEPPadding").apply {
            init(mode, key, OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA1, PSource.PSpecified.DEFAULT))
        }

    private fun rsaOpen(
        key: KeyName,
        sealed: ByteString,
    ): ByteString {
        val encoded =
            keys.fingerprint
                .getValue(key)
                .privatePkcs8
                .toByteArray()
        val private = KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(encoded))
        return oaep(Cipher.DECRYPT_MODE, private).doFinal(sealed.toByteArray()).toByteString()
    }

    private fun rsaSeal(
        key: KeyName,
        plaintext: ByteString,
    ): ByteString {
        val encoded =
            keys.fingerprint
                .getValue(key)
                .publicSpki
                .toByteArray()
        val public = KeyFactory.getInstance("RSA").generatePublic(X509EncodedKeySpec(encoded))
        return oaep(Cipher.ENCRYPT_MODE, public).doFinal(plaintext.toByteArray()).toByteString()
    }

    private fun signatureIsValid(
        requestHash: ByteString,
        opens: ByteString,
        signature: ByteString,
    ): Boolean {
        val encoded = keys.host.publicSpki.toByteArray()
        return Signature.getInstance("SHA256withECDSAinP1363Format").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(encoded)))
            update(signedText(requestHash, opens).toByteArray())
            verify(signature.toByteArray())
        }
    }

    private fun signedText(
        requestHash: ByteString,
        opens: ByteString,
    ) = join("alohomora request signature".encodeUtf8(), requestHash, opens.sha256())

    private fun approvalInfo(requestHash: ByteString) =
        join("alohomora approval".encodeUtf8(), requestHash).toByteArray()

    /** Without a prefix, Tink's ciphertext is enc || ciphertext, its context info the HPKE info, and its aad empty. */
    private fun answerKey(private: ByteString): KeysetHandle {
        HybridConfig.register()
        val parameters =
            HpkeParameters
                .builder()
                .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
                .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
                .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
                .setVariant(HpkeParameters.Variant.NO_PREFIX)
                .build()
        val public = Bytes.copyFrom(X25519.publicFromPrivate(private.toByteArray()))
        val secret = SecretBytes.copyFrom(private.toByteArray(), InsecureSecretKeyAccess.get())
        val key = HpkePrivateKey.create(HpkePublicKey.create(parameters, public, null), secret)
        return KeysetHandle
            .newBuilder()
            .addEntry(KeysetHandle.importKey(key).withFixedId(1).makePrimary())
            .build()
    }

    private fun sealApproval(
        key: KeysetHandle,
        requestHash: ByteString,
        plaintext: ByteString,
    ): ByteString =
        key.publicKeysetHandle
            .getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
            .encrypt(plaintext.toByteArray(), approvalInfo(requestHash))
            .toByteString()

    /** What the host takes from a sealed approval: the whole plaintext, if it is as it should be. */
    private fun openApproval(
        kind: Kind,
        key: KeysetHandle,
        requestHash: ByteString,
        sealed: ByteString,
    ): ByteString? {
        val plaintext =
            try {
                key
                    .getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
                    .decrypt(sealed.toByteArray(), approvalInfo(requestHash))
                    .toByteString()
            } catch (_: GeneralSecurityException) {
                return null
            }
        val length =
            when (kind) {
                Kind.RELEASE -> 60
                Kind.DECISION -> 32
                Kind.NEW_PASSWORD -> 60 + 2 + MAX_BACKUP_PASSWORD_BYTES
            }
        val answer = body(kind, plaintext, length) ?: return null
        return plaintext.takeIf { kind != Kind.NEW_PASSWORD || holdsPassword(answer.substring(60)) }
    }

    private fun holdsPassword(field: ByteString): Boolean {
        val length =
            Buffer()
                .write(field)
                .readShort()
                .toUShort()
                .toInt()
        if (length > field.size - 2) return false
        val filler = field.substring(2 + length)
        val password = field.substring(2, 2 + length)
        return filler == ByteArray(filler.size).toByteString() && password.utf8().encodeUtf8() == password
    }

    private fun inflate(compressed: ByteString): ByteString {
        val inflater = Inflater(true)
        val output = ByteArray(MAX_MESSAGE_BYTES)
        try {
            inflater.setInput(compressed.toByteArray())
            val size = inflater.inflate(output)
            assertTrue("does not end, or is too large", inflater.finished())
            assertEquals("data after the end", 0, inflater.remaining)
            return output.toByteString(0, size)
        } finally {
            inflater.end()
        }
    }

    private fun deflate(data: ByteString): ByteString {
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        val output = ByteArray(data.size + 100)
        try {
            deflater.setInput(data.toByteArray())
            deflater.finish()
            val size = deflater.deflate(output)
            assertTrue(deflater.finished())
            return output.toByteString(0, size)
        } finally {
            deflater.end()
        }
    }

    private fun toFrame(message: ByteString): ByteString =
        Buffer()
            .writeInt(message.size)
            .write(message)
            .apply { write(ByteArray((-size).mod(1024))) }
            .readByteString()

    private fun fromFrame(frame: ByteString): ByteString? {
        if (frame.size < 4 || frame.size % 1024 != 0) return null
        val length = Buffer().write(frame).readInt()
        if (length < 0 || length > frame.size - 4) return null
        val filler = frame.substring(4 + length)
        return frame.substring(4, 4 + length).takeIf { filler == ByteArray(filler.size).toByteString() }
    }

    // ---- Messages ----

    private fun load(
        type: String,
        bytes: ByteString,
    ): Message<*, *> =
        when (type) {
            "ApprovalRequest" -> loadApprovalRequest(bytes)
            "HostMessage" -> loadHostMessage(bytes)
            "PairingOffer" -> loadPairingOffer(bytes)
            "PhoneMessage" -> loadPhoneMessage(bytes)
            "Registration" -> loadRegistration(bytes)
            else -> error("No $type is ever loaded")
        }

    @Test
    fun everyFixtureLoadsAndIsTheSameAsItsJson() {
        val moshi = Moshi.Builder().add(WireJsonAdapterFactory()).build()
        val files = directory("fixtures").walk().filter { it.extension == "binpb" }.toList()
        assertTrue(files.isNotEmpty())
        for (file in files) {
            val type = file.parentFile.name
            val bytes = file.readBytes().toByteString()
            val message = load(type, bytes)
            val json = file.resolveSibling("${file.nameWithoutExtension}.json").readText()

            assertEquals(file.path, message, moshi.adapter(message.javaClass).fromJson(json))
            assertEquals(file.path, message, load(type, message.encodeByteString()))
            // Wire writes the fields of a oneof last, so a Pending is as good but has other bytes than its fixture.
            if ((message as? HostMessage)?.run { pending ?: pair_trial } == null) {
                assertEquals(file.path, bytes, message.encodeByteString())
            }
        }
        println("${files.size} fixtures")
    }

    @Test
    fun everyBrokenRuleIsRefusedForItsReason() {
        val refused = vectors<List<RefusedMessage>>("refused-messages.json")
        assertTrue(refused.isNotEmpty())
        for (case in refused) {
            val error =
                assertThrows(
                    case.name,
                    RefusedMessageException::class.java,
                ) { load(case.type, inflate(case.compressed)) }
            assertEquals(case.name, case.reason, error.reason)
        }
        println("${refused.size} refused messages")
    }

    @Test
    fun aMessageOverTheLimitIsRefused() {
        fun hello(length: Int) = PhoneMessage(phone_hello = PhoneHello("x".repeat(length))).encodeByteString()
        val overhead = hello(MAX_MESSAGE_BYTES).size - MAX_MESSAGE_BYTES
        val largest = hello(MAX_MESSAGE_BYTES - overhead)
        assertEquals(MAX_MESSAGE_BYTES, largest.size)
        loadPhoneMessage(largest)
        val error =
            assertThrows(RefusedMessageException::class.java) {
                loadPhoneMessage(hello(MAX_MESSAGE_BYTES - overhead + 1))
            }
        assertEquals(RefusalReason.TOO_LARGE, error.reason)
    }

    // ---- One approval ----

    @Test
    fun everyStepOfEveryApprovalMatches() {
        val approvals = vectors<List<ApprovalVector>>("approvals.json")
        assertTrue(approvals.isNotEmpty())
        for (case in approvals) {
            val name = case.name
            assertEquals(name, keys.host.pin, case.hostPin)
            assertEquals(name, keys.host.publicSpki.sha256(), case.hostPin)
            assertEquals(
                name,
                keys.fingerprint
                    .getValue(case.fingerprintKey)
                    .publicSpki
                    .sha256(),
                case.deviceId,
            )

            assertEquals(name, case.requestBytes, inflate(case.compressedRequest))
            assertEquals(name, case.requestBytes, inflate(deflate(case.requestBytes)))
            val hash = join("alohomora request".encodeUtf8(), case.hostPin, case.deviceId, case.requestBytes).sha256()
            assertEquals(name, case.requestHash, hash)

            assertEquals(name, case.signedText, signedText(hash, case.opens))
            assertTrue(name, signatureIsValid(hash, case.opens, case.hostSignature))

            val opened = rsaOpen(case.fingerprintKey, case.opens)
            assertEquals(name, case.opened, opened)
            assertEquals(name, case.opened, rsaOpen(case.fingerprintKey, rsaSeal(case.fingerprintKey, opened)))
            assertEquals(name, case.returned, returned(case.kind, opened, hash))

            // Tink does not take a fixed ephemeral key, so what it seals is only compared by opening it.
            val key = answerKey(case.answerPrivateKey)
            assertEquals(name, case.answer, openApproval(case.kind, key, hash, case.sealedApproval))
            assertTrue(name, case.answer.substring(1).startsWith(case.returned))
            val sealed = sealApproval(key, hash, case.answer)
            assertEquals(name, case.sealedApproval.size, sealed.size)
            assertEquals(name, case.answer, openApproval(case.kind, key, hash, sealed))

            val public = X25519.publicFromPrivate(case.answerPrivateKey.toByteArray()).toByteString()
            assertEquals(name, public, loadApprovalRequest(case.requestBytes).answer_key)
        }
        println("${approvals.size} approvals")
    }

    @Test
    fun whatMustBeRefusedIsRefused() {
        val refused = vectors<Refused>("refused.json")
        for (case in refused.opened) {
            assertNull(case.name, returned(case.expectedKind, case.opened, case.requestHash))
        }
        for (case in refused.oaep) {
            assertThrows(case.name, GeneralSecurityException::class.java) { rsaOpen(case.fingerprintKey, case.opens) }
        }
        for (case in refused.signatures) {
            assertFalse(case.name, signatureIsValid(case.requestHash, case.opens, case.hostSignature))
        }
        for (case in refused.approvals) {
            val key = answerKey(case.answerPrivateKey)
            assertNull(case.name, openApproval(case.expectedKind, key, case.requestHash, case.sealedApproval))
        }
        val counts = refused.run { listOf(opened, oaep, signatures, approvals) }.map { it.size }
        assertTrue(counts.all { it > 0 })
        println("$counts refused plaintexts, OAEP settings, signatures and approvals")
    }

    // ---- The backup password ----

    @Test
    fun backupPasswordsAreReadAndJudgedAlike() {
        val cases = vectors<List<PasswordVector>>("backup-password.json")
        assertTrue(cases.any { it.bits >= MIN_BACKUP_PASSWORD_BITS })
        for (case in cases) {
            assertEquals(case.canonical, canonicalBackupPassword(case.typed))
            assertEquals(case.canonical, canonicalBackupPassword(case.canonical))
            assertEquals(case.typed, case.isTypable, isTypable(case.typed))
            assertEquals(case.typed, case.bits, backupPasswordBits(case.typed))
        }
        assertTrue(backupPasswordBits(GENERATED_WORDS.takeLast(6).joinToString(" ")) >= MIN_BACKUP_PASSWORD_BITS)
        println("${cases.size} passwords")
    }

    // ---- Frames and pairing ----

    @Test
    fun framesMatch() {
        val frames = vectors<Frames>("frames.json")
        for (case in frames.accepted) {
            assertEquals(case.frame, toFrame(case.message))
            assertEquals(case.message, fromFrame(case.frame))
        }
        for (case in frames.refused) {
            assertNull(case.name, fromFrame(case.frame))
        }
    }

    @Test
    fun pairingMatches() {
        val case = vectors<Pairing>("pairing.json")
        assertEquals(keys.host.pin, case.hostPin)
        assertEquals(keys.transport.pin, case.phonePin)

        val (base, fragment) = case.link.split("#")
        assertEquals("https://link.example.com/pair", base)
        assertEquals(case.offer, fragment.decodeBase64())
        assertEquals(PairingOffer(case.relay, case.hostPin, case.pairingSecret), loadPairingOffer(case.offer))

        assertEquals(case.proofKey, hkdf(case.pairingSecret, "alohomora pairing proof key"))
        assertEquals(case.attestationChallenge, hkdf(case.pairingSecret, "alohomora pairing attestation"))
        assertEquals(case.pairToken, hkdf(case.pairingSecret, "alohomora pairing relay token").substring(0, 16))
        assertEquals(case.commitment, join("alohomora pair commit".encodeUtf8(), case.hostNonce).sha256())

        loadRegistration(case.registration)
        val pins = join(case.hostPin, case.phonePin)
        val registrationHash = case.registration.sha256()
        val proofText =
            join("alohomora pair proof".encodeUtf8(), pins, case.commitment, case.phoneNonce, registrationHash)
        assertEquals(case.proof, proofText.hmacSha256(case.proofKey))
        val codeText =
            join("alohomora pair code".encodeUtf8(), pins, registrationHash, case.hostNonce, case.phoneNonce)
        val code = Buffer().write(codeText.sha256()).readLong().toULong() % 1_000_000uL
        assertEquals(case.code, code.toString().padStart(6, '0'))
    }
}
