package com.alohomora.protocol

import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder
import kotlinx.serialization.json.Json
import okio.ByteString
import okio.ByteString.Companion.decodeHex
import java.io.File

/** The shapes of the files in vectors/, which tools/generate.py writes. */
inline fun <reified T> vectors(name: String): T = Json.decodeFromString(directory("vectors").resolve(name).readText())

fun directory(name: String): File = File(requireNotNull(System.getProperty("alohomora.$name")))

object HexSerializer : KSerializer<ByteString> {
    override val descriptor = PrimitiveSerialDescriptor("Hex", PrimitiveKind.STRING)

    override fun deserialize(decoder: Decoder) = decoder.decodeString().decodeHex()

    override fun serialize(
        encoder: Encoder,
        value: ByteString,
    ) = encoder.encodeString(value.hex())
}

typealias Hex =
    @Serializable(HexSerializer::class)
    ByteString

enum class Kind(
    val firstByte: Byte,
) {
    RELEASE(1),
    DECISION(2),
    NEW_PASSWORD(3),
}

@Serializable
class KeyPairVector(
    val privatePkcs8: Hex,
    val publicSpki: Hex,
    val pin: Hex,
)

enum class KeyName {
    @SerialName("rsa2048")
    RSA_2048,

    @SerialName("rsa3072")
    RSA_3072,
}

@Serializable
class Keys(
    val host: KeyPairVector,
    val transport: KeyPairVector,
    val fingerprint: Map<KeyName, KeyPairVector>,
)

@Serializable
class ApprovalVector(
    val name: String,
    val kind: Kind,
    val fingerprintKey: KeyName,
    val hostPin: Hex,
    val deviceId: Hex,
    val requestBytes: Hex,
    val compressedRequest: Hex,
    val requestHash: Hex,
    val opened: Hex,
    val oaepSeed: Hex,
    val opens: Hex,
    val signedText: Hex,
    val hostSignature: Hex,
    val returned: Hex,
    val answer: Hex,
    val answerPrivateKey: Hex,
    val ephemeralIkm: Hex,
    val sealedApproval: Hex,
)

@Serializable
class RefusedOpened(
    val name: String,
    val expectedKind: Kind,
    val requestHash: Hex,
    val opened: Hex,
)

@Serializable
class RefusedOaep(
    val name: String,
    val fingerprintKey: KeyName,
    val opens: Hex,
)

@Serializable
class RefusedSignature(
    val name: String,
    val requestHash: Hex,
    val opens: Hex,
    val hostSignature: Hex,
)

@Serializable
class RefusedApproval(
    val name: String,
    val expectedKind: Kind,
    val requestHash: Hex,
    val answerPrivateKey: Hex,
    val sealedApproval: Hex,
)

@Serializable
class Refused(
    val opened: List<RefusedOpened>,
    val oaep: List<RefusedOaep>,
    val signatures: List<RefusedSignature>,
    val approvals: List<RefusedApproval>,
)

@Serializable
class RefusedMessage(
    val name: String,
    val type: String,
    val compressed: Hex,
    val reason: RefusalReason,
)

@Serializable
class PasswordVector(
    val typed: String,
    val canonical: String,
    val isTypable: Boolean,
    val bits: Int,
)

@Serializable
class AcceptedFrame(
    val message: Hex,
    val frame: Hex,
)

@Serializable
class RefusedFrame(
    val name: String,
    val frame: Hex,
)

@Serializable
class Frames(
    val accepted: List<AcceptedFrame>,
    val refused: List<RefusedFrame>,
)

@Serializable
class Pairing(
    val offer: Hex,
    val link: String,
    val relay: String,
    val hostPin: Hex,
    val pairingSecret: Hex,
    val proofKey: Hex,
    val attestationChallenge: Hex,
    val pairToken: Hex,
    val phonePin: Hex,
    val hostNonce: Hex,
    val commitment: Hex,
    val registration: Hex,
    val phoneNonce: Hex,
    val proof: Hex,
    val code: String,
)
