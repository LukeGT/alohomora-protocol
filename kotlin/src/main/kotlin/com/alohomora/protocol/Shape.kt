package com.alohomora.protocol

import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.encodeUtf8

/**
 * What a message looks like in bytes, by field number, for the rules that nobody can check after Wire has decoded it: it
 * keeps the last of several values, replaces what is not UTF-8, and drops groups, an old kind of field, altogether.
 *
 * The numbers repeat those of the schema. The vectors break these rules for every field, so a wrong one fails a test.
 */
internal class Shape(
    private val oneof: IntRange = IntRange.EMPTY,
    private val repeated: Set<Int> = emptySet(),
    private val texts: Set<Int> = emptySet(),
    private val messages: Map<Int, Shape> = emptyMap(),
) {
    /** Wire has already decoded [bytes], so their lengths and varints are sound. */
    fun check(
        bytes: ByteString,
        where: String,
    ) {
        val source = Buffer().write(bytes)
        val seen = mutableSetOf<Int>()
        while (!source.exhausted()) {
            val key = source.readVarint().toInt()
            val number = key ushr 3
            val field = "$where.$number"
            // The first number stands for the whole oneof.
            val once = if (number in oneof) oneof.first else number
            when (key and 7) {
                0 -> source.readVarint()
                1 -> source.skip(8)
                2 -> checkValue(number, source.readByteString(source.readVarint()), field)
                5 -> source.skip(4)
                else -> refuse(RefusalReason.UNKNOWN_FIELD, field)
            }
            if (number !in repeated && !seen.add(once)) refuse(RefusalReason.DUPLICATE, field)
        }
    }

    private fun checkValue(
        number: Int,
        value: ByteString,
        field: String,
    ) {
        if (number in texts && value.utf8().encodeUtf8() != value) refuse(RefusalReason.MALFORMED, field)
        messages[number]?.check(value, field)
    }
}

private fun Buffer.readVarint(): Long {
    var value = 0L
    var shift = 0
    while (true) {
        val byte = readByte().toInt()
        value = value or ((byte and 0x7f).toLong() shl shift)
        if (byte >= 0) return value
        shift += 7
    }
}

private val NO_RULES = Shape()
private val ONE_TEXT = Shape(texts = setOf(1))
private val TWO_TEXTS = Shape(texts = setOf(1, 2))

private val PROCESS = Shape(texts = setOf(2), messages = mapOf(3 to NO_RULES, 4 to NO_RULES))
private val REQUESTER = Shape(repeated = setOf(3), texts = setOf(2), messages = mapOf(3 to PROCESS))
private val VARIABLE = Shape(texts = setOf(1), messages = mapOf(2 to NO_RULES))
private val SUDO =
    Shape(
        repeated = setOf(1, 12, 14, 15),
        texts = setOf(7, 8, 11),
        messages = mapOf(1 to NO_RULES, 12 to VARIABLE, 15 to PROCESS, 18 to NO_RULES),
    )
private val TARGET = Shape(repeated = setOf(4), texts = setOf(2, 3), messages = mapOf(4 to TWO_TEXTS))
private val TARGETS = Shape(repeated = setOf(1), messages = mapOf(1 to TARGET))
private val PENDING = Shape(oneof = 3..4)
private val ANSWER = Shape(oneof = 2..3, messages = mapOf(3 to NO_RULES))

internal val APPROVAL_REQUEST =
    Shape(
        oneof = 10..27,
        messages =
            mapOf(
                4 to REQUESTER,
                10 to SUDO,
                11 to TARGETS,
                12 to ONE_TEXT,
                13 to TWO_TEXTS,
                20 to TARGETS,
                21 to Shape(messages = mapOf(1 to TARGET)),
                22 to Shape(messages = mapOf(1 to TARGET, 2 to TARGET)),
                23 to Shape(repeated = setOf(6), texts = setOf(1, 2, 4, 5, 6)),
                24 to Shape(repeated = setOf(1), texts = setOf(1)),
                25 to NO_RULES,
                26 to NO_RULES,
                27 to NO_RULES,
            ),
    )

internal val HOST_MESSAGE =
    Shape(
        oneof = 1..7,
        messages =
            mapOf(
                1 to PENDING,
                2 to Shape(texts = setOf(3)),
                3 to NO_RULES,
                4 to Shape(texts = setOf(2)),
                5 to Shape(messages = mapOf(1 to PENDING)),
                6 to NO_RULES,
                7 to NO_RULES,
            ),
    )

internal val PHONE_MESSAGE =
    Shape(
        oneof = 1..5,
        messages = mapOf(1 to ANSWER, 2 to NO_RULES, 3 to NO_RULES, 4 to ONE_TEXT, 5 to NO_RULES),
    )

internal val REGISTRATION = Shape(repeated = setOf(4, 5), texts = setOf(1, 2, 3))

internal val PAIRING_OFFER = Shape(texts = setOf(1))
