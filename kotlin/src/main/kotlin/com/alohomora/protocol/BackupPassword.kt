package com.alohomora.protocol

import java.text.Normalizer
import java.util.Locale

/** What the host asks of a backup password. Six different words have 66. */
const val MIN_BACKUP_PASSWORD_BITS = 65

/** Of the text as it was typed, in UTF-8. */
const val MAX_BACKUP_PASSWORD_BYTES = 256

/**
 * The words to make a backup password of: six different ones, each with the same chance. Draw all six again if
 * [backupPasswordBits] refuses them, which is rare: "password" is one of these words.
 */
val GENERATED_WORDS: List<String> by lazy { words("generated.txt") }

private val COMMON by lazy { words("common.txt").toSet() }
private val WORTHLESS by lazy { words("worthless.txt").toSet() }

/** So many words of a row are no coincidence. */
private const val ROW = 3

/** Every part of a row that is just long enough. */
private val ROWS by lazy { words("rows.txt").flatMap { it.split(' ').windowed(ROW) }.toSet() }

private fun words(name: String): List<String> =
    checkNotNull(CharacterKind::class.java.getResourceAsStream("/com/alohomora/protocol/words/$name"))
        .bufferedReader()
        .use { it.readLines() }

/** Unicode's White_Space, written out, because the functions for it differ. */
private val WHITE_SPACE =
    Regex("[\\u0009-\\u000D\\u0020\\u0085\\u00A0\\u1680\\u2000-\\u200A\\u2028\\u2029\\u202F\\u205F\\u3000]+")

/**
 * The one form in which a backup password counts, so that it works however it is typed: words with one space between
 * them, in lower case, in NFC. The host makes this by itself. The app sends what was typed.
 *
 * Java cannot wipe a string. So call these functions as seldom as possible, and keep no result.
 */
fun canonicalBackupPassword(typed: String): String {
    val words = typed.split(WHITE_SPACE).filter { it.isNotEmpty() }
    val lower = StringBuilder()
    // One by one, since Java treats a sigma at the end of a word in its own way.
    words.joinToString(" ").codePoints().forEach { lower.append(Character.toString(it).lowercase(Locale.ROOT)) }
    return Normalizer.normalize(lower, Normalizer.Form.NFC)
}

/**
 * Whether somebody who sees this text could type it: not with a control character, nor with one that is invisible.
 * White space is no obstacle.
 */
fun isTypable(typed: String): Boolean =
    canonicalBackupPassword(typed).codePoints().noneMatch { Character.isISOControl(it) || isInvisible(it) }

/** Unicode's Default_Ignorable_Code_Point, written out, because it differs between versions. */
private fun isInvisible(character: Int): Boolean =
    when (character) {
        0xAD,
        0x34F,
        0x61C,
        in 0x115F..0x1160,
        in 0x17B4..0x17B5,
        in 0x180B..0x180F,
        in 0x200B..0x200F,
        in 0x202A..0x202E,
        in 0x2060..0x206F,
        0x3164,
        in 0xFE00..0xFE0F,
        0xFEFF,
        0xFFA0,
        in 0xFFF0..0xFFFB,
        in 0x1BCA0..0x1BCA3,
        in 0x1D173..0x1D17A,
        in 0xE0000..0xE0FFF,
        -> true

        else -> false
    }

private enum class CharacterKind {
    SPACE,
    DIGIT,

    /** Also an apostrophe, and everything outside ASCII, so that no table of letters is needed. */
    LETTER,
    OTHER,
    ;

    companion object {
        fun of(character: Int): CharacterKind =
            when (character) {
                ' '.code -> SPACE
                in '0'.code..'9'.code -> DIGIT
                in 'a'.code..'z'.code, '\''.code -> LETTER
                else -> if (character >= 0x80) LETTER else OTHER
            }
    }
}

private class Run(
    val kind: CharacterKind,
    val text: String,
) {
    /** In characters, not in UTF-16. */
    val length = text.codePointCount(0, text.length)
}

private fun runs(password: String): List<Run> {
    val characters = password.codePoints().toArray()
    val starts =
        characters.indices.filter {
            it == 0 ||
                CharacterKind.of(characters[it]) != CharacterKind.of(characters[it - 1])
        }
    return starts.zip(starts.drop(1) + characters.size) { from, to ->
        Run(CharacterKind.of(characters[from]), String(characters, from, to - from))
    }
}

/** For everything that is neither a letter nor a digit, or a row of keys would do. */
private const val MOST_FOR_OTHERS = 15

/** The shortest part that makes the run if it is repeated. */
private fun Run.unit(): Run {
    val characters = text.codePoints().toArray()
    val size = (1..characters.size).first { size -> characters.indices.all { characters[it] == characters[it % size] } }
    return if (characters.size % size == 0) Run(kind, String(characters, 0, size)) else this
}

/** Whether each character is the one after, or before, or the same as the last: "abc", "321". 0 follows 9. */
private fun Run.isStep(): Boolean {
    val around = if (kind == CharacterKind.DIGIT) 10 else 0x110000
    val steps =
        text
            .codePoints()
            .toArray()
            .toList()
            .zipWithNext { a, b -> (b - a).mod(around) }
    return steps.isNotEmpty() && listOf(0, 1, around - 1).any { step -> steps.all { it == step } }
}

/**
 * A rule of thumb for how hard a password is to guess. A run of letters is a word, however long, and digits are part of
 * a birthday. What is there twice counts once, and rows such as "abc" or "111" not at all. 0 if nobody can type it. The
 * host refuses less than [MIN_BACKUP_PASSWORD_BITS].
 */
fun backupPasswordBits(typed: String): Int {
    if (!isTypable(typed)) return 0
    val runs = runs(canonicalBackupPassword(typed))
    val words = runs.filter { it.kind == CharacterKind.LETTER }.map { it.text }
    // The words of every row that the password has a part of.
    val ofRows =
        words
            .windowed(ROW)
            .filter { it in ROWS }
            .flatten()
            .toSet()
    val seen = mutableSetOf<String>()
    val others = runs.filter { it.kind == CharacterKind.OTHER }.flatMap { it.text.toList() }.distinct()
    val bits =
        runs.filter { it.kind == CharacterKind.LETTER || it.kind == CharacterKind.DIGIT }.sumOf { run ->
            val unit = run.unit()
            when {
                run.text in ofRows || run.isStep() || unit.isStep() || !seen.add(unit.text) -> 0
                unit.kind == CharacterKind.DIGIT -> 2 * unit.length
                unit.text in WORTHLESS -> 0
                else -> minOf(4 * unit.length, if (unit.text in COMMON) 3 else 11)
            }
        }
    return bits + minOf(3 * others.size, MOST_FOR_OTHERS)
}
