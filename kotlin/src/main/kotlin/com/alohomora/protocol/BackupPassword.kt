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
 */
fun canonicalBackupPassword(typed: String): String {
    val words = typed.split(WHITE_SPACE).filter { it.isNotEmpty() }
    return Normalizer.normalize(words.joinToString(" ").lowercase(Locale.ROOT), Normalizer.Form.NFC)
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

/**
 * A rule of thumb for how hard a password is to guess. A run of letters is a word, however long, and digits are part of
 * a birthday. What is there twice counts once. The host refuses less than [MIN_BACKUP_PASSWORD_BITS].
 */
fun backupPasswordBits(typed: String): Int {
    val password = canonicalBackupPassword(typed)
    // Nobody can type it.
    if (password.any { it.isISOControl() }) return 0
    val runs = runs(password)
    val words = runs.filter { it.kind == CharacterKind.LETTER }.map { it.text }
    // The words of every row that the password has a part of.
    val ofRows =
        words
            .windowed(ROW)
            .filter { it in ROWS }
            .flatten()
            .toSet()
    val seen = mutableSetOf<String>()

    fun count(
        part: String,
        bits: Int,
    ) = if (seen.add(part)) bits else 0
    return runs.sumOf { run ->
        when (run.kind) {
            CharacterKind.SPACE -> {
                0
            }

            CharacterKind.DIGIT -> {
                count(run.text, 2 * run.length)
            }

            CharacterKind.LETTER -> {
                if (run.text in ofRows || run.text in WORTHLESS) {
                    0
                } else {
                    count(run.text, minOf(4 * run.length, if (run.text in COMMON) 3 else 11))
                }
            }

            CharacterKind.OTHER -> {
                run.text.sumOf { count(it.toString(), 3) }
            }
        }
    }
}
