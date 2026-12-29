use std::collections::HashSet;

use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

/// What the host asks of a backup password. Six different words have 66.
pub const MIN_BACKUP_PASSWORD_BITS: u32 = 65;
/// Of the text as it was typed, in UTF-8.
pub const MAX_BACKUP_PASSWORD_BYTES: usize = 256;

const COMMON: &str = include_str!("../../words/common.txt");
const WORTHLESS: &str = include_str!("../../words/worthless.txt");
const ROWS: &str = include_str!("../../words/rows.txt");
/// So many words of a row are no coincidence.
const ROW: usize = 3;
/// For everything that is neither a letter nor a digit, or a row of keys would do.
const MOST_FOR_OTHERS: u32 = 15;

/// The most that lower case and NFC make of one byte, with room to spare. More would leave a copy behind when the text
/// moves to a larger place.
const GROWTH: usize = 4;

/// The one form in which a backup password counts, so that it works however it is typed: words with one space
/// between them, in lower case, in NFC. The host makes this of what the phone sent and of what is typed later, and
/// nothing else may. No copy is left behind, but for a few characters inside the library for NFC.
pub fn canonical_backup_password(typed: &str) -> Zeroizing<String> {
    let words = typed.split_whitespace().enumerate();
    let spaced = words.flat_map(|(at, word)| (at > 0).then_some(' ').into_iter().chain(word.chars()));
    let mut canonical = Zeroizing::new(String::with_capacity(GROWTH * typed.len()));
    canonical.extend(spaced.flat_map(char::to_lowercase).nfc());
    canonical
}

/// Whether somebody who sees this text could type it: not with a control character, nor with one that is invisible.
/// White space is no obstacle.
pub fn is_typable(typed: &str) -> bool {
    !canonical_backup_password(typed)
        .chars()
        .any(|character| character.is_control() || is_invisible(character))
}

/// Unicode's Default_Ignorable_Code_Point, written out, because it differs between versions.
fn is_invisible(character: char) -> bool {
    matches!(
        character,
        '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}'
    )
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Space,
    Digit,
    /// Also an apostrophe, and everything outside ASCII, so that no table of letters is needed.
    Letter,
    Other,
}

impl Kind {
    fn of(character: char) -> Self {
        match character {
            ' ' => Self::Space,
            '0'..='9' => Self::Digit,
            'a'..='z' | '\'' | '\u{80}'.. => Self::Letter,
            _ => Self::Other,
        }
    }
}

/// A rule of thumb for how hard a password is to guess. A run of letters is a word, however long, and digits are part
/// of a birthday. What is there twice counts once, and rows such as "abc" or "111" not at all. 0 if nobody can type it.
pub fn backup_password_bits(typed: &str) -> u32 {
    if !is_typable(typed) {
        return 0;
    }
    // Everything below only points into this, so that there are no copies.
    let password = canonical_backup_password(typed);
    let runs = runs(&password);
    let words: Vec<_> = runs
        .iter()
        .filter(|(kind, _)| *kind == Kind::Letter)
        .map(|(_, word)| *word)
        .collect();
    let rows = rows();
    // The words of every row that the password has a part of.
    let of_rows: HashSet<_> = words
        .windows(ROW)
        .filter(|window| rows.contains(*window))
        .flatten()
        .copied()
        .collect();
    let mut seen = HashSet::new();
    let mut others = 0;
    let bits: u32 = runs
        .iter()
        .map(|(kind, run)| match kind {
            Kind::Space => 0,
            Kind::Other => {
                let new = run.split_inclusive(|_| true).filter(|one| seen.insert(*one));
                others += 3 * u32::try_from(new.count()).unwrap_or(u32::MAX / 4);
                0
            }
            Kind::Digit | Kind::Letter => {
                let unit = unit(run);
                if of_rows.contains(run) || is_step(run, *kind) || is_step(unit, *kind) || !seen.insert(unit) {
                    0
                } else if *kind == Kind::Digit {
                    2 * length(unit)
                } else if is_in(WORTHLESS, unit) {
                    0
                } else {
                    (4 * length(unit)).min(if is_in(COMMON, unit) { 3 } else { 11 })
                }
            }
        })
        .sum();
    bits + others.min(MOST_FOR_OTHERS)
}

fn runs(password: &str) -> Vec<(Kind, &str)> {
    let kinds = password.char_indices().map(|(at, character)| (at, Kind::of(character)));
    let kinds: Vec<_> = kinds.collect();
    let mut rest = password.len();
    let mut runs: Vec<_> = kinds
        .chunk_by(|a, b| a.1 == b.1)
        .rev()
        .map(|run| {
            let (start, kind) = run[0];
            let text = &password[start..rest];
            rest = start;
            (kind, text)
        })
        .collect();
    runs.reverse();
    runs
}

/// The shortest part that makes the run if it is repeated.
fn unit(run: &str) -> &str {
    let ends = run.char_indices().map(|(at, _)| at).skip(1);
    let mut units = ends.map(|end| &run[..end]);
    let repeats = |unit: &&str| run.len().is_multiple_of(unit.len()) && run.split(*unit).all(str::is_empty);
    units.find(repeats).unwrap_or(run)
}

/// Whether each character is the one after, or before, or the same as the last: "abc", "321". 0 follows 9.
fn is_step(run: &str, kind: Kind) -> bool {
    let around = if kind == Kind::Digit { 10 } else { 0x11_0000 };
    let after = |by: u32| {
        let pairs = run.chars().zip(run.chars().skip(1));
        let mut pairs = pairs.map(|(a, b)| (u32::from(a) + by) % around == u32::from(b) % around);
        pairs.all(|is_next| is_next)
    };
    run.chars().nth(1).is_some() && [0, 1, around - 1].into_iter().any(after)
}

fn length(run: &str) -> u32 {
    u32::try_from(run.chars().count()).unwrap_or(u32::MAX / 4)
}

fn is_in(list: &str, word: &str) -> bool {
    list.lines().any(|line| line == word)
}

/// Every part of a row that is just long enough.
fn rows() -> HashSet<Vec<&'static str>> {
    ROWS.lines()
        .flat_map(|row| {
            let words: Vec<_> = row.split(' ').collect();
            words.windows(ROW).map(<[_]>::to_vec).collect::<Vec<_>>()
        })
        .collect()
}
