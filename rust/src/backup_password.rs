use std::collections::HashSet;

use unicode_normalization::UnicodeNormalization;

/// What the host asks of a backup password. Six different words have 66.
pub const MIN_BACKUP_PASSWORD_BITS: u32 = 65;
/// Of the text as it was typed, in UTF-8.
pub const MAX_BACKUP_PASSWORD_BYTES: usize = 256;

const COMMON: &str = include_str!("../../words/common.txt");
const WORTHLESS: &str = include_str!("../../words/worthless.txt");
const ROWS: &str = include_str!("../../words/rows.txt");
/// So many words of a row are no coincidence.
const ROW: usize = 3;

/// The one form in which a backup password counts, so that it works however it is typed: words with one space
/// between them, in lower case, in NFC. The host makes this of what the phone sent and of what is typed later.
pub fn canonical_backup_password(typed: &str) -> String {
    let words: Vec<_> = typed.split_whitespace().collect();
    words.join(" ").to_lowercase().nfc().collect()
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
/// of a birthday. What is there twice counts once.
pub fn backup_password_bits(typed: &str) -> u32 {
    let password = canonical_backup_password(typed);
    if password.contains(char::is_control) {
        // Nobody can type it.
        return 0;
    }
    let characters: Vec<_> = password.chars().collect();
    let runs: Vec<(Kind, String)> = characters
        .chunk_by(|a, b| Kind::of(*a) == Kind::of(*b))
        .map(|run| (Kind::of(run[0]), run.iter().collect()))
        .collect();
    let words: Vec<_> = runs
        .iter()
        .filter(|(kind, _)| *kind == Kind::Letter)
        .map(|(_, word)| word.as_str())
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
    let mut count = |part: &str, bits: u32| if seen.insert(part.to_owned()) { bits } else { 0 };
    runs.iter()
        .map(|(kind, run)| match kind {
            Kind::Space => 0,
            Kind::Digit => count(run, 2 * length(run)),
            Kind::Letter if of_rows.contains(run.as_str()) || is_in(WORTHLESS, run) => 0,
            Kind::Letter => count(run, (4 * length(run)).min(if is_in(COMMON, run) { 3 } else { 11 })),
            Kind::Other => run.chars().map(|one| count(&one.to_string(), 3)).sum(),
        })
        .sum()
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
