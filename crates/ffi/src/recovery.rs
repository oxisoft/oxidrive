//! The recovery phrase of a new account: the only secret that crosses the bridge.

use zeroize::Zeroizing;

/// The 24 recovery words of a new account, shown to the user exactly once.
///
/// Wiped on drop, not `Clone`, not `Serialize`, redacted in `Debug`. [`RecoveryPhrase::reveal`]
/// consumes it, so a front end cannot show it twice or keep a second copy by accident.
pub struct RecoveryPhrase(Zeroizing<String>);

impl RecoveryPhrase {
    /// Wraps the words built by the core.
    #[must_use]
    pub fn new(words: Zeroizing<String>) -> Self {
        Self(words)
    }

    /// The words, once. The caller shows them and drops the value; it is wiped then.
    #[must_use]
    pub fn reveal(self) -> Zeroizing<String> {
        self.0
    }

    /// How many words the phrase has (for a UI layout), without revealing them.
    #[must_use]
    pub fn word_count(&self) -> usize {
        self.0.split_whitespace().count()
    }
}

impl std::fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoveryPhrase(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WORDS: &str = "abandon ability able about above absent absorb abstract absurd abuse access \
        accident account accuse achieve acid acoustic acquire across act action actor actress actual";

    #[test]
    fn debug_never_shows_the_words() {
        let phrase = RecoveryPhrase::new(Zeroizing::new(WORDS.to_owned()));
        let shown = format!("{phrase:?}");
        assert_eq!(shown, "RecoveryPhrase(<redacted>)");
        assert!(!shown.contains("abandon"));
    }

    #[test]
    fn reveal_gives_the_words_once() {
        let phrase = RecoveryPhrase::new(Zeroizing::new(WORDS.to_owned()));
        assert_eq!(phrase.word_count(), 24);
        assert_eq!(phrase.reveal().as_str(), WORDS);
    }
}
