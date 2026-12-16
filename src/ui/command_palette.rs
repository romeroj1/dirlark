//! Small, local command list used by the keyboard-first shell.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Browse,
    Search,
    Schema,
    Ldif,
    Connection,
    Draft,
    OperationLog,
    Theme,
    About,
}

pub const COMMANDS: &[(Command, &str, &str)] = &[
    (Command::Browse, "Browse entries", "⌘1"),
    (Command::Search, "Search directory", "⌘2"),
    (Command::Schema, "Browse schema", "⌘3"),
    (Command::Ldif, "Import / export LDIF", "⌘4"),
    (Command::Connection, "Connection and TLS details", "⌘L"),
    (Command::Draft, "Review draft", "⌘D"),
    (Command::OperationLog, "Toggle operation log", "⌘J"),
    (Command::Theme, "Toggle light / dark theme", ""),
    (Command::About, "About Dirlark", ""),
];

/// Ordered-subsequence score: larger is better, zero means no match.
pub fn fuzzy_score(needle: &str, haystack: &str) -> Option<usize> {
    if needle.is_empty() {
        return Some(1);
    }
    let needle = needle.to_ascii_lowercase();
    let haystack = haystack.to_ascii_lowercase();
    let mut pos = 0;
    let mut score = 0;
    let mut previous = None;
    for ch in needle.chars() {
        let found = haystack[pos..].find(ch)? + pos;
        score += 1 + usize::from(previous.is_some_and(|p| p + 1 == found));
        previous = Some(found);
        pos = found + ch.len_utf8();
    }
    Some(score)
}

#[cfg(test)]
mod tests {
    use super::fuzzy_score;

    #[test]
    fn fuzzy_match_is_case_insensitive_and_ordered() {
        assert!(fuzzy_score("bsc", "Browse schema").is_some());
        assert!(fuzzy_score("SCHEMA", "Browse schema").is_some());
        assert!(fuzzy_score("scb", "Browse schema").is_none());
    }
}
