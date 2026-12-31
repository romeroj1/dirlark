//! Small, local command list used by the keyboard-first shell.
use super::shortcuts;
use eframe::egui::KeyboardShortcut;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Browse,
    NewEntry,
    RenameEntry,
    CopyEntry,
    Search,
    Schema,
    DirectoryReport,
    Ldif,
    Batch,
    Compare,
    ImportProfiles,
    ExportProfiles,
    Connection,
    Draft,
    OperationLog,
    Theme,
    About,
}

pub struct CommandEntry {
    pub command: Command,
    pub label: &'static str,
    pub shortcut: Option<KeyboardShortcut>,
}

pub const COMMANDS: &[CommandEntry] = &[
    CommandEntry {
        command: Command::DirectoryReport,
        label: "Directory Report",
        shortcut: Some(shortcuts::DIRECTORY_REPORT),
    },
    CommandEntry {
        command: Command::NewEntry,
        label: "New Entry...",
        shortcut: None,
    },
    CommandEntry {
        command: Command::RenameEntry,
        label: "Rename / Move Entry...",
        shortcut: None,
    },
    CommandEntry {
        command: Command::CopyEntry,
        label: "Duplicate / Copy Entry...",
        shortcut: None,
    },
    CommandEntry {
        command: Command::Browse,
        label: "Browse entries",
        shortcut: Some(shortcuts::BROWSE),
    },
    CommandEntry {
        command: Command::Search,
        label: "Search directory",
        shortcut: Some(shortcuts::SEARCH),
    },
    CommandEntry {
        command: Command::Schema,
        label: "Browse schema",
        shortcut: Some(shortcuts::SCHEMA),
    },
    CommandEntry {
        command: Command::Ldif,
        label: "Import / export LDIF",
        shortcut: None,
    },
    CommandEntry {
        command: Command::Batch,
        label: "Batch modify / delete…",
        shortcut: None,
    },
    CommandEntry {
        command: Command::Compare,
        label: "Compare entries…",
        shortcut: None,
    },
    CommandEntry {
        command: Command::ImportProfiles,
        label: "Import settings…",
        shortcut: None,
    },
    CommandEntry {
        command: Command::ExportProfiles,
        label: "Export settings…",
        shortcut: None,
    },
    CommandEntry {
        command: Command::Connection,
        label: "Connection and TLS details",
        shortcut: Some(shortcuts::CONNECTION),
    },
    CommandEntry {
        command: Command::Draft,
        label: "Review draft",
        shortcut: Some(shortcuts::DRAFT),
    },
    CommandEntry {
        command: Command::OperationLog,
        label: "Toggle operation log",
        shortcut: Some(shortcuts::OPERATION_LOG),
    },
    CommandEntry {
        command: Command::Theme,
        label: "Toggle light / dark theme",
        shortcut: None,
    },
    CommandEntry {
        command: Command::About,
        label: "About Dirlark",
        shortcut: None,
    },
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
