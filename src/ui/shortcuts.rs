//! Shared keyboard shortcut constants for the palette, shortcuts modal, and top bar.
//!
//! Always render with `ctx.format_shortcut(&shortcut)` so macOS shows Cmd and other
//! platforms show Ctrl, without hard-coding missing `⌘` glyphs.
use eframe::egui::{Key, KeyboardShortcut, Modifiers};

pub const COMMAND_PALETTE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::K);
pub const BROWSE: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Num1);
pub const SEARCH: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Num2);
pub const DIRECTORY_REPORT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Num4);
pub const SCHEMA: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Num3);
pub const DRAFT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::D);
pub const OPERATION_LOG: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::J);
pub const SIDEBAR: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::B);
pub const CONNECTION: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::L);
pub const FOCUS_FILTER: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
pub const STAGE_OR_SEARCH: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Enter);

/// Rows shown in the Shortcuts modal. Labels are static; keys come from the constants above
/// or plain key names that do not need platform formatting.
pub fn help_rows() -> &'static [(&'static str, &'static str)] {
    &[
        ("Command palette", "Cmd/Ctrl+K"),
        ("Browse / Search sidebar", "Cmd/Ctrl+1, 2"),
        ("Directory Report", "Cmd/Ctrl+4"),
        ("Schema browser", "Cmd/Ctrl+3"),
        ("Entry: Table / LDIF", "V"),
        ("Add attribute", "A"),
        ("Stage edit / search / connect", "Cmd/Ctrl+Enter"),
        ("Draft drawer", "Cmd/Ctrl+D"),
        ("Operation log", "Cmd/Ctrl+J"),
        ("Sidebar", "Cmd/Ctrl+B"),
        ("Connection", "Cmd/Ctrl+L"),
        ("Focus filter", "Cmd/Ctrl+F, /"),
        ("Move in list", "Up/Down or j/k"),
        ("Collapse / expand", "Left/Right"),
        ("Select", "Enter"),
        ("Close overlay / cancel", "Esc"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use eframe::egui;

    #[test]
    fn format_shortcut_avoids_missing_cmd_glyph() {
        let ctx = egui::Context::default();
        let formatted = ctx.format_shortcut(&COMMAND_PALETTE);
        assert!(
            formatted.contains('K') || formatted.contains('k'),
            "unexpected format: {formatted}"
        );
        assert!(
            !formatted.contains('⌘'),
            "must not hard-code missing Cmd glyph: {formatted}"
        );
    }

    #[test]
    fn help_rows_cover_proto1_bindings() {
        let joined: String = help_rows()
            .iter()
            .map(|(a, b)| format!("{a} {b}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(joined.contains("Command palette"));
        assert!(joined.contains("Table / LDIF"));
        assert!(joined.contains("Operation log"));
        assert!(joined.contains("Cmd/Ctrl+4"));
    }
}
