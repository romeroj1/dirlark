//! UI icons: a Phosphor Icons font subset (MIT), embedded in the binary.
//!
//! Glyphs are ordinary text in the private-use area, so they follow the theme text colour,
//! stay crisp at any scale and need no image loading or network. Every icon-only control also
//! gets a hover tooltip and an accessibility label, because a glyph is meaningless to a screen reader.
use eframe::egui;
use std::sync::Arc;

const FONT: &[u8] = include_bytes!("../../assets/fonts/phosphor/Phosphor-subset.ttf");
const FONT_NAME: &str = "phosphor-icons";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    Domain,
    Ou,
    Person,
    Group,
    Device,
    Other,
    Connect,
    Disconnect,
    Search,
    Schema,
    Ldif,
    Certificate,
    Copy,
    KeychainSaved,
    KeychainEmpty,
    TlsVerified,
    Warning,
    Error,
    Info,
    Entry,
    Sidebar,
    ListBullets,
    Command,
    Plus,
    CaretDown,
    CaretRight,
    ExpandAll,
    CollapseAll,
    Close,
}
impl Icon {
    #[cfg(test)]
    pub const ALL: [Icon; 29] = [
        Icon::Domain,
        Icon::Ou,
        Icon::Person,
        Icon::Group,
        Icon::Device,
        Icon::Other,
        Icon::Connect,
        Icon::Disconnect,
        Icon::Search,
        Icon::Schema,
        Icon::Ldif,
        Icon::Certificate,
        Icon::Copy,
        Icon::KeychainSaved,
        Icon::KeychainEmpty,
        Icon::TlsVerified,
        Icon::Warning,
        Icon::Error,
        Icon::Info,
        Icon::Entry,
        Icon::Sidebar,
        Icon::ListBullets,
        Icon::Command,
        Icon::Plus,
        Icon::CaretDown,
        Icon::CaretRight,
        Icon::ExpandAll,
        Icon::CollapseAll,
        Icon::Close,
    ];
    #[cfg(test)]
    /// Phosphor glyph name; `assets/fonts/phosphor/glyphs.json` maps it to the code point.
    pub fn name(self) -> &'static str {
        match self {
            Icon::Domain => "globe-hemisphere-west",
            Icon::Ou => "folder-simple",
            Icon::Person => "user",
            Icon::Group => "users-three",
            Icon::Device => "desktop-tower",
            Icon::Other => "database",
            Icon::Connect => "plugs-connected",
            Icon::Disconnect => "plug",
            Icon::Search => "magnifying-glass",
            Icon::Schema => "tree-structure",
            Icon::Ldif => "file-text",
            Icon::Certificate => "certificate",
            Icon::Copy => "copy",
            Icon::KeychainSaved => "lock-key",
            Icon::KeychainEmpty => "lock-simple-open",
            Icon::TlsVerified => "shield-check",
            Icon::Warning => "warning",
            Icon::Error => "x-circle",
            Icon::Info => "info",
            Icon::Entry => "identification-card",
            Icon::Sidebar => "sidebar-simple",
            Icon::ListBullets => "list-bullets",
            Icon::Command => "command",
            Icon::Plus => "plus",
            Icon::CaretDown => "caret-down",
            Icon::CaretRight => "caret-right",
            Icon::ExpandAll => "arrows-out-line-vertical",
            Icon::CollapseAll => "arrows-in-line-vertical",
            Icon::Close => "x",
        }
    }
    pub fn glyph(self) -> char {
        match self {
            Icon::Domain => '\u{e28c}',
            Icon::Ou => '\u{e25a}',
            Icon::Person => '\u{e4c2}',
            Icon::Group => '\u{e68e}',
            Icon::Device => '\u{e562}',
            Icon::Other => '\u{e1de}',
            Icon::Connect => '\u{eb5a}',
            Icon::Disconnect => '\u{e946}',
            Icon::Search => '\u{e30c}',
            Icon::Schema => '\u{e67c}',
            Icon::Ldif => '\u{e23a}',
            Icon::Certificate => '\u{e766}',
            Icon::Copy => '\u{e1ca}',
            Icon::KeychainSaved => '\u{e2fe}',
            Icon::KeychainEmpty => '\u{e30a}',
            Icon::TlsVerified => '\u{e40c}',
            Icon::Warning => '\u{e4e0}',
            Icon::Error => '\u{e4f8}',
            Icon::Info => '\u{e2ce}',
            Icon::Entry => '\u{e2c8}',
            Icon::Sidebar => '\u{ec24}',
            Icon::ListBullets => '\u{e2f2}',
            Icon::Command => '\u{e1c4}',
            Icon::Plus => '\u{e3d4}',
            Icon::CaretDown => '\u{e136}',
            Icon::CaretRight => '\u{e13a}',
            Icon::ExpandAll => '\u{e536}',
            Icon::CollapseAll => '\u{e532}',
            Icon::Close => '\u{e4f6}',
        }
    }
    /// Icon followed by a visible text label, for buttons, tabs and status lines.
    pub fn text(self, label: &str) -> String {
        format!("{}  {label}", self.glyph())
    }
}

/// Adds the icon font as a fallback of the built-in families so glyphs work inside any text.
pub fn install_font(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        FONT_NAME.into(),
        Arc::new(egui::FontData::from_static(FONT)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts
            .families
            .entry(family)
            .or_default()
            .push(FONT_NAME.into());
    }
    ctx.set_fonts(fonts);
}

/// Button with a leading icon. The accessible name is the plain label, not the glyph.
pub fn button(ui: &mut egui::Ui, icon: Icon, label: &str, enabled: bool) -> egui::Response {
    let response = ui.add_enabled(enabled, egui::Button::new(icon.text(label)));
    let name = label.to_string();
    response.widget_info(move || egui::WidgetInfo::labeled(egui::Role::Button, enabled, &name));
    response
}

/// Compact icon-only button; `label` is both the tooltip and the accessible name.
pub fn compact(ui: &mut egui::Ui, icon: Icon, label: &str) -> egui::Response {
    let response = ui
        .add(egui::Button::new(egui::RichText::new(icon.glyph().to_string()).size(14.0)).small())
        .on_hover_text(label);
    let name = label.to_string();
    response.widget_info(move || egui::WidgetInfo::labeled(egui::Role::Button, true, &name));
    response
}

/// Tree icon for a directory entry from its objectClass values, falling back to the first RDN.
pub fn node_icon(object_classes: &[String], dn: &str) -> Icon {
    let has = |names: &[&str]| {
        object_classes
            .iter()
            .any(|class| names.iter().any(|name| class.eq_ignore_ascii_case(name)))
    };
    // Order matters: an AD `computer` is also a `user`, a posixGroup is not a person.
    if has(&["device", "ipHost", "computer", "ieee802Device", "printer"]) {
        Icon::Device
    } else if has(&[
        "groupOfNames",
        "groupOfUniqueNames",
        "posixGroup",
        "group",
        "groupOfURLs",
    ]) {
        Icon::Group
    } else if has(&[
        "person",
        "inetOrgPerson",
        "organizationalPerson",
        "posixAccount",
        "user",
    ]) {
        Icon::Person
    } else if has(&["organizationalUnit", "container", "nsContainer"]) {
        Icon::Ou
    } else if has(&["domain", "dcObject", "organization", "country", "domainDNS"]) {
        Icon::Domain
    } else {
        match dn
            .split(',')
            .next()
            .and_then(|rdn| rdn.split_once('='))
            .map(|(attribute, _)| attribute.trim().to_ascii_lowercase())
            .as_deref()
        {
            Some("dc" | "o" | "c") => Icon::Domain,
            Some("ou") => Icon::Ou,
            Some("uid" | "cn") => Icon::Person,
            _ => Icon::Other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn classes(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn every_icon_matches_glyphs_json() {
        let meta: serde_json::Value =
            serde_json::from_str(include_str!("../../assets/fonts/phosphor/glyphs.json"))
                .expect("glyphs.json");
        let glyphs = meta["glyphs"].as_object().expect("glyphs map");
        assert_eq!(glyphs.len(), Icon::ALL.len());
        for icon in Icon::ALL {
            let code = glyphs
                .get(icon.name())
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("missing glyph {}", icon.name()));
            let expected = u32::from_str_radix(code, 16).expect("hex codepoint");
            assert_eq!(
                icon.glyph() as u32,
                expected,
                "{} codepoint mismatch",
                icon.name()
            );
        }
    }

    #[test]
    fn installed_font_has_every_icon_glyph() {
        let ctx = egui::Context::default();
        install_font(&ctx);
        // Fonts initialize on the first pass; run an empty frame first.
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |_| {});
        });
        out.textures_delta.clear();
        ctx.fonts_mut(|fonts| {
            for icon in Icon::ALL {
                assert!(
                    fonts.has_glyph(
                        &egui::FontId::new(14.0, egui::FontFamily::Proportional),
                        icon.glyph()
                    ),
                    "missing glyph for {}",
                    icon.name()
                );
            }
            // Glyphs the UI paints as text. Status dots use painter circles;
            // chrome strings use ASCII instead of ↑/↓/→ which are absent here.
            for ch in ['›', 'Ω', '−', '…', '·'] {
                assert!(
                    fonts.has_glyph(&egui::FontId::new(14.0, egui::FontFamily::Proportional), ch),
                    "missing UI punctuation {ch}"
                );
            }
        });
    }

    #[test]
    fn connection_status_shapes_are_absent_from_proportional_font() {
        let ctx = egui::Context::default();
        install_font(&ctx);
        let mut out = ctx.run_ui(egui::RawInput::default(), |ui| {
            egui::CentralPanel::default().show(ui, |_| {});
        });
        out.textures_delta.clear();
        ctx.fonts_mut(|fonts| {
            for ch in ['●', '○', '◌'] {
                assert!(
                    !fonts.has_glyph(&egui::FontId::new(14.0, egui::FontFamily::Proportional), ch),
                    "status glyph {ch} unexpectedly present — tab bar must keep using painter dots"
                );
            }
        });
    }

    #[test]
    fn node_icon_prefers_object_class_then_rdn() {
        assert_eq!(
            node_icon(&classes(&["inetOrgPerson"]), "uid=a,dc=example,dc=org"),
            Icon::Person
        );
        assert_eq!(
            node_icon(
                &classes(&["organizationalUnit"]),
                "ou=People,dc=example,dc=org"
            ),
            Icon::Ou
        );
        assert_eq!(node_icon(&[], "uid=alice,dc=example,dc=org"), Icon::Person);
        assert_eq!(node_icon(&[], "cn=admins,dc=example,dc=org"), Icon::Person);
        assert_eq!(node_icon(&[], "dc=example,dc=org"), Icon::Domain);
    }
}
