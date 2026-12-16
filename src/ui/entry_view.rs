//! Clean Entry inspector for Prototype 1: breadcrumb, objectClass pills, toolbar with
//! Table|LDIF toggle, and inline click-to-edit draft staging. No Search/Schema/LDIF tab bar.
use super::{icons, theme};
use crate::{
    ldif::{self, AttributeChange, Change},
    model::{Entry, credential_attribute, protected_attribute, valid_attribute},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use eframe::egui;

/// Table attributes vs read-only LDIF for the current entry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ViewMode {
    #[default]
    Table,
    Ldif,
}

/// Inline edit draft for one attribute value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InlineEdit {
    pub attribute: String,
    pub value_index: usize,
    pub draft: String,
    pub binary: bool,
}

/// Mutable chrome owned by the entry inspector submodule.
#[derive(Clone, Debug, Default)]
pub struct State {
    pub view: ViewMode,
    pub inline: Option<InlineEdit>,
    pub adding: bool,
    pub add_attribute: String,
    pub add_value: String,
    pub add_binary: bool,
    /// When true, show "N value(s)" under each attribute name.
    pub show_value_counts: bool,
}

impl State {
    pub fn toggle_view(&mut self) {
        self.view = match self.view {
            ViewMode::Table => ViewMode::Ldif,
            ViewMode::Ldif => ViewMode::Table,
        };
        if self.view == ViewMode::Ldif {
            self.inline = None;
            self.adding = false;
        }
    }

    pub fn set_view(&mut self, view: ViewMode) {
        if view == ViewMode::Ldif {
            self.inline = None;
            self.adding = false;
        }
        self.view = view;
    }

    pub fn begin_edit(&mut self, attribute: &str, value_index: usize, current: &str) {
        if credential_attribute(attribute) || protected_attribute(attribute) {
            return;
        }
        self.inline = Some(InlineEdit {
            attribute: attribute.to_string(),
            value_index,
            draft: current.to_string(),
            binary: false,
        });
        self.adding = false;
    }

    pub fn cancel_edit(&mut self) {
        self.inline = None;
        self.adding = false;
        self.add_attribute.clear();
        self.add_value.clear();
        self.add_binary = false;
    }
}

/// Actions the host Workspace applies after a frame.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    Reload,
    CopyLdif(String),
    CopyText(String),
    Stage(Change),
    DeleteEntry,
    OpenCertificate { attribute: String, index: usize },
    SelectDn(String),
    Fail(String),
}

/// Read-only / shared inputs for one paint.
pub struct Data<'a> {
    pub busy: bool,
    pub connected: bool,
    pub anonymous: bool,
    pub entry: Option<&'a Entry>,
    pub pending_read: Option<&'a str>,
    pub include_credentials: bool,
}

/// Paint the clean Entry inspector. Returns host actions to apply after the frame.
pub fn show(ui: &mut egui::Ui, state: &mut State, data: Data<'_>) -> Vec<Action> {
    let mut actions = Vec::new();

    if let Some(dn) = data.pending_read {
        breadcrumb(ui, dn, &mut actions);
        ui.heading(rdn_heading(dn));
        if data.busy {
            ui.spinner();
            ui.label("Loading entry attributes…");
        } else {
            ui.label("Entry details could not be loaded. Select the entry again to retry.");
        }
        return actions;
    }

    let Some(entry) = data.entry else {
        empty_state(ui, data.connected);
        return actions;
    };

    breadcrumb(ui, &entry.dn, &mut actions);
    ui.horizontal_wrapped(|ui| {
        ui.heading(rdn_heading(&entry.dn));
        for class in object_classes(entry) {
            pill(ui, &class);
        }
    });
    ui.add_space(4.0);
    toolbar(
        ui,
        state,
        data.busy,
        entry,
        data.include_credentials,
        &mut actions,
    );
    if !entry.attrs.keys().any(|name| !credential_attribute(name)) {
        ui.label(if data.anonymous {
            "No readable attributes for this entry. Anonymous access only exposes public attributes; log on or pick another entry."
        } else {
            "No readable attributes for this entry. Your current directory identity has no readable attributes; log on with another identity or pick another entry."
        });
    }
    let certificates = crate::certificates::user_certificate_count(entry);
    if certificates > 0 {
        ui.strong(format!("Certs: {certificates}")).on_hover_text(
            "Number of userCertificate values, including attribute options. Decoding does not verify trust.",
        );
    }
    ui.add_space(6.0);

    match state.view {
        ViewMode::Table => table_view(ui, state, entry, data.busy, &mut actions),
        ViewMode::Ldif => {
            let text = entry_ldif(entry, data.include_credentials);
            egui::ScrollArea::vertical()
                .id_salt("proto1-entry-ldif")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(egui::RichText::new(text).monospace())
                            .wrap()
                            .selectable(true),
                    );
                });
        }
    }

    actions
}

fn empty_state(ui: &mut egui::Ui, connected: bool) {
    ui.add_space(34.0);
    ui.heading(if connected {
        icons::Icon::Entry.text("Choose an entry")
    } else {
        icons::Icon::Entry.text("Your directory, clearly organized")
    });
    ui.add_space(8.0);
    ui.label(if connected {
        "Expand a branch on the left, or switch the sidebar to Search. Children are fetched only when you ask."
    } else {
        "Choose a saved server or enter a verified LDAPS endpoint. Leave the bind DN blank for anonymous access."
    });
    ui.add_space(12.0);
    ui.small("Directory writes always require a separate review and explicit Apply.");
}

fn toolbar(
    ui: &mut egui::Ui,
    state: &mut State,
    busy: bool,
    entry: &Entry,
    include_credentials: bool,
    actions: &mut Vec<Action>,
) {
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!busy, egui::Button::new("Reload"))
            .on_hover_text("Reload entry / discard draft")
            .clicked()
        {
            state.cancel_edit();
            actions.push(Action::Reload);
        }
        if ui
            .add_enabled(
                !busy && state.view == ViewMode::Table,
                egui::Button::new("+ Attribute"),
            )
            .on_hover_text("Add attribute (A)")
            .clicked()
        {
            state.adding = true;
            state.inline = None;
        }
        if icons::button(ui, icons::Icon::Copy, "Copy as LDIF", true).clicked() {
            actions.push(Action::CopyLdif(entry_ldif(entry, include_credentials)));
        }
        if ui
            .add_enabled(
                !busy,
                egui::Button::new(
                    egui::RichText::new("Delete entry…").color(theme::colors(ui).error),
                ),
            )
            .clicked()
        {
            actions.push(Action::DeleteEntry);
        }
        if state.view == ViewMode::Table
            && ui
                .selectable_label(state.show_value_counts, "#")
                .on_hover_text("Show value counts under attribute names")
                .clicked()
        {
            state.show_value_counts = !state.show_value_counts;
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let ldif = state.view == ViewMode::Ldif;
            if ui
                .selectable_label(ldif, "LDIF")
                .on_hover_text("Toggle Table | LDIF (V)")
                .clicked()
            {
                state.set_view(ViewMode::Ldif);
            }
            let table = state.view == ViewMode::Table;
            if ui.selectable_label(table, "Table").clicked() {
                state.set_view(ViewMode::Table);
            }
        });
    });
}

fn table_view(
    ui: &mut egui::Ui,
    state: &mut State,
    entry: &Entry,
    busy: bool,
    actions: &mut Vec<Action>,
) {
    if state.adding {
        ui.group(|ui| {
            ui.label(egui::RichText::new("New attribute").strong());
            ui.horizontal(|ui| {
                ui.label("Name");
                ui.add(
                    egui::TextEdit::singleline(&mut state.add_attribute)
                        .desired_width(160.0)
                        .hint_text("description"),
                );
            });
            ui.label("Values (one per line)");
            ui.add(
                egui::TextEdit::multiline(&mut state.add_value)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
            ui.checkbox(&mut state.add_binary, "Values are base64");
            let mut stage_add = false;
            let mut cancel_add = false;
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter)) {
                stage_add = true;
            }
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                cancel_add = true;
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new("Stage add (Cmd/Ctrl+Enter)"))
                    .clicked()
                {
                    stage_add = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel_add = true;
                }
            });
            if cancel_add {
                state.cancel_edit();
            } else if stage_add {
                match stage_attribute_values(
                    &entry.dn,
                    &state.add_attribute,
                    &state.add_value,
                    state.add_binary,
                    false,
                ) {
                    Ok(change) => {
                        actions.push(Action::Stage(change));
                        state.cancel_edit();
                    }
                    Err(message) => actions.push(Action::Fail(message)),
                }
            }
        });
        ui.add_space(6.0);
    }

    let name_width = (ui.available_width() * 0.27).clamp(100.0, 260.0);
    let value_width = (ui.available_width() - name_width - 36.0).max(100.0);

    egui::ScrollArea::vertical()
        .id_salt("proto1-entry-attributes")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            egui::Grid::new("proto1-attributes")
                .striped(true)
                .num_columns(2)
                .spacing([16.0, 8.0])
                .show(ui, |ui| {
                    for (name, values) in &entry.attrs {
                        ui.vertical(|ui| {
                            ui.set_width(name_width);
                            ui.label(
                                egui::RichText::new(name)
                                    .monospace()
                                    .color(theme::colors(ui).muted),
                            );
                            if state.show_value_counts {
                                ui.small(format!(
                                    "{} {}",
                                    values.len(),
                                    if values.len() == 1 { "value" } else { "values" }
                                ));
                            }
                        });
                        ui.vertical(|ui| {
                            ui.set_width(value_width);
                            for (index, value) in values.iter().enumerate() {
                                attribute_value(
                                    ui,
                                    state,
                                    ValueCtx {
                                        entry,
                                        name,
                                        index,
                                        value,
                                        busy,
                                    },
                                    actions,
                                );
                            }
                        });
                        ui.end_row();
                    }
                });
        });
}

struct ValueCtx<'a> {
    entry: &'a Entry,
    name: &'a str,
    index: usize,
    value: &'a [u8],
    busy: bool,
}

fn attribute_value(
    ui: &mut egui::Ui,
    state: &mut State,
    ctx: ValueCtx<'_>,
    actions: &mut Vec<Action>,
) {
    let ValueCtx {
        entry,
        name,
        index,
        value,
        busy,
    } = ctx;
    if credential_attribute(name) {
        ui.label("[credential value hidden]");
        return;
    }

    let editing = state
        .inline
        .as_ref()
        .is_some_and(|edit| edit.attribute == name && edit.value_index == index);

    if editing {
        let mut stage_now = false;
        let mut cancel_now = false;
        if let Some(edit) = state.inline.as_mut() {
            ui.add(
                egui::TextEdit::multiline(&mut edit.draft)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY),
            );
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::Enter)) {
                stage_now = true;
            }
            if ui.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
                cancel_now = true;
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut edit.binary, "Base64");
                if ui
                    .add_enabled(!busy, egui::Button::new("Stage (Cmd/Ctrl+Enter)"))
                    .clicked()
                {
                    stage_now = true;
                }
                if ui.button("Cancel").clicked() {
                    cancel_now = true;
                }
            });
        }
        if cancel_now {
            state.cancel_edit();
            return;
        }
        if stage_now && let Some(edit) = state.inline.clone() {
            match stage_replace_value(
                &entry.dn,
                entry,
                &edit.attribute,
                edit.value_index,
                &edit.draft,
                edit.binary,
            ) {
                Ok(change) => {
                    actions.push(Action::Stage(change));
                    state.cancel_edit();
                }
                Err(message) => actions.push(Action::Fail(message)),
            }
        }
        return;
    }

    if crate::certificates::kind(name).is_some() {
        ui.push_id((name, index), |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Value {} of {} · {} bytes",
                    index + 1,
                    entry.attrs.get(name).map(|v| v.len()).unwrap_or(1),
                    value.len()
                ));
                if icons::button(ui, icons::Icon::Certificate, "View certificate", true).clicked() {
                    actions.push(Action::OpenCertificate {
                        attribute: name.to_string(),
                        index,
                    });
                }
            });
        });
        return;
    }

    let text = display_value(value);
    ui.horizontal(|ui| {
        let response = ui
            .add(egui::Label::new(&text).wrap().sense(egui::Sense::click()))
            .on_hover_text("Click to edit · Cmd/Ctrl+Enter stages a draft");
        if response.clicked() && !protected_attribute(name) {
            state.begin_edit(name, index, &text);
        }
        if icons::compact(ui, icons::Icon::Copy, &format!("Copy {name} value")).clicked() {
            actions.push(Action::CopyText(text.clone()));
        }
    });
}

fn breadcrumb(ui: &mut egui::Ui, dn: &str, actions: &mut Vec<Action>) {
    let parts = breadcrumb_parts(dn);
    if parts.is_empty() {
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 4.0;
        for (index, (label, target)) in parts.iter().enumerate() {
            if index > 0 {
                ui.label(
                    egui::RichText::new("›")
                        .color(theme::colors(ui).muted)
                        .small(),
                );
            }
            let last = index + 1 == parts.len();
            if last {
                ui.small(egui::RichText::new(label).strong());
            } else if ui.small_button(label.as_str()).clicked() {
                actions.push(Action::SelectDn(target.clone()));
            }
        }
        if icons::compact(ui, icons::Icon::Copy, "Copy DN").clicked() {
            actions.push(Action::CopyText(dn.to_string()));
        }
    });
}

fn pill(ui: &mut egui::Ui, text: &str) {
    let p = theme::colors(ui);
    egui::Frame::new()
        .fill(p.selection)
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).small().color(p.text));
        });
}

/// DN components from root to leaf for the breadcrumb trail.
pub fn breadcrumb_parts(dn: &str) -> Vec<(String, String)> {
    let components: Vec<&str> = dn
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .collect();
    if components.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(components.len());
    for index in (0..components.len()).rev() {
        let target = components[index..].join(",");
        out.push((components[index].to_string(), target));
    }
    out
}

pub fn object_classes(entry: &Entry) -> Vec<String> {
    entry.values("objectClass")
}

pub fn rdn_heading(dn: &str) -> String {
    dn.split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(dn)
        .to_string()
}

pub fn display_value(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_string(),
        Err(_) => format!("[binary · {} bytes]", bytes.len()),
    }
}

/// LDIF for a single entry, respecting credential redaction.
pub fn entry_ldif(entry: &Entry, include_credentials: bool) -> String {
    ldif::export_with_credentials(std::slice::from_ref(entry), include_credentials)
}

/// Stage a full attribute replace/delete from the add form.
pub fn stage_attribute_values(
    dn: &str,
    attribute: &str,
    raw_values: &str,
    binary: bool,
    delete: bool,
) -> Result<Change, String> {
    if !valid_attribute(attribute) || protected_attribute(attribute) {
        return Err("Choose an editable attribute description".into());
    }
    if delete {
        return Ok(Change::Modify {
            dn: dn.to_string(),
            changes: vec![AttributeChange::Delete(attribute.to_string(), vec![])],
        });
    }
    let values = decode_values(raw_values, binary)?;
    Ok(Change::Modify {
        dn: dn.to_string(),
        changes: vec![AttributeChange::Replace(attribute.to_string(), values)],
    })
}

/// Replace one value index while keeping sibling values of the same attribute.
pub fn stage_replace_value(
    dn: &str,
    entry: &Entry,
    attribute: &str,
    value_index: usize,
    draft: &str,
    binary: bool,
) -> Result<Change, String> {
    if !valid_attribute(attribute) || protected_attribute(attribute) {
        return Err("Choose an editable attribute description".into());
    }
    let Some(existing) = entry
        .attrs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .map(|(_, values)| values.clone())
    else {
        return stage_attribute_values(dn, attribute, draft, binary, false);
    };
    if value_index >= existing.len() {
        return Err("Value index is out of range".into());
    }
    let replacement = if binary {
        STANDARD
            .decode(draft.trim())
            .map_err(|_| "Invalid base64 value".to_string())?
    } else {
        draft.as_bytes().to_vec()
    };
    let mut values = existing;
    values[value_index] = replacement;
    Ok(Change::Modify {
        dn: dn.to_string(),
        changes: vec![AttributeChange::Replace(attribute.to_string(), values)],
    })
}

fn decode_values(raw: &str, binary: bool) -> Result<Vec<Vec<u8>>, String> {
    if binary {
        raw.lines()
            .map(|line| {
                STANDARD
                    .decode(line.trim())
                    .map_err(|_| "Invalid base64 value".to_string())
            })
            .collect()
    } else {
        Ok(raw.lines().map(|line| line.as_bytes().to_vec()).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn sample_entry() -> Entry {
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "objectClass".into(),
            vec![b"inetOrgPerson".to_vec(), b"organizationalPerson".to_vec()],
        );
        attrs.insert("cn".into(), vec![b"Alice Example".to_vec()]);
        attrs.insert("mail".into(), vec![b"alice@example.org".to_vec()]);
        attrs.insert("userPassword".into(), vec![b"secret".to_vec()]);
        Entry {
            dn: "uid=alice,ou=People,dc=example,dc=org".into(),
            attrs,
        }
    }

    #[test]
    fn breadcrumb_orders_root_to_leaf() {
        let parts = breadcrumb_parts("uid=alice,ou=People,dc=example,dc=org");
        assert_eq!(parts.len(), 4);
        assert_eq!(parts[0].0, "dc=org");
        assert_eq!(parts[0].1, "dc=org");
        assert_eq!(parts[1].0, "dc=example");
        assert_eq!(parts[1].1, "dc=example,dc=org");
        assert_eq!(parts[3].0, "uid=alice");
        assert_eq!(parts[3].1, "uid=alice,ou=People,dc=example,dc=org");
    }

    #[test]
    fn ldif_view_redacts_credentials_by_default() {
        let entry = sample_entry();
        let safe = entry_ldif(&entry, false);
        assert!(safe.contains("dn: uid=alice,ou=People,dc=example,dc=org"));
        assert!(safe.contains("mail: alice@example.org"));
        assert!(!safe.to_ascii_lowercase().contains("userpassword"));
        assert!(!safe.contains("secret"));

        let unsafe_export = entry_ldif(&entry, true);
        assert!(unsafe_export.to_ascii_lowercase().contains("userpassword"));
        assert!(unsafe_export.contains("WARNING"));
    }

    #[test]
    fn inline_stage_keeps_sibling_values() {
        let entry = sample_entry();
        let change = stage_replace_value(
            &entry.dn,
            &entry,
            "mail",
            0,
            "alice.renamed@example.org",
            false,
        )
        .unwrap();
        match change {
            Change::Modify { dn, changes } => {
                assert_eq!(dn, entry.dn);
                assert_eq!(changes.len(), 1);
                match &changes[0] {
                    AttributeChange::Replace(name, values) => {
                        assert_eq!(name, "mail");
                        assert_eq!(values, &vec![b"alice.renamed@example.org".to_vec()]);
                    }
                    AttributeChange::Add(..) | AttributeChange::Delete(..) => {
                        panic!("expected replace")
                    }
                }
            }
            Change::Add(_) | Change::Delete(_) => panic!("expected modify"),
        }
    }

    #[test]
    fn stage_rejects_credential_attributes() {
        assert!(
            stage_attribute_values(
                "uid=alice,dc=example,dc=org",
                "userPassword",
                "x",
                false,
                false
            )
            .is_err()
        );
        let mut state = State::default();
        state.begin_edit("userPassword", 0, "x");
        assert!(state.inline.is_none());
    }

    #[test]
    fn view_toggle_clears_inline_edit() {
        let mut state = State::default();
        state.begin_edit("mail", 0, "alice@example.org");
        assert!(state.inline.is_some());
        state.toggle_view();
        assert_eq!(state.view, ViewMode::Ldif);
        assert!(state.inline.is_none());
    }

    #[test]
    fn object_class_pills_come_from_entry() {
        let classes = object_classes(&sample_entry());
        assert!(classes.iter().any(|c| c == "inetOrgPerson"));
    }
}
