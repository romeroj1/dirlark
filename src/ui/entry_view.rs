//! Clean Entry inspector for Prototype 1: breadcrumb, objectClass pills, toolbar with
//! Table|LDIF toggle, and inline click-to-edit draft staging. No Search/Schema/LDIF tab bar.
use super::{icons, theme};
use crate::{
    ldif::{self, AttributeChange, Change},
    model::{Entry, credential_attribute, protected_attribute, valid_attribute},
    password_hash::{self, Scheme},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use eframe::egui;
use zeroize::Zeroizing;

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

/// Masked password → hash staging draft. Plaintext never enters logs or Change values.
#[derive(Clone, Default)]
pub struct PasswordHashDraft {
    pub scheme: Scheme,
    pub plaintext: Zeroizing<String>,
    pub confirm: Zeroizing<String>,
    pub error: String,
}

impl PartialEq for PasswordHashDraft {
    fn eq(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.plaintext.as_str() == other.plaintext.as_str()
            && self.confirm.as_str() == other.confirm.as_str()
            && self.error == other.error
    }
}

impl Eq for PasswordHashDraft {}

impl std::fmt::Debug for PasswordHashDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHashDraft")
            .field("scheme", &self.scheme)
            .field("plaintext", &"<redacted>")
            .field("confirm", &"<redacted>")
            .field("error", &self.error)
            .finish()
    }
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
    /// Open password-hash helper (userPassword set via hash, never plaintext stage).
    pub password_hash: Option<PasswordHashDraft>,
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
            self.password_hash = None;
        }
    }

    pub fn set_view(&mut self, view: ViewMode) {
        if view == ViewMode::Ldif {
            self.inline = None;
            self.adding = false;
            self.password_hash = None;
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
        self.password_hash = None;
    }

    pub fn begin_password_hash(&mut self) {
        self.inline = None;
        self.adding = false;
        self.password_hash = Some(PasswordHashDraft {
            scheme: Scheme::Ssha,
            plaintext: Zeroizing::new(String::new()),
            confirm: Zeroizing::new(String::new()),
            error: String::new(),
        });
    }

    pub fn cancel_edit(&mut self) {
        self.inline = None;
        self.adding = false;
        self.add_attribute.clear();
        self.add_value.clear();
        self.add_binary = false;
        self.password_hash = None;
    }
}

/// Actions the host Workspace applies after a frame.
#[derive(Clone, PartialEq, Eq)]
pub enum Action {
    Reload,
    NewEntry,
    Rename,
    Duplicate,
    CopyLdif(String),
    CopyText(String),
    Stage(Change),
    DeleteEntry,
    OpenCertificate {
        attribute: String,
        index: usize,
    },
    SelectDn(String),
    /// Open the Connection / TLS settings popover (empty-state Connect CTA).
    OpenConnection,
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
        empty_state(ui, data.connected, &mut actions);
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

fn empty_state(ui: &mut egui::Ui, connected: bool, actions: &mut Vec<Action>) {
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
    if !connected && theme::primary(ui, "Connect…", true).clicked() {
        actions.push(Action::OpenConnection);
    }
    ui.add_space(8.0);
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
    let view = state.view;
    let show_counts = state.show_value_counts;
    let mut reload = false;
    let mut add_attr = false;
    let mut begin_hash = false;
    let mut toggle_counts = false;
    let mut set_view = None;
    egui::Sides::new().shrink_left().show(
        ui,
        |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new("Reload"))
                    .on_hover_text("Reload entry / discard draft")
                    .clicked()
                {
                    reload = true;
                }
                if ui
                    .add_enabled(
                        !busy && view == ViewMode::Table,
                        egui::Button::new("+ Attribute"),
                    )
                    .on_hover_text("Add attribute (A)")
                    .clicked()
                {
                    add_attr = true;
                }
                if ui
                    .add_enabled(
                        !busy && view == ViewMode::Table,
                        egui::Button::new("Set password hash…"),
                    )
                    .on_hover_text(
                        "Hash a password and stage userPassword (plaintext never stored)",
                    )
                    .clicked()
                {
                    begin_hash = true;
                }
                if icons::button(ui, icons::Icon::Copy, "Copy as LDIF", true).clicked() {
                    actions.push(Action::CopyLdif(entry_ldif(entry, include_credentials)));
                }
                ui.menu_button("Entry actions", |ui| {
                    ui.add_enabled_ui(!busy, |ui| {
                        for (label, action) in [
                            ("New Entry...", Action::NewEntry),
                            ("Rename / Move...", Action::Rename),
                            ("Duplicate / Copy Entry...", Action::Duplicate),
                        ] {
                            if ui.button(label).clicked() {
                                actions.push(action);
                                ui.close();
                            }
                        }
                    });
                });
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
                if view == ViewMode::Table
                    && ui
                        .selectable_label(show_counts, "#")
                        .on_hover_text("Show value counts under attribute names")
                        .clicked()
                {
                    toggle_counts = true;
                }
            });
        },
        |ui| {
            let ldif = view == ViewMode::Ldif;
            if ui
                .selectable_label(ldif, "LDIF")
                .on_hover_text("Toggle Table | LDIF (V)")
                .clicked()
            {
                set_view = Some(ViewMode::Ldif);
            }
            let table = view == ViewMode::Table;
            if ui.selectable_label(table, "Table").clicked() {
                set_view = Some(ViewMode::Table);
            }
        },
    );
    if reload {
        state.cancel_edit();
        actions.push(Action::Reload);
    }
    if add_attr {
        state.adding = true;
        state.inline = None;
        state.password_hash = None;
    }
    if begin_hash {
        state.begin_password_hash();
    }
    if toggle_counts {
        state.show_value_counts = !state.show_value_counts;
    }
    if let Some(view) = set_view {
        state.set_view(view);
    }
}

fn table_view(
    ui: &mut egui::Ui,
    state: &mut State,
    entry: &Entry,
    busy: bool,
    actions: &mut Vec<Action>,
) {
    if state.password_hash.is_some() {
        password_hash_panel(ui, state, entry, busy, actions);
        ui.add_space(6.0);
    }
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
            if state.add_attribute.eq_ignore_ascii_case("userPassword") {
                ui.small("Use Set password hash… for userPassword (plaintext is never staged).");
                if ui.button("Open password hash helper").clicked() {
                    state.begin_password_hash();
                }
            } else {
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
            }
            if state.add_attribute.eq_ignore_ascii_case("userPassword")
                && ui.button("Cancel").clicked()
            {
                state.cancel_edit();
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
                            let mut add_value = false;
                            let name_row = ui.horizontal(|ui| {
                                let label = ui
                                    .label(
                                        egui::RichText::new(name)
                                            .monospace()
                                            .color(theme::colors(ui).muted),
                                    )
                                    .on_hover_text("Right-click for attribute actions");
                                // Resting rows stay clean: + Value only on hover.
                                if !busy
                                    && !protected_attribute(name)
                                    && (label.hovered() || ui.ui_contains_pointer())
                                    && icons::compact(ui, icons::Icon::Plus, "Add value").clicked()
                                {
                                    add_value = true;
                                }
                            });
                            if add_value {
                                state.cancel_edit();
                                state.add_attribute = name.clone();
                                state.adding = true;
                            }
                            // horizontal() responses are hover-only unless we add Sense::click.
                            name_row
                                .response
                                .interact(egui::Sense::click())
                                .context_menu(|ui| {
                                    if !busy
                                        && !protected_attribute(name)
                                        && ui.button("Add value").clicked()
                                    {
                                        state.cancel_edit();
                                        state.add_attribute = name.clone();
                                        state.adding = true;
                                        ui.close();
                                    }
                                    if ui.button("Copy attribute name").clicked() {
                                        actions.push(Action::CopyText(name.clone()));
                                        ui.close();
                                    }
                                });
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

fn begin_value_edit(state: &mut State, name: &str, index: usize, value: &[u8]) {
    let (draft, binary) = match std::str::from_utf8(value) {
        Ok(text) => (text.to_string(), false),
        Err(_) => (STANDARD.encode(value), true),
    };
    state.begin_edit(name, index, &draft);
    if let Some(edit) = &mut state.inline {
        edit.binary = binary;
    }
}

fn copy_value_text(value: &[u8]) -> String {
    match std::str::from_utf8(value) {
        Ok(text) => text.to_string(),
        Err(_) => STANDARD.encode(value),
    }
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
        let cred_row = ui.horizontal(|ui| {
            ui.label("[credential value hidden]");
            // Keep Set password hash… on hover only so resting credential rows stay clean.
            if name.eq_ignore_ascii_case("userPassword")
                && !busy
                && ui.ui_contains_pointer()
                && ui.small_button("Set password hash…").clicked()
            {
                state.begin_password_hash();
            }
        });
        cred_row
            .response
            .interact(egui::Sense::click())
            .context_menu(|ui| {
                if name.eq_ignore_ascii_case("userPassword")
                    && !busy
                    && ui.button("Set password hash…").clicked()
                {
                    state.begin_password_hash();
                    ui.close();
                }
            });
        return;
    }

    if is_acl_attribute(name) {
        show_acl_summary(ui, name, value);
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
            let cert_row = ui.horizontal_wrapped(|ui| {
                ui.label(format!(
                    "Value {} of {} · {} bytes",
                    index + 1,
                    entry.attrs.get(name).map(|v| v.len()).unwrap_or(1),
                    value.len()
                ));
                // Always paint the button: a hover gate made it disappear while moving
                // the pointer onto the control, so clicks never landed.
                if icons::button(ui, icons::Icon::Certificate, "View certificate", true).clicked()
                {
                    actions.push(Action::OpenCertificate {
                        attribute: name.to_string(),
                        index,
                    });
                }
            });
            // Sense::click on the row + container menu so right-click works even on the
            // child View certificate button (which also senses clicks).
            cert_row
                .response
                .interact(egui::Sense::click())
                .container_context_menu(|ui| {
                    if ui.button("View certificate").clicked() {
                        actions.push(Action::OpenCertificate {
                            attribute: name.to_string(),
                            index,
                        });
                        ui.close();
                    }
                    if ui.button("Copy value").clicked() {
                        actions.push(Action::CopyText(copy_value_text(value)));
                        ui.close();
                    }
                });
        });
        return;
    }

    // Resting value row: preview only. Edit / Delete / Copy appear on hover or via
    // right-click context menu so the table stays free of permanent button clutter.
    let mut start_edit = false;
    let mut delete_now = false;
    let mut copy_now = false;
    let row = ui.horizontal(|ui| {
        ui.push_id((name, index), |ui| {
            if let super::value_view::ValuePreviewAction::OpenDn(dn) =
                super::value_view::show_value_preview(ui, name, value)
            {
                actions.push(Action::SelectDn(dn));
            }
        });
        let hovered = ui.ui_contains_pointer();
        if hovered {
            if !protected_attribute(name) && !busy {
                if ui
                    .small_button("Edit")
                    .on_hover_text("Edit value")
                    .clicked()
                {
                    start_edit = true;
                }
                if ui
                    .small_button("Delete")
                    .on_hover_text("Delete value")
                    .clicked()
                {
                    delete_now = true;
                }
            }
            if icons::compact(ui, icons::Icon::Copy, &format!("Copy {name} value")).clicked() {
                copy_now = true;
            }
        }
    });
    let row_response = row.response.interact(egui::Sense::click());
    row_response
        .clone()
        .on_hover_text("Right-click for value actions");
    row_response.context_menu(|ui| {
        if !protected_attribute(name) && !busy {
            if ui.button("Edit value").clicked() {
                start_edit = true;
                ui.close();
            }
            if ui.button("Delete value").clicked() {
                delete_now = true;
                ui.close();
            }
        }
        if ui.button("Copy value").clicked() {
            copy_now = true;
            ui.close();
        }
    });
    if start_edit {
        begin_value_edit(state, name, index, value);
    }
    if delete_now {
        match stage_delete_value(entry, name, index) {
            Ok(change) => actions.push(Action::Stage(change)),
            Err(error) => actions.push(Action::Fail(error)),
        }
    }
    if copy_now {
        actions.push(Action::CopyText(copy_value_text(value)));
    }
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

/// LDIF for a single entry, respecting credential redaction.
pub fn entry_ldif(entry: &Entry, include_credentials: bool) -> String {
    ldif::export_with_credentials(std::slice::from_ref(entry), include_credentials)
}

fn is_acl_attribute(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "prescriptiveaci" | "entryaci" | "subentryaci" | "olcaccess"
    )
}

fn show_acl_summary(ui: &mut egui::Ui, name: &str, value: &[u8]) {
    let Ok(text) = std::str::from_utf8(value) else {
        ui.small("ACL value is binary; raw bytes only.");
        return;
    };
    let parsed = if name.eq_ignore_ascii_case("olcAccess") {
        crate::acl::parse_olc_access(text)
    } else {
        crate::acl::parse_aci(text)
    };
    match parsed {
        Ok(rule) => {
            ui.group(|ui| {
                ui.label(egui::RichText::new("ACL summary").strong().small());
                let dialect = match rule.dialect {
                    crate::acl::AclDialect::ApacheDsAci => "ApacheDS ACI",
                    crate::acl::AclDialect::OpenLdapAccess => "OpenLDAP access",
                };
                ui.small(format!("Dialect: {dialect}"));
                if let Some(tag) = &rule.tag {
                    ui.small(format!("Tag: {tag}"));
                }
                if let Some(level) = &rule.auth_level {
                    ui.small(format!("Auth level: {level}"));
                }
                if let Some(scope) = &rule.target.scope {
                    ui.small(format!("Target scope: {scope}"));
                }
                if !rule.target.attrs.is_empty() {
                    ui.small(format!("Attrs: {}", rule.target.attrs.join(", ")));
                }
                if let Some(filter) = &rule.target.filter {
                    ui.small(format!("Filter: {filter}"));
                }
                if !rule.subjects.is_empty() {
                    let subjects: Vec<_> = rule
                        .subjects
                        .iter()
                        .map(|s| match &s.control {
                            Some(c) => format!("{} ({c})", s.selector),
                            None => s.selector.clone(),
                        })
                        .collect();
                    ui.small(format!("Subjects: {}", subjects.join("; ")));
                }
                if !rule.permissions.is_empty() {
                    let perms: Vec<_> = rule
                        .permissions
                        .iter()
                        .map(|p| match p {
                            crate::acl::Permission::Level(l) => format!("level:{l}"),
                            crate::acl::Permission::Grant(g) => format!("grant:{g}"),
                            crate::acl::Permission::Deny(d) => format!("deny:{d}"),
                        })
                        .collect();
                    ui.small(format!("Permissions: {}", perms.join(", ")));
                }
                for note in &rule.notes {
                    ui.small(format!("Note: {note}"));
                }
            });
        }
        Err(err) => {
            ui.small(format!("ACL parse: {err}"));
        }
    }
}

fn password_hash_panel(
    ui: &mut egui::Ui,
    state: &mut State,
    entry: &Entry,
    busy: bool,
    actions: &mut Vec<Action>,
) {
    if state.password_hash.is_none() {
        return;
    }
    let mut stage_now = false;
    let mut cancel_now = false;
    ui.group(|ui| {
        let draft = state.password_hash.as_mut().unwrap();
        ui.label(egui::RichText::new("Generate password hash").strong());
        ui.small(
            "Plaintext is masked, zeroized on cancel/stage, and never written into the draft Change.",
        );
        ui.horizontal(|ui| {
            ui.label("Scheme");
            egui::ComboBox::from_id_salt("password-hash-scheme")
                .selected_text(draft.scheme.label())
                .show_ui(ui, |ui| {
                    for scheme in Scheme::ui_schemes() {
                        ui.selectable_value(&mut draft.scheme, *scheme, scheme.label());
                    }
                });
        });
        ui.label("Password");
        ui.add(
            egui::TextEdit::singleline(&mut *draft.plaintext)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        ui.label("Confirm");
        ui.add(
            egui::TextEdit::singleline(&mut *draft.confirm)
                .password(true)
                .desired_width(f32::INFINITY),
        );
        if !draft.error.is_empty() {
            ui.colored_label(theme::colors(ui).error, draft.error.clone());
        }
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Hash and stage"))
                .clicked()
            {
                stage_now = true;
            }
            if ui.button("Cancel").clicked() {
                cancel_now = true;
            }
        });
    });
    if cancel_now {
        state.cancel_edit();
        return;
    }
    if !stage_now {
        return;
    }
    let (scheme, plain, confirm) = {
        let draft = state.password_hash.as_ref().unwrap();
        (draft.scheme, draft.plaintext.clone(), draft.confirm.clone())
    };
    if plain.is_empty() {
        if let Some(draft) = state.password_hash.as_mut() {
            draft.error = "Enter a password".into();
        }
        return;
    }
    if plain.as_str() != confirm.as_str() {
        if let Some(draft) = state.password_hash.as_mut() {
            draft.error = "Password and confirmation do not match".into();
        }
        return;
    }
    match stage_password_hash(&entry.dn, entry, &plain, scheme) {
        Ok(change) => {
            actions.push(Action::Stage(change));
            state.cancel_edit();
        }
        Err(message) => {
            if let Some(draft) = state.password_hash.as_mut() {
                draft.error = message;
            }
        }
    }
}

/// Hash plaintext and stage a `userPassword` replace/add. Plaintext is never stored in the Change.
pub fn stage_password_hash(
    dn: &str,
    entry: &Entry,
    plaintext: &Zeroizing<String>,
    scheme: Scheme,
) -> Result<Change, String> {
    if dn.trim().is_empty() || dn != entry.dn {
        return Err("Reload the writable entry before setting a password".into());
    }
    if plaintext.is_empty() {
        return Err("Enter a password".into());
    }
    let hashed = password_hash::hash(plaintext, scheme)?;
    let bytes = hashed.into_bytes();
    let has_password = entry
        .attrs
        .keys()
        .any(|name| name.eq_ignore_ascii_case("userPassword"));
    let change = if has_password {
        AttributeChange::Replace("userPassword".into(), vec![bytes])
    } else {
        AttributeChange::Add("userPassword".into(), vec![bytes])
    };
    Ok(Change::Modify {
        dn: dn.to_string(),
        changes: vec![change],
    })
}

/// Stage additive values or an explicit full-attribute delete.
pub fn stage_attribute_values(
    dn: &str,
    attribute: &str,
    raw_values: &str,
    binary: bool,
    delete: bool,
) -> Result<Change, String> {
    if dn.trim().is_empty() {
        return Err("Root DSE is read-only".into());
    }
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
    if values.is_empty() {
        return Err("Enter at least one value to add".into());
    }
    Ok(Change::Modify {
        dn: dn.to_string(),
        changes: vec![AttributeChange::Add(attribute.to_string(), values)],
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
    if dn.trim().is_empty() || dn != entry.dn {
        return Err("Reload the writable entry before editing".into());
    }
    if !valid_attribute(attribute) || protected_attribute(attribute) {
        return Err("Choose an editable attribute description".into());
    }
    let Some(existing) = entry
        .attrs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .map(|(_, values)| values.clone())
    else {
        return Err("Attribute was not found; reload before editing".into());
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
    if existing
        .iter()
        .enumerate()
        .any(|(i, value)| i != value_index && value == &replacement)
    {
        return Err("The replacement value already exists".into());
    }
    let changes = if existing.len() == 1 {
        vec![AttributeChange::Replace(
            attribute.to_string(),
            vec![replacement],
        )]
    } else {
        vec![
            AttributeChange::Delete(attribute.to_string(), vec![existing[value_index].clone()]),
            AttributeChange::Add(attribute.to_string(), vec![replacement]),
        ]
    };
    Ok(Change::Modify {
        dn: dn.to_string(),
        changes,
    })
}

pub fn stage_delete_value(entry: &Entry, attribute: &str, index: usize) -> Result<Change, String> {
    if entry.dn.trim().is_empty() {
        return Err("Root DSE is read-only".into());
    }
    if !valid_attribute(attribute) || protected_attribute(attribute) {
        return Err("Attribute is read-only".into());
    }
    let value = entry
        .attrs
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(attribute))
        .and_then(|(_, values)| values.get(index))
        .ok_or("Value index is out of range")?;
    Ok(Change::Modify {
        dn: entry.dn.clone(),
        changes: vec![AttributeChange::Delete(
            attribute.into(),
            vec![value.clone()],
        )],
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
    fn dn_preview_click_emits_selection_without_staging_a_write() {
        let ctx = egui::Context::default();
        let mut state = State::default();
        let entry = sample_entry();
        let target = "cn=Target,dc=example,dc=org";
        let mut actions = Vec::new();
        let mut paint = |events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        attribute_value(
                            ui,
                            &mut state,
                            ValueCtx {
                                entry: &entry,
                                name: "manager",
                                index: 0,
                                value: target.as_bytes(),
                                busy: false,
                            },
                            &mut actions,
                        );
                    });
                },
            );
            output.textures_delta.clear();
            output
        };
        fn link_position(shape: &egui::epaint::Shape, text: &str) -> Option<egui::Pos2> {
            match shape {
                egui::epaint::Shape::Text(shape) if shape.galley.text() == text => {
                    Some(shape.pos + egui::vec2(4.0, 4.0))
                }
                egui::epaint::Shape::Vec(shapes) => {
                    shapes.iter().find_map(|shape| link_position(shape, text))
                }
                _ => None,
            }
        }
        let mut pos = None;
        for _ in 0..3 {
            let output = paint(Vec::new());
            pos = output
                .shapes
                .iter()
                .find_map(|shape| link_position(&shape.shape, target))
                .or(pos);
        }
        let pos = pos.expect("DN link visible in the actual Entry value row");
        for pressed in [true, false] {
            paint(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    pressed,
                    button: egui::PointerButton::Primary,
                    modifiers: Default::default(),
                },
            ]);
        }
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::SelectDn(dn) if dn == target))
        );
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, Action::Stage(_)))
        );
    }

    fn shape_text_pos(shape: &egui::epaint::Shape, needle: &str) -> Option<egui::Pos2> {
        match shape {
            egui::epaint::Shape::Text(shape) if shape.galley.text().contains(needle) => {
                Some(shape.pos + egui::vec2(4.0, 4.0))
            }
            egui::epaint::Shape::Vec(shapes) => {
                shapes.iter().find_map(|shape| shape_text_pos(shape, needle))
            }
            _ => None,
        }
    }

    #[test]
    fn view_certificate_button_is_visible_and_clickable_without_hover() {
        let ctx = egui::Context::default();
        icons::install_font(&ctx);
        let mut state = State::default();
        let mut attrs = BTreeMap::new();
        attrs.insert("userCertificate;binary".into(), vec![vec![0x30, 0x03, 0x02, 0x01, 0x00]]);
        let entry = Entry {
            dn: "cn=cert,dc=example,dc=org".into(),
            attrs,
        };
        let mut actions = Vec::new();
        let mut paint = |events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        attribute_value(
                            ui,
                            &mut state,
                            ValueCtx {
                                entry: &entry,
                                name: "userCertificate;binary",
                                index: 0,
                                value: &entry.attrs["userCertificate;binary"][0],
                                busy: false,
                            },
                            &mut actions,
                        );
                    });
                },
            );
            output.textures_delta.clear();
            output
        };
        // No pointer movement: the button must still paint (hover gate removed).
        let mut pos = None;
        for _ in 0..3 {
            let output = paint(Vec::new());
            pos = output
                .shapes
                .iter()
                .find_map(|shape| shape_text_pos(&shape.shape, "View certificate"))
                .or(pos);
        }
        let pos = pos.expect("View certificate button visible without hover");
        for pressed in [true, false] {
            paint(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    pressed,
                    button: egui::PointerButton::Primary,
                    modifiers: Default::default(),
                },
            ]);
        }
        assert!(
            actions.iter().any(|action| matches!(
                action,
                Action::OpenCertificate { attribute, index }
                    if attribute == "userCertificate;binary" && *index == 0
            )),
            "primary click on View certificate must emit OpenCertificate without a pre-hover gate"
        );
    }

    #[test]
    fn certificate_row_secondary_click_opens_context_menu_actions() {
        let ctx = egui::Context::default();
        icons::install_font(&ctx);
        let mut state = State::default();
        let bytes = vec![0x30, 0x03, 0x02, 0x01, 0x00];
        let mut attrs = BTreeMap::new();
        attrs.insert("userCertificate".into(), vec![bytes.clone()]);
        let entry = Entry {
            dn: "cn=cert,dc=example,dc=org".into(),
            attrs,
        };
        let mut actions = Vec::new();
        let mut paint = |events: Vec<egui::Event>| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(900.0, 600.0),
                    )),
                    events,
                    ..Default::default()
                },
                |ui| {
                    egui::CentralPanel::default().show(ui, |ui| {
                        attribute_value(
                            ui,
                            &mut state,
                            ValueCtx {
                                entry: &entry,
                                name: "userCertificate",
                                index: 0,
                                value: &bytes,
                                busy: false,
                            },
                            &mut actions,
                        );
                    });
                },
            );
            output.textures_delta.clear();
            output
        };
        let mut row_pos = None;
        for _ in 0..3 {
            let output = paint(Vec::new());
            row_pos = output
                .shapes
                .iter()
                .find_map(|shape| shape_text_pos(&shape.shape, "Value 1 of 1"))
                .or(row_pos);
        }
        let row_pos = row_pos.expect("certificate value row label");
        // Right-click the row label to open the container context menu.
        paint(vec![
            egui::Event::PointerMoved(row_pos),
            egui::Event::PointerButton {
                pos: row_pos,
                pressed: true,
                button: egui::PointerButton::Secondary,
                modifiers: Default::default(),
            },
        ]);
        paint(vec![
            egui::Event::PointerMoved(row_pos),
            egui::Event::PointerButton {
                pos: row_pos,
                pressed: false,
                button: egui::PointerButton::Secondary,
                modifiers: Default::default(),
            },
        ]);
        let mut menu_pos = None;
        for _ in 0..4 {
            let output = paint(vec![egui::Event::PointerMoved(row_pos)]);
            menu_pos = output
                .shapes
                .iter()
                .find_map(|shape| shape_text_pos(&shape.shape, "Copy value"))
                .or(menu_pos);
        }
        let menu_pos = menu_pos.expect("certificate row context menu with Copy value");
        paint(vec![
            egui::Event::PointerMoved(menu_pos),
            egui::Event::PointerButton {
                pos: menu_pos,
                pressed: true,
                button: egui::PointerButton::Primary,
                modifiers: Default::default(),
            },
        ]);
        paint(vec![
            egui::Event::PointerMoved(menu_pos),
            egui::Event::PointerButton {
                pos: menu_pos,
                pressed: false,
                button: egui::PointerButton::Primary,
                modifiers: Default::default(),
            },
        ]);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::CopyText(_))),
            "context menu Copy value must emit CopyText after secondary-click on the cert row"
        );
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
    fn multi_value_edits_use_precise_operations_and_binary_bytes() {
        let mut entry = sample_entry();
        entry.attrs.insert(
            "mail".into(),
            vec![
                b"first@example.org".to_vec(),
                b"sibling@example.org".to_vec(),
            ],
        );
        let Change::Modify { changes, .. } =
            stage_replace_value(&entry.dn, &entry, "mail", 0, "new@example.org", false).unwrap()
        else {
            panic!()
        };
        assert!(
            changes
                == vec![
                    AttributeChange::Delete("mail".into(), vec![b"first@example.org".to_vec()]),
                    AttributeChange::Add("mail".into(), vec![b"new@example.org".to_vec()]),
                ]
        );
        let Change::Modify { changes, .. } = stage_delete_value(&entry, "mail", 1).unwrap() else {
            panic!()
        };
        assert!(
            changes
                == vec![AttributeChange::Delete(
                    "mail".into(),
                    vec![b"sibling@example.org".to_vec()]
                )]
        );
        let Change::Modify { changes, .. } =
            stage_attribute_values(&entry.dn, "mail", "third@example.org", false, false).unwrap()
        else {
            panic!()
        };
        assert!(
            changes
                == vec![AttributeChange::Add(
                    "mail".into(),
                    vec![b"third@example.org".to_vec()]
                )]
        );
        assert!(
            stage_replace_value(&entry.dn, &entry, "mail", 0, "sibling@example.org", false)
                .is_err()
        );
        assert!(stage_delete_value(&entry, "userPassword", 0).is_err());
        entry.attrs.insert("jpegPhoto".into(), vec![vec![0, 255]]);
        let Change::Modify { changes, .. } =
            stage_replace_value(&entry.dn, &entry, "jpegPhoto", 0, "AP4=", true).unwrap()
        else {
            panic!()
        };
        assert!(
            changes
                == vec![AttributeChange::Replace(
                    "jpegPhoto".into(),
                    vec![vec![0, 254]]
                )]
        );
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
            Change::Add(_) | Change::Delete(_) | Change::ModDn { .. } => panic!("expected modify"),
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
    fn password_hash_stages_hashed_userpassword_without_plaintext() {
        let entry = sample_entry();
        let plain = Zeroizing::new("correct-horse-battery".into());
        let change =
            stage_password_hash(&entry.dn, &entry, &plain, Scheme::Ssha256).expect("hash stage");
        let Change::Modify { dn, changes } = change else {
            panic!("expected modify");
        };
        assert_eq!(dn, entry.dn);
        assert_eq!(changes.len(), 1);
        match &changes[0] {
            AttributeChange::Replace(name, values) => {
                assert!(name.eq_ignore_ascii_case("userPassword"));
                assert_eq!(values.len(), 1);
                let stored = std::str::from_utf8(&values[0]).unwrap();
                assert!(stored.starts_with("{SSHA256}"));
                assert!(!stored.contains("correct-horse-battery"));
                assert!(password_hash::verify(&plain, stored).unwrap());
            }
            _ => panic!("expected replace"),
        }
        let debug = format!(
            "{:?}",
            PasswordHashDraft {
                scheme: Scheme::Ssha,
                plaintext: plain.clone(),
                confirm: plain.clone(),
                error: String::new(),
            }
        );
        assert!(!debug.contains("correct-horse-battery"));
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn acl_attribute_detection() {
        assert!(is_acl_attribute("olcAccess"));
        assert!(is_acl_attribute("prescriptiveACI"));
        assert!(is_acl_attribute("entryACI"));
        assert!(!is_acl_attribute("description"));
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
