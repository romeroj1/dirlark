//! Entry / subtree compare UI (credentials masked by default).
use super::Workspace;
use crate::diff::{self, AttrDiff, EntryDiff, SubtreeChange};
use crate::model::Entry;
use eframe::egui;
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default)]
pub struct State {
    pub left_dn: String,
    pub right_dn: String,
    /// 0 = active connection only; 1 = right side from an explicit parked tab.
    pub source: usize,
    /// Parked tab id when `source == 1`. None means the user must pick a tab.
    pub source_tab_id: Option<uuid::Uuid>,
    pub include_credentials: bool,
    pub entry_diff: Option<EntryDiff>,
    pub subtree: Vec<SubtreeChange>,
    pub error: Option<String>,
    pub text: String,
}

impl Workspace {
    pub(super) fn open_diff_modal(&mut self) {
        let left = self
            .selected
            .as_ref()
            .map(|e| e.dn.clone())
            .unwrap_or_default();
        self.diff_modal = Some(State {
            left_dn: left,
            right_dn: String::new(),
            ..State::default()
        });
    }

    pub(super) fn diff_modal_window(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.diff_modal.take() else {
            return;
        };
        let mut close = false;
        let mut run = false;
        egui::Modal::new(egui::Id::unique("entry-diff")).show(ctx, |ui| {
            ui.set_width(super::theme::clamp_modal_width(ctx, 780.0));
            if super::theme::modal_header(ui, "Compare entries") {
                close = true;
            }
            ui.label("Compares two DNs from the active connection cache, or an explicitly selected parked tab. Credential attributes show as <redacted> unless explicitly opted in.");
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Left DN");
                ui.add(
                    egui::TextEdit::singleline(&mut state.left_dn)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
            ui.horizontal(|ui| {
                ui.label("Right DN");
                ui.add(
                    egui::TextEdit::singleline(&mut state.right_dn)
                        .desired_width(f32::INFINITY)
                        .font(egui::TextStyle::Monospace),
                );
            });
            ui.horizontal_wrapped(|ui| {
                ui.checkbox(&mut state.include_credentials, "Include credential values");
                if !self.connection_tabs.is_empty() {
                    ui.selectable_value(&mut state.source, 0, "This connection");
                    ui.selectable_value(&mut state.source, 1, "vs parked tab");
                }
            });
            if state.source == 1 && !self.connection_tabs.is_empty() {
                let selected_label = state
                    .source_tab_id
                    .and_then(|id| {
                        self.connection_tabs
                            .iter()
                            .find(|t| t.id == id)
                            .map(|t| t.title.clone())
                    })
                    .unwrap_or_else(|| "Choose parked tab…".into());
                egui::ComboBox::from_id_salt("diff-parked-tab")
                    .selected_text(selected_label)
                    .show_ui(ui, |ui| {
                        for tab in &self.connection_tabs {
                            ui.selectable_value(
                                &mut state.source_tab_id,
                                Some(tab.id),
                                &tab.title,
                            );
                        }
                    });
                ui.small("Right DN and subtree compare resolve only from the selected parked tab.");
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button("Compare").clicked() {
                    run = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
            if let Some(err) = &state.error {
                ui.colored_label(super::theme::colors(ui).error, err);
            }
            if !state.text.is_empty() {
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("diff-text")
                    .max_height(320.0)
                    .show(ui, |ui| {
                        ui.add(
                            egui::TextEdit::multiline(&mut state.text)
                                .code_editor()
                                .desired_width(f32::INFINITY),
                        );
                    });
                if let Some(diff) = &state.entry_diff {
                    ui.small(format!("{} attribute change(s)", diff.attrs.len()));
                    for attr in &diff.attrs {
                        match attr {
                            AttrDiff::Added { name, .. } => {
                                ui.colored_label(
                                    super::theme::colors(ui).accent,
                                    format!("+ {name}"),
                                );
                            }
                            AttrDiff::Removed { name, .. } => {
                                ui.colored_label(
                                    super::theme::colors(ui).error,
                                    format!("- {name}"),
                                );
                            }
                            AttrDiff::Modified { name, .. } => {
                                ui.label(format!("M {name}"));
                            }
                        }
                    }
                }
                if !state.subtree.is_empty() {
                    ui.separator();
                    ui.strong(format!("Subtree: {} DN change(s)", state.subtree.len()));
                }
            }
        });
        if run {
            state.run(self);
        }
        if !close {
            self.diff_modal = Some(state);
        }
    }

    /// Test helper for Finding 8: a parked-source request without an explicit
    /// tab id must never fall back to the active connection.
    #[cfg(test)]
    pub(super) fn resolve_entry_for_diff(&self, dn: &str, from_parked: bool) -> Option<Entry> {
        if from_parked {
            return None;
        }
        self.resolve_entry_in_active(dn)
    }

    fn resolve_entry_in_active(&self, dn: &str) -> Option<Entry> {
        let dn = dn.trim();
        if dn.is_empty() {
            return None;
        }
        if let Some(entry) = &self.selected
            && entry.dn.eq_ignore_ascii_case(dn)
        {
            return Some(entry.clone());
        }
        for key in self.pages.keys() {
            if let Some(entry) = self
                .pages
                .entries(key)
                .into_iter()
                .find_map(|(_, e)| e.dn.eq_ignore_ascii_case(dn).then(|| e.clone()))
            {
                return Some(entry);
            }
        }
        None
    }

    fn resolve_entry_in_parked(&self, dn: &str, tab_id: uuid::Uuid) -> Option<Entry> {
        let dn = dn.trim();
        if dn.is_empty() {
            return None;
        }
        let tab = self.connection_tabs.iter().find(|t| t.id == tab_id)?;
        if let Some(entry) = &tab.selected
            && entry.dn.eq_ignore_ascii_case(dn)
        {
            return Some(entry.clone());
        }
        for key in tab.pages.keys() {
            if let Some(entry) = tab
                .pages
                .entries(key)
                .into_iter()
                .find_map(|(_, e)| e.dn.eq_ignore_ascii_case(dn).then(|| e.clone()))
            {
                return Some(entry);
            }
        }
        None
    }

    fn cached_subtree_map(&self) -> BTreeMap<String, Entry> {
        let mut map = BTreeMap::new();
        for key in self.pages.keys() {
            for (_, entry) in self.pages.entries(key) {
                map.insert(entry.dn.to_ascii_lowercase(), entry.clone());
            }
        }
        map
    }

    fn parked_subtree_map(&self, tab_id: uuid::Uuid) -> Option<BTreeMap<String, Entry>> {
        let tab = self.connection_tabs.iter().find(|t| t.id == tab_id)?;
        let mut map = BTreeMap::new();
        for key in tab.pages.keys() {
            for (_, entry) in tab.pages.entries(key) {
                map.insert(entry.dn.to_ascii_lowercase(), entry.clone());
            }
        }
        Some(map)
    }
}

impl State {
    fn run(&mut self, workspace: &Workspace) {
        self.error = None;
        self.entry_diff = None;
        self.subtree.clear();
        self.text.clear();
        let left = match workspace.resolve_entry_in_active(&self.left_dn) {
            Some(e) => e,
            None => {
                self.error = Some(format!(
                    "Left DN not in active connection cache: load/select {} first",
                    self.left_dn
                ));
                return;
            }
        };
        let right = if self.source == 1 {
            let Some(tab_id) = self.source_tab_id else {
                self.error = Some("Choose a parked tab as the compare source".into());
                return;
            };
            match workspace.resolve_entry_in_parked(&self.right_dn, tab_id) {
                Some(e) => e,
                None => {
                    self.error = Some(format!(
                        "Right DN not loaded in the selected parked tab: {}",
                        self.right_dn
                    ));
                    return;
                }
            }
        } else {
            match workspace.resolve_entry_in_active(&self.right_dn) {
                Some(e) => e,
                None => {
                    self.error = Some(format!(
                        "Right DN not in active connection cache: load/select {} first",
                        self.right_dn
                    ));
                    return;
                }
            }
        };
        let provenance = if self.source == 1 {
            let title = self
                .source_tab_id
                .and_then(|id| {
                    workspace
                        .connection_tabs
                        .iter()
                        .find(|t| t.id == id)
                        .map(|t| t.title.clone())
                })
                .unwrap_or_else(|| "parked".into());
            format!("# sources: left=active · right={title}\n")
        } else {
            "# sources: left=active · right=active\n".into()
        };
        let diff = diff::diff_entries(&left, &right, self.include_credentials);
        self.text = provenance;
        self.text.push_str(&diff::format_entry_diff(&diff));
        self.entry_diff = Some(diff);

        if self.source == 1
            && let Some(tab_id) = self.source_tab_id
        {
            let left_map = workspace.cached_subtree_map();
            if let Some(right_map) = workspace.parked_subtree_map(tab_id) {
                self.subtree = diff::diff_subtrees(&left_map, &right_map, self.include_credentials);
                if !self.subtree.is_empty() {
                    self.text
                        .push_str(&format!("\n# subtree changes: {}\n", self.subtree.len()));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(dn: &str, desc: &str) -> Entry {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"x".to_vec()]);
        attrs.insert("description".into(), vec![desc.as_bytes().to_vec()]);
        Entry {
            dn: dn.into(),
            attrs,
        }
    }

    #[test]
    fn formats_masked_entry_diff() {
        let left = entry("cn=a,dc=example", "old");
        let right = entry("cn=a,dc=example", "new");
        let diff = diff::diff_entries(&left, &right, false);
        let text = diff::format_entry_diff(&diff);
        assert!(text.contains("M description:"));
        assert!(text.contains("old"));
        assert!(text.contains("new"));
    }
}
