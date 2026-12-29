//! Search-based batch modify/delete planner UI.
use super::Workspace;
use crate::batch::{self, BatchOp, BatchPlan};
use crate::directory::Request;
use crate::ldif::AttributeChange;
use crate::model::Entry;
use crate::page_cache::Key;
use eframe::egui;
use std::sync::{Arc, atomic::AtomicBool};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Delete,
    Modify,
}

#[derive(Clone)]
pub struct State {
    pub mode: Mode,
    pub attr: String,
    pub value: String,
    pub op: usize, // 0=replace 1=add 2=delete-values
    pub summary: String,
    pub plan: Option<BatchPlan>,
    pub error: Option<String>,
    /// True when mode/attr/op/value changed since the last rebuild.
    pub dirty: bool,
}

impl Default for State {
    fn default() -> Self {
        Self {
            mode: Mode::Delete,
            attr: "description".into(),
            value: String::new(),
            op: 0,
            summary: String::new(),
            plan: None,
            error: None,
            dirty: false,
        }
    }
}

impl State {
    fn invalidate(&mut self) {
        self.dirty = true;
        self.plan = None;
        self.summary = "Plan outdated — rebuild before staging".into();
        self.error = None;
    }
}

impl Workspace {
    pub(super) fn open_batch_modal(&mut self) {
        let mut state = State::default();
        state.rebuild(self.search_entries_for_batch());
        self.batch_modal = Some(state);
    }

    fn search_entries_for_batch(&self) -> Vec<Entry> {
        self.pages
            .entries(&Key::Search)
            .into_iter()
            .map(|(_, e)| e.clone())
            .collect()
    }

    pub(super) fn batch_modal_window(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.batch_modal.take() else {
            return;
        };
        let mut close = false;
        let mut stage = false;
        egui::Modal::new(egui::Id::unique("batch-ops")).show(ctx, |ui| {
            ui.set_width(super::theme::clamp_modal_width(ctx, 720.0));
            if super::theme::modal_header(ui, "Batch modify / delete") {
                close = true;
            }
            ui.label("Plans writes from the current Search Results cache. Staging fetches full-entry snapshots (* and +) before preview. Credential values are never shown in the summary.");
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .selectable_value(&mut state.mode, Mode::Delete, "Delete matched entries")
                    .clicked()
                {
                    state.invalidate();
                }
                if ui
                    .selectable_value(&mut state.mode, Mode::Modify, "Modify attribute(s)")
                    .clicked()
                {
                    state.invalidate();
                }
            });
            if state.mode == Mode::Modify {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Attribute");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut state.attr)
                                .desired_width(160.0)
                                .font(egui::TextStyle::Monospace),
                        )
                        .changed()
                    {
                        state.invalidate();
                    }
                    let prev_op = state.op;
                    egui::ComboBox::from_id_salt("batch-mod-op")
                        .selected_text(match state.op {
                            1 => "Add",
                            2 => "Delete values",
                            _ => "Replace",
                        })
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut state.op, 0, "Replace");
                            ui.selectable_value(&mut state.op, 1, "Add");
                            ui.selectable_value(&mut state.op, 2, "Delete values");
                        });
                    if state.op != prev_op {
                        state.invalidate();
                    }
                });
                if state.op != 2 {
                    ui.label("Value");
                    if ui
                        .add(
                            egui::TextEdit::singleline(&mut state.value)
                                .desired_width(f32::INFINITY)
                                .font(egui::TextStyle::Monospace),
                        )
                        .changed()
                    {
                        state.invalidate();
                    }
                } else {
                    ui.small("Empty value list deletes the entire attribute.");
                }
            }
            if ui.button("Rebuild plan").clicked() {
                state.rebuild(self.search_entries_for_batch());
            }
            ui.separator();
            if let Some(err) = &state.error {
                ui.colored_label(super::theme::colors(ui).error, err);
            } else {
                ui.label(&state.summary);
            }
            if let Some(plan) = &state.plan {
                egui::ScrollArea::vertical()
                    .id_salt("batch-plan-preview")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for (i, item) in plan.items.iter().take(50).enumerate() {
                            ui.monospace(format!("{i}: {}", item.change.dn()));
                        }
                        if plan.len() > 50 {
                            ui.small(format!("…and {} more", plan.len() - 50));
                        }
                    });
            }
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                let can_stage = !state.dirty
                    && state.plan.as_ref().is_some_and(|p| !p.is_empty())
                    && state.error.is_none()
                    && self.connected
                    && !self.busy;
                if super::theme::primary(ui, "Stage for preview", can_stage).clicked() {
                    stage = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
        if stage {
            // Rebuild from current inputs so a stale Delete plan cannot be staged after Modify.
            state.rebuild(self.search_entries_for_batch());
            if state.error.is_some() || state.plan.as_ref().is_none_or(|p| p.is_empty()) {
                self.batch_modal = Some(state);
            } else if !self.pending.is_empty() {
                self.warn("Draft was not staged: apply or discard the existing draft first".into());
                self.batch_modal = Some(state);
            } else if let Some(plan) = state.plan.take() {
                let summary = batch::summarize_plan(&plan);
                let changes: Vec<_> = plan.items.into_iter().map(|i| i.change).collect();
                let cancelled = Arc::new(AtomicBool::new(false));
                self.send(Request::PrepareBatch {
                    changes,
                    cancelled: cancelled.clone(),
                });
                if self.busy {
                    self.draft_read_cancel = Some(cancelled);
                    self.note(format!(
                        "Preparing full-entry snapshots for {summary}; preview opens when ready"
                    ));
                } else {
                    self.batch_modal = Some(state);
                }
            }
        } else if !close {
            self.batch_modal = Some(state);
        }
    }
}

impl State {
    fn rebuild(&mut self, entries: Vec<Entry>) {
        self.error = None;
        self.plan = None;
        self.summary.clear();
        self.dirty = false;
        let op = match self.mode {
            Mode::Delete => BatchOp::Delete,
            Mode::Modify => {
                let name = self.attr.trim();
                if name.is_empty() {
                    self.error = Some("Attribute name is required".into());
                    return;
                }
                if crate::model::protected_attribute(name) {
                    self.error = Some("Protected attributes cannot be batch-modified".into());
                    return;
                }
                let values = if self.op == 2 {
                    Vec::new()
                } else {
                    vec![self.value.as_bytes().to_vec()]
                };
                let change = match self.op {
                    1 => AttributeChange::Add(name.into(), values),
                    2 => AttributeChange::Delete(name.into(), values),
                    _ => AttributeChange::Replace(name.into(), values),
                };
                BatchOp::Modify(vec![change])
            }
        };
        match batch::plan_batch(&entries, &op) {
            Ok(plan) => {
                self.summary = batch::summarize_plan(&plan);
                if crate::model::credential_attribute(self.attr.trim()) {
                    self.summary
                        .push_str(" · credential attribute present (values masked in logs)");
                }
                self.plan = Some(plan);
            }
            Err(err) => self.error = Some(err),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;
    use std::collections::BTreeMap;

    fn entry(dn: &str) -> Entry {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"x".to_vec()]);
        Entry {
            dn: dn.into(),
            attrs,
        }
    }

    #[test]
    fn rebuild_delete_plan() {
        let mut state = State::default();
        state.rebuild(vec![entry("cn=a,dc=example"), entry("cn=b,dc=example")]);
        assert!(state.error.is_none());
        assert_eq!(state.plan.as_ref().unwrap().len(), 2);
        assert!(state.summary.contains("delete=2"));
        assert!(!state.dirty);
    }

    #[test]
    fn rebuild_rejects_protected_attr() {
        let mut state = State {
            mode: Mode::Modify,
            attr: "userPassword".into(),
            ..State::default()
        };
        // userPassword is credential but not necessarily protected_attribute — check createTimestamp
        state.attr = "createTimestamp".into();
        state.rebuild(vec![entry("cn=a,dc=example")]);
        assert!(state.error.is_some());
    }

    #[test]
    fn invalidate_clears_stale_plan() {
        let mut state = State::default();
        state.rebuild(vec![entry("cn=a,dc=example")]);
        assert!(state.plan.is_some());
        state.mode = Mode::Modify;
        state.invalidate();
        assert!(state.dirty);
        assert!(state.plan.is_none());
    }
}
