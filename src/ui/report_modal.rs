//! Per-tab report replies never consume browsing responses or parked-tab queues.
use super::{Workspace, saved_items::ExportDialog, theme};
use crate::{
    directory::{Request, Worker},
    report::{self, Reply, Report},
};
use eframe::egui;
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
};
use uuid::Uuid;

pub(super) struct State {
    request_id: Uuid,
    left: Uuid,
    right: Option<Uuid>,
    sender: mpsc::Sender<Reply>,
    receiver: mpsc::Receiver<Reply>,
    pending: BTreeMap<Uuid, u64>,
    reports: BTreeMap<Uuid, Report>,
    errors: BTreeMap<Uuid, String>,
    cancellations: Vec<Arc<AtomicBool>>,
    differences: bool,
    filter: String,
}
impl Drop for State {
    fn drop(&mut self) {
        for cancel in &self.cancellations {
            cancel.store(true, Ordering::Relaxed);
        }
    }
}
impl State {
    fn new(left: Uuid, right: Option<Uuid>) -> Self {
        let (sender, receiver) = mpsc::channel();
        Self {
            request_id: Uuid::new_v4(),
            left,
            right,
            sender,
            receiver,
            pending: BTreeMap::new(),
            reports: BTreeMap::new(),
            errors: BTreeMap::new(),
            cancellations: vec![],
            differences: false,
            filter: String::new(),
        }
    }
    fn accept(&mut self, reply: Reply) {
        if reply.request_id == self.request_id
            && self.pending.get(&reply.tab_id) == Some(&reply.generation)
        {
            self.pending.remove(&reply.tab_id);
            self.reports.insert(reply.tab_id, reply.report);
        }
    }
    fn poll(&mut self) {
        while let Ok(reply) = self.receiver.try_recv() {
            self.accept(reply);
        }
    }
    fn dispatch(&mut self, worker: &Worker, generation: u64, mut request: report::Request) {
        let id = request.tab_id;
        let cancel = Arc::new(AtomicBool::new(false));
        request.cancelled = cancel.clone();
        self.cancellations.push(cancel);
        if worker
            .sender
            .try_send((generation, Request::DirectoryReport(request)))
            .is_ok()
        {
            self.pending.insert(id, generation);
        } else {
            self.errors
                .insert(id, "Worker is busy; refresh when idle".into());
        }
    }
    fn markdown(&self) -> String {
        let mut text = String::new();
        for id in [Some(self.left), self.right].into_iter().flatten() {
            if let Some(report) = self.reports.get(&id) {
                text.push_str(&report.markdown());
                text.push('\n');
            }
        }
        if let (Some(a), Some(b)) = (
            self.reports.get(&self.left),
            self.right.and_then(|id| self.reports.get(&id)),
        ) {
            text.push_str(&report::parity_markdown(a, b));
        }
        text
    }
}
impl Workspace {
    pub(super) fn open_report(&mut self) {
        if self.connected && !self.busy {
            self.refresh_report(None);
        }
    }
    fn refresh_report(&mut self, right: Option<Uuid>) {
        self.report_modal = None;
        let mut state = State::new(self.active_tab_id, right);
        let request = |tab_id, label, tls, contexts, schema_counts| report::Request {
            request_id: state.request_id,
            tab_id,
            cancelled: Arc::new(AtomicBool::new(false)),
            reply: state.sender.clone(),
            label,
            tls,
            contexts,
            schema_counts,
        };
        let active = request(
            self.active_tab_id,
            report::safe_url(&self.profile.endpoint).unwrap_or_else(|| "Active connection".into()),
            self.tls_capture.clone(),
            self.roots.clone(),
            (!self.schema.is_empty()).then_some((
                self.parsed_schema.object_classes.len(),
                self.parsed_schema.attribute_types.len(),
            )),
        );
        let parked = right
            .and_then(|id| {
                self.connection_tabs
                    .iter()
                    .find(|t| t.id == id && t.connected)
            })
            .map(|tab| {
                (
                    tab,
                    request(
                        tab.id,
                        report::safe_url(&tab.profile.endpoint)
                            .unwrap_or_else(|| "Connected tab".into()),
                        tab.tls_capture.clone(),
                        tab.roots.clone(),
                        (!tab.schema.is_empty()).then_some((
                            tab.parsed_schema.object_classes.len(),
                            tab.parsed_schema.attribute_types.len(),
                        )),
                    ),
                )
            });
        if !self.evidence_readonly {
            state.dispatch(&self.worker, self.generation, active);
            if let Some((tab, request)) = parked {
                state.dispatch(&tab.worker, tab.generation, request);
            }
        }
        self.report_modal = Some(state);
    }
    pub(super) fn report_window(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.report_modal.take() else {
            return;
        };
        if state.left != self.active_tab_id || !self.connected {
            return;
        }
        state.poll();
        let mut close = false;
        let mut refresh = false;
        let mut save = false;
        let mut right = state.right;
        let ready = state.pending.is_empty()
            && state.errors.is_empty()
            && state.reports.contains_key(&state.left)
            && state.right.is_none_or(|id| state.reports.contains_key(&id));
        let response = egui::Modal::new(egui::Id::unique("directory-report")).show(ctx, |ui| {
            ui.set_width(theme::clamp_modal_width(ctx, 1040.0));
            close |= theme::modal_header(ui, "Directory Report");
            ui.label("Read-only, bounded snapshots. Visibility depends on LDAP permissions. Refresh to collect again.");
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("report-peer").selected_text(right.and_then(|id| self.connection_tabs.iter().find(|t| t.id == id)).map(|t| t.title.as_str()).unwrap_or("Single server")).show_ui(ui, |ui| {
                    ui.selectable_value(&mut right, None, "Single server");
                    for tab in self.connection_tabs.iter().filter(|t| t.connected && !t.busy) { ui.selectable_value(&mut right, Some(tab.id), &tab.title); }
                });
                refresh |= ui.add_enabled(!self.busy, egui::Button::new("Refresh")).clicked();
                if ui.add_enabled(ready, egui::Button::new("Copy as Markdown")).clicked() { ctx.copy_text(state.markdown()); }
                save |= ui.add_enabled(ready, egui::Button::new("Save report…")).clicked();
                if state.right.is_some() { ui.checkbox(&mut state.differences, "Differences only"); }
            });
            egui::ComboBox::from_id_salt("report-section").selected_text(if state.filter.is_empty() { "All sections" } else { &state.filter }).show_ui(ui, |ui| {
                ui.selectable_value(&mut state.filter, String::new(), "All sections");
                if let Some(report) = state.reports.get(&state.left) { for section in &report.sections { ui.selectable_value(&mut state.filter, section.key.into(), section.title); } }
            });
            if !state.pending.is_empty() { ui.horizontal(|ui| { ui.spinner(); ui.label("Collecting independently bounded sections…"); }); ctx.request_repaint_after(std::time::Duration::from_millis(100)); }
            for error in state.errors.values() { ui.colored_label(theme::colors(ui).error, error); }
            egui::ScrollArea::both().max_height((ctx.content_rect().height() - 240.0).max(120.0)).show(ui, |ui| {
                if let Some(left) = state.reports.get(&state.left) {
                    if let Some(other) = state.right.and_then(|id| state.reports.get(&id)) {
                        ui.label(format!("{} ↔ {}", left.label, other.label));
                        ui.small("Independent snapshots; CSN timestamp deltas include clock skew. Counts cover immediate children only.");
                        egui::Grid::new("report-parity").striped(true).max_col_width(280.0).show(ui, |ui| {
                            for label in ["Section / Item", "Left", "Right", "Assessment"] { ui.strong(label); } ui.end_row();
                            for row in report::parity(left, other).into_iter().filter(|r| (!state.differences || r.changed) && (state.filter.is_empty() || state.filter == r.section)) {
                                ui.colored_label(
                                    if row.changed { theme::colors(ui).warning } else { theme::colors(ui).text },
                                    format!("{} / {}", row.section, row.label),
                                );
                                ui.label(row.left);
                                ui.label(row.right);
                                ui.label(row.detail);
                                ui.end_row();
                            }
                        });
                    } else {
                        ui.heading(&left.label);
                        ui.horizontal_wrapped(|ui| {
                            for (key, label) in [("tls", "TLS health"), ("replication", "Replication"), ("storage", "LMDB storage"), ("indexes", "Indexes")] {
                                egui::Frame::group(ui.style()).show(ui, |ui| {
                                    ui.strong(label);
                                    if let Some(section) = left.section(key) {
                                        let value = section.rows.iter().find(|row| row.key.ends_with(":percent") || row.key.ends_with(":expiry"));
                                        ui.label(value.map(|row| row.value.clone()).unwrap_or_else(|| format!("{} · {} rows", section.state.label(), section.rows.len())));
                                    } else { ui.label("Not collected"); }
                                });
                            }
                        });

                        for section in left.sections.iter().filter(|s| state.filter.is_empty() || state.filter == s.key) {
                            egui::CollapsingHeader::new(format!("{} · {}", section.title, section.state.label())).id_salt(section.key).default_open(true).show(ui, |ui| {
                                for note in &section.notes { ui.small(note); }
                                egui::Grid::new(section.key).striped(true).max_col_width(650.0).show(ui, |ui| {
                                    for row in &section.rows {
                                        ui.label(&row.label);
                                        let color = match row.tone { report::Tone::Normal => theme::colors(ui).text, report::Tone::Warning => theme::colors(ui).warning, report::Tone::Critical => theme::colors(ui).error };
                                        ui.colored_label(color, &row.value); ui.end_row();
                                    }
                                });
                            });
                        }
                    }
                }
            });
            if ui.button("Close").clicked() { close = true; }
        });
        close |= response.should_close();
        if save {
            self.export_dialog = Some(ExportDialog::new(
                state.markdown(),
                "Markdown report",
                "directory-report.md",
                "Access-scoped diagnostic snapshot",
            ));
            close = true;
        }
        if !close {
            if refresh || right != state.right {
                drop(state);
                self.refresh_report(right);
            } else {
                self.report_modal = Some(state);
            }
        }
    }
}
#[cfg(debug_assertions)]
pub(super) fn evidence(left: Uuid) -> State {
    let mut state = State::new(left, None);
    let mut report = Report::new("ldaps://directory.example.org:636".into(), 1_735_689_600);
    for (key, title, label, value) in [
        (
            "identity",
            "Server identity / RootDSE",
            "vendorName",
            "OpenLDAP · synthetic fixture",
        ),
        (
            "tls",
            "TLS certificate health",
            "Leaf remaining lifetime",
            "45 days",
        ),
        (
            "replication",
            "Replication contextCSN / SID",
            "dc=example,dc=org — SID 001",
            "2025-01-01 00:00:00.000000 UTC",
        ),
        (
            "storage",
            "LMDB storage estimates",
            "Used / max · 4 KiB page estimate",
            "90.00%",
        ),
        (
            "indexes",
            "Configured indexes",
            "dc=example,dc=org — uid",
            "eq, pres",
        ),
        (
            "topology",
            "Replication topology",
            "dc=example,dc=org — provider",
            "rid=1 · provider=ldaps://replica.example.org · credentials=<redacted>",
        ),
        ("monitor", "Monitor counters", "Current connections", "12"),
        (
            "ous",
            "Top-level OU / container counts",
            "ou=People,dc=example,dc=org — immediate children",
            "42",
        ),
        (
            "policy",
            "Configured default password policies",
            "pwdMinLength",
            "14",
        ),
    ] {
        let mut section = report::Section::new(key, title);
        section.push(key, label, value);
        if key == "storage" {
            section.rows[0].key = "database:percent".into();
            section.rows[0].tone = report::Tone::Critical;
        }
        if key == "tls" {
            section.rows[0].key = "0:expiry".into();
        }
        report.sections.push(section);
    }
    let mut limits = report::Section::new("limits", "Server limits");
    limits.state = report::State::Restricted(50);
    limits
        .notes
        .push("Read access denied; other sections remain available".into());
    report.sections.push(limits);
    state.reports.insert(left, report);
    state
}
#[cfg(debug_assertions)]
pub(super) fn evidence_compare(left: Uuid, right: Uuid) -> State {
    let mut state = evidence(left);
    state.right = Some(right);
    let mut peer = state.reports[&left].clone();
    peer.label = "ldaps://replica.example.org:636".into();
    for section in &mut peer.sections {
        if section.key == "indexes" {
            section.rows[0].value = "eq, pres, sub".into();
        }
        if section.key == "storage" {
            section.rows[0].value = "70.00%".into();
            section.rows[0].tone = report::Tone::Normal;
        }
    }
    state.reports.insert(right, peer);
    state
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replies_are_scoped_to_request_tab_and_generation() {
        let tab = Uuid::new_v4();
        let mut state = State::new(tab, None);
        state.pending.insert(tab, 7);
        for (request_id, tab_id, generation) in [
            (Uuid::new_v4(), tab, 7),
            (state.request_id, Uuid::new_v4(), 7),
            (state.request_id, tab, 6),
        ] {
            state.accept(Reply {
                request_id,
                tab_id,
                generation,
                report: Report::new("example.org".into(), 0),
            });
        }
        assert!(state.reports.is_empty());
        state.accept(Reply {
            request_id: state.request_id,
            tab_id: tab,
            generation: 7,
            report: Report::new("example.org".into(), 0),
        });
        assert_eq!(state.reports.len(), 1);
        assert!(state.pending.is_empty());
    }
    #[test]
    fn closing_cancels_pending_collection() {
        let mut state = State::new(Uuid::new_v4(), None);
        let flag = Arc::new(AtomicBool::new(false));
        state.cancellations.push(flag.clone());
        drop(state);
        assert!(flag.load(Ordering::Relaxed));
    }

    #[test]
    fn report_renders_and_escape_closes_without_touching_browsing_state() {
        let ctx = egui::Context::default();
        let mut workspace = Workspace::from_path(ctx.clone(), None, None, true);
        workspace.connected = true;
        workspace.busy = true;
        workspace.report_modal = Some(evidence(workspace.active_tab_id));
        let mut output = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 900.0),
                )),
                ..Default::default()
            },
            |_| workspace.report_window(&ctx),
        );
        output.textures_delta.clear();
        assert!(workspace.report_modal.is_some());
        assert!(workspace.busy);
        assert!(workspace.close_top_overlay());
        assert!(workspace.report_modal.is_none());
        assert!(workspace.busy);
    }
}
