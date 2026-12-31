//! Per-tab report replies never consume browsing responses or parked-tab queues.
use super::{Workspace, icons::Icon, saved_items::ExportDialog, theme};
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
        #[cfg(debug_assertions)]
        let dispatch = !self.evidence_readonly;
        #[cfg(not(debug_assertions))]
        let dispatch = true;
        if dispatch {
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
        let mut copy = false;
        let mut right = state.right;
        let ready = state.pending.is_empty()
            && state.errors.is_empty()
            && state.reports.contains_key(&state.left)
            && state.right.is_none_or(|id| state.reports.contains_key(&id));
        let response = egui::Modal::new(egui::Id::unique("directory-report")).show(ctx, |ui| {
            ui.set_width(theme::clamp_modal_width(ctx, 1040.0));
            ui.set_max_height((ctx.content_rect().height() - 80.0).max(240.0));
            close |= theme::modal_header(ui, "Directory Report");
            let p = theme::colors(ui);
            let left = state.reports.get(&state.left);
            let other = state.right.and_then(|id| state.reports.get(&id));
            let timestamp = left.map(|r| observed_at(r.observed_at)).unwrap_or_else(|| "Collecting snapshot".into());
            ui.label(egui::RichText::new(format!("{timestamp} · Read-only, bounded snapshots · Visibility depends on LDAP permissions")).small().color(p.muted));
            ui.add_space(6.0);
            let sections: BTreeMap<_, _> = left.into_iter().chain(other).flat_map(|r| r.sections.iter()).map(|s| (s.key, s.title)).collect();
            ui.horizontal_wrapped(|ui| {
                egui::ComboBox::from_id_salt("report-peer")
                    .selected_text(right.and_then(|id| self.connection_tabs.iter().find(|t| t.id == id)).map(|t| t.title.as_str()).unwrap_or("Single server"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut right, None, "Single server");
                        for tab in self.connection_tabs.iter().filter(|t| t.connected && !t.busy) {
                            ui.selectable_value(&mut right, Some(tab.id), &tab.title);
                        }
                    });
                egui::ComboBox::from_id_salt("report-section")
                    .selected_text(sections.get(state.filter.as_str()).copied().unwrap_or("All sections"))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut state.filter, String::new(), "All sections");
                        for (key, title) in &sections { ui.selectable_value(&mut state.filter, (*key).into(), *title); }
                    });
                refresh |= ui.add_enabled(!self.busy, egui::Button::new("Refresh")).clicked();
                if ui.add_enabled(ready, egui::Button::new(Icon::Copy.text("Copy as Markdown"))).clicked() {
                    copy = true;
                }
                save |= theme::primary(ui, "Save report…", ready).clicked();
                if state.right.is_some() { ui.checkbox(&mut state.differences, "Differences only"); }
            });
            if !state.pending.is_empty() {
                ui.horizontal(|ui| { ui.spinner(); ui.label(egui::RichText::new("Collecting independently bounded sections…").small().color(p.muted)); });
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
            for error in state.errors.values() { ui.colored_label(p.error, error); }
            ui.separator();
            egui::ScrollArea::both().auto_shrink([false, false]).max_height((ctx.content_rect().height() - 220.0).max(120.0)).show(ui, |ui| {
                ui.set_min_width(880.0);
                if let Some(left) = left {
                    if let Some(other) = other {
                        parity_view(ui, left, other, &state.filter, state.differences);
                    } else {
                        ui.heading(&left.label);
                        ui.add_space(8.0);
                        summary_strip(ui, left);
                        ui.add_space(10.0);
                        for section in left.sections.iter().filter(|s| state.filter.is_empty() || state.filter == s.key) {
                            section_card(ui, section);
                            ui.add_space(6.0);
                        }
                    }
                }
            });
        });
        close |= response.should_close();
        if copy {
            ctx.copy_text(state.markdown());
        }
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
fn observed_at(seconds: i64) -> String {
    match x509_parser::time::ASN1Time::from_timestamp(seconds) {
        Ok(stamp) => {
            let t = stamp.to_datetime();
            format!(
                "Observed {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC",
                t.year(),
                u8::from(t.month()),
                t.day(),
                t.hour(),
                t.minute(),
                t.second()
            )
        }
        Err(_) => "Observation time unavailable".into(),
    }
}

fn tone_color(p: theme::Palette, tone: report::Tone) -> egui::Color32 {
    match tone {
        report::Tone::Normal => p.text,
        report::Tone::Warning => p.warning,
        report::Tone::Critical => p.error,
    }
}

fn pill(ui: &mut egui::Ui, label: &str, color: egui::Color32, fill: egui::Color32) {
    let p = theme::colors(ui);
    let border = if color == p.muted { p.border } else { color };
    egui::Frame::new()
        .fill(fill)
        .stroke(egui::Stroke::new(1.0, border))
        .corner_radius(10)
        .inner_margin(egui::Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(label).small().color(color));
        });
}

fn status_pill(ui: &mut egui::Ui, state: &report::State, tone: report::Tone) {
    let p = theme::colors(ui);
    let (label, color, fill) = match state {
        report::State::Available => (
            "Available".into(),
            if tone == report::Tone::Normal {
                p.accent
            } else {
                tone_color(p, tone)
            },
            if tone == report::Tone::Normal {
                p.selection
            } else {
                p.surface
            },
        ),
        report::State::Partial => ("Partial".into(), p.warning, p.surface),
        report::State::Restricted(rc) => (format!("Restricted (rc={rc})"), p.error, p.surface),
        report::State::Error => ("Unavailable".into(), p.error, p.surface),
        report::State::Unsupported => ("Not visible".into(), p.muted, p.background),
    };
    pill(ui, &label, color, fill);
}

fn card(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new()
        .fill(theme::colors(ui).surface)
        .stroke(theme::panel_stroke(ui))
        .corner_radius(8)
        .inner_margin(10)
}

fn unavailable_reason(state: &report::State) -> String {
    match state {
        report::State::Restricted(rc) => format!("Access restricted (rc={rc})"),
        report::State::Unsupported => "Not visible / not configured".into(),
        report::State::Error => "Collection unavailable".into(),
        report::State::Partial => "Incomplete snapshot".into(),
        report::State::Available => "No visible values".into(),
    }
}

fn summary_strip(ui: &mut egui::Ui, report: &Report) {
    ui.columns(4, |columns| {
        for (column, (key, label)) in columns.iter_mut().zip([
            ("tls", "TLS health"),
            ("replication", "Replication"),
            ("storage", "LMDB storage"),
            ("indexes", "Indexes"),
        ]) {
            let p = theme::colors(column);
            let width = column.available_width();
            card(column).show(column, |ui| {
                ui.set_width((width - 22.0).max(0.0));
                ui.set_min_height(112.0);
                let section = report.section(key);
                let state = section
                    .map(|s| &s.state)
                    .unwrap_or(&report::State::Unsupported);
                let tone = section
                    .map(|s| {
                        s.rows
                            .iter()
                            .map(|r| r.tone)
                            .max_by_key(|tone| match tone {
                                report::Tone::Normal => 0,
                                report::Tone::Warning => 1,
                                report::Tone::Critical => 2,
                            })
                            .unwrap_or_default()
                    })
                    .unwrap_or_default();
                egui::Sides::new().shrink_left().truncate().show(
                    ui,
                    |ui| {
                        ui.strong(label);
                    },
                    |ui| status_pill(ui, state, tone),
                );
                ui.add_space(10.0);
                if matches!(
                    state,
                    report::State::Restricted(_)
                        | report::State::Unsupported
                        | report::State::Error
                ) {
                    ui.label(egui::RichText::new(unavailable_reason(state)).color(p.muted));
                    return;
                }
                let Some(section) = section.filter(|s| !s.rows.is_empty()) else {
                    ui.label(egui::RichText::new(unavailable_reason(state)).color(p.muted));
                    return;
                };
                let metric = section.rows.iter().find(|row| {
                    if key == "tls" {
                        row.key.ends_with(":expiry")
                    } else {
                        row.key.ends_with(":percent")
                    }
                });
                if let Some(row) = metric {
                    ui.label(
                        egui::RichText::new(&row.value)
                            .strong()
                            .color(tone_color(p, row.tone)),
                    );
                    if key == "storage" {
                        if let Some(percent) = row
                            .value
                            .strip_suffix('%')
                            .and_then(|value| value.parse::<f32>().ok())
                            .filter(|n| n.is_finite())
                        {
                            let color = if percent >= 85.0 {
                                p.error
                            } else if percent >= 70.0 {
                                p.warning
                            } else {
                                p.accent
                            };
                            ui.add(
                                egui::ProgressBar::new((percent / 100.0).clamp(0.0, 1.0))
                                    .desired_height(6.0)
                                    .fill(color),
                            );
                        }
                        let backend = row.key.strip_suffix(":percent").unwrap_or("");
                        let value = |name| {
                            section
                                .rows
                                .iter()
                                .find(|r| r.key == format!("{backend}:{name}"))
                                .map(|r| r.value.as_str())
                                .unwrap_or("Unknown")
                        };
                        if value("Used") != "Unknown" || value("Max") != "Unknown" {
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} / {} used / max",
                                    format_bytes(value("Used")),
                                    format_bytes(value("Max"))
                                ))
                                .small()
                                .color(p.muted),
                            );
                        }
                    }
                } else if matches!(key, "replication" | "indexes") {
                    let count = section.rows.len();
                    let noun = if key == "replication" {
                        if count == 1 {
                            "contextCSN"
                        } else {
                            "contextCSNs"
                        }
                    } else if count == 1 {
                        "indexed attr"
                    } else {
                        "indexed attrs"
                    };
                    ui.label(egui::RichText::new(format!("{count} {noun}")).strong());
                } else {
                    ui.label(egui::RichText::new("Metric not visible").color(p.muted));
                }
                if key == "tls" {
                    for row in section
                        .rows
                        .iter()
                        .filter(|r| matches!(r.key.as_str(), "protocol" | "trust"))
                    {
                        ui.add(
                            egui::Label::new(
                                egui::RichText::new(&row.value).small().color(p.muted),
                            )
                            .truncate(),
                        )
                        .on_hover_text(&row.value);
                    }
                }
            });
        }
    });
}

/// Display binary-scaled storage estimates; keep missing values explicit.
fn format_bytes(value: &str) -> String {
    let Ok(bytes) = value.parse::<u64>() else {
        return value.into();
    };
    let (scale, unit) = if bytes >= 1024 * 1024 * 1024 {
        (1024.0 * 1024.0 * 1024.0, "GB")
    } else if bytes >= 1024 * 1024 {
        (1024.0 * 1024.0, "MB")
    } else {
        (1024.0, "KB")
    };
    format!("{:.1} {unit}", bytes as f64 / scale)
}

fn grid_value(ui: &mut egui::Ui, width: f32, text: egui::RichText) {
    // Start at the cell top and let the full wrapped content determine its height.
    ui.scope_builder(
        egui::UiBuilder::new().layout(egui::Layout::top_down(egui::Align::Min)),
        |ui| {
            ui.set_width(width);
            ui.add(egui::Label::new(text).wrap());
        },
    );
}

fn section_card(ui: &mut egui::Ui, section: &report::Section) {
    let p = theme::colors(ui);
    card(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        let id = ui.make_persistent_id(("report-section-card", section.key));
        let mut state = egui::collapsing_header::CollapsingState::load_with_default_open(
            ui.ctx(),
            id,
            section.state == report::State::Available || !section.rows.is_empty(),
        );
        let header = ui.horizontal(|ui| {
            egui::Sides::new().show(
                ui,
                |ui| {
                    let icon = if state.is_open() {
                        Icon::CaretDown
                    } else {
                        Icon::CaretRight
                    };
                    if ui
                        .small_button(icon.text(""))
                        .on_hover_text("Expand / collapse section")
                        .clicked()
                    {
                        state.toggle(ui);
                    }
                    if ui
                        .add(
                            egui::Label::new(egui::RichText::new(section.title).strong())
                                .sense(egui::Sense::click()),
                        )
                        .clicked()
                    {
                        state.toggle(ui);
                    }
                    if !section.rows.is_empty() {
                        ui.label(
                            egui::RichText::new(format!("· {}", section.rows.len()))
                                .small()
                                .color(p.muted),
                        );
                    }
                },
                |ui| status_pill(ui, &section.state, report::Tone::Normal),
            );
        });
        state.show_body_indented(&header.response, ui, |ui| {
            ui.add_space(6.0);
            for note in &section.notes {
                ui.label(egui::RichText::new(note).small().color(p.muted));
            }
            if !section.notes.is_empty() && !section.rows.is_empty() {
                ui.add_space(8.0);
            }
            let value_width = (ui.available_width() - 256.0).max(240.0);
            egui::Grid::new(("report-values", section.key))
                .num_columns(2)
                .min_col_width(240.0)
                .max_col_width(value_width)
                .spacing([16.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    for row in &section.rows {
                        let storage_bytes = section.key == "storage"
                            && [":Used", ":Free", ":Max"]
                                .iter()
                                .any(|suffix| row.key.ends_with(suffix));
                        let label = if storage_bytes {
                            row.label.replace(" bytes (estimated)", " (estimated)")
                        } else {
                            row.label.clone()
                        };
                        let value = if storage_bytes {
                            format_bytes(&row.value)
                        } else {
                            row.value.clone()
                        };
                        grid_value(ui, 240.0, egui::RichText::new(label).color(p.muted));
                        grid_value(
                            ui,
                            value_width,
                            egui::RichText::new(value)
                                .monospace()
                                .color(tone_color(p, row.tone)),
                        );
                        ui.end_row();
                    }
                });
        });
    });
}

fn parity_view(ui: &mut egui::Ui, left: &Report, right: &Report, filter: &str, differences: bool) {
    let p = theme::colors(ui);
    let rows = report::parity(left, right);
    let changed = rows.iter().filter(|r| r.changed).count();
    card(ui).fill(p.background).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong(&left.label); ui.label("vs"); ui.strong(&right.label);
            pill(ui, &if changed == 0 { "In sync".into() } else { format!("{changed} differences") }, if changed == 0 { p.accent } else { p.warning }, p.surface);
        });
        ui.label(egui::RichText::new("Independent snapshots; CSN timestamp deltas include clock skew. Equal CSNs do not prove content equality. Counts cover immediate children only.").small().color(p.muted));
    });
    let mut groups: BTreeMap<&str, Vec<&report::ParityRow>> = BTreeMap::new();
    for row in rows
        .iter()
        .filter(|r| (!differences || r.changed) && (filter.is_empty() || filter == r.section))
    {
        groups.entry(&row.section).or_default().push(row);
    }
    if groups.is_empty() {
        ui.add_space(12.0);
        ui.label(
            egui::RichText::new("No differences observed across visible sections.").color(p.muted),
        );
    }
    for (key, rows) in groups {
        ui.add_space(6.0);
        card(ui).show(ui, |ui| {
            ui.strong(
                left.section(key)
                    .or_else(|| right.section(key))
                    .map(|s| s.title)
                    .unwrap_or("Section"),
            );
            ui.add_space(8.0);
            let width = ((ui.available_width() - 48.0) / 4.0).max(180.0);
            egui::Grid::new(("report-parity", key))
                .num_columns(4)
                .min_col_width(width)
                .max_col_width(width)
                .spacing([16.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    for title in ["Item", "Left", "Right", "Assessment"] {
                        ui.strong(title);
                    }
                    ui.end_row();
                    for row in rows {
                        ui.add(
                            egui::Label::new(egui::RichText::new(&row.label).color(p.muted))
                                .wrap()
                                .halign(egui::Align::Min),
                        );
                        ui.add(egui::Label::new(egui::RichText::new(&row.left).monospace()).wrap());
                        ui.add(
                            egui::Label::new(egui::RichText::new(&row.right).monospace()).wrap(),
                        );
                        let incomplete = row.detail.to_ascii_lowercase().contains("visibility");
                        ui.add(
                            egui::Label::new(egui::RichText::new(&row.detail).color(
                                if row.changed && !incomplete {
                                    p.warning
                                } else {
                                    p.muted
                                },
                            ))
                            .wrap(),
                        );
                        ui.end_row();
                    }
                });
        });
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
    if let Some(storage) = report.sections.iter_mut().find(|s| s.key == "storage") {
        storage.push(
            "database:Used",
            "cn=Database 1,cn=Databases,cn=Monitor — Used bytes (estimated)",
            "966367641",
        );
        storage.push(
            "database:Free",
            "cn=Database 1,cn=Databases,cn=Monitor — Free bytes (estimated)",
            "49152",
        );
        storage.push(
            "database:Max",
            "cn=Database 1,cn=Databases,cn=Monitor — Max bytes (estimated)",
            "1073741824",
        );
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
