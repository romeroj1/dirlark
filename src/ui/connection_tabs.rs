//! Multi-connection tab park/restore (one Worker per tab).
use super::{StatusSeverity, Workspace};
use crate::{
    directory::Worker,
    ldif::Change,
    model::{Entry, Profile},
    page_cache::PageCache,
    paging::Cursor,
};
use eframe::egui;
use std::sync::{Arc, atomic::AtomicBool};
use zeroize::Zeroizing;

pub const MAX_CONNECTION_TABS: usize = 6;

/// Parked connection session. The active tab lives on [`Workspace`] fields.
pub struct ParkedSession {
    pub id: uuid::Uuid,
    pub title: String,
    pub worker: Worker,
    pub generation: u64,
    pub busy: bool,
    pub connected: bool,
    pub profile: Profile,
    pub password: Zeroizing<String>,
    pub remember: bool,
    pub roots: Vec<String>,
    pub pages: PageCache,
    pub release: Vec<Cursor>,
    pub active_page: Option<(crate::page_cache::Key, Arc<AtomicBool>)>,
    pub selected: Option<Entry>,
    pub pending_read: Option<String>,
    pub pending: Vec<Change>,
    pub expected: Option<Entry>,
    pub expected_entries: Vec<Entry>,
    pub preview: bool,
    pub destructive_confirmed: bool,
    pub base: String,
    pub filter: String,
    pub attrs: String,
    pub scope: usize,
    pub quick_search: String,
    pub last_quick_filter: String,
    pub tls_capture: Option<crate::tls_observer::Capture>,
    pub schema: Vec<Entry>,
    pub parsed_schema: crate::schema_parser::Schema,
    pub sidebar: super::sidebar_view::State,
    pub entry_inspector: super::entry_view::State,
    pub status: String,
    pub status_severity: StatusSeverity,
    /// Session-owned LDIF/DSML draft buffer.
    pub transfer: String,
    pub file: String,
    /// Credential-export opt-in for this connection only.
    pub include_credentials: bool,
    pub export_dialog: Option<super::saved_items::ExportDialog>,
    pub audit: crate::audit_log::AuditLog,
    pub certificate_viewer: Option<super::certificate_view::Viewer>,
}

#[derive(Clone, Copy)]
enum TabDot {
    /// Filled — active tab.
    Active,
    /// Stroke — parked connected tab.
    Connected,
    /// Muted stroke — parked disconnected tab.
    Idle,
}

fn paint_tab_status_dot(ui: &mut egui::Ui, kind: TabDot) {
    let (rect, _response) = ui.allocate_exact_size(
        egui::vec2(10.0, ui.spacing().interact_size.y),
        egui::Sense::hover(),
    );
    let center = egui::pos2(rect.center().x, rect.center().y);
    let radius = 3.0;
    let palette = super::theme::colors(ui);
    match kind {
        TabDot::Active => {
            ui.painter().circle_filled(center, radius, palette.accent);
        }
        TabDot::Connected => {
            ui.painter()
                .circle_stroke(center, radius, egui::Stroke::new(1.5, palette.accent));
        }
        TabDot::Idle => {
            ui.painter()
                .circle_stroke(center, radius, egui::Stroke::new(1.25, palette.muted));
        }
    }
}

impl Workspace {
    pub(super) fn connection_tab_bar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let palette = super::theme::colors(ui);
        ui.horizontal_wrapped(|ui| {
            ui.spacing_mut().item_spacing.x = 6.0;
            let active_title = tab_title(&self.profile, self.connected);
            egui::Frame::new()
                .fill(palette.surface)
                .stroke(egui::Stroke::new(1.25, palette.accent))
                .corner_radius(6.0)
                .inner_margin(egui::Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 5.0;
                        paint_tab_status_dot(ui, TabDot::Active);
                        ui.add(
                            egui::Button::new(
                                egui::RichText::new(active_title)
                                    .strong()
                                    .color(palette.accent),
                            )
                            .frame(false),
                        )
                        .on_hover_text("Active connection tab");
                    });
                });

            let mut switch_to = None;
            let mut close_id = None;
            for (idx, tab) in self.connection_tabs.iter().enumerate() {
                let dot = if tab.connected {
                    TabDot::Connected
                } else {
                    TabDot::Idle
                };
                let response = egui::Frame::new()
                    .fill(palette.background)
                    .stroke(egui::Stroke::new(1.0, palette.border))
                    .corner_radius(6.0)
                    .inner_margin(egui::Margin::symmetric(8, 3))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.0;
                            paint_tab_status_dot(ui, dot);
                            let label = ui.add(egui::Button::new(&tab.title).frame(false));
                            if ui
                                .add(egui::Button::new("x").frame(false))
                                .on_hover_text(format!("Close {}", tab.title))
                                .clicked()
                            {
                                close_id = Some(tab.id);
                            }
                            label
                        })
                        .inner
                    })
                    .inner;
                if response.clicked() {
                    switch_to = Some(idx);
                }
                if response.middle_clicked() {
                    close_id = Some(tab.id);
                }
                response.context_menu(|ui| {
                    if ui.button("Switch to tab").clicked() {
                        switch_to = Some(idx);
                        ui.close();
                    }
                    if ui.button("Close tab").clicked() {
                        close_id = Some(tab.id);
                        ui.close();
                    }
                });
            }

            let can_add = self.connection_tabs.len() + 1 < MAX_CONNECTION_TABS;
            if ui
                .add_enabled(can_add, egui::Button::new("+ Tab"))
                .on_hover_text("Open another connection tab (keeps current session alive)")
                .clicked()
            {
                self.open_new_connection_tab(ctx);
            }

            if let Some(idx) = switch_to {
                self.switch_to_parked_tab(idx);
            }
            if let Some(id) = close_id {
                self.close_parked_tab(id);
            }
        });
    }

    /// Park the active session and activate a fresh disconnected Worker.
    pub(super) fn open_new_connection_tab(&mut self, ctx: &egui::Context) {
        if self.connection_tabs.len() + 1 >= MAX_CONNECTION_TABS {
            self.warn(format!("Maximum {MAX_CONNECTION_TABS} connection tabs"));
            return;
        }
        if self.busy {
            self.warn("Wait for the current operation before opening a tab".into());
            return;
        }
        let fresh = Worker::start(ctx.clone());
        let mut parked = self.extract_active_as_parked(fresh);
        parked.title = tab_title(&parked.profile, parked.connected);
        self.connection_tabs.push(parked);
        self.reset_active_session_shell();
        self.note("Opened a new connection tab; previous session stays connected".into());
    }

    /// Swap the active session with a parked tab (previous active becomes parked).
    pub(super) fn switch_to_parked_tab(&mut self, index: usize) {
        if index >= self.connection_tabs.len() {
            return;
        }
        if self.busy {
            self.warn("Wait for the current operation before switching tabs".into());
            return;
        }
        let mut target = self.connection_tabs.remove(index);
        self.swap_active_with_parked(&mut target);
        target.title = tab_title(&target.profile, target.connected);
        self.connection_tabs.push(target);
        self.note(format!(
            "Switched to {}",
            tab_title(&self.profile, self.connected)
        ));
    }

    pub(super) fn close_parked_tab(&mut self, id: uuid::Uuid) {
        self.report_modal = None;
        if let Some(idx) = self.connection_tabs.iter().position(|t| t.id == id) {
            let tab = self.connection_tabs.remove(idx);
            drop(tab); // Worker drop ends the thread / disconnects.
            self.note("Closed connection tab".into());
        }
    }

    /// Move active fields into a ParkedSession, installing `replacement` as the new worker.
    fn extract_active_as_parked(&mut self, replacement: Worker) -> ParkedSession {
        ParkedSession {
            id: self.active_tab_id,
            title: tab_title(&self.profile, self.connected),
            worker: std::mem::replace(&mut self.worker, replacement),
            generation: self.generation,
            busy: self.busy,
            connected: self.connected,
            profile: self.profile.clone(),
            password: std::mem::take(&mut self.password),
            remember: self.remember,
            roots: std::mem::take(&mut self.roots),
            pages: std::mem::take(&mut self.pages),
            release: std::mem::take(&mut self.release),
            active_page: self.active_page.take(),
            selected: self.selected.take(),
            pending_read: self.pending_read.take(),
            pending: std::mem::take(&mut self.pending),
            expected: self.expected.take(),
            expected_entries: std::mem::take(&mut self.expected_entries),
            preview: std::mem::take(&mut self.preview),
            destructive_confirmed: std::mem::take(&mut self.destructive_confirmed),
            base: std::mem::take(&mut self.base),
            filter: std::mem::take(&mut self.filter),
            attrs: std::mem::take(&mut self.attrs),
            scope: self.scope,
            quick_search: std::mem::take(&mut self.quick_search),
            last_quick_filter: std::mem::take(&mut self.last_quick_filter),
            tls_capture: self.tls_capture.take(),
            schema: std::mem::take(&mut self.schema),
            parsed_schema: std::mem::take(&mut self.parsed_schema),
            sidebar: std::mem::take(&mut self.sidebar),
            entry_inspector: std::mem::take(&mut self.entry_inspector),
            status: self.status.clone(),
            status_severity: self.status_severity,
            transfer: std::mem::take(&mut self.transfer),
            file: std::mem::take(&mut self.file),
            include_credentials: std::mem::take(&mut self.include_credentials),
            export_dialog: self.export_dialog.take(),
            audit: std::mem::take(&mut self.audit),
            certificate_viewer: self.certificate_viewer.take(),
        }
    }

    fn reset_active_session_shell(&mut self) {
        self.active_tab_id = uuid::Uuid::new_v4();
        self.generation = 0;
        self.busy = false;
        self.connected = false;
        self.password = Zeroizing::new(String::new());
        self.remember = !self.profile.bind_dn.is_empty() && self.profile.password_saved;
        self.roots.clear();
        self.pages = PageCache::default();
        self.release.clear();
        self.active_page = None;
        self.selected = None;
        self.pending_read = None;
        self.pending.clear();
        self.expected = None;
        self.expected_entries.clear();
        self.preview = false;
        self.destructive_confirmed = false;
        self.base = self.profile.base_dn.clone();
        self.filter = "(objectClass=*)".into();
        self.attrs = "cn".into();
        self.scope = 2;
        self.quick_search.clear();
        self.last_quick_filter.clear();
        self.tls_capture = None;
        self.schema.clear();
        self.parsed_schema = Default::default();
        self.sidebar = Default::default();
        self.entry_inspector = Default::default();
        self.report_modal = None;
        self.batch_modal = None;
        self.diff_modal = None;
        self.connection_details_open = true;
        self.connection_popover_open = false;
        // Fresh tab: empty transfer buffers, credential export off, empty audit/viewers.
        self.transfer.clear();
        self.file.clear();
        self.include_credentials = false;
        self.export_dialog = None;
        self.audit.clear();
        self.certificate_viewer = None;
        self.ldif_diagnostics.clear();
    }

    fn swap_active_with_parked(&mut self, parked: &mut ParkedSession) {
        std::mem::swap(&mut self.active_tab_id, &mut parked.id);
        std::mem::swap(&mut self.worker, &mut parked.worker);
        std::mem::swap(&mut self.generation, &mut parked.generation);
        std::mem::swap(&mut self.busy, &mut parked.busy);
        std::mem::swap(&mut self.connected, &mut parked.connected);
        std::mem::swap(&mut self.profile, &mut parked.profile);
        std::mem::swap(&mut self.password, &mut parked.password);
        std::mem::swap(&mut self.remember, &mut parked.remember);
        std::mem::swap(&mut self.roots, &mut parked.roots);
        std::mem::swap(&mut self.pages, &mut parked.pages);
        std::mem::swap(&mut self.release, &mut parked.release);
        std::mem::swap(&mut self.active_page, &mut parked.active_page);
        std::mem::swap(&mut self.selected, &mut parked.selected);
        std::mem::swap(&mut self.pending_read, &mut parked.pending_read);
        std::mem::swap(&mut self.pending, &mut parked.pending);
        std::mem::swap(&mut self.expected, &mut parked.expected);
        std::mem::swap(&mut self.expected_entries, &mut parked.expected_entries);
        std::mem::swap(&mut self.preview, &mut parked.preview);
        std::mem::swap(
            &mut self.destructive_confirmed,
            &mut parked.destructive_confirmed,
        );
        std::mem::swap(&mut self.base, &mut parked.base);
        std::mem::swap(&mut self.filter, &mut parked.filter);
        std::mem::swap(&mut self.attrs, &mut parked.attrs);
        std::mem::swap(&mut self.scope, &mut parked.scope);
        std::mem::swap(&mut self.quick_search, &mut parked.quick_search);
        std::mem::swap(&mut self.last_quick_filter, &mut parked.last_quick_filter);
        std::mem::swap(&mut self.tls_capture, &mut parked.tls_capture);
        std::mem::swap(&mut self.schema, &mut parked.schema);
        std::mem::swap(&mut self.parsed_schema, &mut parked.parsed_schema);
        std::mem::swap(&mut self.sidebar, &mut parked.sidebar);
        std::mem::swap(&mut self.entry_inspector, &mut parked.entry_inspector);
        std::mem::swap(&mut self.status, &mut parked.status);
        std::mem::swap(&mut self.status_severity, &mut parked.status_severity);
        std::mem::swap(&mut self.transfer, &mut parked.transfer);
        std::mem::swap(&mut self.file, &mut parked.file);
        std::mem::swap(
            &mut self.include_credentials,
            &mut parked.include_credentials,
        );
        std::mem::swap(&mut self.export_dialog, &mut parked.export_dialog);
        std::mem::swap(&mut self.audit, &mut parked.audit);
        std::mem::swap(&mut self.certificate_viewer, &mut parked.certificate_viewer);
        self.report_modal = None;
        self.batch_modal = None;
        self.diff_modal = None;
        self.ldif_diagnostics.clear();
    }
}

fn tab_title(profile: &Profile, connected: bool) -> String {
    let name = if profile.name.trim().is_empty() {
        "Connection"
    } else {
        profile.name.trim()
    };
    if connected {
        name.to_string()
    } else {
        format!("{name} (idle)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_title_marks_idle() {
        let p = Profile {
            name: "Lab".into(),
            ..Profile::default()
        };
        assert_eq!(tab_title(&p, true), "Lab");
        assert_eq!(tab_title(&p, false), "Lab (idle)");
    }

    #[test]
    fn max_tabs_is_bounded() {
        const { assert!(MAX_CONNECTION_TABS >= 2) };
        const { assert!(MAX_CONNECTION_TABS <= 8) };
    }
}
