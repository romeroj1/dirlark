//! Profile-scoped saved queries, bookmarks, and explicit local export.
use super::Workspace;
use crate::{model::SavedSearch, page_cache::Key};
use eframe::egui;

/// State for the "Save export" modal (CSV, schema, and LDIF/DSML drafts).
#[derive(Clone, Debug)]
pub struct ExportDialog {
    pub path: String,
    pub text: String,
    pub format_label: String,
    pub suggested_name: String,
    pub summary: String,
    pub error: Option<String>,
    pub status: Option<String>,
    pub focus_requested: bool,
}

impl ExportDialog {
    pub fn new(
        text: String,
        format_label: impl Into<String>,
        suggested_name: impl Into<String>,
        summary: impl Into<String>,
    ) -> Self {
        let suggested_name = suggested_name.into();
        Self {
            path: format!("~/Downloads/{suggested_name}"),
            text,
            format_label: format_label.into(),
            suggested_name,
            summary: summary.into(),
            error: None,
            status: None,
            focus_requested: true,
        }
    }
}

impl Workspace {
    pub(super) fn cached_search_columns(&self, entries: &[crate::model::Entry]) -> Vec<String> {
        let attributes = self
            .pages
            .get(&Key::Search)
            .map(|page| page.query.attrs.clone())
            .unwrap_or_else(|| {
                self.attrs
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            });
        crate::export::search_columns(&attributes, entries)
    }

    pub(super) fn export_cached_csv(&mut self) {
        let entries = self
            .pages
            .entries(&Key::Search)
            .into_iter()
            .map(|(_, entry)| entry.clone())
            .collect::<Vec<_>>();
        let columns = self.cached_search_columns(&entries);
        let rows = entries.len();
        let cols = columns.len();
        match crate::export::entries_to_csv(
            &entries,
            &crate::export::CsvOptions {
                columns,
                include_credentials: false,
            },
        ) {
            Ok(text) => {
                self.export_dialog = Some(ExportDialog::new(
                    text,
                    "CSV",
                    "dirlark-search.csv",
                    format!(
                        "CSV · {rows} cached row(s), {cols} column(s) · credentials masked · unfetched pages excluded"
                    ),
                ));
            }
            Err(message) => self.fail(message),
        }
    }

    /// Open the Save export modal for the current LDIF/DSML transfer draft.
    pub(super) fn open_transfer_export_dialog(&mut self) {
        if self.transfer.trim().is_empty() {
            self.fail("Draft is empty; nothing to save".into());
            return;
        }
        let trimmed = self.transfer.trim_start();
        let (format_label, suggested_name) = if trimmed.starts_with("<?xml")
            || trimmed.starts_with("<batchRequest")
            || trimmed.starts_with("<dsml:")
        {
            ("DSML", "dirlark-export.xml")
        } else {
            ("LDIF", "dirlark-export.ldif")
        };
        let bytes = self.transfer.len();
        let mut dialog = ExportDialog::new(
            self.transfer.clone(),
            format_label,
            suggested_name,
            format!("{format_label} · {bytes} byte(s) · create a new file only"),
        );
        if !self.file.trim().is_empty() {
            dialog.path = self.file.clone();
        }
        self.export_dialog = Some(dialog);
    }

    pub(super) fn persist_saved_items(&mut self) -> bool {
        let Some(path) = &self.path else {
            self.fail("Profile file unavailable; original data is preserved".into());
            return false;
        };
        let mut profiles = self.profiles.clone();
        if let Some(saved) = profiles.iter_mut().find(|p| p.id == self.profile.id) {
            // Saving a query must not implicitly commit edited endpoint/credential settings.
            saved.saved_searches = self.profile.saved_searches.clone();
            saved.bookmarks = self.profile.bookmarks.clone();
        } else {
            self.fail("Save the connection profile before saving searches or bookmarks".into());
            return false;
        }
        match crate::profiles::save_with_theme(
            path,
            &profiles,
            super::theme_name(self.appearance).as_deref(),
        ) {
            Ok(()) => {
                self.profiles = profiles;
                true
            }
            Err(message) => {
                self.fail(message);
                false
            }
        }
    }

    pub(super) fn save_current_search(&mut self) -> bool {
        let name = self.saved_search_name.trim();
        if name.is_empty() || name.len() > 128 || self.profile.saved_searches.len() >= 100 {
            self.fail("Use a search name of 1–128 bytes; maximum 100 saved searches".into());
            return false;
        }
        if let Err(err) = super::sidebar_view::validate_filter(&self.filter) {
            self.fail(err.log_detail);
            return false;
        }
        if self.filter.trim().is_empty()
            || !crate::model::bounded_filter(&self.filter)
            || self.base.len() > 4096
            || self.attrs.len() > 4096
        {
            self.fail("Use a valid bounded search before saving".into());
            return false;
        }
        if crate::audit_log::sensitive_filter(&self.filter) {
            self.fail("Credential filters cannot be saved".into());
            return false;
        }
        let old = self.profile.saved_searches.clone();
        self.profile.saved_searches.push(SavedSearch {
            name: name.into(),
            base: self.base.clone(),
            filter: self.filter.clone(),
            attrs: self.attrs.clone(),
            scope: self.scope,
            policy: self.profile.request_policy,
        });
        if !self.persist_saved_items() {
            self.profile.saved_searches = old;
            return false;
        }
        self.saved_search_name.clear();
        self.note("Search saved to this profile".into());
        true
    }

    pub(super) fn apply_saved_search(&mut self, index: usize) {
        if let Some(saved) = self.profile.saved_searches.get(index).cloned() {
            self.base = saved.base;
            self.filter = saved.filter;
            self.attrs = saved.attrs;
            self.scope = saved.scope.min(2);
            self.profile.request_policy = saved.policy;
            self.quick_search.clear();
            self.last_quick_filter.clear();
            self.sidebar
                .set_mode(super::sidebar_view::SidebarMode::Search);
            self.note("Saved search loaded; click Search to run".into());
        }
    }

    pub(super) fn add_bookmark(&mut self, dn: String) -> bool {
        if dn.len() > 4096
            || crate::dn::components(&dn).is_err()
            || self.profile.bookmarks.len() >= 100
        {
            self.fail("Choose a valid DN; maximum 100 bookmarks".into());
            return false;
        }
        if self.profile.bookmarks.contains(&dn) {
            return true;
        }
        self.profile.bookmarks.push(dn);
        if !self.persist_saved_items() {
            self.profile.bookmarks.pop();
            return false;
        }
        true
    }

    /// Paint saved searches / bookmarks. Caller gates collapsed / Search mode.
    pub(super) fn saved_items(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Saved searches and bookmarks", |ui| {
            ui.add_enabled_ui(!self.busy, |ui| {
                super::field(ui, "Search name", &mut self.saved_search_name);
                let name_ok = !self.saved_search_name.trim().is_empty();
                let filter_ok = crate::model::bounded_filter(&self.filter);
                let can_save = name_ok && filter_ok;
                let save_hint = if !name_ok {
                    "Enter a search name"
                } else if !filter_ok {
                    "Fix the LDAP filter before saving"
                } else {
                    ""
                };
                let save_response =
                    ui.add_enabled(can_save, egui::Button::new("Save current search"));
                let save_response = if save_hint.is_empty() {
                    save_response
                } else {
                    save_response.on_disabled_hover_text(save_hint)
                };
                if save_response.clicked() {
                    self.save_current_search();
                }
            });

            egui::ScrollArea::vertical()
                .id_salt("saved-items")
                .max_height(180.0)
                .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::AlwaysVisible)
                .show(ui, |ui| {
                    ui.add_enabled_ui(!self.busy, |ui| {
                        let mut apply = None;
                        let mut remove = None;
                        for (index, search) in self.profile.saved_searches.iter().enumerate() {
                            ui.push_id(("saved-search", index), |ui| {
                                ui.horizontal(|ui| {
                                    if ui.button(&search.name).clicked() {
                                        apply = Some(index);
                                    }
                                    if ui.small_button("Delete").clicked() {
                                        remove = Some(index);
                                    }
                                })
                            });
                        }
                        if let Some(index) = apply {
                            self.apply_saved_search(index);
                        }
                        if let Some(index) = remove {
                            let old = self.profile.saved_searches.clone();
                            self.profile.saved_searches.remove(index);
                            if !self.persist_saved_items() {
                                self.profile.saved_searches = old;
                            }
                        }
                        ui.separator();
                        if ui
                            .add_enabled(
                                self.selected.is_some(),
                                egui::Button::new("Bookmark selected DN"),
                            )
                            .clicked()
                            && let Some(entry) = &self.selected
                        {
                            self.add_bookmark(entry.dn.clone());
                        }
                        let mut jump = None;
                        let mut remove = None;
                        for (index, dn) in self.profile.bookmarks.iter().enumerate() {
                            ui.push_id(("bookmark", index), |ui| {
                                ui.horizontal(|ui| {
                                    if ui.add(egui::Button::new(dn).truncate()).clicked() {
                                        jump = Some(dn.clone());
                                    }
                                    if ui.small_button("Remove").clicked() {
                                        remove = Some(index);
                                    }
                                })
                            });
                        }
                        if let Some(dn) = jump {
                            self.send(crate::directory::Request::Read(dn));
                        }
                        if let Some(index) = remove {
                            let old = self.profile.bookmarks.clone();
                            self.profile.bookmarks.remove(index);
                            if !self.persist_saved_items() {
                                self.profile.bookmarks = old;
                            }
                        }
                    });
                });
        });
    }

    pub(super) fn export_window(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.export_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut saved = false;
        let mut do_save = false;
        let mut do_copy = false;

        let response = egui::Modal::new(egui::Id::unique("save-export")).show(ctx, |ui| {
            ui.set_width(super::theme::clamp_modal_width(ctx, 520.0));
            if super::theme::modal_header(ui, "Save export") {
                open = false;
            }
            ui.separator();
            ui.label("Choose a new file. Existing files are never overwritten.");
            ui.label(egui::RichText::new(&dialog.format_label).strong());
            ui.small(&dialog.summary);
            ui.label(
                egui::RichText::new("File path")
                    .small()
                    .color(super::theme::colors(ui).muted),
            );
            let path_edit = ui.add(
                egui::TextEdit::singleline(&mut dialog.path)
                    .id(egui::Id::unique("save-export-path"))
                    .hint_text(format!("~/Downloads/{}", dialog.suggested_name))
                    .desired_width(f32::INFINITY),
            );
            if dialog.focus_requested {
                path_edit.request_focus();
                dialog.focus_requested = false;
            }
            if path_edit.changed() {
                dialog.error = None;
                dialog.status = None;
            }
            let can_save = !dialog.path.trim().is_empty();
            if path_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && can_save {
                do_save = true;
            }
            ui.small(format!("{} bytes", dialog.text.len()));
            if let Some(err) = &dialog.error {
                ui.colored_label(super::theme::colors(ui).error, err);
            } else if let Some(ok) = &dialog.status {
                ui.label(ok);
            }
            ui.horizontal_wrapped(|ui| {
                if super::theme::primary(ui, "Save", can_save).clicked() {
                    do_save = true;
                }
                if ui.button("Copy").clicked() {
                    do_copy = true;
                }
                if ui.button("Cancel").clicked() {
                    open = false;
                }
            });
        });
        if response.should_close() {
            open = false;
        }
        if do_copy {
            ctx.copy_text(dialog.text.clone());
            dialog.status = Some("Copied export to clipboard".into());
            dialog.error = None;
        }
        if do_save {
            match crate::model::expand_local_path(&dialog.path)
                .and_then(|path| write_export(&path, &dialog.text))
            {
                Ok(()) => {
                    self.note("Export saved".into());
                    saved = true;
                    open = false;
                }
                Err(message) => {
                    dialog.error = Some(message);
                    dialog.status = None;
                }
            }
        }
        if open && !saved {
            self.export_dialog = Some(dialog);
        }
    }
}

pub(super) fn write_export(path: &std::path::Path, text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path).and_then(|mut file| {
        file.write_all(text.as_bytes())?;
        file.sync_all()
    }) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(
            "Cannot create file: file already exists (existing files are never overwritten)".into(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(
            "Cannot create file: parent folder does not exist; check the file path".into(),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            Err("Cannot create file: permission denied (folder is not writable)".into())
        }
        Err(_) => Err(
            "Cannot create file; enter a full file path in a writable folder (existing files are never overwritten)"
                .into(),
        ),
    }
}
