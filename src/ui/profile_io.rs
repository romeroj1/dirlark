//! Workbench settings JSON import / export (profiles + preferences; no secrets).
use super::Workspace;
use super::saved_items::ExportDialog;
use crate::profiles::{
    self, SETTINGS_CREDENTIALS_WARNING, SETTINGS_EXPORT_FORMAT, WorkbenchPreferences,
};
use eframe::egui;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    Export,
    Import,
}

#[derive(Clone, Debug)]
pub struct State {
    pub mode: Mode,
    pub include_saved_items: bool,
    pub include_preferences: bool,
    pub text: String,
    pub load_path: String,
    pub status: Option<String>,
    pub error: Option<String>,
    pub credentials_warning: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            mode: Mode::Export,
            include_saved_items: true,
            include_preferences: true,
            text: String::new(),
            load_path: "~/Downloads/dirlark-settings.json".into(),
            status: None,
            error: None,
            credentials_warning: None,
        }
    }
}

impl Workspace {
    fn current_workbench_preferences(&self) -> WorkbenchPreferences {
        WorkbenchPreferences {
            theme: super::theme_name(self.appearance),
            page_size: Some(self.page_size),
            default_attrs: Some(self.attrs.clone()),
            operation_log_open: Some(self.operation_log_open),
            show_search_results_in_main: Some(self.show_search_results_in_main),
            sidebar_collapsed: Some(self.sidebar.collapsed),
            sidebar_mode: Some(match self.sidebar.mode {
                super::sidebar_view::SidebarMode::Browse => "browse".into(),
                super::sidebar_view::SidebarMode::Search => "search".into(),
            }),
            sidebar_layout: Some(match self.sidebar.layout {
                super::sidebar_view::ListLayout::Tree => "tree".into(),
                super::sidebar_view::ListLayout::Flat => "flat".into(),
            }),
        }
    }

    fn refresh_settings_export(&self, state: &mut State) {
        let preferences = self.current_workbench_preferences();
        let result = if state.include_preferences {
            profiles::export_settings_json(&self.profiles, &preferences, state.include_saved_items)
        } else {
            profiles::export_profiles_json(&self.profiles, state.include_saved_items)
        };
        match result {
            Ok(text) => {
                state.text = text;
                state.error = None;
                state.credentials_warning = None;
                let kind = if state.include_preferences {
                    SETTINGS_EXPORT_FORMAT
                } else {
                    "dirlark.profiles"
                };
                state.status = Some(format!(
                    "Exported {} profile(s) as {kind}; passwords are never included",
                    self.profiles.len()
                ));
            }
            Err(err) => {
                state.error = Some(err);
                state.status = None;
            }
        }
    }

    fn apply_imported_preferences(&mut self, ctx: &egui::Context, prefs: &WorkbenchPreferences) {
        if let Some(theme) = prefs.theme.as_deref() {
            match theme {
                "dark" => {
                    self.appearance = egui::ThemePreference::Dark;
                    ctx.set_theme(self.appearance);
                }
                "light" => {
                    self.appearance = egui::ThemePreference::Light;
                    ctx.set_theme(self.appearance);
                }
                _ => {}
            }
        }
        if let Some(size) = prefs.page_size {
            self.page_size = size;
        }
        if let Some(attrs) = &prefs.default_attrs {
            self.attrs = attrs.clone();
        }
        if let Some(open) = prefs.operation_log_open {
            self.operation_log_open = open;
        }
        if let Some(show) = prefs.show_search_results_in_main {
            self.show_search_results_in_main = show;
        }
        if let Some(collapsed) = prefs.sidebar_collapsed {
            self.sidebar.collapsed = collapsed;
        }
        if let Some(mode) = prefs.sidebar_mode.as_deref() {
            match mode {
                "browse" => self
                    .sidebar
                    .set_mode(super::sidebar_view::SidebarMode::Browse),
                "search" => self
                    .sidebar
                    .set_mode(super::sidebar_view::SidebarMode::Search),
                _ => {}
            }
        }
        if let Some(layout) = prefs.sidebar_layout.as_deref() {
            self.sidebar.layout = match layout {
                "flat" => super::sidebar_view::ListLayout::Flat,
                _ => super::sidebar_view::ListLayout::Tree,
            };
        }
    }

    pub(super) fn open_profile_export(&mut self) {
        let mut state = State {
            mode: Mode::Export,
            ..State::default()
        };
        self.refresh_settings_export(&mut state);
        self.profile_io_modal = Some(state);
    }

    pub(super) fn open_profile_import(&mut self) {
        self.profile_io_modal = Some(State {
            mode: Mode::Import,
            ..State::default()
        });
    }

    pub(super) fn profile_io_window(&mut self, ctx: &egui::Context) {
        let Some(mut state) = self.profile_io_modal.take() else {
            return;
        };
        let mut close = false;
        let mut do_import = false;
        let mut refresh_export = false;
        let mut open_save_dialog = false;
        let mut load_file = false;
        egui::Modal::new(egui::Id::unique("profile-io")).show(ctx, |ui| {
            ui.set_width(super::theme::clamp_modal_width(ctx, 720.0));
            let title = match state.mode {
                Mode::Export => "Export settings",
                Mode::Import => "Import settings",
            };
            if super::theme::modal_header(ui, title) {
                close = true;
            }
            ui.label(
                "JSON carries connection profiles, saved searches, bookmarks, and optional workbench preferences. OS keychain passwords are never exported or imported.",
            );
            ui.separator();
            ui.horizontal(|ui| {
                if ui
                    .selectable_label(state.mode == Mode::Export, "Export")
                    .clicked()
                {
                    state.mode = Mode::Export;
                    refresh_export = true;
                }
                if ui
                    .selectable_label(state.mode == Mode::Import, "Import")
                    .clicked()
                {
                    state.mode = Mode::Import;
                    state.text.clear();
                    state.status = None;
                    state.error = None;
                    state.credentials_warning = None;
                }
            });
            if state.mode == Mode::Export {
                if ui
                    .checkbox(
                        &mut state.include_saved_items,
                        "Include saved searches and bookmarks",
                    )
                    .changed()
                {
                    refresh_export = true;
                }
                if ui
                    .checkbox(
                        &mut state.include_preferences,
                        "Include workbench preferences (theme, page size, attrs, sidebar/log defaults)",
                    )
                    .changed()
                {
                    refresh_export = true;
                }
            }
            let json_max_height = (ctx.content_rect().height() - 280.0).clamp(160.0, 360.0);
            egui::ScrollArea::vertical()
                .max_height(json_max_height)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut state.text)
                            .code_editor()
                            .desired_width(f32::INFINITY)
                            .desired_rows(16),
                    );
                });
            if state.mode == Mode::Import {
                ui.label(
                    egui::RichText::new("Load from file")
                        .small()
                        .color(super::theme::colors(ui).muted),
                );
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut state.load_path)
                            .hint_text("~/Downloads/dirlark-settings.json")
                            .desired_width(f32::INFINITY),
                    );
                    if ui.button("Load file…").clicked() {
                        load_file = true;
                    }
                });
            }
            if let Some(err) = &state.error {
                ui.colored_label(super::theme::colors(ui).error, err);
            } else if let Some(ok) = &state.status {
                ui.label(ok);
            }
            if let Some(warn) = &state.credentials_warning {
                ui.colored_label(super::theme::colors(ui).warning, warn);
            }
            ui.horizontal_wrapped(|ui| {
                if state.mode == Mode::Export {
                    if ui.button("Copy JSON").clicked() {
                        ctx.copy_text(state.text.clone());
                        state.status = Some("Copied settings JSON to clipboard".into());
                    }
                    if ui
                        .button("Save to file…")
                        .on_hover_text("Write a new dirlark-settings.json (never overwrites)")
                        .clicked()
                        && !state.text.trim().is_empty()
                    {
                        open_save_dialog = true;
                    }
                } else if super::theme::primary(ui, "Import into workspace", !state.text.trim().is_empty())
                    .clicked()
                {
                    do_import = true;
                }
                if ui.button("Close").clicked() {
                    close = true;
                }
            });
        });
        if refresh_export {
            self.refresh_settings_export(&mut state);
        }
        if load_file {
            match crate::model::expand_local_path(&state.load_path)
                .and_then(|path| profiles::read_settings_file(&path))
            {
                Ok(text) => {
                    state.text = text;
                    state.error = None;
                    state.credentials_warning = Some(SETTINGS_CREDENTIALS_WARNING.into());
                    state.status = Some("Loaded settings file; review JSON then Import".into());
                }
                Err(err) => {
                    state.error = Some(err);
                    state.status = None;
                }
            }
        }
        if open_save_dialog {
            let bytes = state.text.len();
            let summary = format!(
                "Settings JSON · {bytes} byte(s) · passwords omitted · create a new file only"
            );
            self.export_dialog = Some(ExportDialog::new(
                state.text.clone(),
                "Settings JSON",
                "dirlark-settings.json",
                summary,
            ));
        }
        if do_import {
            match profiles::import_settings_json(&state.text) {
                Ok(imported) => {
                    let count = imported.profiles.len();
                    let live_id = self.profile.id;
                    let live_frozen = self.connected || self.busy;
                    let live_snapshot = live_frozen.then(|| self.profile.clone());
                    let had_preferences = imported.preferences.is_some();
                    profiles::merge_imported_profiles(&mut self.profiles, imported.profiles);
                    if let Some(prefs) = &imported.preferences {
                        self.apply_imported_preferences(ctx, prefs);
                    }
                    if let Some(path) = &self.path {
                        match profiles::save_with_theme(
                            path,
                            &self.profiles,
                            super::theme_name(self.appearance).as_deref(),
                        ) {
                            Ok(()) => {
                                state.status = Some(format!(
                                    "Imported {count} profile(s){}; no passwords stored",
                                    if had_preferences {
                                        " and workbench preferences"
                                    } else {
                                        ""
                                    }
                                ));
                                state.error = None;
                                state.credentials_warning =
                                    Some(SETTINGS_CREDENTIALS_WARNING.into());
                                self.note(format!(
                                    "Imported {count} connection profile(s) without secrets"
                                ));
                            }
                            Err(err) => {
                                state.error = Some(err);
                            }
                        }
                    } else {
                        state.status = Some(format!(
                            "Imported {count} profile(s) into memory (no profiles path to persist)"
                        ));
                        state.credentials_warning = Some(SETTINGS_CREDENTIALS_WARNING.into());
                        self.note(format!(
                            "Imported {count} connection profile(s) without secrets"
                        ));
                    }
                    if let Some(live) = live_snapshot {
                        // Connected/busy: never overwrite active transport identity or Worker.
                        self.profile = live;
                        if self.profiles.iter().any(|p| p.id == live_id) {
                            self.note(
                                "Live connection kept its endpoint/bind/TLS; disconnect to adopt imported transport settings"
                                    .into(),
                            );
                        }
                    } else if let Some(updated) =
                        self.profiles.iter().find(|p| p.id == self.profile.id)
                    {
                        self.profile = updated.clone();
                    }
                    // Parked tabs keep their own Profile copies; library rows updated only.
                }
                Err(err) => {
                    state.error = Some(err);
                    state.status = None;
                    state.credentials_warning = None;
                }
            }
        }
        if !close {
            self.profile_io_modal = Some(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Profile;

    #[test]
    fn export_state_defaults_safe() {
        let state = State::default();
        assert_eq!(state.mode, Mode::Export);
        assert!(state.include_saved_items);
        assert!(state.include_preferences);
        let prefs = WorkbenchPreferences {
            theme: Some("dark".into()),
            page_size: Some(100),
            ..Default::default()
        };
        let json = profiles::export_settings_json(&[Profile::default()], &prefs, true).unwrap();
        assert!(json.contains(SETTINGS_EXPORT_FORMAT));
        assert!(!json.to_ascii_lowercase().contains("\"password\":"));
    }
}
