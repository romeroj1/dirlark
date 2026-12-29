//! Connection profile JSON import / export (no secrets).
use super::Workspace;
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
    pub text: String,
    pub status: Option<String>,
    pub error: Option<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            mode: Mode::Export,
            include_saved_items: true,
            text: String::new(),
            status: None,
            error: None,
        }
    }
}

impl Workspace {
    pub(super) fn open_profile_export(&mut self) {
        let mut state = State {
            mode: Mode::Export,
            ..State::default()
        };
        match crate::profiles::export_profiles_json(&self.profiles, true) {
            Ok(text) => {
                state.text = text;
                state.status = Some(format!(
                    "Exported {} profile(s); passwords are never included",
                    self.profiles.len()
                ));
            }
            Err(err) => state.error = Some(err),
        }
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
        egui::Modal::new(egui::Id::unique("profile-io")).show(ctx, |ui| {
            ui.set_width(super::theme::clamp_modal_width(ctx, 720.0));
            let title = match state.mode {
                Mode::Export => "Export connection profiles",
                Mode::Import => "Import connection profiles",
            };
            if super::theme::modal_header(ui, title) {
                close = true;
            }
            ui.label("JSON only carries non-secret Profile fields. OS keychain passwords are never exported or imported.");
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
                }
            });
            if state.mode == Mode::Export
                && ui
                    .checkbox(
                        &mut state.include_saved_items,
                        "Include saved searches and bookmarks",
                    )
                    .changed()
            {
                refresh_export = true;
            }
            ui.add(
                egui::TextEdit::multiline(&mut state.text)
                    .code_editor()
                    .desired_width(f32::INFINITY)
                    .desired_rows(16),
            );
            if let Some(err) = &state.error {
                ui.colored_label(super::theme::colors(ui).error, err);
            } else if let Some(ok) = &state.status {
                ui.label(ok);
            }
            ui.horizontal_wrapped(|ui| {
                if state.mode == Mode::Export {
                    if ui.button("Copy JSON").clicked() {
                        ctx.copy_text(state.text.clone());
                        state.status = Some("Copied profile JSON to clipboard".into());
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
            match crate::profiles::export_profiles_json(&self.profiles, state.include_saved_items) {
                Ok(text) => {
                    state.text = text;
                    state.error = None;
                    state.status = Some(format!(
                        "Exported {} profile(s); passwords are never included",
                        self.profiles.len()
                    ));
                }
                Err(err) => {
                    state.error = Some(err);
                    state.status = None;
                }
            }
        }
        if do_import {
            match crate::profiles::import_profiles_json(&state.text) {
                Ok(imported) => {
                    let count = imported.len();
                    let live_id = self.profile.id;
                    let live_frozen = self.connected || self.busy;
                    let live_snapshot = live_frozen.then(|| self.profile.clone());
                    crate::profiles::merge_imported_profiles(&mut self.profiles, imported);
                    if let Some(path) = &self.path {
                        match crate::profiles::save_with_theme(
                            path,
                            &self.profiles,
                            super::theme_name(self.appearance).as_deref(),
                        ) {
                            Ok(()) => {
                                state.status = Some(format!(
                                    "Imported {count} profile(s); no passwords stored"
                                ));
                                state.error = None;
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
        let json = crate::profiles::export_profiles_json(&[Profile::default()], true).unwrap();
        assert!(!json.to_ascii_lowercase().contains("\"password\":"));
    }
}
