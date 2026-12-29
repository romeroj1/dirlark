//! Right-side draft review drawer for Prototype 1.
use super::{icons, theme};
use crate::ldif::{AttributeChange, Change};
use crate::model::Entry;
use eframe::egui;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    ReviewApply,
    Discard,
    ConfirmDiscard,
    KeepDraft,
    Close,
}

pub struct Data<'a> {
    pub pending: &'a [Change],
    pub expected: Option<&'a Entry>,
    pub profile_name: &'a str,
    pub discard_armed: bool,
    pub attribute_display: fn(&str, &[u8]) -> String,
}

pub fn show(ui: &mut egui::Ui, data: Data<'_>) -> Vec<Action> {
    let mut actions = Vec::new();
    let palette = theme::colors(ui);

    // Header with explicit Close (Cmd+D also toggles the drawer).
    egui::Sides::new().show(
        ui,
        |ui| {
            ui.heading("Draft");
        },
        |ui| {
            if ui
                .small_button(icons::Icon::Close.text("Close"))
                .on_hover_text("Close draft drawer")
                .clicked()
            {
                actions.push(Action::Close);
            }
        },
    );
    ui.small(format!("Target profile: {}", data.profile_name));
    ui.separator();

    // Reserve space for the pinned footer so the scroll body never clips actions.
    let footer_reserve = 72.0;
    let body_height = (ui.available_height() - footer_reserve).max(80.0);
    egui::ScrollArea::vertical()
        .id_salt("draft-drawer-scroll")
        .max_height(body_height)
        .auto_shrink([false, false])
        .show(ui, |ui| {
            if data.pending.is_empty() {
                ui.label("No staged changes.");
                return;
            }
            for change in data.pending {
                match change {
                    Change::Add(entry) => {
                        ui.colored_label(palette.accent, "ADD");
                        ui.label(egui::RichText::new(&entry.dn).monospace());
                    }
                    Change::Delete(dn) => {
                        ui.colored_label(palette.error, "DELETE");
                        ui.label(egui::RichText::new(dn).monospace());
                    }
                    Change::ModDn {
                        dn,
                        new_rdn,
                        new_superior,
                        delete_old_rdn,
                        ..
                    } => {
                        ui.colored_label(palette.warning, "RENAME / MOVE");
                        ui.label(format!("Before: {dn}"));
                        if let Ok(target) = crate::dn::renamed(dn, new_rdn, new_superior.as_deref())
                        {
                            ui.label(format!("After: {target}"));
                        }
                        ui.label(format!("Delete old RDN: {delete_old_rdn}"));
                    }
                    Change::Modify { dn, changes } => {
                        ui.colored_label(palette.warning, "MODIFY");
                        ui.label(egui::RichText::new(dn).monospace());
                        for change in changes {
                            let (label, name, values) = match change {
                                AttributeChange::Add(name, values) => ("+", name, values),
                                AttributeChange::Replace(name, values) => ("~", name, values),
                                AttributeChange::Delete(name, values) => ("−", name, values),
                            };
                            ui.label(format!("{label} {name}"));
                            if matches!(change, AttributeChange::Replace(..))
                                && let Some(before) = data
                                    .expected
                                    .filter(|entry| entry.dn == *dn)
                                    .and_then(|entry| {
                                        entry.attrs.iter().find(|(attribute, _)| {
                                            attribute.eq_ignore_ascii_case(name)
                                        })
                                    })
                            {
                                for value in before.1 {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "− {}",
                                            (data.attribute_display)(name, value)
                                        ))
                                        .monospace()
                                        .background_color(egui::Color32::from_rgba_unmultiplied(
                                            180, 60, 60, 40,
                                        )),
                                    );
                                }
                            }
                            for value in values {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{label} {}",
                                        (data.attribute_display)(name, value)
                                    ))
                                    .monospace()
                                    .background_color(
                                        egui::Color32::from_rgba_unmultiplied(40, 140, 80, 40),
                                    ),
                                );
                            }
                        }
                    }
                }
                ui.separator();
            }
        });

    // Pinned footer — always reachable below the scroll body.
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        if ui.button("Review and apply…").clicked() {
            actions.push(Action::ReviewApply);
        }
        if data.discard_armed {
            if ui
                .button(format!("Confirm discard {} writes", data.pending.len()))
                .clicked()
            {
                actions.push(Action::ConfirmDiscard);
            }
            if ui.button("Keep draft").clicked() {
                actions.push(Action::KeepDraft);
            }
        } else if ui.button("Discard draft").clicked() {
            actions.push(Action::Discard);
        }
    });
    if data
        .pending
        .iter()
        .any(|change| matches!(change, Change::Delete(_)))
    {
        ui.colored_label(
            palette.error,
            "Contains deletes · the review dialog requires explicit confirmation.",
        );
    }
    actions
}
