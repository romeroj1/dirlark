//! Right-side draft review drawer for Prototype 1.
use super::theme;
use crate::ldif::{AttributeChange, Change};
use crate::model::Entry;
use eframe::egui;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    ReviewApply,
    Discard,
    ConfirmDiscard,
    KeepDraft,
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
    ui.heading("Draft");
    ui.small(format!("Target profile: {}", data.profile_name));
    ui.separator();
    egui::ScrollArea::vertical()
        .id_salt("draft-drawer-scroll")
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
                            if let Some(before) =
                                data.expected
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
                                        "+ {}",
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
