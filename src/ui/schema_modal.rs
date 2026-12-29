//! Shared modal shell for the read-only schema browser.

use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool, content: impl FnOnce(&mut egui::Ui)) {
    if !*open {
        return;
    }
    let response = egui::Modal::new(egui::Id::unique("schema-modal")).show(ctx, |ui| {
        ui.set_width(super::theme::clamp_modal_width(ctx, 780.0));
        ui.set_height(super::theme::clamp_modal_height(ctx, 520.0));
        if super::theme::modal_header(ui, super::icons::Icon::Schema.text("Schema browser")) {
            *open = false;
        }
        ui.separator();
        content(ui);
    });
    if response.should_close() {
        *open = false;
    }
    if *open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
    }
}

pub fn structured(ui: &mut egui::Ui, schema: &crate::schema_parser::Schema, filter: &str) {
    let needle = filter.to_ascii_lowercase();
    egui::ScrollArea::vertical()
        .id_salt("structured-schema")
        .show(ui, |ui| {
            ui.collapsing(
                format!("ObjectClasses ({})", schema.object_classes.len()),
                |ui| {
                    for item in &schema.object_classes {
                        let title = format!("{} {}", item.names.join(", "), item.oid);
                        if !format!(
                            "{title} {:?} {:?} {:?}",
                            item.superiors, item.must, item.may
                        )
                        .to_ascii_lowercase()
                        .contains(&needle)
                        {
                            continue;
                        }
                        ui.collapsing(title, |ui| {
                            ui.label(format!(
                                "Kind: {:?} · SUP: {}",
                                item.kind,
                                item.superiors.join(", ")
                            ));
                            ui.label(format!("MUST: {}", item.must.join(", ")));
                            ui.label(format!("MAY: {}", item.may.join(", ")));
                            if let Some(desc) = &item.desc {
                                ui.label(desc);
                            }
                        });
                    }
                },
            );
            ui.collapsing(
                format!("AttributeTypes ({})", schema.attribute_types.len()),
                |ui| {
                    for item in &schema.attribute_types {
                        let title = format!("{} {}", item.names.join(", "), item.oid);
                        if !format!("{title} {:?}", item.syntax)
                            .to_ascii_lowercase()
                            .contains(&needle)
                        {
                            continue;
                        }
                        ui.collapsing(title, |ui| {
                            ui.label(format!(
                                "Syntax: {} · Single-value: {}",
                                item.syntax.as_deref().unwrap_or("inherited"),
                                item.single_value
                            ));
                            ui.label(format!("SUP: {}", item.superior.as_deref().unwrap_or("—")));
                            if let Some(desc) = &item.desc {
                                ui.label(desc);
                            }
                        });
                    }
                },
            );
            ui.collapsing(format!("Syntaxes ({})", schema.ldap_syntaxes.len()), |ui| {
                for item in &schema.ldap_syntaxes {
                    let text = format!("{} {}", item.oid, item.desc.as_deref().unwrap_or(""));
                    if text.to_ascii_lowercase().contains(&needle) {
                        ui.label(text);
                    }
                }
            });
            ui.collapsing(
                format!("MatchingRules ({})", schema.matching_rules.len()),
                |ui| {
                    for item in &schema.matching_rules {
                        let text = format!(
                            "{} {} · Syntax: {}",
                            item.names.join(", "),
                            item.oid,
                            item.syntax
                        );
                        if text.to_ascii_lowercase().contains(&needle) {
                            ui.label(text);
                        }
                    }
                },
            );
            if !schema.errors.is_empty() {
                ui.label(format!(
                    "{} definitions could not be parsed",
                    schema.errors.len()
                ));
            }
        });
}
