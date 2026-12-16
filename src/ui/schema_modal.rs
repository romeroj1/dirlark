//! Shared modal shell for the read-only schema browser.

use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool, content: impl FnOnce(&mut egui::Ui)) {
    if !*open {
        return;
    }
    let response = egui::Modal::new(egui::Id::unique("schema-modal")).show(ctx, |ui| {
        ui.set_width(780.0);
        ui.set_height(520.0);
        ui.horizontal(|ui| {
            ui.heading(super::icons::Icon::Schema.text("Schema browser"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui
                    .small_button(super::icons::Icon::Close.text("Close"))
                    .clicked()
                {
                    *open = false;
                }
            });
        });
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
