//! Centred shortcuts help modal for Prototype 1.
use super::shortcuts;
use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool) {
    if !*open {
        return;
    }
    let response = egui::Modal::new(egui::Id::unique("shortcuts-modal")).show(ctx, |ui| {
        ui.set_width(420.0);
        ui.horizontal(|ui| {
            ui.heading("Shortcuts");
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
        egui::Grid::new("shortcuts-grid")
            .num_columns(2)
            .spacing([18.0, 6.0])
            .show(ui, |ui| {
                for (action, keys) in shortcuts::help_rows() {
                    ui.label(*action);
                    ui.monospace(*keys);
                    ui.end_row();
                }
            });
        ui.add_space(8.0);
        ui.small("Single-letter shortcuts are ignored while a text field or overlay is active.");
    });
    if response.should_close() {
        *open = false;
    }
    if *open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
    }
}
