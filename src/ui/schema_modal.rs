//! Shared modal shell for the read-only schema browser.

use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool, content: impl FnOnce(&mut egui::Ui)) {
    egui::Window::new("Schema browser")
        .open(open)
        .collapsible(false)
        .resizable(true)
        .default_width(780.0)
        .default_height(520.0)
        .show(ctx, |ui| content(ui));
}
