//! Centred LDIF import/export modal shell (mirrors schema_modal).
use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool, content: impl FnOnce(&mut egui::Ui)) {
    if !*open {
        return;
    }
    let response = egui::Modal::new(egui::Id::unique("ldif-modal")).show(ctx, |ui| {
        ui.set_width(720.0);
        ui.set_height(520.0);
        ui.horizontal(|ui| {
            ui.heading(super::icons::Icon::Ldif.text("LDIF"));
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
        egui::ScrollArea::vertical()
            .id_salt("ldif-modal-body")
            .auto_shrink([false, false])
            .show(ui, |ui| content(ui));
    });
    if response.should_close() {
        *open = false;
    }
    if *open && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        *open = false;
    }
}
