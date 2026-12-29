//! Centred LDIF import/export modal shell (mirrors schema_modal).
use eframe::egui;

pub fn show(ctx: &egui::Context, open: &mut bool, content: impl FnOnce(&mut egui::Ui)) {
    if !*open {
        return;
    }
    let response = egui::Modal::new(egui::Id::unique("ldif-modal")).show(ctx, |ui| {
        ui.set_width(super::theme::clamp_modal_width(ctx, 720.0));
        ui.set_height(super::theme::clamp_modal_height(ctx, 520.0));
        if super::theme::modal_header(ui, super::icons::Icon::Ldif.text("LDIF / DSML")) {
            *open = false;
        }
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
