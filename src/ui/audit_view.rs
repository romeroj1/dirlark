//! Read-only session audit drawer; export uses the same masked records as display.
use crate::audit_log::AuditLog;
use eframe::egui;

pub fn format_log(log: &AuditLog, searches: bool) -> String {
    let mut text = String::new();
    if searches {
        for entry in log.searches() {
            text.push_str(&format!(
                "{} · {} · base={} · scope={} · filter={} · {} rows\n",
                entry.timestamp,
                entry.status.as_str(),
                entry.base,
                entry.scope,
                entry.filter,
                entry.count
            ));
        }
    } else {
        for entry in log.modifications() {
            text.push_str(&format!(
                "{} · {} · {} · {}\n{}\n",
                entry.timestamp,
                entry.outcome.as_str(),
                entry.target_dn,
                entry.summary,
                entry.ldif_snippet
            ));
        }
    }
    text
}

pub fn show(ui: &mut egui::Ui, log: &AuditLog, searches: bool) {
    let text = format_log(log, searches);
    egui::ScrollArea::vertical()
        .id_salt(("audit-log", searches))
        .stick_to_bottom(true)
        .show(ui, |ui| {
            ui.add(egui::Label::new(egui::RichText::new(text).monospace()).selectable(true));
        });
}
