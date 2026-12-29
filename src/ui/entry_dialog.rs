//! Entry lifecycle forms return drafts or bounded reads, never writes.
use crate::{
    dn, entry_draft,
    ldif::Change,
    model::{Entry, protected_attribute, valid_attribute},
    password_hash::{self, Scheme},
    schema::Catalog,
};
use eframe::egui;
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    New,
    Rename,
    Copy,
}

pub struct Dialog {
    pub kind: Kind,
    source: Option<Entry>,
    parent: String,
    rdn: String,
    delete_old: bool,
    subtree: bool,
    rdn_attribute: String,
    rdn_value: String,
    classes: String,
    attributes: BTreeMap<String, String>,
    additional: String,
    catalog: Catalog,
    error: String,
    /// When set, hash plaintext into `userPassword` on New Entry stage.
    set_password: bool,
    password_scheme: Scheme,
    password: Zeroizing<String>,
    password_confirm: Zeroizing<String>,
}
pub enum Action {
    Stage(Vec<Change>, Option<Entry>),
    CopySubtree { source: String, target: String },
    LoadSchema,
    Close,
}
impl Dialog {
    pub fn new(parent: String, schema: &[Entry]) -> Self {
        let (catalog, error) = match Catalog::from_entries(schema) {
            Ok(catalog) => (catalog, String::new()),
            Err(error) => (Catalog::default(), error),
        };
        Self {
            kind: Kind::New,
            source: None,
            parent,
            rdn: String::new(),
            delete_old: true,
            subtree: false,
            rdn_attribute: "cn".into(),
            rdn_value: String::new(),
            classes: String::new(),
            attributes: BTreeMap::new(),
            additional: String::new(),
            catalog,
            error,
            set_password: false,
            password_scheme: Scheme::Ssha,
            password: Zeroizing::new(String::new()),
            password_confirm: Zeroizing::new(String::new()),
        }
    }
    pub fn existing(
        kind: Kind,
        source: Entry,
        subtree: bool,
        schema: &[Entry],
    ) -> Result<Self, String> {
        let parent = dn::parent(&source.dn)?;
        let rdn = dn::components(&source.dn)?
            .first()
            .ok_or("Root DSE is read-only")?
            .to_string();
        let mut dialog = Self::new(parent, schema);
        dialog.kind = kind;
        dialog.rdn = rdn;
        dialog.source = Some(source);
        dialog.subtree = subtree;
        Ok(dialog)
    }
    pub fn set_schema(&mut self, schema: &[Entry]) {
        match Catalog::from_entries(schema) {
            Ok(catalog) => {
                self.catalog = catalog;
                self.error.clear();
            }
            Err(error) => self.error = error,
        }
    }
    fn selected_classes(&self) -> Vec<String> {
        self.classes
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|c| !c.is_empty())
            .map(str::to_owned)
            .collect()
    }
    fn draft(&self) -> Result<Action, String> {
        match self.kind {
            Kind::New => {
                let classes = self.selected_classes();
                let (must, _) = self.catalog.attributes(&classes)?;
                let mut entry = entry_draft::new_entry(
                    &self.parent,
                    &self.rdn_attribute,
                    &self.rdn_value,
                    &classes,
                    &self.attributes,
                    &must,
                )?;
                if self.set_password {
                    if self.password.is_empty() {
                        return Err("Enter a password to hash, or disable Set password".into());
                    }
                    if self.password.as_str() != self.password_confirm.as_str() {
                        return Err("Password and confirmation do not match".into());
                    }
                    let hashed = password_hash::hash(&self.password, self.password_scheme)?;
                    entry
                        .attrs
                        .insert("userpassword".into(), vec![hashed.into_bytes()]);
                }
                Ok(Action::Stage(vec![Change::Add(entry)], None))
            }
            Kind::Rename => {
                let original = self.source.as_ref().ok_or("Load an entry first")?;
                dn::renamed(&original.dn, &self.rdn, Some(&self.parent))?;
                Ok(Action::Stage(
                    vec![Change::ModDn {
                        dn: original.dn.clone(),
                        new_rdn: self.rdn.clone(),
                        delete_old_rdn: self.delete_old,
                        new_superior: Some(self.parent.clone()),
                        expected: Some(original.clone()),
                    }],
                    Some(original.clone()),
                ))
            }
            Kind::Copy => {
                let original = self.source.as_ref().ok_or("Load an entry first")?;
                let target = dn::join(&self.rdn, &self.parent)?;
                if self.subtree {
                    if dn::within(&target, &original.dn)? {
                        return Err("Copy target must be outside the source subtree".into());
                    }
                    Ok(Action::CopySubtree {
                        source: original.dn.clone(),
                        target,
                    })
                } else {
                    Ok(Action::Stage(
                        entry_draft::copy_entries(
                            std::slice::from_ref(original),
                            &original.dn,
                            &target,
                        )?,
                        None,
                    ))
                }
            }
        }
    }
    pub fn show(&mut self, ctx: &egui::Context, busy: bool) -> Option<Action> {
        let mut action = None;
        let title = match self.kind {
            Kind::New => "New Entry",
            Kind::Rename => "Rename / Move",
            Kind::Copy => "Duplicate / Copy Entry",
        };
        let response = egui::Modal::new(egui::Id::unique("entry-lifecycle")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 64.0).clamp(250.0, 650.0));
            ui.heading(title);
            ui.label("Stage a draft, review every target, then explicitly Apply.");
            egui::ScrollArea::vertical().id_salt("entry-lifecycle-fields")
                .max_height((ctx.content_rect().height() * 0.6).max(140.0)).show(ui, |ui| {
                if let Some(source) = &self.source { ui.label(format!("Source: {}", source.dn)); }
                ui.label("Parent DN (empty for directory root)");
                ui.add(egui::TextEdit::singleline(&mut self.parent).char_limit(dn::MAX_DN_BYTES).desired_width(f32::INFINITY));
                if self.kind == Kind::New {
                    ui.horizontal(|ui| {
                        ui.label("RDN attribute");
                        ui.add(egui::TextEdit::singleline(&mut self.rdn_attribute).char_limit(128).desired_width(140.0));
                    });
                    ui.label("RDN value (escaped automatically)");
                    ui.add(egui::TextEdit::singleline(&mut self.rdn_value).char_limit(2048).desired_width(f32::INFINITY));
                    ui.separator();
                    ui.label("objectClass names (comma-separated; manual names are accepted)");
                    ui.add(egui::TextEdit::singleline(&mut self.classes).char_limit(4096).desired_width(f32::INFINITY));
                    if ui.add_enabled(!busy, egui::Button::new("Load schema")).clicked() { action = Some(Action::LoadSchema); }
                    if self.catalog.classes.is_empty() {
                        ui.small("Load schema for inherited MUST / MAY fields, or add attributes manually. The server validates schema.");
                    } else {
                        let names: BTreeSet<_> = self.catalog.classes.values().map(|c| c.name.clone()).collect();
                        egui::ComboBox::from_label("Add objectClass").selected_text("Choose from loaded schema").show_ui(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(180.0).show(ui, |ui| {
                                for name in &names {
                                    if ui.selectable_label(false, name).clicked() {
                                        if !self.selected_classes().iter().any(|c| c.eq_ignore_ascii_case(name)) {
                                            if !self.classes.is_empty() { self.classes.push_str(", "); }
                                            self.classes.push_str(name);
                                        }
                                        ui.close();
                                    }
                                }
                            });
                        });
                    }
                    match self.catalog.attributes(&self.selected_classes()) {
                        Ok((must, may)) => {
                            let names: BTreeSet<_> = must.iter().chain(&may).chain(self.attributes.keys())
                                .filter(|&n| n != "objectclass").cloned().collect();
                            for name in names.into_iter().take(256) {
                                ui.label(format!("{name}{}", if must.contains(&name) { " — MUST" } else { " — MAY / manual" }));
                                if protected_attribute(&name) {
                                    ui.small("Read-only or credential attribute; unavailable in this wizard.");
                                } else if self.attributes.contains_key(&name) || self.attributes.len() < 256 {
                                    ui.add(egui::TextEdit::multiline(self.attributes.entry(name.clone()).or_default())
                                        .char_limit(16 * 1024).desired_rows(2).desired_width(f32::INFINITY));
                                    if !must.contains(&name) && ui.small_button("Remove field").clicked() { self.attributes.remove(&name); }
                                } else { ui.small("Maximum 256 fields; remove unused fields first."); }
                            }
                        }
                        Err(error) => { ui.label(error); }
                    }
                    ui.horizontal(|ui| {
                        ui.add(egui::TextEdit::singleline(&mut self.additional).char_limit(128).hint_text("Additional attribute"));
                        if ui.button("Add field").clicked() {
                            if valid_attribute(&self.additional) && !protected_attribute(&self.additional)
                                && !self.additional.eq_ignore_ascii_case("objectclass") && self.attributes.len() < 256 {
                                self.attributes.entry(self.additional.to_ascii_lowercase()).or_default();
                                self.additional.clear();
                            } else { self.error = "Choose an editable attribute; maximum 256 fields".into(); }
                        }
                    });
                    ui.separator();
                    ui.checkbox(&mut self.set_password, "Set userPassword via hash helper");
                    if self.set_password {
                        ui.small("Plaintext is masked and never written into the staged Add; only the hash is included.");
                        ui.horizontal(|ui| {
                            ui.label("Scheme");
                            egui::ComboBox::from_id_salt("entry-dialog-password-scheme")
                                .selected_text(self.password_scheme.label())
                                .show_ui(ui, |ui| {
                                    for scheme in Scheme::ui_schemes() {
                                        ui.selectable_value(&mut self.password_scheme, *scheme, scheme.label());
                                    }
                                });
                        });
                        ui.label("Password");
                        ui.add(egui::TextEdit::singleline(&mut *self.password).password(true).desired_width(f32::INFINITY));
                        ui.label("Confirm");
                        ui.add(egui::TextEdit::singleline(&mut *self.password_confirm).password(true).desired_width(f32::INFINITY));
                    }
                    ui.small("Attribute values: one per line. The RDN value is included automatically.");
                } else {
                    ui.label("New RDN (attribute=value; RFC 4514 escapes supported)");
                    ui.add(egui::TextEdit::singleline(&mut self.rdn).char_limit(dn::MAX_DN_BYTES).desired_width(f32::INFINITY));
                    if self.kind == Kind::Rename {
                        ui.checkbox(&mut self.delete_old, "Delete old RDN value");
                        ui.small("Moving an entry can move its descendants on the server.");
                    } else {
                        ui.checkbox(&mut self.subtree, "Include subtree (maximum 250 entries / 16 MiB)");
                        ui.small("Credentials and operational attributes are always excluded. DN-valued references retain their original values.");
                    }
                }
            });
            if !self.error.is_empty() { ui.colored_label(super::theme::colors(ui).error, &self.error); }
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, egui::Button::new(if self.subtree && self.kind == Kind::Copy {
                    "Read bounded subtree for preview"
                } else { "Stage and preview" })).clicked() {
                    match self.draft() { Ok(next) => action = Some(next), Err(error) => self.error = error }
                }
                if ui.button("Cancel").clicked() { action = Some(Action::Close); }
            });
        });
        if response.should_close() {
            action = Some(Action::Close);
        }
        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_entry_wizard_requires_schema_must_and_escapes_rdn() {
        let mut schema = Entry::default();
        schema.attrs.insert(
            "objectClasses".into(),
            vec![
                b"( 1 NAME 'top' ABSTRACT MUST objectClass )".to_vec(),
                b"( 2 NAME 'person' SUP top STRUCTURAL MUST ( cn $ sn ) MAY description )".to_vec(),
            ],
        );
        let mut dialog = Dialog::new("dc=example,dc=org".into(), &[schema]);
        dialog.classes = "person".into();
        dialog.rdn_value = "Comma, Person".into();
        assert!(dialog.draft().is_err());
        dialog.attributes.insert("sn".into(), "Person".into());
        let Action::Stage(changes, expected) = dialog.draft().unwrap() else {
            panic!()
        };
        assert!(expected.is_none());
        let Change::Add(entry) = &changes[0] else {
            panic!()
        };
        assert_eq!(entry.dn, r"cn=Comma\2c Person,dc=example,dc=org");
        assert_eq!(entry.values("cn"), ["Comma, Person"]);
        assert_eq!(entry.values("sn"), ["Person"]);
        dialog
            .attributes
            .insert("userPassword".into(), "synthetic-only".into());
        assert!(dialog.draft().is_err());
        dialog.attributes.remove("userPassword");
        dialog.set_password = true;
        dialog.password = Zeroizing::new("wizard-secret".into());
        dialog.password_confirm = Zeroizing::new("wizard-secret".into());
        dialog.password_scheme = Scheme::Sha256;
        let Action::Stage(changes, _) = dialog.draft().unwrap() else {
            panic!()
        };
        let Change::Add(entry) = &changes[0] else {
            panic!()
        };
        let hash = entry.values("userPassword");
        assert_eq!(hash.len(), 1);
        assert!(hash[0].starts_with("{SHA256}"));
        assert!(!hash[0].contains("wizard-secret"));
    }
    #[test]
    fn new_entry_modal_renders_with_synthetic_schema_without_dispatching() {
        let ctx = egui::Context::default();
        let mut dialog = Dialog::new("dc=example,dc=org".into(), &[]);
        dialog.classes = "person".into();
        for size in [egui::vec2(900.0, 700.0), egui::vec2(400.0, 400.0)] {
            let mut action = None;
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |_ui| action = dialog.show(&ctx, false),
            );
            assert!(action.is_none());
            assert!(!output.shapes.is_empty());
            output.textures_delta.clear();
        }
    }

    #[test]
    fn rename_keeps_snapshot_and_copy_always_removes_credentials() {
        let mut entry = Entry {
            dn: "cn=Original,dc=example,dc=org".into(),
            ..Default::default()
        };
        entry
            .attrs
            .insert("objectClass".into(), vec![b"person".to_vec()]);
        entry.attrs.insert("cn".into(), vec![b"Original".to_vec()]);
        entry
            .attrs
            .insert("userPassword".into(), vec![b"synthetic-only".to_vec()]);
        let mut dialog = Dialog::existing(Kind::Rename, entry.clone(), false, &[]).unwrap();
        dialog.rdn = "cn=Renamed".into();
        let Action::Stage(changes, expected) = dialog.draft().unwrap() else {
            panic!()
        };
        assert!(expected.as_ref() == Some(&entry));
        assert!(
            matches!(&changes[0], Change::ModDn { expected: Some(snapshot), .. } if snapshot == &entry)
        );
        let mut dialog = Dialog::existing(Kind::Copy, entry, false, &[]).unwrap();
        dialog.rdn = "cn=Copy".into();
        let Action::Stage(changes, _) = dialog.draft().unwrap() else {
            panic!()
        };
        let Change::Add(copy) = &changes[0] else {
            panic!()
        };
        assert_eq!(copy.values("cn"), ["Copy"]);
        assert!(
            !copy
                .attrs
                .keys()
                .any(|n| crate::model::credential_attribute(n))
        );
        dialog.subtree = true;
        assert!(matches!(dialog.draft(), Ok(Action::CopySubtree { .. })));
        assert!(Dialog::existing(Kind::Rename, Entry::default(), false, &[]).is_err());
    }
}
