//! Bounded RFC 2849 changes. URL values and controls are deliberately rejected.
use crate::model::{Entry, credential_attribute, protected_attribute, valid_attribute};
use base64::{Engine, engine::general_purpose::STANDARD};

pub const MAX_RECORDS: usize = 250;
pub const MAX_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, PartialEq, Eq)]
pub enum Change {
    Add(Entry),
    Delete(String),
    ModDn {
        dn: String,
        new_rdn: String,
        delete_old_rdn: bool,
        new_superior: Option<String>,
        expected: Option<Entry>,
    },
    Modify {
        dn: String,
        changes: Vec<AttributeChange>,
    },
}
#[derive(Clone, PartialEq, Eq)]
pub enum AttributeChange {
    Add(String, Vec<Vec<u8>>),
    Replace(String, Vec<Vec<u8>>),
    Delete(String, Vec<Vec<u8>>),
}
impl Change {
    pub fn dn(&self) -> &str {
        match self {
            Self::Add(e) => &e.dn,
            Self::Delete(dn) | Self::Modify { dn, .. } | Self::ModDn { dn, .. } => dn,
        }
    }
}
fn pair(line: &str) -> Result<(String, Vec<u8>), String> {
    let (name, rest) = line.split_once(':').ok_or("Expected attribute: value")?;
    if !valid_attribute(name) {
        return Err("Invalid attribute description".into());
    }
    if rest.starts_with('<') {
        return Err("URL values are not supported".into());
    }
    let bytes = if let Some(s) = rest.strip_prefix(':') {
        STANDARD
            .decode(s.strip_prefix(' ').unwrap_or(s))
            .map_err(|_| "Invalid base64 value")?
    } else {
        rest.strip_prefix(' ').unwrap_or(rest).as_bytes().to_vec()
    };
    Ok((name.into(), bytes))
}
pub fn parse(input: &str) -> Result<Vec<Change>, String> {
    if input.len() > MAX_BYTES {
        return Err("LDIF exceeds 16 MiB limit".into());
    }
    let mut lines: Vec<String> = Vec::new();
    for line in input.lines() {
        if let Some(tail) = line.strip_prefix(' ') {
            let last = lines
                .last_mut()
                .filter(|s| !s.is_empty())
                .ok_or("Continuation without a value")?;
            last.push_str(tail);
        } else {
            lines.push(line.to_string());
        }
    }
    let mut out = Vec::new();
    let mut version_seen = false;
    for chunk in lines.split(|s| s.is_empty()) {
        let mut record: Vec<&str> = chunk
            .iter()
            .map(String::as_str)
            .filter(|s| !s.starts_with('#'))
            .collect();
        if record.first() == Some(&"version: 1") {
            if version_seen || !out.is_empty() {
                return Err("Misplaced LDIF version".into());
            }
            version_seen = true;
            record.remove(0);
        }
        if record.is_empty() {
            continue;
        }
        let (name, dn) = pair(record[0])?;
        if !name.eq_ignore_ascii_case("dn") {
            return Err("Every record must begin with dn".into());
        }
        let dn = String::from_utf8(dn).map_err(|_| "DN is not UTF-8")?;
        if dn.trim().is_empty() {
            return Err("Root DSE writes are not allowed".into());
        }
        let mut pos = 1;
        let kind = if record.get(pos).is_some_and(|s| {
            s.split_once(':')
                .is_some_and(|(name, _)| name.eq_ignore_ascii_case("changetype"))
        }) {
            let (_, v) = pair(record[pos])?;
            pos += 1;
            String::from_utf8(v).map_err(|_| "Invalid change type")?
        } else {
            "add".into()
        };
        match kind.to_ascii_lowercase().as_str() {
            "add" => {
                let mut e = Entry {
                    dn,
                    ..Default::default()
                };
                for line in &record[pos..] {
                    let (k, v) = pair(line)?;
                    if matches!(
                        k.to_ascii_lowercase().as_str(),
                        "control" | "changetype" | "dn"
                    ) {
                        return Err("Unexpected LDIF directive".into());
                    }
                    e.attrs.entry(k.to_ascii_lowercase()).or_default().push(v);
                }
                if e.attrs.is_empty() {
                    return Err("Add record has no attributes".into());
                }
                out.push(Change::Add(e));
            }
            "delete" => {
                if pos != record.len() {
                    return Err("Delete record has unexpected content".into());
                }
                out.push(Change::Delete(dn));
            }
            "modify" => {
                let mut changes = Vec::new();
                while pos < record.len() {
                    let (op, attr) = pair(record[pos])?;
                    pos += 1;
                    let attr =
                        String::from_utf8(attr).map_err(|_| "Invalid modification attribute")?;
                    if !valid_attribute(&attr) {
                        return Err("Invalid modification attribute".into());
                    }
                    let mut values = Vec::new();
                    while pos < record.len() && record[pos] != "-" {
                        let (k, v) = pair(record[pos])?;
                        pos += 1;
                        if !k.eq_ignore_ascii_case(&attr) {
                            return Err("Modification values must match attribute".into());
                        }
                        values.push(v);
                    }
                    if record.get(pos) != Some(&"-") {
                        return Err("Modification requires terminating dash".into());
                    }
                    pos += 1;
                    changes.push(match op.as_str() {
                        "add" if !values.is_empty() => AttributeChange::Add(attr, values),
                        "replace" => AttributeChange::Replace(attr, values),
                        "delete" => AttributeChange::Delete(attr, values),
                        _ => return Err("Unsupported modification".into()),
                    });
                }
                if changes.is_empty() {
                    return Err("Empty modification".into());
                }
                out.push(Change::Modify { dn, changes });
            }
            "moddn" | "modrdn" => {
                let mut new_rdn = None;
                let mut delete_old_rdn = None;
                let mut new_superior = None;
                for line in &record[pos..] {
                    let (name, value) = pair(line)?;
                    let value =
                        String::from_utf8(value).map_err(|_| "Rename fields must be UTF-8")?;
                    match name.to_ascii_lowercase().as_str() {
                        "newrdn" if new_rdn.is_none() => new_rdn = Some(value),
                        "deleteoldrdn" if delete_old_rdn.is_none() => {
                            delete_old_rdn = Some(match value.as_str() {
                                "0" => false,
                                "1" => true,
                                _ => return Err("deleteoldrdn must be 0 or 1".into()),
                            });
                        }
                        "newsuperior" if new_superior.is_none() => new_superior = Some(value),
                        _ => return Err("Unexpected or duplicate rename field".into()),
                    }
                }
                let new_rdn = new_rdn.ok_or("Rename requires newrdn")?;
                let delete_old_rdn = delete_old_rdn.ok_or("Rename requires deleteoldrdn")?;
                crate::dn::renamed(&dn, &new_rdn, new_superior.as_deref())?;
                out.push(Change::ModDn {
                    dn,
                    new_rdn,
                    delete_old_rdn,
                    new_superior,
                    expected: None,
                });
            }
            _ => {
                return Err(
                    "Unsupported change type (supports add, modify, delete, moddn, modrdn)".into(),
                );
            }
        }
        if out.len() > MAX_RECORDS {
            return Err("LDIF exceeds the 250-record limit".into());
        }
    }
    Ok(out)
}
fn line(name: &str, value: &[u8], out: &mut String) {
    let safe = std::str::from_utf8(value).is_ok()
        && !value
            .first()
            .is_some_and(|c| matches!(c, b' ' | b':' | b'<'))
        && !value.last().is_some_and(|c| *c == b' ')
        && value.iter().all(|c| (0x20..=0x7e).contains(c));
    if safe {
        out.push_str(&format!("{name}: {}\n", String::from_utf8_lossy(value)));
    } else {
        out.push_str(&format!("{name}:: {}\n", STANDARD.encode(value)));
    }
}
/// Safe default: excludes credential attributes even when the server returned them.
pub fn export(entries: &[Entry]) -> String {
    export_with_credentials(entries, false)
}
/// `include_credentials` requires explicit user opt-in and a visible UI warning.
pub fn export_with_credentials(entries: &[Entry], include_credentials: bool) -> String {
    let mut out = "version: 1\n\n".to_string();
    if include_credentials {
        out.push_str("# WARNING: credential export enabled; passwords, hashes, history and keys may be present.\n\n");
    }
    for e in entries {
        line("dn", e.dn.as_bytes(), &mut out);
        for (k, values) in &e.attrs {
            if credential_attribute(k) && !include_credentials {
                continue;
            }
            for value in values {
                line(k, value, &mut out);
            }
        }
        out.push('\n');
    }
    out
}
/// Format change records without exporting credential-bearing changes.
pub fn format_changes(changes: &[Change]) -> Result<String, String> {
    if changes.len() > MAX_RECORDS {
        return Err("Too many change records".into());
    }
    let mut out = "version: 1\n\n".to_string();
    for change in changes {
        if change.dn().trim().is_empty() {
            return Err("Root DSE writes are forbidden".into());
        }
        line("dn", change.dn().as_bytes(), &mut out);
        match change {
            Change::Add(entry) => {
                out.push_str("changetype: add\n");
                for (name, values) in &entry.attrs {
                    if protected_attribute(name) {
                        return Err("Protected attributes cannot be exported in Add changes".into());
                    }
                    for value in values {
                        line(name, value, &mut out);
                    }
                }
            }
            Change::Delete(_) => out.push_str("changetype: delete\n"),
            Change::Modify { changes, .. } => {
                out.push_str("changetype: modify\n");
                for change in changes {
                    let (op, name, values) = match change {
                        AttributeChange::Add(name, values) => ("add", name, values),
                        AttributeChange::Replace(name, values) => ("replace", name, values),
                        AttributeChange::Delete(name, values) => ("delete", name, values),
                    };
                    if !valid_attribute(name) || credential_attribute(name) {
                        return Err("Invalid or credential attribute".into());
                    }
                    line(op, name.as_bytes(), &mut out);
                    for value in values {
                        line(name, value, &mut out);
                    }
                    out.push_str("-\n");
                }
            }
            Change::ModDn {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
                ..
            } => {
                crate::dn::renamed(dn, new_rdn, new_superior.as_deref())?;
                out.push_str("changetype: moddn\n");
                line("newrdn", new_rdn.as_bytes(), &mut out);
                line(
                    "deleteoldrdn",
                    if *delete_old_rdn { b"1" } else { b"0" },
                    &mut out,
                );
                if let Some(parent) = new_superior {
                    line("newsuperior", parent.as_bytes(), &mut out);
                }
            }
        }
        out.push('\n');
        if out.len() > MAX_BYTES {
            return Err("LDIF exceeds 16 MiB limit".into());
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn add_change_formatting_refuses_operational_and_credential_attributes() {
        let mut entry = Entry {
            dn: "cn=Fixture,dc=example,dc=org".into(),
            ..Default::default()
        };
        entry.attrs.insert("cn".into(), vec![b"Fixture".to_vec()]);
        let clean = entry.clone();
        for name in [
            "USERPASSWORD;binary",
            "entryUUID",
            "modifyTimestamp",
            "structuralObjectClass",
        ] {
            entry = clean.clone();
            entry
                .attrs
                .insert(name.into(), vec![b"synthetic-only".to_vec()]);
            assert!(
                format_changes(&[Change::Add(entry.clone())]).is_err(),
                "{name}"
            );
        }
        let changes = vec![Change::Add(clean)];
        assert!(parse(&format_changes(&changes).unwrap()).unwrap() == changes);
    }

    #[test]
    fn moddn_and_modrdn_round_trip_and_validate_directives() {
        for kind in ["moddn", "modrdn"] {
            let input = format!(
                "dn: cn=Before,dc=example,dc=org\nchangetype: {kind}\nnewrdn: cn=After\ndeleteoldrdn: 1\nnewsuperior: ou=People,dc=example,dc=org\n"
            );
            let parsed = parse(&input).unwrap();
            assert!(matches!(
                &parsed[0],
                Change::ModDn {
                    delete_old_rdn: true,
                    new_superior: Some(_),
                    ..
                }
            ));
            assert!(parse(&format_changes(&parsed).unwrap()).unwrap() == parsed);
        }
        let encoded = "dn: cn=Before,dc=example,dc=org\nchangetype: moddn\nnewrdn:: Y249QWZ0ZXI=\ndeleteoldrdn: 0\n";
        let parsed = parse(encoded).unwrap();
        assert!(matches!(
            &parsed[0],
            Change::ModDn {
                delete_old_rdn: false,
                new_superior: None,
                ..
            }
        ));
        assert!(parse(&format_changes(&parsed).unwrap()).unwrap() == parsed);
        let header = "dn: cn=Before,dc=example,dc=org\nchangetype: moddn\n";
        for bad in [
            "newrdn: cn=After\n",
            "newrdn: cn=After\ndeleteoldrdn: true\n",
            "newrdn: cn=After,ou=People\ndeleteoldrdn: 1\n",
            "newrdn: cn=After\nnewrdn: cn=Other\ndeleteoldrdn: 1\n",
            "newrdn:< file:///untrusted\ndeleteoldrdn: 1\n",
            "newrdn: cn=After\ndeleteoldrdn: 1\ncontrol: 1.2.3\n",
            "newrdn: userPassword=blocked\ndeleteoldrdn: 1\n",
            "newrdn: cn=After\ndeleteoldrdn: 1\nnewsuperior: ou=Child,cn=Before,dc=example,dc=org\n",
        ] {
            assert!(parse(&format!("{header}{bad}")).is_err());
        }
        assert!(parse(&"dn: cn=x\ncn: x\n\n".repeat(MAX_RECORDS + 1)).is_err());
    }

    #[test]
    fn credential_export_requires_explicit_opt_in() {
        let mut entry = Entry {
            dn: "cn=fixture,dc=example".into(),
            ..Default::default()
        };
        entry.attrs.insert("cn".into(), vec![b"fixture".to_vec()]);
        for name in crate::model::CREDENTIAL_ATTRIBUTES
            .iter()
            .copied()
            .chain(["customPasswordHash", "customSecret"])
        {
            let description = format!("{};binary", name.to_ascii_uppercase());
            assert!(credential_attribute(&description));
            assert!(crate::model::protected_attribute(&description));
            entry
                .attrs
                .insert(description, vec![b"synthetic-fixture-only".to_vec()]);
        }
        let safe = export(std::slice::from_ref(&entry));
        assert!(safe.contains("cn: fixture"));
        assert!(!safe.contains("synthetic-fixture-only"));
        let explicit = export_with_credentials(&[entry], true);
        assert!(explicit.contains("WARNING: credential export enabled"));
        assert_eq!(
            explicit.matches("synthetic-fixture-only").count(),
            crate::model::CREDENTIAL_ATTRIBUTES.len() + 2
        );
        assert!(!credential_attribute("description;lang-en"));
    }
    #[test]
    fn binary_unicode_and_folding() {
        let input = "version: 1\n\ndn: cn=Test,dc=example\ncn: Hel\n lo\ndescription:: 5pel5pys6Kqe\njpegPhoto:: AP8=\n\n";
        let changes = parse(input).unwrap();
        let Change::Add(e) = &changes[0] else {
            panic!()
        };
        assert_eq!(e.values("cn"), vec!["Hello"]);
        assert_eq!(e.values("description"), vec!["日本語"]);
        assert!(parse(&export(std::slice::from_ref(e))).unwrap() == changes);
    }
    #[test]
    fn modification_and_delete() {
        let c=parse("dn: cn=X,dc=example\nchangetype: modify\nreplace: description\ndescription: changed\n-\ndelete: telephoneNumber\n-\n\ndn: cn=Y,dc=example\nchangetype: delete\n").unwrap();
        assert_eq!(c.len(), 2);
        assert!(matches!(&c[0],Change::Modify{changes,..} if changes.len()==2));
    }
    #[test]
    fn rejects_unsafe_or_malformed_records() {
        for s in [
            "dn: cn=x\ncn:< file:///etc/passwd",
            "dn: cn=x\nchangetype: moddn",
            "dn: cn=x\nchangetype: modrdn",
            "dn: cn=x\nchangetype: modify\nreplace: cn\ncn: x",
            "dn: cn=x\ncn:: !invalid",
            "dn:\ncn: x",
            " continuation",
        ] {
            assert!(parse(s).is_err(), "{s}");
        }
    }
}
