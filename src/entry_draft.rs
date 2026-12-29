//! Pure, bounded entry construction. No directory writes or credential export.
use crate::{
    dn,
    ldif::{Change, MAX_BYTES, MAX_RECORDS},
    model::{Entry, protected_attribute, valid_attribute},
};
use std::collections::{BTreeMap, BTreeSet};

pub fn entry_bytes(entry: &Entry) -> usize {
    crate::paging::entry_bytes(entry)
}

pub fn new_entry(
    parent: &str,
    rdn_attribute: &str,
    rdn_value: &str,
    classes: &[String],
    attributes: &BTreeMap<String, String>,
    required: &BTreeSet<String>,
) -> Result<Entry, String> {
    if !valid_attribute(rdn_attribute)
        || protected_attribute(rdn_attribute)
        || rdn_attribute.contains(';')
    {
        return Err("Choose an editable RDN attribute".into());
    }
    if classes.is_empty() || classes.len() > 64 || classes.iter().any(|c| !valid_attribute(c)) {
        return Err("Choose at least one valid objectClass (maximum 64)".into());
    }
    if rdn_value.is_empty() {
        return Err("Enter an RDN value".into());
    }
    let name = format!("{rdn_attribute}={}", ldap3::dn_escape(rdn_value));
    let mut entry = Entry {
        dn: dn::join(&name, parent)?,
        ..Default::default()
    };
    for (name, raw) in attributes {
        if !valid_attribute(name)
            || protected_attribute(name)
            || name.eq_ignore_ascii_case("objectclass")
        {
            return Err("Attribute is invalid, managed, or read-only".into());
        }
        if !raw.is_empty() {
            entry
                .attrs
                .entry(name.to_ascii_lowercase())
                .or_default()
                .extend(raw.lines().map(|line| line.as_bytes().to_vec()));
        }
    }
    entry.attrs.insert(
        "objectclass".into(),
        classes.iter().map(|c| c.as_bytes().to_vec()).collect(),
    );
    let values = entry
        .attrs
        .entry(rdn_attribute.to_ascii_lowercase())
        .or_default();
    if !values.iter().any(|v| v == rdn_value.as_bytes()) {
        values.push(rdn_value.as_bytes().to_vec());
    }
    for name in required {
        if entry
            .attrs
            .get(&name.to_ascii_lowercase())
            .is_none_or(|v| v.is_empty() || v.iter().all(Vec::is_empty))
        {
            return Err(format!("Required attribute is missing: {name}"));
        }
    }
    if entry_bytes(&entry) > MAX_BYTES {
        return Err("Entry draft exceeds the 16 MiB limit".into());
    }
    Ok(entry)
}

pub fn copy_entries(entries: &[Entry], source: &str, target: &str) -> Result<Vec<Change>, String> {
    if entries.is_empty() || entries.len() > MAX_RECORDS {
        return Err("Copy requires 1 to 250 complete entries".into());
    }
    if source.is_empty() || target.is_empty() || dn::within(target, source)? {
        return Err("Copy target must be outside the source subtree".into());
    }
    let source_parts = dn::components(source)?;
    let target_parts = dn::components(target)?;
    let old_rdn = source_parts.first().ok_or("Root DSE cannot be copied")?;
    let new_rdn = target_parts.first().ok_or("Root DSE cannot be written")?;
    if old_rdn.contains("=#") || new_rdn.contains("=#") {
        return Err("Copy requires text RDN values rather than BER hexadecimal values".into());
    }
    let old_values = dn::rdn_values(old_rdn)?;
    let new_values = dn::rdn_values(new_rdn)?;
    if new_values.iter().any(|(name, _)| protected_attribute(name)) {
        return Err("Protected attributes cannot be used in the destination RDN".into());
    }
    let mut out = Vec::new();
    let mut bytes = 0usize;
    let mut roots = 0;
    let mut targets = BTreeSet::new();
    for original in entries {
        let mut entry = Entry {
            dn: dn::remap(&original.dn, source, target)?,
            attrs: original
                .attrs
                .iter()
                .filter(|(name, _)| !protected_attribute(name))
                .map(|(name, values)| (name.to_ascii_lowercase(), values.clone()))
                .collect(),
        };
        let naming = dn::components(&entry.dn)?;
        if dn::rdn_values(naming[0])?
            .iter()
            .any(|(name, _)| protected_attribute(name))
        {
            return Err("Copy cannot create a protected naming attribute".into());
        }
        if dn::components(&original.dn)?.len() == source_parts.len() {
            roots += 1;
            for (name, value) in &old_values {
                if let Some(values) = entry.attrs.get_mut(name) {
                    values.retain(|v| v != value);
                }
            }
            entry.attrs.retain(|_, values| !values.is_empty());
            for (name, value) in &new_values {
                let values = entry.attrs.entry(name.clone()).or_default();
                if !values.contains(value) {
                    values.push(value.clone());
                }
            }
        }
        if entry.attrs.get("objectclass").is_none_or(Vec::is_empty) {
            return Err("Copy source must include readable objectClass values".into());
        }
        bytes = bytes.saturating_add(entry_bytes(&entry));
        if bytes > MAX_BYTES || !targets.insert(entry.dn.to_ascii_lowercase()) {
            return Err("Copy exceeds its byte limit or contains duplicate destinations".into());
        }
        out.push(Change::Add(entry));
    }
    if roots != 1 {
        return Err("Copy source root was not returned exactly once".into());
    }
    out.sort_by_key(|change| {
        dn::components(change.dn())
            .map(|p| p.len())
            .unwrap_or(usize::MAX)
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn duplicate_rewrites_naming_values_and_excludes_all_protected_attributes() {
        let mut entry = Entry {
            dn: r"cn=One\, Two,dc=example,dc=org".into(),
            ..Default::default()
        };
        entry
            .attrs
            .insert("objectClass".into(), vec![b"person".to_vec()]);
        entry
            .attrs
            .insert("cn".into(), vec![b"One, Two".to_vec(), b"Alias".to_vec()]);
        entry.attrs.insert(
            "userPassword;binary".into(),
            vec![b"synthetic-only".to_vec()],
        );
        entry
            .attrs
            .insert("entryUUID".into(), vec![b"operational".to_vec()]);
        let changes =
            copy_entries(&[entry.clone()], &entry.dn, "cn=Copy,dc=example,dc=org").unwrap();
        let Change::Add(copy) = &changes[0] else {
            panic!()
        };
        assert_eq!(copy.values("cn"), ["Alias", "Copy"]);
        assert!(!copy.attrs.keys().any(|a| protected_attribute(a)));
        assert!(
            copy_entries(
                &[entry.clone()],
                &entry.dn,
                &format!("cn=Child,{}", entry.dn)
            )
            .is_err()
        );
    }
}
