//! Schema export (OpenLDAP `.schema` / RFC 2849 LDIF) and schema diff.
//!
//! Operates on raw RFC 4512 definition strings from a subschema entry so it
//! does not require the structured `schema` module.

use crate::model::Entry;
use std::collections::{BTreeMap, BTreeSet};

const MAX_DEFS: usize = 8_192;
const MAX_DEF_BYTES: usize = 16 * 1024;

/// One schema definition kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SchemaKind {
    AttributeType,
    ObjectClass,
}

impl SchemaKind {
    pub fn attr_name(self) -> &'static str {
        match self {
            Self::AttributeType => "attributeTypes",
            Self::ObjectClass => "objectClasses",
        }
    }

    pub fn openldap_keyword(self) -> &'static str {
        match self {
            Self::AttributeType => "attributetype",
            Self::ObjectClass => "objectclass",
        }
    }
}

/// Normalized definition record used for export/diff.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchemaDef {
    pub kind: SchemaKind,
    pub oid: String,
    pub names: Vec<String>,
    pub raw: String,
}

/// Diff between two schema snapshots.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SchemaDiff {
    pub added: Vec<SchemaDef>,
    pub removed: Vec<SchemaDef>,
    pub changed: Vec<(SchemaDef, SchemaDef)>,
}

impl SchemaDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }
}

/// Collect attributeTypes + objectClasses from a subschema entry.
pub fn collect_defs(entry: &Entry) -> Result<Vec<SchemaDef>, String> {
    let mut out = Vec::new();
    collect_kind(entry, SchemaKind::AttributeType, &mut out)?;
    collect_kind(entry, SchemaKind::ObjectClass, &mut out)?;
    Ok(out)
}

fn collect_kind(entry: &Entry, kind: SchemaKind, out: &mut Vec<SchemaDef>) -> Result<(), String> {
    let mut n = 0usize;
    for (attr, values) in &entry.attrs {
        if !attr.eq_ignore_ascii_case(kind.attr_name()) {
            continue;
        }
        for value in values {
            if n >= MAX_DEFS {
                return Err(format!("more than {MAX_DEFS} schema definitions"));
            }
            n += 1;
            if value.len() > MAX_DEF_BYTES {
                return Err("schema definition exceeds size limit".into());
            }
            let raw = std::str::from_utf8(value)
                .map_err(|_| "schema definition is not UTF-8")?
                .trim()
                .to_string();
            let (oid, names) = extract_oid_and_names(&raw)?;
            out.push(SchemaDef {
                kind,
                oid,
                names,
                raw,
            });
        }
    }
    Ok(())
}

/// Export definitions as OpenLDAP `.schema` text.
pub fn export_openldap_schema(defs: &[SchemaDef]) -> String {
    let mut out = String::from("# DIRLARK OpenLDAP schema export\n");
    for def in defs {
        out.push_str(def.kind.openldap_keyword());
        out.push(' ');
        out.push_str(def.raw.trim());
        out.push_str("\n\n");
    }
    out
}

/// Export definitions as RFC 2849 LDIF for `cn=schema`.
pub fn export_schema_ldif(defs: &[SchemaDef], dn: &str) -> String {
    let mut out = String::from("version: 1\n\n");
    out.push_str(&format!("dn: {dn}\n"));
    out.push_str("objectClass: subschema\n");
    for def in defs {
        // Fold long lines lightly: keep single-line values; LDIF writers may fold later.
        let line = format!("{}: {}\n", def.kind.attr_name(), def.raw.trim());
        out.push_str(&line);
    }
    out.push('\n');
    out
}

/// Diff two definition lists keyed by kind+OID (fallback: first NAME).
pub fn diff_schema(left: &[SchemaDef], right: &[SchemaDef]) -> SchemaDiff {
    let left_map = index_defs(left);
    let right_map = index_defs(right);
    let mut keys: BTreeSet<(SchemaKind, String)> = BTreeSet::new();
    keys.extend(left_map.keys().cloned());
    keys.extend(right_map.keys().cloned());

    let mut diff = SchemaDiff::default();
    for key in keys {
        match (left_map.get(&key), right_map.get(&key)) {
            (None, Some(r)) => diff.added.push((*r).clone()),
            (Some(l), None) => diff.removed.push((*l).clone()),
            (Some(l), Some(r)) => {
                if normalize_raw(&l.raw) != normalize_raw(&r.raw) {
                    diff.changed.push(((*l).clone(), (*r).clone()));
                }
            }
            (None, None) => {}
        }
    }
    diff
}

/// Human-readable schema diff summary.
pub fn format_schema_diff(diff: &SchemaDiff) -> String {
    let mut out = String::new();
    for d in &diff.added {
        out.push_str(&format!(
            "+ {:?} {} ({})\n",
            d.kind,
            d.oid,
            d.names.first().map(String::as_str).unwrap_or("-")
        ));
    }
    for d in &diff.removed {
        out.push_str(&format!(
            "- {:?} {} ({})\n",
            d.kind,
            d.oid,
            d.names.first().map(String::as_str).unwrap_or("-")
        ));
    }
    for (l, r) in &diff.changed {
        out.push_str(&format!(
            "M {:?} {} ({} -> {})\n",
            l.kind,
            l.oid,
            l.names.first().map(String::as_str).unwrap_or("-"),
            r.names.first().map(String::as_str).unwrap_or("-")
        ));
    }
    out
}

fn index_defs(defs: &[SchemaDef]) -> BTreeMap<(SchemaKind, String), &SchemaDef> {
    let mut map = BTreeMap::new();
    for d in defs {
        map.insert((d.kind, d.oid.clone()), d);
    }
    map
}

fn normalize_raw(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Extract leading numericoid and optional NAME list from an RFC 4512 definition.
pub fn extract_oid_and_names(raw: &str) -> Result<(String, Vec<String>), String> {
    let s = raw.trim();
    let rest = s
        .strip_prefix('(')
        .ok_or("schema definition must start with '('")?
        .trim_start();
    let mut oid = String::new();
    for ch in rest.chars() {
        if ch.is_ascii_digit() || ch == '.' {
            oid.push(ch);
        } else {
            break;
        }
    }
    if oid.is_empty() {
        return Err("schema definition missing OID".into());
    }
    let after_oid = rest[oid.len()..].trim_start();
    let names = extract_names(after_oid);
    Ok((oid, names))
}

fn extract_names(after_oid: &str) -> Vec<String> {
    // Look for NAME 'x' or NAME ( 'a' 'b' )
    let upper = after_oid.to_ascii_uppercase();
    let Some(pos) = upper.find("NAME") else {
        return Vec::new();
    };
    let mut i = pos + 4;
    let bytes = after_oid.as_bytes();
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    if i >= bytes.len() {
        return Vec::new();
    }
    if bytes[i] == b'\'' {
        return read_qdstring_end(after_oid, i)
            .map(|(n, _)| vec![n])
            .unwrap_or_default();
    }
    if bytes[i] != b'(' {
        return Vec::new();
    }
    i += 1;
    let mut names = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b')' {
            break;
        }
        if i < bytes.len() && bytes[i] == b'\'' {
            match read_qdstring_end(after_oid, i) {
                Some((n, end)) => {
                    names.push(n);
                    i = end;
                }
                None => break,
            }
        } else {
            break;
        }
        if names.len() > 64 {
            break;
        }
    }
    names
}

fn read_qdstring_end(s: &str, start: usize) -> Option<(String, usize)> {
    let bytes = s.as_bytes();
    if bytes.get(start) != Some(&b'\'') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            out.push(*bytes.get(i)? as char);
            i += 1;
            continue;
        }
        if bytes[i] == b'\'' {
            return Some((out, i + 1));
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn schema_entry(attrs: &[(&str, &[&str])]) -> Entry {
        let mut map = BTreeMap::new();
        for (k, vals) in attrs {
            map.insert(
                (*k).into(),
                vals.iter().map(|v| v.as_bytes().to_vec()).collect(),
            );
        }
        Entry {
            dn: "cn=schema".into(),
            attrs: map,
        }
    }

    #[test]
    fn extracts_oid_and_names() {
        let (oid, names) = extract_oid_and_names(
            "( 2.5.4.3 NAME ( 'cn' 'commonName' ) EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
        )
        .unwrap();
        assert_eq!(oid, "2.5.4.3");
        assert_eq!(names, vec!["cn", "commonName"]);
    }

    #[test]
    fn openldap_and_ldif_export() {
        let entry = schema_entry(&[
            (
                "attributeTypes",
                &[
                    "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                ],
            ),
            (
                "objectClasses",
                &["( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) )"],
            ),
        ]);
        let defs = collect_defs(&entry).unwrap();
        assert_eq!(defs.len(), 2);
        let schema = export_openldap_schema(&defs);
        assert!(schema.contains("attributetype ( 2.5.4.3"));
        assert!(schema.contains("objectclass ( 2.5.6.6"));
        let ldif = export_schema_ldif(&defs, "cn=schema");
        assert!(ldif.contains("dn: cn=schema"));
        assert!(ldif.contains("attributeTypes:"));
        assert!(ldif.contains("objectClasses:"));
    }

    #[test]
    fn schema_diff_detects_add_remove_change() {
        let left = schema_entry(&[(
            "attributeTypes",
            &[
                "( 2.5.4.3 NAME 'cn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 2.5.4.4 NAME 'sn' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            ],
        )]);
        let right = schema_entry(&[(
            "attributeTypes",
            &[
                "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                "( 0.9.2342.19200300.100.1.1 NAME 'uid' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
            ],
        )]);
        let diff = diff_schema(
            &collect_defs(&left).unwrap(),
            &collect_defs(&right).unwrap(),
        );
        assert_eq!(diff.removed.len(), 1);
        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.changed.len(), 1);
        let text = format_schema_diff(&diff);
        assert!(text.contains('+') && text.contains('-') && text.contains('M'));
    }
}
