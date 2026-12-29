//! CSV export for LDAP search results (RFC 4180).
//!
//! Columns are caller-selected (`dn` plus attribute descriptions). Multi-valued
//! attributes are joined with `"; "`. Credential attributes are masked by
//! default. Leading formula characters are neutralized for spreadsheet safety.

use crate::model::{Entry, credential_attribute};
use base64::{Engine, engine::general_purpose::STANDARD};

/// Maximum entries accepted in one CSV export.
pub const MAX_CSV_ENTRIES: usize = 10_000;
/// Maximum attribute columns (including `dn`).
pub const MAX_CSV_COLUMNS: usize = 256;
/// Joiner for multi-valued attribute cells.
pub const MULTI_VALUE_JOIN: &str = "; ";
/// Placeholder written when a credential attribute is masked.
pub const CREDENTIAL_MASK: &str = "[credential hidden]";

/// Options for [`entries_to_csv`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsvOptions {
    /// Attribute descriptions to export, in order. `"dn"` (any case) selects the DN column.
    pub columns: Vec<String>,
    /// When false (default), credential attributes emit [`CREDENTIAL_MASK`].
    pub include_credentials: bool,
}

impl Default for CsvOptions {
    fn default() -> Self {
        Self {
            columns: vec!["dn".into(), "cn".into()],
            include_credentials: false,
        }
    }
}

/// Export entries as RFC 4180 CSV text.
pub fn entries_to_csv(entries: &[Entry], options: &CsvOptions) -> Result<String, String> {
    if entries.len() > MAX_CSV_ENTRIES {
        return Err(format!(
            "CSV export exceeds {MAX_CSV_ENTRIES} entry limit ({} entries)",
            entries.len()
        ));
    }
    if options.columns.is_empty() {
        return Err("CSV export requires at least one column".into());
    }
    if options.columns.len() > MAX_CSV_COLUMNS {
        return Err(format!("CSV export exceeds {MAX_CSV_COLUMNS} column limit"));
    }
    for col in &options.columns {
        if col.trim().is_empty() {
            return Err("CSV column name cannot be empty".into());
        }
        if col.len() > 256 {
            return Err("CSV column name too long".into());
        }
    }

    let mut out = String::new();
    // header
    for (i, col) in options.columns.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&csv_escape(&neutralize_formula(col)));
    }
    out.push_str("\r\n");

    for entry in entries {
        for (i, col) in options.columns.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let cell = cell_value(entry, col, options.include_credentials);
            out.push_str(&csv_escape(&cell));
        }
        out.push_str("\r\n");
    }
    Ok(out)
}

/// Convenience: `dn` plus the listed attributes, credentials masked.
pub fn export_search_csv(entries: &[Entry], attributes: &[&str]) -> Result<String, String> {
    let mut columns = Vec::with_capacity(attributes.len() + 1);
    columns.push("dn".into());
    for attr in attributes {
        if !attr.eq_ignore_ascii_case("dn") {
            columns.push((*attr).into());
        }
    }
    entries_to_csv(
        entries,
        &CsvOptions {
            columns,
            include_credentials: false,
        },
    )
}

/// Result columns shared by the live table and CSV export. Wildcards expand only cached data.
pub fn search_columns(attributes: &[String], entries: &[Entry]) -> Vec<String> {
    let mut columns = vec!["dn".to_string()];
    let requested = if attributes.is_empty() {
        vec!["cn".into()]
    } else {
        attributes.to_vec()
    };
    for name in requested {
        let names = if matches!(name.as_str(), "*" | "+") {
            entries
                .iter()
                .flat_map(|e| e.attrs.keys().cloned())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .collect()
        } else if name == "1.1" {
            Vec::new()
        } else {
            vec![name]
        };
        for name in names {
            if !columns.iter().any(|c| c.eq_ignore_ascii_case(&name))
                && columns.len() < MAX_CSV_COLUMNS
            {
                columns.push(name);
            }
        }
    }
    columns
}

/// Masked display cell. CSV formula escaping is applied separately by the exporter.
pub fn display_cell(entry: &Entry, column: &str) -> String {
    if column.eq_ignore_ascii_case("dn") {
        return entry.dn.clone();
    }
    if credential_attribute(column) {
        return CREDENTIAL_MASK.into();
    }
    entry
        .attrs
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(column))
        .flat_map(|(_, values)| values.iter())
        .map(|v| format_value(v))
        .collect::<Vec<_>>()
        .join(MULTI_VALUE_JOIN)
}

fn cell_value(entry: &Entry, column: &str, include_credentials: bool) -> String {
    if column.eq_ignore_ascii_case("dn") {
        return neutralize_formula(&entry.dn);
    }
    if credential_attribute(column) && !include_credentials {
        return CREDENTIAL_MASK.into();
    }
    let mut parts = Vec::new();
    for (name, values) in &entry.attrs {
        if !name.eq_ignore_ascii_case(column) {
            continue;
        }
        if credential_attribute(name) && !include_credentials {
            parts.push(CREDENTIAL_MASK.to_string());
            continue;
        }
        for value in values {
            parts.push(format_value(value));
        }
    }
    neutralize_formula(&parts.join(MULTI_VALUE_JOIN))
}

fn format_value(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => format!("base64:{}", STANDARD.encode(bytes)),
    }
}

/// RFC 4180 field escape: quote when needed; double internal quotes.
pub fn csv_escape(field: &str) -> String {
    let needs_quotes = field.contains(',')
        || field.contains('"')
        || field.contains('\n')
        || field.contains('\r')
        || field.starts_with(' ')
        || field.ends_with(' ');
    if !needs_quotes {
        return field.to_string();
    }
    let mut out = String::with_capacity(field.len() + 2);
    out.push('"');
    for ch in field.chars() {
        if ch == '"' {
            out.push('"');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Prefix a leading spreadsheet-formula character with `'` so Excel/Sheets
/// treats the cell as text. Applies to `=`, `+`, `-`, `@`, TAB, CR.
pub fn neutralize_formula(value: &str) -> String {
    let trimmed = value.trim_start_matches(|ch: char| ch.is_ascii_whitespace());
    let dangerous = trimmed.starts_with('=')
        || trimmed.starts_with('+')
        || trimmed.starts_with('-')
        || trimmed.starts_with('@')
        || value.starts_with('\t')
        || value.starts_with('\r');
    if dangerous {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(dn: &str, attrs: &[(&str, &[&str])]) -> Entry {
        let mut map = BTreeMap::new();
        for (k, values) in attrs {
            map.insert(
                (*k).into(),
                values.iter().map(|v| v.as_bytes().to_vec()).collect(),
            );
        }
        Entry {
            dn: dn.into(),
            attrs: map,
        }
    }

    #[test]
    fn csv_neutralizes_headers_and_whitespace_prefixed_formulas() {
        let csv = entries_to_csv(
            &[],
            &CsvOptions {
                columns: vec!["-formula".into()],
                include_credentials: false,
            },
        )
        .unwrap();
        assert_eq!(csv, "'-formula\r\n");
        assert_eq!(neutralize_formula("  =formula"), "'  =formula");
        assert_eq!(neutralize_formula("\n+formula"), "'\n+formula");
    }

    #[test]
    fn requested_columns_default_deduplicate_and_expand_only_returned_attributes() {
        let entries = vec![entry(
            "cn=Example,dc=example,dc=org",
            &[("cn", &["Example"]), ("mail", &["a@example.org"])],
        )];
        assert_eq!(search_columns(&[], &entries), ["dn", "cn"]);
        assert_eq!(
            search_columns(
                &["DN".into(), "mail".into(), "MAIL".into(), "cn".into()],
                &entries
            ),
            ["dn", "mail", "cn"]
        );
        assert_eq!(
            search_columns(&["*".into()], &entries),
            ["dn", "cn", "mail"]
        );
        assert_eq!(search_columns(&["1.1".into()], &entries), ["dn"]);
    }

    #[test]
    fn exports_dn_and_selected_columns() {
        let rows = [entry(
            "cn=Ada,dc=example",
            &[("cn", &["Ada"]), ("mail", &["ada@example.com"])],
        )];
        let csv = export_search_csv(&rows, &["cn", "mail"]).unwrap();
        assert!(csv.starts_with("dn,cn,mail\r\n"));
        assert!(csv.contains("\"cn=Ada,dc=example\",Ada,ada@example.com\r\n"));
    }

    #[test]
    fn joins_multi_valued_attributes() {
        let rows = [entry(
            "cn=group,dc=example",
            &[("member", &["cn=a,dc=example", "cn=b,dc=example"])],
        )];
        let csv = entries_to_csv(
            &rows,
            &CsvOptions {
                columns: vec!["dn".into(), "member".into()],
                include_credentials: false,
            },
        )
        .unwrap();
        assert!(
            csv.contains("cn=a,dc=example; cn=b,dc=example")
                || csv.contains("\"cn=a,dc=example; cn=b,dc=example\"")
        );
    }

    #[test]
    fn rfc4180_quotes_commas_and_quotes() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_escape("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn formula_injection_is_neutralized() {
        assert_eq!(
            neutralize_formula("=cmd|' /C calc'!A0"),
            "'=cmd|' /C calc'!A0"
        );
        assert_eq!(neutralize_formula("+1234"), "'+1234");
        assert_eq!(neutralize_formula("-2+3"), "'-2+3");
        assert_eq!(neutralize_formula("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(neutralize_formula("\t=1+1"), "'\t=1+1");
        assert_eq!(neutralize_formula("safe"), "safe");

        let rows = [entry("cn=x,dc=example", &[("description", &["=1+1"])])];
        let csv = export_search_csv(&rows, &["description"]).unwrap();
        assert!(csv.contains("'=1+1"));
        assert!(!csv.contains(",=1+1"));
    }

    #[test]
    fn credential_attributes_masked_by_default() {
        let rows = [entry(
            "cn=user,dc=example",
            &[
                ("cn", &["user"]),
                ("userPassword", &["{SSHA}secret"]),
                ("unicodePwd", &["binary-secret"]),
            ],
        )];
        let masked = entries_to_csv(
            &rows,
            &CsvOptions {
                columns: vec![
                    "dn".into(),
                    "cn".into(),
                    "userPassword".into(),
                    "unicodePwd".into(),
                ],
                include_credentials: false,
            },
        )
        .unwrap();
        assert!(masked.contains(CREDENTIAL_MASK));
        assert!(!masked.contains("{SSHA}secret"));
        assert!(!masked.contains("binary-secret"));

        let open = entries_to_csv(
            &rows,
            &CsvOptions {
                columns: vec!["userPassword".into()],
                include_credentials: true,
            },
        )
        .unwrap();
        assert!(open.contains("{SSHA}secret"));
    }

    #[test]
    fn binary_values_use_base64_prefix() {
        let mut e = entry("cn=bin,dc=example", &[]);
        e.attrs
            .insert("jpegPhoto".into(), vec![vec![0xff, 0x00, 0xd8]]);
        let csv = export_search_csv(&[e], &["jpegPhoto"]).unwrap();
        assert!(csv.contains("base64:"));
    }

    #[test]
    fn rejects_oversized_exports() {
        let rows: Vec<Entry> = (0..MAX_CSV_ENTRIES + 1)
            .map(|i| entry(&format!("cn={i},dc=example"), &[]))
            .collect();
        assert!(export_search_csv(&rows, &["cn"]).is_err());
        assert!(
            entries_to_csv(
                &[],
                &CsvOptions {
                    columns: vec![],
                    include_credentials: false,
                },
            )
            .is_err()
        );
    }
}
