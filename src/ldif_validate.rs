//! Offline LDIF validator and change-record formatter.
//!
//! Validation wraps [`crate::ldif::parse`] and adds per-record localization plus
//! soft warnings (credential attributes present). Formatting writes a canonical
//! RFC 2849 change stream and masks credential values by default.

use crate::ldif::{AttributeChange, Change};
use crate::model::{Entry, credential_attribute};
use base64::{Engine, engine::general_purpose::STANDARD};

/// Diagnostic severity for offline LDIF checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
    Info,
}

/// One structured validation finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// Zero-based change-record index when known.
    pub record_index: Option<usize>,
    /// DN of the record when known.
    pub dn: Option<String>,
    pub severity: Severity,
    pub message: String,
}

/// Aggregated offline validation result.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ValidationReport {
    pub diagnostics: Vec<Diagnostic>,
    /// Parsed changes when validation succeeded.
    pub changes: Option<Vec<Change>>,
}

impl ValidationReport {
    pub fn ok(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
    }

    pub fn warnings(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
    }
}

/// Validate LDIF text using [`crate::ldif::parse`], with per-record localization
/// on failure and credential-presence warnings on success.
pub fn validate(input: &str) -> ValidationReport {
    let mut report = ValidationReport::default();
    match crate::ldif::parse(input) {
        Ok(changes) => {
            report.diagnostics.push(Diagnostic {
                record_index: None,
                dn: None,
                severity: Severity::Info,
                message: format!("Parsed {} change record(s)", changes.len()),
            });
            for (i, change) in changes.iter().enumerate() {
                warn_credentials(change, i, &mut report);
            }
            report.changes = Some(changes);
        }
        Err(err) => {
            // Localize when possible by probing individual blank-line records.
            let localized = localize_parse_errors(input);
            if localized.is_empty() {
                report.diagnostics.push(Diagnostic {
                    record_index: None,
                    dn: None,
                    severity: Severity::Error,
                    message: err,
                });
            } else {
                report.diagnostics.extend(localized);
                // Keep the top-level parse error if it adds context.
                if report.diagnostics.len() == 1 {
                    // already have the localized one
                } else if !report.diagnostics.iter().any(|d| d.message == err) {
                    report.diagnostics.insert(
                        0,
                        Diagnostic {
                            record_index: None,
                            dn: None,
                            severity: Severity::Error,
                            message: err,
                        },
                    );
                }
            }
        }
    }
    report
}

/// Format change records as canonical LDIF (`version: 1`).
///
/// Credential attribute values are omitted unless `include_credentials` is true.
/// Masked credential Replace/Delete operations are omitted entirely — never emitted
/// as empty Replace/Delete, which LDAP would interpret as attribute deletion.
pub fn format_ldif(changes: &[Change], include_credentials: bool) -> String {
    let mut out = "version: 1\n\n".to_string();
    if include_credentials {
        out.push_str(
            "# WARNING: credential export enabled; passwords, hashes, history and keys may be present.\n\n",
        );
    }
    for change in changes {
        match change {
            Change::Add(entry) => {
                write_entry_add(entry, include_credentials, &mut out);
            }
            Change::Delete(dn) => {
                write_line("dn", dn.as_bytes(), &mut out);
                out.push_str("changetype: delete\n\n");
            }
            Change::Modify { dn, changes } => {
                let mut body = String::new();
                let mut omitted = Vec::new();
                for ac in changes {
                    if !write_attribute_change(ac, include_credentials, &mut body, &mut omitted) {
                        // Credential op omitted; continue.
                    }
                }
                if body.is_empty() {
                    if !omitted.is_empty() {
                        out.push_str(&format!(
                            "# omitted modify for {}: credential operation(s) redacted ({}); enable credential export to include\n\n",
                            dn,
                            omitted.join(", ")
                        ));
                    }
                    continue;
                }
                write_line("dn", dn.as_bytes(), &mut out);
                out.push_str("changetype: modify\n");
                for name in &omitted {
                    out.push_str(&format!(
                        "# omitted credential operation on {name}; enable credential export to include\n"
                    ));
                }
                out.push_str(&body);
                out.push('\n');
            }
            Change::ModDn {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
                ..
            } => {
                write_line("dn", dn.as_bytes(), &mut out);
                out.push_str("changetype: moddn\n");
                write_line("newrdn", new_rdn.as_bytes(), &mut out);
                out.push_str(&format!(
                    "deleteoldrdn: {}\n",
                    if *delete_old_rdn { 1 } else { 0 }
                ));
                if let Some(sup) = new_superior {
                    write_line("newsuperior", sup.as_bytes(), &mut out);
                }
                out.push('\n');
            }
        }
    }
    out
}

fn warn_credentials(change: &Change, index: usize, report: &mut ValidationReport) {
    let dn = change.dn().to_string();
    let names: Vec<&str> = match change {
        Change::Add(e) => e
            .attrs
            .keys()
            .filter(|k| credential_attribute(k))
            .map(String::as_str)
            .collect(),
        Change::Modify { changes, .. } => changes
            .iter()
            .filter_map(|ac| {
                let name = match ac {
                    AttributeChange::Add(n, _)
                    | AttributeChange::Replace(n, _)
                    | AttributeChange::Delete(n, _) => n.as_str(),
                };
                credential_attribute(name).then_some(name)
            })
            .collect(),
        Change::Delete(_) | Change::ModDn { .. } => Vec::new(),
    };
    if names.is_empty() {
        return;
    }
    report.diagnostics.push(Diagnostic {
        record_index: Some(index),
        dn: Some(dn),
        severity: Severity::Warning,
        message: format!(
            "Credential attribute(s) present: {}; masked by default in format_ldif",
            names.join(", ")
        ),
    });
}

/// Probe each blank-separated record so failures report index + DN when possible.
fn localize_parse_errors(input: &str) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let chunks = split_records(input);
    if chunks.is_empty() {
        return out;
    }
    let mut record_index = 0usize;
    for chunk in chunks {
        let trimmed = chunk.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Skip a leading version-only chunk.
        if trimmed.eq_ignore_ascii_case("version: 1") {
            continue;
        }
        let probe = if trimmed.to_ascii_lowercase().starts_with("version:") {
            trimmed.to_string()
        } else {
            format!("version: 1\n\n{trimmed}\n")
        };
        match crate::ldif::parse(&probe) {
            Ok(_) => record_index += 1,
            Err(message) => {
                let dn = peek_dn(trimmed);
                out.push(Diagnostic {
                    record_index: Some(record_index),
                    dn,
                    severity: Severity::Error,
                    message,
                });
                record_index += 1;
            }
        }
    }
    out
}

fn split_records(input: &str) -> Vec<String> {
    // Unfold continuations the same way ldif::parse does, then split on blanks.
    let mut lines: Vec<String> = Vec::new();
    for line in input.lines() {
        if let Some(tail) = line.strip_prefix(' ')
            && let Some(last) = lines.last_mut().filter(|s| !s.is_empty())
        {
            last.push_str(tail);
            continue;
        }
        lines.push(line.to_string());
    }
    let mut chunks = Vec::new();
    let mut cur = String::new();
    for line in lines {
        if line.is_empty() {
            if !cur.trim().is_empty() {
                chunks.push(std::mem::take(&mut cur));
            } else {
                cur.clear();
            }
        } else {
            if !cur.is_empty() {
                cur.push('\n');
            }
            cur.push_str(&line);
        }
    }
    if !cur.trim().is_empty() {
        chunks.push(cur);
    }
    chunks
}

fn peek_dn(record: &str) -> Option<String> {
    for line in record.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("dn:") {
            let rest = line[3..].trim_start();
            if let Some(b64) = rest.strip_prefix(':') {
                let decoded = STANDARD.decode(b64.trim_start()).ok()?;
                return String::from_utf8(decoded).ok();
            }
            return Some(rest.to_string());
        }
        break;
    }
    None
}

fn write_entry_add(entry: &Entry, include_credentials: bool, out: &mut String) {
    write_line("dn", entry.dn.as_bytes(), out);
    out.push_str("changetype: add\n");
    for (k, values) in &entry.attrs {
        if credential_attribute(k) && !include_credentials {
            continue;
        }
        for v in values {
            write_line(k, v, out);
        }
    }
    out.push('\n');
}

/// Write one attribute change. Returns `false` when a credential operation was
/// omitted (never emit empty Replace/Delete as a redaction placeholder).
fn write_attribute_change(
    ac: &AttributeChange,
    include_credentials: bool,
    out: &mut String,
    omitted: &mut Vec<String>,
) -> bool {
    let (op, name, values) = match ac {
        AttributeChange::Add(n, v) => ("add", n.as_str(), v.as_slice()),
        AttributeChange::Replace(n, v) => ("replace", n.as_str(), v.as_slice()),
        AttributeChange::Delete(n, v) => ("delete", n.as_str(), v.as_slice()),
    };
    if credential_attribute(name) && !include_credentials {
        // Empty Replace/Delete would clear the attribute on import/apply.
        // Omit the whole operation and record a warning comment upstream.
        omitted.push(format!("{op} {name}"));
        return false;
    }
    out.push_str(&format!("{op}: {name}\n"));
    for v in values {
        write_line(name, v, out);
    }
    out.push_str("-\n");
    true
}

fn write_line(name: &str, value: &[u8], out: &mut String) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_clean_ldif() {
        let input = "version: 1\n\ndn: cn=a,dc=example\ncn: a\nobjectClass: top\n\n";
        let report = validate(input);
        assert!(report.ok());
        assert_eq!(report.changes.as_ref().unwrap().len(), 1);
        assert!(report.errors().next().is_none());
    }

    #[test]
    fn warns_on_credential_attributes() {
        let input = "dn: cn=u,dc=example\nuserPassword: {SSHA}abc\ncn: u\n\n";
        let report = validate(input);
        assert!(report.ok());
        assert!(
            report
                .warnings()
                .any(|d| d.message.contains("userpassword"))
        );
    }

    #[test]
    fn localizes_malformed_record() {
        let input = "dn: cn=ok,dc=example\ncn: ok\n\ndn: cn=bad,dc=example\nchangetype: moddn\n\n";
        let report = validate(input);
        assert!(!report.ok());
        let err = report.errors().find(|d| d.record_index == Some(1));
        assert!(err.is_some(), "{:?}", report.diagnostics);
        assert_eq!(err.unwrap().dn.as_deref(), Some("cn=bad,dc=example"));
    }

    #[test]
    fn format_masks_credentials_by_default() {
        let changes = crate::ldif::parse(
            "dn: cn=u,dc=example\nuserPassword: secret\ncn: u\n\ndn: cn=u,dc=example\nchangetype: modify\nreplace: userPassword\nuserPassword: other\n-\n",
        )
        .unwrap();
        let masked = format_ldif(&changes, false);
        assert!(!masked.contains("secret"));
        assert!(!masked.contains("other"));
        assert!(masked.contains("cn: u"));
        // Credential-only modify is omitted (comment), never empty replace.
        assert!(!masked.contains("replace: userPassword"));
        assert!(masked.contains("omitted") || masked.contains("credential"));
        let open = format_ldif(&changes, true);
        assert!(open.contains("WARNING: credential export enabled"));
        assert!(open.contains("secret"));
        assert!(open.contains("other"));
    }

    #[test]
    fn format_round_trips_modify_delete() {
        let input = "dn: cn=x,dc=example\nchangetype: modify\nreplace: description\ndescription: changed\n-\ndelete: telephoneNumber\n-\n\ndn: cn=y,dc=example\nchangetype: delete\n";
        let changes = crate::ldif::parse(input).unwrap();
        let formatted = format_ldif(&changes, false);
        let again = crate::ldif::parse(&formatted).unwrap();
        assert_eq!(again.len(), 2);
        assert!(matches!(again[1], Change::Delete(_)));
    }

    #[test]
    fn secops_format_must_not_turn_credential_replace_into_delete() {
        let changes = crate::ldif::parse(
            "dn: cn=user,dc=example\nchangetype: modify\nreplace: userPassword\nuserPassword: synthetic-marker\n-\n",
        )
        .unwrap();
        let formatted = format_ldif(&changes, false);
        assert!(!formatted.contains("synthetic-marker"));
        let parsed = crate::ldif::parse(&formatted);
        let destructive = parsed.as_ref().is_ok_and(|ops| {
            ops.iter().any(|op| {
                matches!(
                    op,
                    Change::Modify { changes, .. }
                        if changes.iter().any(|c| {
                            matches!(
                                c,
                                AttributeChange::Replace(n, v)
                                    if n.eq_ignore_ascii_case("userPassword") && v.is_empty()
                            )
                        })
                )
            })
        });
        assert!(
            !destructive,
            "masked formatter produced an executable credential-clearing replace: {formatted}"
        );
    }

    #[test]
    fn secops_format_must_not_turn_credential_value_delete_into_attribute_delete() {
        let changes = crate::ldif::parse(
            "dn: cn=user,dc=example\nchangetype: modify\ndelete: userPassword\nuserPassword: synthetic-marker\n-\nreplace: description\ndescription: keep\n-\n",
        )
        .unwrap();
        let formatted = format_ldif(&changes, false);
        assert!(!formatted.contains("synthetic-marker"));
        assert!(formatted.contains("replace: description"));
        assert!(!formatted.contains("delete: userPassword"));
        let again = crate::ldif::parse(&formatted).unwrap();
        assert_eq!(again.len(), 1);
        match &again[0] {
            Change::Modify { changes, .. } => {
                assert!(changes.iter().all(|c| {
                    !matches!(
                        c,
                        AttributeChange::Delete(n, _) if n.eq_ignore_ascii_case("userPassword")
                    )
                }));
            }
            _ => panic!("expected modify after credential value-delete redaction"),
        }
    }
}
