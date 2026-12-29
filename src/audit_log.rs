//! Bounded structured search and modification audit logs for a session.
//!
//! Credential values are never stored in clear text in modification summaries.

use crate::ldif::{AttributeChange, Change};
use crate::model::credential_attribute;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::VecDeque;
use std::time::{SystemTime, UNIX_EPOCH};

/// Maximum retained search + modification records combined is not capped
/// separately; each ring is capped at [`MAX_ENTRIES`].
pub const MAX_ENTRIES: usize = 500;
/// Cap LDIF / summary snippets stored per modification record.
pub const MAX_SNIPPET_BYTES: usize = 8_192;

/// Outcome of a logged search or modification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LogOutcome {
    Ok,
    Error(String),
    Cancelled,
}

impl LogOutcome {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Ok => "ok",
            Self::Error(_) => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

/// One search operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchLogEntry {
    pub timestamp: String,
    pub base: String,
    pub scope: String,
    pub filter: String,
    pub count: usize,
    pub status: LogOutcome,
}

/// One modification / write preview application.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModificationLogEntry {
    pub timestamp: String,
    pub target_dn: String,
    /// Human summary (changetype + attribute names); credentials never appear.
    pub summary: String,
    /// LDIF-like snippet with credential values masked.
    pub ldif_snippet: String,
    pub outcome: LogOutcome,
}

/// Dual ring buffers for search and modification history.
#[derive(Clone, Debug, Default)]
pub struct AuditLog {
    searches: VecDeque<SearchLogEntry>,
    modifications: VecDeque<ModificationLogEntry>,
}

impl AuditLog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_search(&mut self, entry: SearchLogEntry) {
        push_bounded(&mut self.searches, entry);
    }

    pub fn record_modification(&mut self, entry: ModificationLogEntry) {
        push_bounded(&mut self.modifications, entry);
    }

    /// Record a search with a fresh timestamp.
    pub fn push_search(
        &mut self,
        base: impl Into<String>,
        scope: impl Into<String>,
        filter: impl Into<String>,
        count: usize,
        status: LogOutcome,
    ) {
        self.record_search(SearchLogEntry {
            timestamp: now_rfc3339(),
            base: truncate_field(base.into(), 2_048),
            scope: truncate_field(scope.into(), 64),
            filter: {
                let filter = filter.into();
                if sensitive_filter(&filter) {
                    "[credential filter hidden]".into()
                } else {
                    truncate_field(filter, 4_096)
                }
            },
            count,
            status: clamp_outcome(status),
        });
    }

    /// Record a modification built from a [`Change`], with credentials masked.
    pub fn push_modification(&mut self, change: &Change, outcome: LogOutcome) {
        let (summary, snippet) = summarize_change(change);
        self.record_modification(ModificationLogEntry {
            timestamp: now_rfc3339(),
            target_dn: truncate_field(change.dn().to_string(), 2_048),
            summary,
            ldif_snippet: snippet,
            outcome: clamp_outcome(outcome),
        });
    }

    pub fn searches(&self) -> impl Iterator<Item = &SearchLogEntry> {
        self.searches.iter()
    }

    pub fn modifications(&self) -> impl Iterator<Item = &ModificationLogEntry> {
        self.modifications.iter()
    }

    pub fn search_len(&self) -> usize {
        self.searches.len()
    }

    pub fn modification_len(&self) -> usize {
        self.modifications.len()
    }

    pub fn clear(&mut self) {
        self.searches.clear();
        self.modifications.clear();
    }

    /// Plain-text export of both rings (oldest first within each section).
    pub fn format_plain(&self) -> String {
        let mut out = String::new();
        out.push_str("# DIRLARK search log\n");
        for e in &self.searches {
            let detail = match &e.status {
                LogOutcome::Error(msg) => format!(" error={msg}"),
                other => format!(" status={}", other.as_str()),
            };
            out.push_str(&format!(
                "{ts} SEARCH base={base:?} scope={scope} filter={filter:?} count={count}{detail}\n",
                ts = e.timestamp,
                base = e.base,
                scope = e.scope,
                filter = e.filter,
                count = e.count,
            ));
        }
        out.push_str("\n# DIRLARK modification log\n");
        for e in &self.modifications {
            let detail = match &e.outcome {
                LogOutcome::Error(msg) => format!(" error={msg}"),
                other => format!(" status={}", other.as_str()),
            };
            out.push_str(&format!(
                "{ts} MOD dn={dn:?} summary={summary:?}{detail}\n",
                ts = e.timestamp,
                dn = e.target_dn,
                summary = e.summary,
            ));
        }
        out
    }

    /// LDIF-flavoured export of modification snippets (plus search comments).
    pub fn format_ldif(&self) -> String {
        let mut out = String::from("version: 1\n\n");
        out.push_str("# search history\n");
        for e in &self.searches {
            out.push_str(&format!(
                "# {ts} base={base} scope={scope} filter={filter} count={count} status={status}\n",
                ts = e.timestamp,
                base = e.base,
                scope = e.scope,
                filter = e.filter,
                count = e.count,
                status = e.status.as_str(),
            ));
        }
        out.push('\n');
        for e in &self.modifications {
            out.push_str(&format!(
                "# {ts} outcome={}\n",
                e.outcome.as_str(),
                ts = e.timestamp
            ));
            out.push_str(&e.ldif_snippet);
            if !e.ldif_snippet.ends_with('\n') {
                out.push('\n');
            }
            out.push('\n');
        }
        out
    }
}

/// Conservative filter redaction, including attribute options and extensible matches.
pub fn sensitive_filter(filter: &str) -> bool {
    filter.split('(').skip(1).any(|part| {
        let name = part
            .split(['=', ':', '~', '>', '<', ')'])
            .next()
            .unwrap_or("")
            .trim();
        credential_attribute(name)
    })
}

fn push_bounded<T>(buf: &mut VecDeque<T>, item: T) {
    if buf.len() >= MAX_ENTRIES {
        buf.pop_front();
    }
    buf.push_back(item);
}

fn clamp_outcome(outcome: LogOutcome) -> LogOutcome {
    match outcome {
        LogOutcome::Error(_) => LogOutcome::Error("Directory operation failed".into()),
        other => other,
    }
}

fn truncate_field(s: String, max: usize) -> String {
    if s.len() <= max {
        s
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

/// UTC timestamp `YYYY-MM-DDTHH:MM:SSZ` (second resolution).
pub fn now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs(secs)
}

fn format_unix_secs(secs: u64) -> String {
    // Civil UTC via manual decomposition (no chrono dependency).
    let days = (secs / 86_400) as i64;
    let tod = secs % 86_400;
    let hour = tod / 3600;
    let min = (tod % 3600) / 60;
    let sec = tod % 60;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Howard Hinnant civil_from_days (proleptic Gregorian), days since 1970-01-01.
fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64 + era * 400) as i32;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

/// Build a masked summary + LDIF snippet for a change.
pub fn summarize_change(change: &Change) -> (String, String) {
    match change {
        Change::Add(entry) => {
            let names: Vec<_> = entry
                .attrs
                .keys()
                .filter(|k| !credential_attribute(k))
                .cloned()
                .collect();
            let summary = format!("add attrs={}", names.join(","));
            let mut snip = format!("dn: {}\nchangetype: add\n", entry.dn);
            for (k, values) in &entry.attrs {
                if credential_attribute(k) {
                    snip.push_str(&format!("{k}: [credential hidden]\n"));
                    continue;
                }
                for v in values {
                    append_ldif_line(&mut snip, k, v);
                }
            }
            (summary, truncate_snippet(snip))
        }
        Change::Delete(dn) => (
            "delete".into(),
            truncate_snippet(format!("dn: {dn}\nchangetype: delete\n")),
        ),
        Change::Modify { dn, changes } => {
            let mut parts = Vec::new();
            let mut snip = format!("dn: {dn}\nchangetype: modify\n");
            for c in changes {
                let (op, name, values) = match c {
                    AttributeChange::Add(n, v) => ("add", n, v),
                    AttributeChange::Replace(n, v) => ("replace", n, v),
                    AttributeChange::Delete(n, v) => ("delete", n, v),
                };
                parts.push(format!("{op}:{name}"));
                snip.push_str(&format!("{op}: {name}\n"));
                if credential_attribute(name) {
                    snip.push_str(&format!("{name}: [credential hidden]\n"));
                } else {
                    for v in values {
                        append_ldif_line(&mut snip, name, v);
                    }
                }
                snip.push_str("-\n");
            }
            (
                format!("modify {}", parts.join(" ")),
                truncate_snippet(snip),
            )
        }
        Change::ModDn {
            dn,
            new_rdn,
            delete_old_rdn,
            new_superior,
            ..
        } => {
            let mut snip = format!(
                "dn: {dn}\nchangetype: moddn\nnewrdn: {new_rdn}\ndeleteoldrdn: {}\n",
                if *delete_old_rdn { 1 } else { 0 }
            );
            if let Some(sup) = new_superior {
                snip.push_str(&format!("newsuperior: {sup}\n"));
            }
            (format!("moddn -> {new_rdn}"), truncate_snippet(snip))
        }
    }
}

fn append_ldif_line(out: &mut String, name: &str, value: &[u8]) {
    match std::str::from_utf8(value) {
        Ok(s) if !s.bytes().any(|b| b == 0 || b > 127 || b.is_ascii_control()) => {
            out.push_str(&format!("{name}: {s}\n"));
        }
        _ => {
            out.push_str(&format!("{name}:: {}\n", STANDARD.encode(value)));
        }
    }
}

fn truncate_snippet(s: String) -> String {
    if s.len() <= MAX_SNIPPET_BYTES {
        s
    } else {
        let mut t = s;
        t.truncate(MAX_SNIPPET_BYTES);
        t.push_str("\n# … truncated\n");
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Entry;
    use std::collections::BTreeMap;

    #[test]
    fn search_filter_and_error_redaction_covers_options_and_extensible_matches() {
        let mut log = AuditLog::new();
        for filter in [
            "(userPassword=synthetic-secret)",
            "(&(cn=Example)(UNICODEPWD;binary=synthetic-secret))",
            "(userPassword:caseExactMatch:=synthetic-secret)",
        ] {
            log.push_search(
                "dc=example,dc=org",
                "Subtree",
                filter,
                0,
                LogOutcome::Error("synthetic-secret".into()),
            );
        }
        assert!(!log.format_plain().contains("synthetic-secret"));
        assert!(!log.format_ldif().contains("synthetic-secret"));
        assert!(
            log.searches()
                .all(|entry| entry.filter == "[credential filter hidden]")
        );
        assert!(!sensitive_filter("(cn=Example)"));
    }

    #[test]
    fn ring_buffer_drops_oldest() {
        let mut log = AuditLog::new();
        for i in 0..(MAX_ENTRIES + 10) {
            log.push_search("dc=example", "sub", format!("(cn={i})"), i, LogOutcome::Ok);
        }
        assert_eq!(log.search_len(), MAX_ENTRIES);
        let first = log.searches().next().unwrap();
        assert!(first.filter.contains("10") || first.filter.contains("(cn=10)"));
        assert!(!log.searches().any(|e| e.filter == "(cn=0)"));
    }

    #[test]
    fn modification_masks_credentials() {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"x".to_vec()]);
        attrs.insert("userPassword".into(), vec![b"{SSHA}secret".to_vec()]);
        let change = Change::Add(Entry {
            dn: "cn=x,dc=example".into(),
            attrs,
        });
        let mut log = AuditLog::new();
        log.push_modification(&change, LogOutcome::Ok);
        let entry = log.modifications().next().unwrap();
        assert!(entry.ldif_snippet.contains("[credential hidden]"));
        assert!(!entry.ldif_snippet.contains("{SSHA}secret"));
        assert!(!entry.summary.contains("secret"));
    }

    #[test]
    fn plain_and_ldif_formatters_include_both_rings() {
        let mut log = AuditLog::new();
        log.record_search(SearchLogEntry {
            timestamp: "2024-01-01T00:00:00Z".into(),
            base: "dc=example".into(),
            scope: "sub".into(),
            filter: "(objectClass=*)".into(),
            count: 3,
            status: LogOutcome::Ok,
        });
        log.record_modification(ModificationLogEntry {
            timestamp: "2024-01-01T00:00:01Z".into(),
            target_dn: "cn=x,dc=example".into(),
            summary: "delete".into(),
            ldif_snippet: "dn: cn=x,dc=example\nchangetype: delete\n".into(),
            outcome: LogOutcome::Ok,
        });
        let plain = log.format_plain();
        assert!(plain.contains("SEARCH"));
        assert!(plain.contains("MOD"));
        let ldif = log.format_ldif();
        assert!(ldif.contains("version: 1"));
        assert!(ldif.contains("changetype: delete"));
    }

    #[test]
    fn civil_from_days_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(format_unix_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_secs(86_400 + 3661), "1970-01-02T01:01:01Z");
    }

    #[test]
    fn modify_summary_lists_operations() {
        let change = Change::Modify {
            dn: "cn=x,dc=example".into(),
            changes: vec![
                AttributeChange::Replace("description".into(), vec![b"n".to_vec()]),
                AttributeChange::Delete("userPassword".into(), vec![]),
            ],
        };
        let (summary, snip) = summarize_change(&change);
        assert!(summary.contains("replace:description"));
        assert!(summary.contains("delete:userPassword"));
        assert!(snip.contains("[credential hidden]"));
        assert!(snip.contains("description: n"));
    }
}
