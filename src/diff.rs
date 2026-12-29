//! Entry and subtree diff helpers.
//!
//! Credential attribute values are replaced with [`REDACTED`] unless
//! `include_credentials` is true.

use crate::model::{Entry, credential_attribute};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::{BTreeMap, BTreeSet};

pub const REDACTED: &str = "<redacted>";

/// One attribute-level difference between two entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AttrDiff {
    Added {
        name: String,
        values: Vec<String>,
    },
    Removed {
        name: String,
        values: Vec<String>,
    },
    Modified {
        name: String,
        before: Vec<String>,
        after: Vec<String>,
    },
}

/// Result of comparing two entries (same DN expected, but not required).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct EntryDiff {
    pub left_dn: String,
    pub right_dn: String,
    pub attrs: Vec<AttrDiff>,
}

impl EntryDiff {
    pub fn is_empty(&self) -> bool {
        self.attrs.is_empty()
    }
}

/// Subtree-level change keyed by DN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubtreeChange {
    Added { dn: String, entry: EntryDiff },
    Removed { dn: String, entry: EntryDiff },
    Modified { dn: String, diff: EntryDiff },
}

/// Diff two entries. Values are display strings (UTF-8 or `base64:…`).
///
/// Equality uses raw attribute bytes so a credential change still produces a
/// `Modified` line when both sides are masked to [`REDACTED`].
pub fn diff_entries(left: &Entry, right: &Entry, include_credentials: bool) -> EntryDiff {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for k in left.attrs.keys().chain(right.attrs.keys()) {
        names.insert(k.clone());
    }
    let mut attrs = Vec::new();
    for name in names {
        let raw_l = raw_values(left, &name);
        let raw_r = raw_values(right, &name);
        let lv = display_from_raw(&name, &raw_l, include_credentials);
        let rv = display_from_raw(&name, &raw_r, include_credentials);
        if raw_l.is_empty() && !raw_r.is_empty() {
            attrs.push(AttrDiff::Added { name, values: rv });
        } else if !raw_l.is_empty() && raw_r.is_empty() {
            attrs.push(AttrDiff::Removed { name, values: lv });
        } else if raw_l != raw_r {
            attrs.push(AttrDiff::Modified {
                name,
                before: lv,
                after: rv,
            });
        }
    }
    EntryDiff {
        left_dn: left.dn.clone(),
        right_dn: right.dn.clone(),
        attrs,
    }
}

/// Diff two DN→Entry maps (e.g. cached subtrees).
pub fn diff_subtrees(
    left: &BTreeMap<String, Entry>,
    right: &BTreeMap<String, Entry>,
    include_credentials: bool,
) -> Vec<SubtreeChange> {
    let mut dns: BTreeSet<String> = BTreeSet::new();
    dns.extend(left.keys().cloned());
    dns.extend(right.keys().cloned());
    let mut out = Vec::new();
    for dn in dns {
        match (left.get(&dn), right.get(&dn)) {
            (None, Some(r)) => {
                let empty = Entry {
                    dn: dn.clone(),
                    attrs: BTreeMap::new(),
                };
                out.push(SubtreeChange::Added {
                    dn: dn.clone(),
                    entry: diff_entries(&empty, r, include_credentials),
                });
            }
            (Some(l), None) => {
                let empty = Entry {
                    dn: dn.clone(),
                    attrs: BTreeMap::new(),
                };
                out.push(SubtreeChange::Removed {
                    dn: dn.clone(),
                    entry: diff_entries(l, &empty, include_credentials),
                });
            }
            (Some(l), Some(r)) => {
                let diff = diff_entries(l, r, include_credentials);
                if !diff.is_empty() || l.dn != r.dn {
                    out.push(SubtreeChange::Modified { dn, diff });
                }
            }
            (None, None) => {}
        }
    }
    out
}

/// Plain-text summary suitable for logs / UI (credentials already masked in diffs).
pub fn format_entry_diff(diff: &EntryDiff) -> String {
    let mut out = format!("--- {}\n+++ {}\n", diff.left_dn, diff.right_dn);
    for a in &diff.attrs {
        match a {
            AttrDiff::Added { name, values } => {
                out.push_str(&format!("+ {name}: {}\n", values.join("; ")));
            }
            AttrDiff::Removed { name, values } => {
                out.push_str(&format!("- {name}: {}\n", values.join("; ")));
            }
            AttrDiff::Modified {
                name,
                before,
                after,
            } => {
                out.push_str(&format!(
                    "M {name}: {} -> {}\n",
                    before.join("; "),
                    after.join("; ")
                ));
            }
        }
    }
    out
}

fn raw_values(entry: &Entry, name: &str) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for (k, values) in &entry.attrs {
        if !k.eq_ignore_ascii_case(name) {
            continue;
        }
        out.extend(values.iter().cloned());
    }
    out.sort();
    out
}

fn display_from_raw(name: &str, raw: &[Vec<u8>], include_credentials: bool) -> Vec<String> {
    if raw.is_empty() {
        return Vec::new();
    }
    if credential_attribute(name) && !include_credentials {
        return vec![REDACTED.into()];
    }
    let mut out: Vec<String> = raw.iter().map(|v| format_bytes(v)).collect();
    out.sort();
    out
}

fn format_bytes(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => format!("base64:{}", STANDARD.encode(bytes)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(dn: &str, attrs: &[(&str, &[&str])]) -> Entry {
        let mut map = BTreeMap::new();
        for (k, vals) in attrs {
            map.insert(
                (*k).into(),
                vals.iter().map(|v| v.as_bytes().to_vec()).collect(),
            );
        }
        Entry {
            dn: dn.into(),
            attrs: map,
        }
    }

    #[test]
    fn detects_added_removed_modified() {
        let left = entry(
            "cn=a,dc=example",
            &[("cn", &["a"]), ("description", &["old"]), ("sn", &["X"])],
        );
        let right = entry(
            "cn=a,dc=example",
            &[
                ("cn", &["a"]),
                ("description", &["new"]),
                ("mail", &["a@e"]),
            ],
        );
        let diff = diff_entries(&left, &right, false);
        assert!(
            diff.attrs
                .iter()
                .any(|a| matches!(a, AttrDiff::Removed { name, .. } if name == "sn"))
        );
        assert!(
            diff.attrs
                .iter()
                .any(|a| matches!(a, AttrDiff::Added { name, .. } if name == "mail"))
        );
        assert!(
            diff.attrs
                .iter()
                .any(|a| matches!(a, AttrDiff::Modified { name, .. } if name == "description"))
        );
        let text = format_entry_diff(&diff);
        assert!(text.contains("+ mail:"));
        assert!(text.contains("- sn:"));
        assert!(text.contains("M description:"));
    }

    #[test]
    fn masks_credentials_by_default() {
        let left = entry("cn=u,dc=example", &[("userPassword", &["{SSHA}one"])]);
        let right = entry("cn=u,dc=example", &[("userPassword", &["{SSHA}two"])]);
        let masked = diff_entries(&left, &right, false);
        assert!(
            masked.attrs.iter().any(|a| matches!(
                a,
                AttrDiff::Modified { name, before, after }
                    if name == "userPassword"
                        && before == &[REDACTED]
                        && after == &[REDACTED]
            )),
            "credential change must surface as Modified with redacted values"
        );
        let text = format_entry_diff(&masked);
        assert!(text.contains(REDACTED));
        assert!(!text.contains("{SSHA}one"));
        assert!(!text.contains("{SSHA}two"));

        let open = diff_entries(&left, &right, true);
        let open_text = format_entry_diff(&open);
        assert!(open_text.contains("{SSHA}one"));
        assert!(open_text.contains("{SSHA}two"));
    }

    #[test]
    fn subtree_diff_added_removed_modified() {
        let mut left = BTreeMap::new();
        left.insert(
            "cn=a,dc=example".into(),
            entry("cn=a,dc=example", &[("cn", &["a"])]),
        );
        left.insert(
            "cn=gone,dc=example".into(),
            entry("cn=gone,dc=example", &[("cn", &["gone"])]),
        );
        let mut right = BTreeMap::new();
        right.insert(
            "cn=a,dc=example".into(),
            entry("cn=a,dc=example", &[("cn", &["a"]), ("mail", &["a@e"])]),
        );
        right.insert(
            "cn=new,dc=example".into(),
            entry("cn=new,dc=example", &[("cn", &["new"])]),
        );
        let changes = diff_subtrees(&left, &right, false);
        assert!(
            changes.iter().any(
                |c| matches!(c, SubtreeChange::Removed { dn, .. } if dn == "cn=gone,dc=example")
            )
        );
        assert!(
            changes
                .iter()
                .any(|c| matches!(c, SubtreeChange::Added { dn, .. } if dn == "cn=new,dc=example"))
        );
        assert!(
            changes.iter().any(
                |c| matches!(c, SubtreeChange::Modified { dn, .. } if dn == "cn=a,dc=example")
            )
        );
    }
}
