//! Batch operation planner for search-matched entries.
//!
//! Builds validated [`Change`] records with per-entry optimistic snapshots
//! (`expected`) without mutating `ldif::Change` (which carries no `expected`
//! field on this branch). Credential attributes are never copied into modify
//! templates from caller data beyond what the template already contains.

use crate::ldif::{AttributeChange, Change};
use crate::model::{Entry, credential_attribute};

/// Hard cap for one planned batch (explicit, above the LDIF import 250 cap).
pub const MAX_BATCH_RECORDS: usize = 1000;

/// Operation applied to each matched entry.
#[derive(Clone, PartialEq, Eq)]
pub enum BatchOp {
    Delete,
    Modify(Vec<AttributeChange>),
}

/// One planned write with an optimistic concurrency snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedChange {
    pub change: Change,
    /// Entry state observed when the plan was built; pass to `apply_changes`.
    pub expected: Option<Entry>,
}

/// Validated batch plan ready for preview / apply.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct BatchPlan {
    pub items: Vec<PlannedChange>,
}

impl BatchPlan {
    pub fn changes(&self) -> impl Iterator<Item = &Change> {
        self.items.iter().map(|p| &p.change)
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// Plan deletes or identical modifies across matched search entries.
pub fn plan_batch(entries: &[Entry], op: &BatchOp) -> Result<BatchPlan, String> {
    if entries.len() > MAX_BATCH_RECORDS {
        return Err(format!(
            "batch exceeds {MAX_BATCH_RECORDS} record limit ({} matched)",
            entries.len()
        ));
    }
    if let BatchOp::Modify(changes) = op {
        validate_modify_template(changes)?;
    }

    let mut items = Vec::with_capacity(entries.len());
    for entry in entries {
        let dn = entry.dn.trim();
        if dn.is_empty() {
            return Err("Root DSE / empty DN cannot be included in a batch".into());
        }
        let change = match op {
            BatchOp::Delete => Change::Delete(entry.dn.clone()),
            BatchOp::Modify(changes) => Change::Modify {
                dn: entry.dn.clone(),
                changes: changes.clone(),
            },
        };
        items.push(PlannedChange {
            change,
            expected: Some(entry.clone()),
        });
    }
    Ok(BatchPlan { items })
}

/// Summarize a plan for UI/logs without exposing credential values.
pub fn summarize_plan(plan: &BatchPlan) -> String {
    let mut deletes = 0usize;
    let mut modifies = 0usize;
    for item in &plan.items {
        match &item.change {
            Change::Delete(_) => deletes += 1,
            Change::Modify { .. } => modifies += 1,
            Change::Add(_) | Change::ModDn { .. } => {}
        }
    }
    format!(
        "batch plan: {} record(s) (delete={deletes}, modify={modifies})",
        plan.len()
    )
}

fn validate_modify_template(changes: &[AttributeChange]) -> Result<(), String> {
    if changes.is_empty() {
        return Err("modify batch requires at least one AttributeChange".into());
    }
    if changes.len() > 256 {
        return Err("modify template has too many attribute operations".into());
    }
    for c in changes {
        let (name, values) = match c {
            AttributeChange::Add(n, v)
            | AttributeChange::Replace(n, v)
            | AttributeChange::Delete(n, v) => (n, v),
        };
        if name.trim().is_empty() || name.len() > 256 {
            return Err("invalid attribute description in batch template".into());
        }
        // Credential attrs may appear in a template (e.g. delete userPassword)
        // but values must not be logged; reject absurd value counts.
        if values.len() > 4_096 {
            return Err(format!("too many values for attribute {name}"));
        }
        let _ = credential_attribute(name); // keep sensitivity awareness explicit
        for v in values {
            if v.len() > 1024 * 1024 {
                return Err(format!("value for {name} exceeds 1 MiB"));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry(dn: &str) -> Entry {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"x".to_vec()]);
        Entry {
            dn: dn.into(),
            attrs,
        }
    }

    #[test]
    fn plans_deletes_with_expected_snapshots() {
        let entries = [entry("cn=a,dc=example"), entry("cn=b,dc=example")];
        let plan = plan_batch(&entries, &BatchOp::Delete).unwrap();
        assert_eq!(plan.len(), 2);
        assert!(matches!(&plan.items[0].change, Change::Delete(dn) if dn == "cn=a,dc=example"));
        assert_eq!(
            plan.items[0].expected.as_ref().map(|e| e.dn.as_str()),
            Some("cn=a,dc=example")
        );
        assert!(summarize_plan(&plan).contains("delete=2"));
    }

    #[test]
    fn plans_modify_template_per_entry() {
        let entries = [entry("cn=a,dc=example")];
        let op = BatchOp::Modify(vec![AttributeChange::Replace(
            "description".into(),
            vec![b"new".to_vec()],
        )]);
        let plan = plan_batch(&entries, &op).unwrap();
        match &plan.items[0].change {
            Change::Modify { dn, changes } => {
                assert_eq!(dn, "cn=a,dc=example");
                assert_eq!(changes.len(), 1);
            }
            _ => panic!("expected modify"),
        }
        assert!(plan.items[0].expected.is_some());
    }

    #[test]
    fn rejects_root_dse_and_oversize() {
        assert!(plan_batch(&[entry("")], &BatchOp::Delete).is_err());
        let many: Vec<_> = (0..MAX_BATCH_RECORDS + 1)
            .map(|i| entry(&format!("cn={i},dc=example")))
            .collect();
        assert!(plan_batch(&many, &BatchOp::Delete).is_err());
    }

    #[test]
    fn rejects_empty_modify_template() {
        assert!(plan_batch(&[entry("cn=a,dc=example")], &BatchOp::Modify(vec![])).is_err());
    }
}
