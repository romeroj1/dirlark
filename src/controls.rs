//! LDAP request-control registry and builders for admin workflows.
//!
//! Typed OIDs convert to [`ldap3::controls::RawControl`]. Alias-deref and
//! referral policies are request-side enums for UI/worker wiring.

use ldap3::DerefAliases;
use ldap3::controls::RawControl;
use serde::{Deserialize, Serialize};

/// Manage DSA IT — treat referral objects as ordinary entries (RFC 3296).
pub const OID_MANAGE_DSA_IT: &str = "2.16.840.1.113730.3.4.2";
/// Subentries control (RFC 3672): visibility of LDAP subentries.
pub const OID_SUBENTRIES: &str = "1.3.6.1.4.1.4203.1.10.1";
/// Password Policy request control (draft-behera-ldap-password-policy).
pub const OID_PASSWORD_POLICY: &str = "1.3.6.1.4.1.42.2.27.8.5.1";
/// Microsoft Permissive Modify (ignore no-op add/delete of attribute values).
pub const OID_PERMISSIVE_MODIFY: &str = "1.2.840.113556.1.4.1413";
/// Microsoft Tree Delete extended control.
pub const OID_TREE_DELETE: &str = "1.2.840.113556.1.4.805";

/// Well-known admin request controls DIRLARK can attach.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RequestControlKind {
    ManageDsaIt,
    /// When `true`, return subentries instead of normal entries.
    Subentries {
        visibility: bool,
    },
    PasswordPolicy,
    PermissiveModify,
    TreeDelete,
}

impl RequestControlKind {
    pub fn oid(self) -> &'static str {
        match self {
            Self::ManageDsaIt => OID_MANAGE_DSA_IT,
            Self::Subentries { .. } => OID_SUBENTRIES,
            Self::PasswordPolicy => OID_PASSWORD_POLICY,
            Self::PermissiveModify => OID_PERMISSIVE_MODIFY,
            Self::TreeDelete => OID_TREE_DELETE,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::ManageDsaIt => "ManageDsaIT",
            Self::Subentries { .. } => "Subentries",
            Self::PasswordPolicy => "PasswordPolicy",
            Self::PermissiveModify => "PermissiveModify",
            Self::TreeDelete => "TreeDelete",
        }
    }

    /// Build a non-critical [`RawControl`].
    pub fn to_raw(self) -> RawControl {
        self.to_raw_with_criticality(false)
    }

    pub fn to_raw_with_criticality(self, critical: bool) -> RawControl {
        let val = match self {
            Self::Subentries { visibility } => Some(encode_ber_boolean(visibility)),
            Self::ManageDsaIt
            | Self::PasswordPolicy
            | Self::PermissiveModify
            | Self::TreeDelete => None,
        };
        RawControl {
            ctype: self.oid().to_owned(),
            crit: critical,
            val,
        }
    }
}

/// Registry entry for UI pickers / documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlInfo {
    pub kind_label: &'static str,
    pub oid: &'static str,
    pub summary: &'static str,
}

/// Static catalog of supported admin controls.
pub fn catalog() -> &'static [ControlInfo] {
    &[
        ControlInfo {
            kind_label: "ManageDsaIT",
            oid: OID_MANAGE_DSA_IT,
            summary: "Treat referrals/aliases as ordinary entries (RFC 3296)",
        },
        ControlInfo {
            kind_label: "Subentries",
            oid: OID_SUBENTRIES,
            summary: "Return LDAP subentries instead of normal entries (RFC 3672)",
        },
        ControlInfo {
            kind_label: "PasswordPolicy",
            oid: OID_PASSWORD_POLICY,
            summary: "Request password-policy response control on bind/modify",
        },
        ControlInfo {
            kind_label: "PermissiveModify",
            oid: OID_PERMISSIVE_MODIFY,
            summary: "Ignore no-op add/delete of existing/missing attribute values (AD)",
        },
        ControlInfo {
            kind_label: "TreeDelete",
            oid: OID_TREE_DELETE,
            summary: "Delete an entry and its subtree in one operation (AD)",
        },
    ]
}

/// Build a vector of [`RawControl`] from selected kinds (non-critical).
pub fn build_controls(kinds: &[RequestControlKind]) -> Vec<RawControl> {
    kinds
        .iter()
        .copied()
        .map(RequestControlKind::to_raw)
        .collect()
}

/// Alias dereference policy for search requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AliasDerefPolicy {
    #[default]
    Never,
    Searching,
    Finding,
    Always,
}

impl AliasDerefPolicy {
    pub fn as_ldap(self) -> DerefAliases {
        match self {
            Self::Never => DerefAliases::Never,
            Self::Searching => DerefAliases::Searching,
            Self::Finding => DerefAliases::Finding,
            Self::Always => DerefAliases::Always,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Searching => "searching",
            Self::Finding => "finding",
            Self::Always => "always",
        }
    }
}

impl From<AliasDerefPolicy> for DerefAliases {
    fn from(value: AliasDerefPolicy) -> Self {
        value.as_ldap()
    }
}

/// How DIRLARK should treat LDAP referrals returned by the server.
///
/// Follow is reserved for a future worker path; current clients should use
/// [`Ignore`](Self::Ignore) or [`Reject`](Self::Reject).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReferralPolicy {
    /// Drop referral results; continue with entries only.
    Ignore,
    /// Surface referrals as an error / explicit UI notice.
    #[default]
    Reject,
    /// Reserved: chase referrals (not implemented in the worker yet).
    Follow,
}

impl ReferralPolicy {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ignore => "ignore",
            Self::Reject => "reject",
            Self::Follow => "follow",
        }
    }
}

/// Combined search/request policy knobs for a connection or operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestPolicy {
    pub alias_deref: AliasDerefPolicy,
    pub referral: ReferralPolicy,
    /// Attach Manage DSA IT (RFC 3296) on search/write.
    #[serde(default)]
    pub manage_dsa_it: bool,
    /// Attach Subentries control with visibility=true (RFC 3672).
    #[serde(default)]
    pub subentries: bool,
    /// Attach Password Policy request control.
    #[serde(default)]
    pub password_policy: bool,
    /// Attach Microsoft Permissive Modify on writes.
    #[serde(default)]
    pub permissive_modify: bool,
    /// Attach Microsoft Tree Delete on delete operations.
    #[serde(default)]
    pub tree_delete: bool,
}

impl RequestPolicy {
    /// Admin request-control kinds enabled by this policy (non-critical).
    pub fn admin_kinds(self) -> Vec<RequestControlKind> {
        let mut kinds = Vec::new();
        if self.manage_dsa_it {
            kinds.push(RequestControlKind::ManageDsaIt);
        }
        if self.subentries {
            kinds.push(RequestControlKind::Subentries { visibility: true });
        }
        if self.password_policy {
            kinds.push(RequestControlKind::PasswordPolicy);
        }
        if self.permissive_modify {
            kinds.push(RequestControlKind::PermissiveModify);
        }
        if self.tree_delete {
            kinds.push(RequestControlKind::TreeDelete);
        }
        kinds
    }

    /// Search-oriented controls (ManageDsaIT, Subentries, PasswordPolicy).
    pub fn search_kinds(self) -> Vec<RequestControlKind> {
        self.admin_kinds()
            .into_iter()
            .filter(|k| {
                matches!(
                    k,
                    RequestControlKind::ManageDsaIt
                        | RequestControlKind::Subentries { .. }
                        | RequestControlKind::PasswordPolicy
                )
            })
            .collect()
    }

    /// Write-oriented controls (PasswordPolicy, PermissiveModify, TreeDelete, ManageDsaIT).
    ///
    /// Prefer [`write_kinds_for`] so TreeDelete / PermissiveModify are only
    /// attached to the operations that support them.
    pub fn write_kinds(self) -> Vec<RequestControlKind> {
        self.admin_kinds()
            .into_iter()
            .filter(|k| {
                matches!(
                    k,
                    RequestControlKind::ManageDsaIt
                        | RequestControlKind::PasswordPolicy
                        | RequestControlKind::PermissiveModify
                        | RequestControlKind::TreeDelete
                )
            })
            .collect()
    }

    /// Controls attached to a simple bind when PasswordPolicy is enabled.
    pub fn bind_kinds(self) -> Vec<RequestControlKind> {
        let mut kinds = Vec::new();
        if self.password_policy {
            kinds.push(RequestControlKind::PasswordPolicy);
        }
        kinds
    }

    /// Operation-specific write controls.
    ///
    /// - ManageDsaIT: all write ops when enabled
    /// - PasswordPolicy: Add and Modify (bind uses [`bind_kinds`])
    /// - PermissiveModify: Modify only
    /// - TreeDelete: Delete only
    pub fn write_kinds_for(self, op: WriteOpKind) -> Vec<RequestControlKind> {
        let mut kinds = Vec::new();
        if self.manage_dsa_it {
            kinds.push(RequestControlKind::ManageDsaIt);
        }
        match op {
            WriteOpKind::Add => {
                if self.password_policy {
                    kinds.push(RequestControlKind::PasswordPolicy);
                }
            }
            WriteOpKind::Delete => {
                if self.tree_delete {
                    kinds.push(RequestControlKind::TreeDelete);
                }
            }
            WriteOpKind::Modify => {
                if self.password_policy {
                    kinds.push(RequestControlKind::PasswordPolicy);
                }
                if self.permissive_modify {
                    kinds.push(RequestControlKind::PermissiveModify);
                }
            }
            WriteOpKind::ModDn => {}
        }
        kinds
    }
}

/// Directory write operation class for control dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteOpKind {
    Add,
    Delete,
    Modify,
    ModDn,
}

/// Minimal BER BOOLEAN encoding: `01 01 <00|FF>`.
fn encode_ber_boolean(value: bool) -> Vec<u8> {
    vec![0x01, 0x01, if value { 0xff } else { 0x00 }]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oids_match_brief() {
        assert_eq!(OID_MANAGE_DSA_IT, "2.16.840.1.113730.3.4.2");
        assert_eq!(OID_SUBENTRIES, "1.3.6.1.4.1.4203.1.10.1");
        assert_eq!(OID_PASSWORD_POLICY, "1.3.6.1.4.1.42.2.27.8.5.1");
        assert_eq!(OID_PERMISSIVE_MODIFY, "1.2.840.113556.1.4.1413");
        assert_eq!(OID_TREE_DELETE, "1.2.840.113556.1.4.805");
        assert_eq!(catalog().len(), 5);
    }

    #[test]
    fn builds_raw_controls() {
        let kinds = [
            RequestControlKind::ManageDsaIt,
            RequestControlKind::Subentries { visibility: true },
            RequestControlKind::PasswordPolicy,
            RequestControlKind::PermissiveModify,
            RequestControlKind::TreeDelete,
        ];
        let raw = build_controls(&kinds);
        assert_eq!(raw.len(), 5);
        assert_eq!(raw[0].ctype, OID_MANAGE_DSA_IT);
        assert!(!raw[0].crit);
        assert!(raw[0].val.is_none());
        assert_eq!(raw[1].ctype, OID_SUBENTRIES);
        assert_eq!(raw[1].val.as_deref(), Some(&[0x01, 0x01, 0xff][..]));
        let critical = RequestControlKind::TreeDelete.to_raw_with_criticality(true);
        assert!(critical.crit);
        assert_eq!(critical.ctype, OID_TREE_DELETE);
    }

    #[test]
    fn alias_and_referral_policies() {
        assert_eq!(
            AliasDerefPolicy::Searching.as_ldap(),
            DerefAliases::Searching
        );
        assert_eq!(ReferralPolicy::default(), ReferralPolicy::Reject);
        let policy = RequestPolicy {
            alias_deref: AliasDerefPolicy::Always,
            referral: ReferralPolicy::Reject,
            ..Default::default()
        };
        assert_eq!(policy.alias_deref.label(), "always");
        assert_eq!(policy.referral.label(), "reject");
    }

    #[test]
    fn admin_kinds_follow_toggles() {
        let mut policy = RequestPolicy::default();
        assert!(policy.admin_kinds().is_empty());
        policy.manage_dsa_it = true;
        policy.tree_delete = true;
        policy.subentries = true;
        let kinds = policy.admin_kinds();
        assert_eq!(kinds.len(), 3);
        assert!(kinds.contains(&RequestControlKind::ManageDsaIt));
        assert!(kinds.contains(&RequestControlKind::TreeDelete));
        assert!(kinds.contains(&RequestControlKind::Subentries { visibility: true }));
        assert_eq!(policy.search_kinds().len(), 2);
        assert_eq!(policy.write_kinds().len(), 2);
        let raw = build_controls(&policy.admin_kinds());
        assert_eq!(raw.len(), 3);
    }

    #[test]
    fn write_kinds_for_is_operation_specific() {
        let policy = RequestPolicy {
            manage_dsa_it: true,
            password_policy: true,
            permissive_modify: true,
            tree_delete: true,
            ..Default::default()
        };
        let delete = policy.write_kinds_for(WriteOpKind::Delete);
        assert!(delete.contains(&RequestControlKind::ManageDsaIt));
        assert!(delete.contains(&RequestControlKind::TreeDelete));
        assert!(!delete.contains(&RequestControlKind::PermissiveModify));
        assert!(!delete.contains(&RequestControlKind::PasswordPolicy));

        let modify = policy.write_kinds_for(WriteOpKind::Modify);
        assert!(modify.contains(&RequestControlKind::PermissiveModify));
        assert!(modify.contains(&RequestControlKind::PasswordPolicy));
        assert!(!modify.contains(&RequestControlKind::TreeDelete));

        let add = policy.write_kinds_for(WriteOpKind::Add);
        assert!(add.contains(&RequestControlKind::PasswordPolicy));
        assert!(!add.contains(&RequestControlKind::TreeDelete));
        assert!(!add.contains(&RequestControlKind::PermissiveModify));

        let moddn = policy.write_kinds_for(WriteOpKind::ModDn);
        assert_eq!(moddn, vec![RequestControlKind::ManageDsaIt]);

        assert_eq!(
            policy.bind_kinds(),
            vec![RequestControlKind::PasswordPolicy]
        );
    }
}
