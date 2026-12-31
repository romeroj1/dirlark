//! Bounded read-only collection on an existing authenticated connection.
use super::*;
use crate::report::{self, Report, Section, State, Tone};
use std::collections::BTreeMap;
use tokio::time::{Instant, timeout};

const REPORT_TIME: Duration = Duration::from_secs(30);
const QUERY_TIME: Duration = Duration::from_secs(5);
const REPORT_BYTES: usize = 2 * 1024 * 1024;
const QUERY_BYTES: usize = 512 * 1024;
const ROOT_ATTRS: &[&str] = &[
    "vendorName",
    "vendorVersion",
    "namingContexts",
    "monitorContext",
    "configContext",
    "subschemaSubentry",
    "supportedControl",
    "supportedExtension",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
];
const CONFIG_ATTRS: &[&str] = &[
    "olcDatabase",
    "olcSuffix",
    "olcDbIndex",
    "olcSyncRepl",
    "olcServerID",
    "olcMirrorMode",
    "olcSizeLimit",
    "olcTimeLimit",
    "olcPPolicyDefault",
];
const MONITOR_ATTRS: &[&str] = &[
    "olmMDBPagesUsed",
    "olmMDBPagesFree",
    "olmMDBPagesMax",
    "olmMDBEntries",
    "olmDbDirectory",
    "namingContexts",
    "monitorCounter",
    "monitorOpInitiated",
    "monitorOpCompleted",
    "monitoredInfo",
    "monitorTimestamp",
];
const POLICY_ATTRS: &[&str] = &[
    "pwdMinLength",
    "pwdMinAge",
    "pwdMaxAge",
    "pwdLockout",
    "pwdMaxFailure",
    "pwdLockoutDuration",
    "pwdCheckQuality",
    "pwdInHistory",
    "pwdExpireWarning",
    "pwdGraceAuthNLimit",
    "pwdFailureCountInterval",
    "pwdMustChange",
    "pwdAllowUserChange",
];
struct Rows {
    entries: Vec<Entry>,
    state: State,
    notes: Vec<String>,
}
impl Rows {
    fn empty(state: State, message: &str) -> Self {
        Self {
            entries: vec![],
            state,
            notes: vec![message.into()],
        }
    }
    fn section(&self, key: &'static str, title: &'static str) -> Section {
        let mut s = Section::new(key, title);
        s.state = self.state.clone();
        s.notes = self.notes.clone();
        s
    }
}
struct Collector<'a> {
    directory: &'a mut Directory,
    cancelled: &'a AtomicBool,
    deadline: Instant,
    bytes: usize,
}
impl Collector<'_> {
    async fn read(
        &mut self,
        base: &str,
        scope: Scope,
        filter: &str,
        attrs: &[&str],
        limit: usize,
    ) -> Rows {
        if self.cancelled.load(Ordering::Relaxed) {
            return Rows::empty(State::Error, "Collection cancelled");
        }
        let remaining = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(QUERY_TIME);
        if remaining.is_zero() || self.bytes >= REPORT_BYTES {
            return Rows::empty(
                State::Partial,
                "Overall report budget reached; section not collected",
            );
        }
        let deadline = Instant::now() + remaining;
        let start = timeout(
            remaining,
            self.directory
                .ldap
                .with_timeout(remaining)
                .with_search_options(
                    SearchOptions::new()
                        .deref(ldap3::DerefAliases::Never)
                        .sizelimit(limit as i32)
                        .timelimit(5),
                )
                .streaming_search(base, scope, filter, attrs.to_vec()),
        )
        .await;
        let mut stream = match start {
            Ok(Ok(s)) => s,
            _ => return Rows::empty(State::Error, "Bounded LDAP search failed or timed out"),
        };
        let id = stream.ldap_handle().last_id();
        let mut entries = Vec::new();
        let mut bytes = 0;
        let collected=tokio::time::timeout_at(deadline,async{
            loop {
                if self.cancelled.load(Ordering::Relaxed){return Err("Collection cancelled");}
                let raw=tokio::select!{r=stream.next()=>r.map_err(|_|"LDAP read failed")?,_=tokio::time::sleep(Duration::from_millis(50))=>continue};
                let Some(raw)=raw else{break;};
                if raw.is_ref()||raw.is_intermediate(){return Err("Referrals/intermediate results were not followed");}
                if entries.len()>=limit{return Err("Client entry limit reached");}
                let entry=convert(raw);bytes+=paging::entry_bytes(&entry);
                if bytes>QUERY_BYTES||self.bytes.saturating_add(bytes)>REPORT_BYTES{return Err("Client byte budget reached");}
                entries.push(entry);
            }Ok(())
        }).await;
        self.bytes = self.bytes.saturating_add(bytes);
        if !matches!(collected, Ok(Ok(()))) {
            let message = match collected {
                Ok(Err(m)) => m,
                _ => "Client deadline reached",
            };
            let _ = timeout(Duration::from_millis(100), stream.ldap_handle().abandon(id)).await;
            let _ = timeout(Duration::from_millis(100), stream.finish()).await;
            return Rows {
                entries,
                state: State::Partial,
                notes: vec![message.into()],
            };
        }
        let result = match tokio::time::timeout_at(deadline, stream.finish()).await {
            Ok(r) => r,
            Err(_) => {
                return Rows {
                    entries,
                    state: State::Partial,
                    notes: vec!["LDAP result deadline reached".into()],
                };
            }
        };
        let (state, note) = match result.rc {
            0 if result.refs.is_empty() => (State::Available, None),
            3 | 4 | 11 => (
                State::Partial,
                Some("Server limit reached; observed rows are incomplete"),
            ),
            50 => (
                State::Restricted(50),
                Some("Read access denied; other sections are independent"),
            ),
            32 => (
                State::Unsupported,
                Some("Base is not visible (LDAP rc=32); it may be absent or hidden by ACLs"),
            ),
            10 => (State::Unsupported, Some("Referral was not followed")),
            _ => (
                State::Error,
                Some("LDAP result did not permit a complete read"),
            ),
        };
        if !matches!(state, State::Available | State::Partial) {
            entries.clear();
        }
        Rows {
            entries,
            state,
            notes: note.into_iter().map(str::to_owned).collect(),
        }
    }
}
fn merge(section: &mut Section, rows: &Rows, context: &str) {
    if rows.state != State::Available {
        section.state = if section.rows.is_empty() && section.state == State::Available {
            rows.state.clone()
        } else {
            State::Partial
        };
        section.notes.push(format!(
            "{}: {}",
            report::display_text(context),
            rows.state.label()
        ));
    } else if !matches!(section.state, State::Available | State::Partial) {
        section.state = State::Partial;
    }
    section.notes.extend(
        rows.notes
            .iter()
            .map(|n| format!("{}: {n}", report::display_text(context))),
    );
}
fn backend(entry: &Entry, all: &[Entry]) -> String {
    if let Some(suffix) = report::first(entry, "olcSuffix") {
        return suffix.to_ascii_lowercase();
    }
    for parent in all {
        if crate::dn::within(&entry.dn, &parent.dn).unwrap_or(false)
            && let Some(suffix) = report::first(parent, "olcSuffix")
        {
            return suffix.to_ascii_lowercase();
        }
    }
    report::first(entry, "olcDatabase")
        .map(|s| {
            s.strip_prefix('{')
                .and_then(|v| v.split_once('}').map(|(_, v)| v.to_owned()))
                .unwrap_or(s)
        })
        .unwrap_or_else(|| "global".into())
}
fn oid_name(oid: &str) -> &str {
    match oid {
        "1.2.840.113556.1.4.319" => "Paged results",
        "1.2.840.113556.1.4.473" => "Server-side sort",
        "2.16.840.1.113730.3.4.9" => "Virtual list view",
        "1.3.6.1.4.1.4203.1.9.1.1" => "LDAP Sync",
        "1.3.6.1.4.1.42.2.27.8.5.1" => "Password policy",
        "1.3.6.1.4.1.4203.1.11.3" => "Who Am I",
        "1.3.6.1.4.1.1466.20037" => "StartTLS",
        "1.3.6.1.4.1.4203.1.11.1" => "Password modify",
        _ => crate::controls::catalog()
            .iter()
            .find(|v| v.oid == oid)
            .map(|v| v.kind_label)
            .unwrap_or("Unrecognized OID"),
    }
}
fn safe_limit(value: &str) -> String {
    value
        .split_whitespace()
        .take(16)
        .filter(|token| {
            let value = token.split_once('=').map(|(_, v)| v).unwrap_or(token);
            (value.parse::<i64>().is_ok() || matches!(value, "unlimited" | "none"))
                && token
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '=' | '.' | '-'))
        })
        .collect::<Vec<_>>()
        .join(" ")
}
impl Directory {
    pub async fn directory_report(&mut self, request: &report::Request) -> Report {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut report = Report::new(request.label.clone(), now);
        let mut c = Collector {
            directory: self,
            cancelled: &request.cancelled,
            deadline: Instant::now() + REPORT_TIME,
            bytes: 0,
        };
        let root = c
            .read("", Scope::Base, "(objectClass=*)", ROOT_ATTRS, 1)
            .await;
        let mut identity = root.section("identity", "Server identity / RootDSE");
        let mut capabilities = root.section("capabilities", "Controls and extensions");
        let root_entry = root.entries.first();
        for entry in &root.entries {
            for attr in [
                "vendorName",
                "vendorVersion",
                "namingContexts",
                "monitorContext",
                "configContext",
                "subschemaSubentry",
                "supportedLDAPVersion",
                "supportedSASLMechanisms",
            ] {
                for value in report::values(entry, attr) {
                    identity.push(
                        format!("{attr}:{}", value.to_ascii_lowercase()),
                        attr,
                        value,
                    );
                }
            }
            for attr in ["supportedControl", "supportedExtension"] {
                for oid in report::values(entry, attr) {
                    if oid.len() <= 128 && oid.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
                        capabilities.push(
                            format!("{attr}:{oid}"),
                            format!("{} ({attr})", oid_name(&oid)),
                            oid,
                        );
                    }
                }
            }
        }
        identity.absent("RootDSE attributes are not visible");
        capabilities.absent("No controls or extensions advertised to this identity");
        report
            .sections
            .extend([identity, report::tls_section(request.tls.as_ref(), now)]);
        let mut contexts = root_entry
            .map(|e| report::values(e, "namingContexts"))
            .unwrap_or_default();
        if contexts.is_empty() {
            contexts = request.contexts.clone();
        }
        contexts.retain(|s| !s.is_empty() && crate::dn::components(s).is_ok());
        contexts.sort();
        contexts.dedup();
        let truncated = contexts.len() > report::MAX_CONTEXTS;
        contexts.truncate(report::MAX_CONTEXTS);
        let mut replication = Section::new("replication", "Replication contextCSN / SID");
        let mut ous = Section::new("ous", "Top-level OU / container counts");
        if truncated {
            replication.state = State::Partial;
            ous.state = State::Partial;
            replication
                .notes
                .push("Naming context limit reached".into());
            ous.notes.push("Naming context limit reached".into());
        }
        replication.notes.push("Compare matching SIDs across servers for a timestamp delta. Clock skew and independent snapshots affect it; a quiet SID's age is not replication lag".into());
        ous.notes.push(format!("OneLevel only, at most {} containers per context, 5 seconds per query. numSubordinates counts immediate children, not recursive subtree totals; missing counts are unknown",report::OU_LIMIT));
        for context in &contexts {
            let rows = c
                .read(
                    context,
                    Scope::Base,
                    "(objectClass=*)",
                    &["contextCSN", "numSubordinates"],
                    1,
                )
                .await;
            merge(&mut replication, &rows, context);
            for entry in &rows.entries {
                for value in report::values(entry, "contextCSN") {
                    if let Some(csn) = report::Csn::parse(&value) {
                        let key = format!("{}|sid:{:03X}", context.to_ascii_lowercase(), csn.sid);
                        let replace = report.csns.get(&key).is_none_or(|old| {
                            (csn.micros, csn.sequence, csn.modifier)
                                > (old.micros, old.sequence, old.modifier)
                        });
                        if replace {
                            report.csns.insert(key, csn);
                        }
                    } else {
                        replication.state = State::Partial;
                        replication.notes.push(format!(
                            "{}: invalid CSN omitted",
                            report::display_text(context)
                        ));
                    }
                }
                if let Some(count) = report::number(entry, "numSubordinates") {
                    ous.push(
                        format!("{}|root", context.to_ascii_lowercase()),
                        format!("{context} — immediate children"),
                        count.to_string(),
                    );
                }
            }
            let rows=c.read(context,Scope::OneLevel,"(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=organization))",&["numSubordinates","hasSubordinates"],report::OU_LIMIT).await;
            merge(&mut ous, &rows, context);
            for entry in &rows.entries {
                ous.push(
                    entry.dn.to_ascii_lowercase(),
                    format!("{} — immediate children", entry.dn),
                    report::number(entry, "numSubordinates")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "Unknown / not visible".into()),
                );
            }
        }
        for (key, csn) in &report.csns {
            replication.push(
                key.clone(),
                format!(
                    "{} — SID {:03X}",
                    key.split('|').next().unwrap_or(""),
                    csn.sid
                ),
                format!("{} · {}", csn.timestamp(), csn.text),
            );
        }
        replication.absent("No contextCSN values visible; unsupported backend, no writes for a SID, or ACL filtering are possible");
        ous.absent("No top-level containers/counts visible");
        report.sections.extend([replication, ous]);
        let monitor_dn = root_entry
            .and_then(|e| report::first(e, "monitorContext"))
            .unwrap_or_else(|| "cn=Monitor".into());
        let monitor = c
            .read(
                &monitor_dn,
                Scope::Subtree,
                "(objectClass=*)",
                MONITOR_ATTRS,
                256,
            )
            .await;
        let mut storage = monitor.section("storage", "LMDB storage estimates");
        let mut counters = monitor.section("monitor", "Monitor counters / server start");
        storage.notes.push("Estimates assume 4 KiB per page; not a filesystem data.mdb measurement. Used, free and max are reported independently; counters are per database".into());
        for entry in &monitor.entries {
            let key = report::first(entry, "namingContexts")
                .unwrap_or_else(|| entry.dn.clone())
                .to_ascii_lowercase();
            let used = report::number(entry, "olmMDBPagesUsed");
            let free = report::number(entry, "olmMDBPagesFree");
            let max = report::number(entry, "olmMDBPagesMax");
            for (name, pages) in [("Used", used), ("Free", free), ("Max", max)] {
                if let Some(pages) = pages {
                    if let Some(bytes) = pages.checked_mul(4096) {
                        storage.push(
                            format!("{key}:{name}"),
                            format!("{} — {name} bytes (estimated)", entry.dn),
                            bytes.to_string(),
                        );
                    } else {
                        storage.state = State::Partial;
                        storage
                            .notes
                            .push("Page-to-byte overflow; estimate omitted".into());
                    }
                }
            }
            if let (Some(used), Some(max)) = (used, max)
                && let Some(size) = report::lmdb_size(used, free.unwrap_or(0), max)
            {
                storage.push(
                    format!("{key}:percent"),
                    format!("{} — used/max", entry.dn),
                    size.percent
                        .map(|p| format!("{p:.2}%"))
                        .unwrap_or_else(|| "Unknown (max pages is zero)".into()),
                );
                if let (Some(row), Some(percent)) = (storage.rows.last_mut(), size.percent) {
                    row.tone = if percent >= 90.0 {
                        Tone::Critical
                    } else if percent >= 75.0 {
                        Tone::Warning
                    } else {
                        Tone::Normal
                    };
                }
            }
            if [used, free, max].iter().any(Option::is_some)
                && [used, free, max].iter().any(Option::is_none)
            {
                storage.state = State::Partial;
                storage
                    .notes
                    .push("Some page counters are not visible; omitted values are unknown".into());
            }
            if let Some(count) = report::number(entry, "olmMDBEntries") {
                storage.push(
                    format!("{key}:entries"),
                    format!("{} — reported entries", entry.dn),
                    count.to_string(),
                );
            }
            if let Some(dir) = report::first(entry, "olmDbDirectory") {
                storage.push(
                    format!("{key}:path"),
                    format!("{} — database directory", entry.dn),
                    dir,
                );
            }
            for attr in [
                "monitorCounter",
                "monitorOpInitiated",
                "monitorOpCompleted",
                "monitoredInfo",
            ] {
                if let Some(number) = report::number(entry, attr) {
                    counters.push(
                        format!("{}:{attr}", entry.dn.to_ascii_lowercase()),
                        format!("{} — {attr}", entry.dn),
                        number.to_string(),
                    );
                }
            }
            for stamp in report::values(entry, "monitorTimestamp") {
                if report::timestamp_micros(&stamp).is_some() {
                    counters.push(
                        format!("{}:time", entry.dn.to_ascii_lowercase()),
                        format!("{} — monitorTimestamp", entry.dn),
                        stamp,
                    );
                }
            }
        }
        storage
            .absent("No LMDB statistics visible (backend unsupported or attribute ACL filtering)");
        counters.absent("No connection, operation, thread or start-time counters visible");
        report.sections.extend([storage, counters]);
        let config_dn = root_entry
            .and_then(|e| report::first(e, "configContext"))
            .unwrap_or_else(|| "cn=config".into());
        let config = c
            .read(
                &config_dn,
                Scope::Subtree,
                "(objectClass=*)",
                CONFIG_ATTRS,
                256,
            )
            .await;
        let mut indexes = config.section("indexes", "Configured indexes");
        let mut topology = config.section("topology", "Replication topology (credentials omitted)");
        let mut limits = config.section("limits", "Server limits");
        let mut defaults = BTreeMap::new();
        for entry in &config.entries {
            let backend = backend(entry, &config.entries);
            for (attr, modes) in report::parse_indexes(&report::values(entry, "olcDbIndex")) {
                indexes.push(
                    format!("{backend}|{attr}"),
                    format!("{backend} — {attr}"),
                    modes.into_iter().collect::<Vec<_>>().join(", "),
                );
            }
            for raw in report::values(entry, "olcSyncRepl") {
                let safe = report::syncrepl_summary(&raw);
                topology.push(
                    format!(
                        "{backend}|syncrepl|{}",
                        safe.split(" · ")
                            .find(|field| field.starts_with("rid="))
                            .unwrap_or(&safe)
                    ),
                    format!("{backend} — sync provider"),
                    safe,
                );
            }
            for raw in report::values(entry, "olcServerID") {
                if let Some(safe) = report::server_id_summary(&raw) {
                    topology.push(
                        format!("serverid:{}", safe.split_whitespace().next().unwrap_or("")),
                        "Server ID / URL",
                        safe,
                    );
                }
            }
            for raw in report::values(entry, "olcMirrorMode") {
                if raw.eq_ignore_ascii_case("TRUE") || raw.eq_ignore_ascii_case("FALSE") {
                    topology.push(
                        format!("{backend}|mirror"),
                        format!("{backend} — mirror mode"),
                        raw.to_ascii_uppercase(),
                    );
                }
            }
            for attr in ["olcSizeLimit", "olcTimeLimit"] {
                for raw in report::values(entry, attr) {
                    let safe = safe_limit(&raw);
                    if !safe.is_empty() {
                        limits.push(
                            format!("{backend}:{attr}"),
                            format!("{backend} — {attr}"),
                            safe,
                        );
                    }
                }
            }
            for dn in report::values(entry, "olcPPolicyDefault") {
                if crate::dn::components(&dn).is_ok() {
                    defaults.insert(dn, backend.clone());
                }
            }
        }
        indexes.absent("No olcDbIndex values visible; OpenLDAP configuration may be unsupported or attribute-filtered");
        topology.absent("No replication topology metadata visible");
        limits.absent("No server size/time limits visible");
        report.sections.extend([indexes, topology, limits]);
        let mut policies = config.section("policy", "Configured default password policies");
        policies.notes.push("Defaults are resolved only from visible olcPPolicyDefault overlay configuration. Per-user overrides are not evaluated; numeric/boolean policy metadata only, never password values/history".into());
        if defaults.len() > report::MAX_POLICIES {
            policies.state = State::Partial;
            policies
                .notes
                .push("Default-policy query limit reached".into());
        }
        for (dn, backend) in defaults.into_iter().take(report::MAX_POLICIES) {
            let rows = c
                .read(&dn, Scope::Base, "(objectClass=*)", POLICY_ATTRS, 1)
                .await;
            merge(&mut policies, &rows, &dn);
            for entry in &rows.entries {
                for attr in POLICY_ATTRS {
                    for value in report::values(entry, attr) {
                        if value.parse::<u64>().is_ok()
                            || value.eq_ignore_ascii_case("TRUE")
                            || value.eq_ignore_ascii_case("FALSE")
                        {
                            policies.push(
                                format!("{backend}:{attr}"),
                                format!("{backend} — {dn} — {attr}"),
                                value.to_ascii_uppercase(),
                            );
                        }
                    }
                }
            }
        }
        policies.absent(
            "No configured defaults visible; do not infer that password policy is disabled",
        );
        report.sections.extend([policies, capabilities]);
        let mut schema = Section::new("schema", "Parsed schema (local cache)");
        if let Some((objects, attrs)) = request.schema_counts {
            schema.push("objects", "Cached object classes", objects.to_string());
            schema.push("attributes", "Cached attribute types", attrs.to_string());
            schema.notes.push(
                "Counts describe this tab's loaded schema cache, not a fresh full schema read"
                    .into(),
            );
        } else {
            schema.state = State::Unsupported;
            schema
                .notes
                .push("Load the Schema browser to include parsed schema counts".into());
        }
        report.sections.push(schema);
        report
    }
}
