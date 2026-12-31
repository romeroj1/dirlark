//! Read-only diagnostic snapshots. Only allowlisted, sanitized fields leave the worker.
use crate::{
    certificates,
    diff::REDACTED,
    model::{Entry, credential_attribute},
    tls_observer::Capture,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, atomic::AtomicBool},
};
use uuid::Uuid;

pub const MAX_ROWS: usize = 256;
pub const MAX_CONTEXTS: usize = 8;
pub const OU_LIMIT: usize = 100;
pub const MAX_POLICIES: usize = 8;
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Available,
    Partial,
    Restricted(u32),
    Unsupported,
    Error,
}
impl State {
    pub fn label(&self) -> String {
        match self {
            Self::Available => "Available".into(),
            Self::Partial => "Partial / bounded".into(),
            Self::Restricted(rc) => format!("Restricted (ACL rc={rc})"),
            Self::Unsupported => "Not visible / unsupported".into(),
            Self::Error => "Unavailable".into(),
        }
    }
    pub fn comparable(&self) -> bool {
        matches!(self, Self::Available)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Tone {
    #[default]
    Normal,
    Warning,
    Critical,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub key: String,
    pub label: String,
    pub value: String,
    pub tone: Tone,
}
#[derive(Clone, Debug)]
pub struct Section {
    pub key: &'static str,
    pub title: &'static str,
    pub state: State,
    pub notes: Vec<String>,
    pub rows: Vec<Row>,
}
impl Section {
    pub fn new(key: &'static str, title: &'static str) -> Self {
        Self {
            key,
            title,
            state: State::Available,
            notes: vec![],
            rows: vec![],
        }
    }
    pub fn push(
        &mut self,
        key: impl Into<String>,
        label: impl Into<String>,
        value: impl Into<String>,
    ) {
        if self.rows.len() >= MAX_ROWS {
            self.state = State::Partial;
            if !self.notes.iter().any(|v| v == "Row limit reached") {
                self.notes.push("Row limit reached".into());
            }
            return;
        }
        self.rows.push(Row {
            key: key.into(),
            label: display_text(&label.into()),
            value: display_text(&value.into()),
            tone: Tone::Normal,
        });
    }
    pub fn absent(&mut self, message: &str) {
        if self.rows.is_empty() && self.state == State::Available {
            self.state = State::Unsupported;
            self.notes.push(message.into());
        }
    }
}
#[derive(Clone, Debug)]
pub struct Report {
    pub label: String,
    pub observed_at: i64,
    pub sections: Vec<Section>,
    pub csns: BTreeMap<String, Csn>,
}
impl Report {
    pub fn new(label: String, observed_at: i64) -> Self {
        Self {
            label: display_text(&label),
            observed_at,
            sections: vec![],
            csns: BTreeMap::new(),
        }
    }
    pub fn section(&self, key: &str) -> Option<&Section> {
        self.sections.iter().find(|v| v.key == key)
    }
    pub fn markdown(&self) -> String {
        let mut text = format!(
            "# Directory Report — {}\n\nObserved at Unix time {} (UTC). Read-only, access-scoped, bounded snapshot.\n\n",
            markdown(&self.label),
            self.observed_at
        );
        for s in &self.sections {
            text.push_str(&format!("## {}\n\n{}\n\n", s.title, s.state.label()));
            for note in &s.notes {
                text.push_str(&format!("{}\n\n", markdown(note)));
            }
            if !s.rows.is_empty() {
                text.push_str("| Item | Value |\n| --- | --- |\n");
                for row in &s.rows {
                    text.push_str(&format!(
                        "| {} | {} |\n",
                        markdown(&row.label),
                        markdown(&row.value)
                    ));
                }
                text.push('\n');
            }
        }
        text
    }
}
pub struct Reply {
    pub request_id: Uuid,
    pub tab_id: Uuid,
    pub generation: u64,
    pub report: Report,
}
pub struct Request {
    pub request_id: Uuid,
    pub tab_id: Uuid,
    pub cancelled: Arc<AtomicBool>,
    pub reply: std::sync::mpsc::Sender<Reply>,
    pub label: String,
    pub tls: Option<Capture>,
    pub contexts: Vec<String>,
    pub schema_counts: Option<(usize, usize)>,
}

pub fn display_text(text: &str) -> String {
    text.chars().take(1024).map(|c| if c.is_control() || matches!(c,'\u{061c}'|'\u{200e}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {' '}else{c}).collect()
}
fn markdown(text: &str) -> String {
    let mut escaped = String::new();
    for c in display_text(text).chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '|' | '\\' | '`' | '[' | ']' | '*' | '_' | '#' => {
                escaped.push('\\');
                escaped.push(c)
            }
            _ => escaped.push(c),
        }
    }
    escaped
}
pub fn values(entry: &Entry, name: &str) -> Vec<String> {
    entry
        .attrs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
        .flat_map(|(_, v)| v.iter())
        .take(MAX_ROWS)
        .filter_map(|v| std::str::from_utf8(v).ok())
        .filter(|v| v.len() <= 8192)
        .map(str::to_owned)
        .collect()
}
pub fn first(entry: &Entry, name: &str) -> Option<String> {
    values(entry, name).into_iter().next()
}
pub fn number(entry: &Entry, name: &str) -> Option<u64> {
    first(entry, name)?.parse().ok()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Csn {
    pub text: String,
    pub sid: u16,
    pub micros: i64,
    pub sequence: u32,
    pub modifier: u32,
}
impl Csn {
    pub fn parse(text: &str) -> Option<Self> {
        if text.len() != 40 {
            return None;
        }
        let parts = text.split('#').collect::<Vec<_>>();
        if parts.len() != 4 || parts[1].len() != 6 || parts[2].len() != 3 || parts[3].len() != 6 {
            return None;
        }
        if !parts[1..]
            .iter()
            .all(|v| v.bytes().all(|c| c.is_ascii_hexdigit()))
        {
            return None;
        }
        Some(Self {
            text: text.to_owned(),
            micros: timestamp_micros(parts[0])?,
            sequence: u32::from_str_radix(parts[1], 16).ok()?,
            sid: u16::from_str_radix(parts[2], 16).ok()?,
            modifier: u32::from_str_radix(parts[3], 16).ok()?,
        })
    }
    pub fn timestamp(&self) -> String {
        format!(
            "{}-{}-{} {}:{}:{}.{} UTC",
            &self.text[..4],
            &self.text[4..6],
            &self.text[6..8],
            &self.text[8..10],
            &self.text[10..12],
            &self.text[12..14],
            &self.text[15..21]
        )
    }
}
pub fn timestamp_micros(text: &str) -> Option<i64> {
    let raw = text.strip_suffix('Z')?;
    let (date, fraction) = raw.split_once('.').map_or((raw, ""), |(d, f)| (d, f));
    if date.len() != 14
        || !date.bytes().all(|c| c.is_ascii_digit())
        || fraction.len() > 6
        || !fraction.bytes().all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let n = |a, b| date[a..b].parse::<i64>().ok();
    let (y, m, d, h, min, sec) = (
        n(0, 4)?,
        n(4, 6)?,
        n(6, 8)?,
        n(8, 10)?,
        n(10, 12)?,
        n(12, 14)?,
    );
    let leap = |y: i64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let months = [
        31,
        if leap(y) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1..=9999).contains(&y)
        || !(1..=12).contains(&m)
        || !(1..=months[(m - 1) as usize]).contains(&d)
        || h > 23
        || min > 59
        || sec > 59
    {
        return None;
    }
    let before = |y: i64| {
        let a = y - 1;
        365 * a + a / 4 - a / 100 + a / 400
    };
    let days = before(y) - before(1970) + months[..(m - 1) as usize].iter().sum::<i64>() + d - 1;
    let sub = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<i64>().ok()? * 10_i64.pow((6 - fraction.len()) as u32)
    };
    Some((days * 86400 + h * 3600 + min * 60 + sec) * 1_000_000 + sub)
}
pub fn replication_delta(left: &Csn, right: &Csn) -> String {
    if left.sid != right.sid {
        return "Different SID".into();
    }
    if left == right {
        return "In sync (0 s)".into();
    }
    let delta = (left.micros - right.micros).unsigned_abs();
    let direction = if left.micros < right.micros {
        "left behind"
    } else if left.micros > right.micros {
        "right behind"
    } else {
        "CSNs differ at the same timestamp"
    };
    format!(
        "{direction}; timestamp delta {}.{:06} s",
        delta / 1_000_000,
        delta % 1_000_000
    )
}
#[derive(Clone, Debug, PartialEq)]
pub struct LmdbSize {
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub max_bytes: u64,
    pub percent: Option<f64>,
}
pub fn lmdb_size(used: u64, free: u64, max: u64) -> Option<LmdbSize> {
    Some(LmdbSize {
        used_bytes: used.checked_mul(4096)?,
        free_bytes: free.checked_mul(4096)?,
        max_bytes: max.checked_mul(4096)?,
        percent: (max > 0).then(|| used as f64 / max as f64 * 100.0),
    })
}

/// Parse only allowlisted topology metadata. Unknown tokens and all credential
/// attributes are replaced, never copied as an unparsed fallback.
pub fn syncrepl_summary(text: &str) -> String {
    let Some(tokens) = configuration_tokens(text) else {
        return "Unparseable replication configuration (values omitted)".into();
    };
    let mut fields = BTreeMap::new();
    for token in tokens {
        let Some((key, value)) = token.split_once('=') else {
            continue;
        };
        let key = key
            .trim_start_matches(|c: char| c == '{' || c == '}' || c.is_ascii_digit())
            .to_ascii_lowercase();
        if credential_attribute(&key)
            || matches!(key.as_str(), "credentials" | "bindpw" | "bindpass")
        {
            fields.insert("credentials".to_owned(), REDACTED.to_owned());
            continue;
        }
        let safe = match key.as_str() {
            "rid" => value.parse::<u16>().ok().map(|n| n.to_string()),
            "provider" => safe_url(value),
            "type" if matches!(value, "refreshOnly" | "refreshAndPersist") => Some(value.into()),
            "tls_reqcert" if matches!(value, "never" | "allow" | "try" | "demand" | "hard") => {
                Some(value.into())
            }
            "searchbase" => Some(safe_dn(value)),
            _ => None,
        };
        if let Some(safe) = safe {
            fields.insert(key, safe);
        }
    }
    if fields.is_empty() {
        "No visible topology metadata".into()
    } else {
        fields
            .into_iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join(" · ")
    }
}
fn configuration_tokens(text: &str) -> Option<Vec<String>> {
    if text.len() > 8192 {
        return None;
    }
    let mut out = Vec::new();
    let mut token = String::new();
    let mut quote = None;
    let mut escaped = false;
    for c in text.chars() {
        if escaped {
            token.push(c);
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else {
                token.push(c);
            }
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c.is_whitespace() {
            if !token.is_empty() {
                out.push(std::mem::take(&mut token));
            }
        } else {
            token.push(c);
        }
    }
    if quote.is_some() || escaped {
        return None;
    }
    if !token.is_empty() {
        out.push(token);
    }
    Some(out)
}
fn safe_dn(text: &str) -> String {
    let safe = crate::dn::components(text).ok().is_some_and(|parts| {
        parts.iter().all(|part| {
            crate::dn::rdn_values(part).ok().is_some_and(|values| {
                values.iter().all(|(name, _)| {
                    !credential_attribute(name)
                        && !matches!(name.as_str(), "credentials" | "bindpw" | "bindpass")
                })
            })
        })
    });
    if safe {
        display_text(text)
    } else {
        REDACTED.into()
    }
}
pub fn safe_url(text: &str) -> Option<String> {
    let mut u = url::Url::parse(text).ok()?;
    if !matches!(u.scheme(), "ldap" | "ldaps") || u.host_str().is_none() {
        return None;
    }
    let _ = u.set_username("");
    let _ = u.set_password(None);
    // Only the provider endpoint is needed. LDAP URL paths/extensions may contain credentials.
    u.set_path("");
    u.set_query(None);
    u.set_fragment(None);
    Some(display_text(u.as_str()))
}
pub fn server_id_summary(text: &str) -> Option<String> {
    let text = text
        .strip_prefix('{')
        .and_then(|v| v.split_once('}').map(|(_, v)| v))
        .unwrap_or(text);
    let mut parts = text.split_whitespace();
    let id = parts.next()?.parse::<u16>().ok()?;
    Some(match parts.next() {
        Some(url) => format!("{id} {}", safe_url(url)?),
        None => id.to_string(),
    })
}
pub fn parse_indexes(lines: &[String]) -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::<String, BTreeSet<String>>::new();
    for line in lines.iter().take(MAX_ROWS) {
        let line = line
            .strip_prefix('{')
            .and_then(|v| v.split_once('}').map(|(_, v)| v))
            .unwrap_or(line);
        let mut parts = line.split_whitespace();
        let Some(attrs) = parts.next() else {
            continue;
        };
        let Some(modes) = parts.next() else {
            continue;
        };
        let modes = modes
            .split(',')
            .map(str::to_ascii_lowercase)
            .filter(|m| {
                matches!(
                    m.as_str(),
                    "eq" | "pres"
                        | "sub"
                        | "approx"
                        | "subinitial"
                        | "subany"
                        | "subfinal"
                        | "nosubtypes"
                        | "nolang"
                        | "none"
                )
            })
            .collect::<BTreeSet<_>>();
        if modes.is_empty() {
            continue;
        }
        for attr in attrs
            .split(',')
            .filter(|v| crate::model::valid_attribute(v))
        {
            result
                .entry(attr.to_ascii_lowercase())
                .or_default()
                .extend(modes.iter().cloned());
        }
    }
    result
}

pub fn tls_section(capture: Option<&Capture>, now: i64) -> Section {
    let mut s = Section::new("tls", "TLS certificate health");
    let Some(capture) = capture else {
        s.state = State::Unsupported;
        s.notes
            .push("No captured connection security details".into());
        return s;
    };
    s.push(
        "protocol",
        "Protocol",
        capture.protocol.unwrap_or("Unknown"),
    );
    s.push("trust", "Trust source", &capture.trust_source);
    s.notes.push("Certificate inspection is display-only; it does not change verification or check revocation".into());
    for (i, der) in capture.chain.iter().take(10).enumerate() {
        match certificates::inspect(der, certificates::Kind::Certificate, now) {
            Ok(parts) => {
                for part in parts {
                    if let Ok(cert) = part.certificate {
                        for (name, value) in cert.fields {
                            if matches!(
                                name.as_str(),
                                "Subject" | "Issuer" | "Not after" | "Subject alternative names"
                            ) {
                                s.push(
                                    format!("{i}:{name}"),
                                    format!("Certificate {} {name}", i + 1),
                                    value,
                                );
                            }
                        }
                    }
                }
                if let Some(seconds) = certificates::seconds_until_expiry(der, now) {
                    s.push(
                        format!("{i}:expiry"),
                        format!("Certificate {} remaining lifetime", i + 1),
                        format!("{seconds} seconds ({:.1} days)", seconds as f64 / 86400.0),
                    );
                    if let Some(row) = s.rows.last_mut() {
                        row.tone = if seconds < 7 * 86400 {
                            Tone::Critical
                        } else if seconds < 30 * 86400 {
                            Tone::Warning
                        } else {
                            Tone::Normal
                        };
                    }
                }
            }
            Err(_) => {
                s.push(
                    format!("{i}:parse"),
                    format!("Certificate {}", i + 1),
                    "Unavailable: bounded certificate parsing failed",
                );
            }
        }
    }
    if capture.chain.is_empty() {
        s.state = State::Unsupported;
        s.notes.push("No peer certificate chain captured".into());
    }
    s
}

#[derive(Clone, Debug)]
pub struct ParityRow {
    pub section: String,
    pub label: String,
    pub left: String,
    pub right: String,
    pub detail: String,
    pub changed: bool,
}
pub fn parity(left: &Report, right: &Report) -> Vec<ParityRow> {
    let mut out = Vec::new();
    let sections = left
        .sections
        .iter()
        .map(|s| s.key)
        .chain(right.sections.iter().map(|s| s.key))
        .collect::<BTreeSet<_>>();
    for key in sections {
        let (a, b) = (left.section(key), right.section(key));
        let comparable =
            a.is_some_and(|s| s.state.comparable()) && b.is_some_and(|s| s.state.comparable());
        out.push(ParityRow {
            section: key.into(),
            label: "Section availability".into(),
            left: a
                .map(|s| s.state.label())
                .unwrap_or_else(|| "Not collected".into()),
            right: b
                .map(|s| s.state.label())
                .unwrap_or_else(|| "Not collected".into()),
            detail: if comparable {
                "Comparable"
            } else {
                "Incomplete visibility; absence is not proof of drift"
            }
            .into(),
            changed: !comparable,
        });
        let a = a
            .map(|s| {
                s.rows
                    .iter()
                    .map(|r| (r.key.clone(), r))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        let b = b
            .map(|s| {
                s.rows
                    .iter()
                    .map(|r| (r.key.clone(), r))
                    .collect::<BTreeMap<_, _>>()
            })
            .unwrap_or_default();
        for id in a.keys().chain(b.keys()).collect::<BTreeSet<_>>() {
            let av = a.get(id);
            let bv = b.get(id);
            let changed = av.map(|v| &v.value) != bv.map(|v| &v.value);
            let detail = if !comparable {
                "Visibility incomplete; compare observed values only".into()
            } else if let (Some(l), Some(r)) = (left.csns.get(id), right.csns.get(id)) {
                replication_delta(l, r)
            } else if key == "replication" && av.is_none() {
                "SID not observed on left".into()
            } else if key == "replication" && bv.is_none() {
                "SID not observed on right".into()
            } else if av.is_none() {
                "Not observed on left".into()
            } else if bv.is_none() {
                "Not observed on right".into()
            } else if changed {
                "Different".into()
            } else {
                "Equal".into()
            };
            out.push(ParityRow {
                section: key.into(),
                label: av.or(bv).unwrap().label.clone(),
                left: av
                    .map(|v| v.value.clone())
                    .unwrap_or_else(|| "Not observed".into()),
                right: bv
                    .map(|v| v.value.clone())
                    .unwrap_or_else(|| "Not observed".into()),
                detail,
                changed,
            });
        }
    }
    out
}
pub fn parity_markdown(left: &Report, right: &Report) -> String {
    let mut text = format!(
        "# Directory parity — {} vs {}\n\nSnapshots are not atomic. CSN timestamp deltas can include clock skew; equal CSNs are not proof of directory content equality. OU counts are immediate children, not subtree totals.\n\n| Section / Item | Left | Right | Result |\n| --- | --- | --- | --- |\n",
        markdown(&left.label),
        markdown(&right.label)
    );
    for r in parity(left, right) {
        text.push_str(&format!(
            "| {} / {} | {} | {} | {} |\n",
            markdown(&r.section),
            markdown(&r.label),
            markdown(&r.left),
            markdown(&r.right),
            markdown(&r.detail)
        ));
    }
    text
}
