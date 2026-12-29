//! DSML v2 subset: batchRequest import/export and searchResultEntry export.
//!
//! Strict bounds: 16 MiB input, 250 records, bounded depth/attributes.
//! DOCTYPE / ENTITY declarations are rejected (no XXE). Credential attributes
//! are masked on export unless `include_credentials` is set.

use crate::ldif::{AttributeChange, Change};
use crate::model::{Entry, credential_attribute, valid_attribute};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::collections::BTreeMap;

pub const MAX_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_RECORDS: usize = 250;
pub const MAX_DEPTH: usize = 32;
pub const MAX_ATTRIBUTES: usize = 64;
pub const MAX_TEXT_NODE: usize = 1_048_576;
pub const DSML_NS: &str = "urn:oasis:names:tc:DSML:2:0:core";

/// One DSML batch operation. `ModDn` is first-class here even when `ldif::Change`
/// on this branch does not yet carry `ModDn` (Batch 1).
#[derive(Clone, PartialEq, Eq)]
pub enum DsmlRequest {
    Add(Entry),
    Delete {
        dn: String,
    },
    Modify {
        dn: String,
        changes: Vec<AttributeChange>,
    },
    ModDn {
        dn: String,
        new_rdn: String,
        delete_old_rdn: bool,
        new_superior: Option<String>,
    },
}

impl DsmlRequest {
    pub fn dn(&self) -> &str {
        match self {
            Self::Add(e) => &e.dn,
            Self::Delete { dn } | Self::Modify { dn, .. } | Self::ModDn { dn, .. } => dn,
        }
    }

    /// Convert add/modify/delete into [`Change`]. `ModDn` returns an error on
    /// branches that do not yet expose `Change::ModDn`.
    pub fn into_change(self) -> Result<Change, String> {
        match self {
            Self::Add(e) => Ok(Change::Add(e)),
            Self::Delete { dn } => Ok(Change::Delete(dn)),
            Self::Modify { dn, changes } => Ok(Change::Modify { dn, changes }),
            Self::ModDn { .. } => Err(
                "modDNRequest cannot map to ldif::Change on this build; keep DsmlRequest::ModDn until Change::ModDn lands"
                    .into(),
            ),
        }
    }
}

/// Parse a DSML v2 `batchRequest` document into operations.
pub fn parse_batch_request(xml: &str) -> Result<Vec<DsmlRequest>, String> {
    if xml.len() > MAX_BYTES {
        return Err("DSML exceeds 16 MiB limit".into());
    }
    reject_xxe(xml)?;
    let events = tokenize(xml)?;
    let mut out = Vec::new();
    let mut i = 0usize;
    // Find batchRequest root (ignore XML declaration / optional wrappers).
    let mut found_root = false;
    while i < events.len() {
        match &events[i] {
            Event::Start(name, _) if local(name) == "batchRequest" => {
                i += 1;
                found_root = true;
                break;
            }
            Event::Empty(name, _) if local(name) == "batchRequest" => {
                return Ok(Vec::new());
            }
            _ => i += 1,
        }
    }
    if !found_root {
        return Err("DSML root element must be batchRequest".into());
    }

    let mut closed = false;
    while i < events.len() {
        match &events[i] {
            Event::End(name) if local(name) == "batchRequest" => {
                i += 1;
                closed = true;
                break;
            }
            Event::Start(name, attrs) => {
                let req = match local(name) {
                    "addRequest" => {
                        let dn = require_attr(attrs, "dn")?;
                        i += 1;
                        let entry = parse_attr_children(&events, &mut i, "addRequest", &dn)?;
                        DsmlRequest::Add(entry)
                    }
                    "delRequest" => {
                        let dn = require_attr(attrs, "dn")?;
                        i = skip_element(&events, i, "delRequest")?;
                        DsmlRequest::Delete { dn }
                    }
                    "modifyRequest" => {
                        let dn = require_attr(attrs, "dn")?;
                        i += 1;
                        let changes = parse_modifications(&events, &mut i)?;
                        DsmlRequest::Modify { dn, changes }
                    }
                    "modDNRequest" => {
                        let dn = require_attr(attrs, "dn")?;
                        let new_rdn = require_attr(attrs, "newrdn")
                            .or_else(|_| require_attr(attrs, "newRDN"))?;
                        let delete_old_rdn = attr_bool(attrs, "deleteoldrdn")?.unwrap_or(true);
                        let new_superior = attr_val(attrs, "newSuperior")
                            .or_else(|| attr_val(attrs, "newsuperior"));
                        i = skip_element(&events, i, "modDNRequest")?;
                        DsmlRequest::ModDn {
                            dn,
                            new_rdn,
                            delete_old_rdn,
                            new_superior,
                        }
                    }
                    "authRequest" | "searchRequest" | "compareRequest" | "abandonRequest"
                    | "extendedRequest" | "control" => {
                        // Accepted in the envelope but not converted to directory writes.
                        i = skip_element(&events, i, local(name))?;
                        continue;
                    }
                    other => {
                        return Err(format!("unsupported DSML request element: {other}"));
                    }
                };
                out.push(req);
                if out.len() > MAX_RECORDS {
                    return Err(format!("DSML exceeds {MAX_RECORDS} record limit"));
                }
            }
            Event::Empty(name, attrs) => {
                let req = match local(name) {
                    "delRequest" => DsmlRequest::Delete {
                        dn: require_attr(attrs, "dn")?,
                    },
                    "modDNRequest" => DsmlRequest::ModDn {
                        dn: require_attr(attrs, "dn")?,
                        new_rdn: require_attr(attrs, "newrdn")
                            .or_else(|_| require_attr(attrs, "newRDN"))?,
                        delete_old_rdn: attr_bool(attrs, "deleteoldrdn")?.unwrap_or(true),
                        new_superior: attr_val(attrs, "newSuperior")
                            .or_else(|| attr_val(attrs, "newsuperior")),
                    },
                    "authRequest" | "control" => {
                        i += 1;
                        continue;
                    }
                    other => return Err(format!("unsupported empty DSML element: {other}")),
                };
                out.push(req);
                i += 1;
                if out.len() > MAX_RECORDS {
                    return Err(format!("DSML exceeds {MAX_RECORDS} record limit"));
                }
            }
            Event::Text(t) if t.chars().all(|c| c.is_whitespace()) => i += 1,
            Event::Text(_) => return Err("unexpected text in batchRequest".into()),
            Event::End(name) => {
                return Err(format!(
                    "unexpected end tag </{}> inside batchRequest",
                    local(name)
                ));
            }
        }
    }
    if !closed {
        return Err("DSML batchRequest is not closed".into());
    }
    // Reject trailing roots / operations after the single accepted envelope.
    while i < events.len() {
        match &events[i] {
            Event::Text(t) if t.chars().all(|c| c.is_whitespace()) => i += 1,
            other => {
                return Err(format!(
                    "unexpected content after batchRequest ({})",
                    event_kind(other)
                ));
            }
        }
    }
    Ok(out)
}

/// Emit a `batchRequest` document from DSML requests.
pub fn export_batch_request(
    requests: &[DsmlRequest],
    include_credentials: bool,
) -> Result<String, String> {
    if requests.len() > MAX_RECORDS {
        return Err(format!("DSML export exceeds {MAX_RECORDS} record limit"));
    }
    let mut out = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    out.push('\n');
    out.push_str(&format!(r#"<batchRequest xmlns="{DSML_NS}">"#));
    out.push('\n');
    for req in requests {
        match req {
            DsmlRequest::Add(entry) => {
                out.push_str(&format!(r#"  <addRequest dn="{}">"#, xml_attr(&entry.dn)));
                out.push('\n');
                write_attrs(&mut out, &entry.attrs, include_credentials, "    ")?;
                out.push_str("  </addRequest>\n");
            }
            DsmlRequest::Delete { dn } => {
                out.push_str(&format!(r#"  <delRequest dn="{}"/>"#, xml_attr(dn)));
                out.push('\n');
            }
            DsmlRequest::Modify { dn, changes } => {
                out.push_str(&format!(r#"  <modifyRequest dn="{}">"#, xml_attr(dn)));
                out.push('\n');
                for c in changes {
                    let (op, name, values) = match c {
                        AttributeChange::Add(n, v) => ("add", n, v),
                        AttributeChange::Replace(n, v) => ("replace", n, v),
                        AttributeChange::Delete(n, v) => ("delete", n, v),
                    };
                    if credential_attribute(name) && !include_credentials {
                        continue;
                    }
                    out.push_str(&format!(
                        r#"    <modification name="{}" operation="{}">"#,
                        xml_attr(name),
                        op
                    ));
                    out.push('\n');
                    for v in values {
                        write_value(&mut out, v, "      ");
                    }
                    out.push_str("    </modification>\n");
                }
                out.push_str("  </modifyRequest>\n");
            }
            DsmlRequest::ModDn {
                dn,
                new_rdn,
                delete_old_rdn,
                new_superior,
            } => {
                out.push_str(&format!(
                    r#"  <modDNRequest dn="{}" newrdn="{}" deleteoldrdn="{}"#,
                    xml_attr(dn),
                    xml_attr(new_rdn),
                    if *delete_old_rdn { "true" } else { "false" }
                ));
                if let Some(sup) = new_superior {
                    out.push_str(&format!(r#" newSuperior="{}""#, xml_attr(sup)));
                }
                out.push_str("/>\n");
            }
        }
        if out.len() > MAX_BYTES {
            return Err("DSML export exceeded 16 MiB".into());
        }
    }
    out.push_str("</batchRequest>\n");
    Ok(out)
}

/// Export entries as a DSML `batchResponse`-style list of `searchResultEntry`
/// wrapped in `<batchResponse>` for a self-contained document.
pub fn export_search_entries(
    entries: &[Entry],
    include_credentials: bool,
) -> Result<String, String> {
    if entries.len() > MAX_RECORDS {
        return Err(format!("DSML export exceeds {MAX_RECORDS} entry limit"));
    }
    let mut out = String::from(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    out.push('\n');
    out.push_str(&format!(r#"<batchResponse xmlns="{DSML_NS}">"#));
    out.push('\n');
    out.push_str("  <searchResponse>\n");
    for entry in entries {
        out.push_str(&format!(
            r#"    <searchResultEntry dn="{}">"#,
            xml_attr(&entry.dn)
        ));
        out.push('\n');
        write_attrs(&mut out, &entry.attrs, include_credentials, "      ")?;
        out.push_str("    </searchResultEntry>\n");
    }
    out.push_str(
        "    <searchResultDone><resultCode code=\"0\" descr=\"success\"/></searchResultDone>\n",
    );
    out.push_str("  </searchResponse>\n");
    out.push_str("</batchResponse>\n");
    Ok(out)
}

/// Convert parsed DSML requests into LDIF [`Change`] values (skips/fails ModDn).
pub fn to_ldif_changes(requests: &[DsmlRequest]) -> Result<Vec<Change>, String> {
    let mut out = Vec::with_capacity(requests.len());
    for req in requests {
        out.push(req.clone().into_change()?);
    }
    Ok(out)
}

fn write_attrs(
    out: &mut String,
    attrs: &BTreeMap<String, Vec<Vec<u8>>>,
    include_credentials: bool,
    indent: &str,
) -> Result<(), String> {
    for (name, values) in attrs {
        if credential_attribute(name) && !include_credentials {
            continue;
        }
        if !valid_attribute(name) {
            return Err(format!("invalid attribute description: {name}"));
        }
        out.push_str(&format!(r#"{indent}<attr name="{}">"#, xml_attr(name)));
        out.push('\n');
        for v in values {
            write_value(out, v, &format!("{indent}  "));
        }
        out.push_str(indent);
        out.push_str("</attr>\n");
    }
    Ok(())
}

fn write_value(out: &mut String, value: &[u8], indent: &str) {
    match std::str::from_utf8(value) {
        Ok(s) if s.is_ascii() && !s.bytes().any(|b| b == 0) => {
            out.push_str(indent);
            out.push_str("<value>");
            out.push_str(&xml_text(s));
            out.push_str("</value>\n");
        }
        _ => {
            out.push_str(indent);
            out.push_str(r#"<value xsi:type="xsd:base64Binary">"#);
            out.push_str(&STANDARD.encode(value));
            out.push_str("</value>\n");
        }
    }
}

// --- XML subset tokenizer (XXE-safe) ----------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Event {
    Start(String, Vec<(String, String)>),
    End(String),
    Empty(String, Vec<(String, String)>),
    Text(String),
}

fn reject_xxe(xml: &str) -> Result<(), String> {
    let lower = xml.to_ascii_lowercase();
    for needle in [
        "<!doctype",
        "<!entity",
        "<!element",
        "<!attlist",
        "<!notation",
        "&system",
        "&#x", // allow numeric refs only after we strip — reject all entity refs below
    ] {
        // &#x and &# decimal are handled in decode; SYSTEM/PUBLIC in DTD already blocked.
        if needle == "&#x" {
            continue;
        }
        if lower.contains(needle) {
            return Err("DSML rejects DTD / entity declarations (XXE protection)".into());
        }
    }
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("DSML rejects DTD / entity declarations (XXE protection)".into());
    }
    Ok(())
}

fn tokenize(xml: &str) -> Result<Vec<Event>, String> {
    let bytes = xml.as_bytes();
    let mut i = 0usize;
    let mut stack: Vec<String> = Vec::new();
    let mut events = Vec::new();
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes.get(i + 1) == Some(&b'!') {
                // comments <!-- --> only; anything else rejected
                if bytes.get(i..).is_some_and(|s| s.starts_with(b"<!--")) {
                    if let Some(end) = find_slice(bytes, i + 4, b"-->") {
                        i = end + 3;
                        continue;
                    }
                    return Err("unclosed XML comment".into());
                }
                return Err("DSML rejects DTD / declarations".into());
            }
            if bytes.get(i + 1) == Some(&b'?') {
                // XML declaration / PI — skip
                if let Some(end) = find_slice(bytes, i + 2, b"?>") {
                    i = end + 2;
                    continue;
                }
                return Err("unclosed processing instruction".into());
            }
            let close = bytes.get(i + 1) == Some(&b'/');
            let start = if close { i + 2 } else { i + 1 };
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'>' {
                j += 1;
                if j - start > 8_192 {
                    return Err("XML tag too long".into());
                }
            }
            if j >= bytes.len() {
                return Err("unclosed XML tag".into());
            }
            let raw = std::str::from_utf8(&bytes[start..j]).map_err(|_| "invalid UTF-8 in tag")?;
            let empty = !close && raw.ends_with('/');
            let raw = raw.strip_suffix('/').unwrap_or(raw).trim();
            let (name, attrs) = parse_tag(raw)?;
            if close {
                let Some(open) = stack.pop() else {
                    return Err(format!("unexpected end tag </{name}>"));
                };
                if local(&open) != local(&name) {
                    return Err(format!(
                        "mismatched XML tags: expected </{open}>, found </{name}>"
                    ));
                }
                events.push(Event::End(name));
            } else if empty {
                events.push(Event::Empty(name, attrs));
            } else {
                if stack.len() >= MAX_DEPTH {
                    return Err(format!("XML depth exceeds {MAX_DEPTH}"));
                }
                stack.push(name.clone());
                events.push(Event::Start(name, attrs));
            }
            i = j + 1;
        } else {
            let start = i;
            while i < bytes.len() && bytes[i] != b'<' {
                i += 1;
            }
            let text = std::str::from_utf8(&bytes[start..i]).map_err(|_| "invalid UTF-8 text")?;
            if text.len() > MAX_TEXT_NODE {
                return Err("XML text node too large".into());
            }
            let decoded = decode_text(text)?;
            if !decoded.is_empty() {
                events.push(Event::Text(decoded));
            }
        }
        if events.len() > 200_000 {
            return Err("too many XML events".into());
        }
    }
    if !stack.is_empty() {
        return Err(format!(
            "unclosed XML elements (open: {})",
            stack
                .iter()
                .map(|n| local(n))
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    Ok(events)
}

fn parse_tag(raw: &str) -> Result<(String, Vec<(String, String)>), String> {
    let name = raw
        .split_whitespace()
        .next()
        .ok_or("empty tag")?
        .to_string();
    if name.is_empty() || name.len() > 256 {
        return Err("invalid element name".into());
    }
    let rest = raw[name.len()..].trim_start();
    let mut attrs = Vec::new();
    let mut i = 0usize;
    let b = rest.as_bytes();
    while i < b.len() {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= b.len() {
            break;
        }
        let name_start = i;
        while i < b.len()
            && (b[i].is_ascii_alphanumeric() || matches!(b[i], b':' | b'-' | b'_' | b'.'))
        {
            i += 1;
        }
        let aname = std::str::from_utf8(&b[name_start..i])
            .map_err(|_| "bad attr name")?
            .to_string();
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if b.get(i) != Some(&b'=') {
            return Err("expected = in attribute".into());
        }
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let quote = *b.get(i).ok_or("expected attribute value")?;
        if quote != b'"' && quote != b'\'' {
            return Err("attribute value must be quoted".into());
        }
        i += 1;
        let vstart = i;
        while i < b.len() && b[i] != quote {
            i += 1;
            if i - vstart > MAX_TEXT_NODE {
                return Err("attribute value too long".into());
            }
        }
        if i >= b.len() {
            return Err("unclosed attribute value".into());
        }
        let aval = decode_text(std::str::from_utf8(&b[vstart..i]).map_err(|_| "bad attr utf8")?)?;
        i += 1;
        attrs.push((aname, aval));
        if attrs.len() > MAX_ATTRIBUTES {
            return Err(format!(
                "more than {MAX_ATTRIBUTES} attributes on one element"
            ));
        }
    }
    Ok((name, attrs))
}

fn decode_text(s: &str) -> Result<String, String> {
    if !s.contains('&') {
        return Ok(s.to_string());
    }
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch != '&' {
            out.push(ch);
            continue;
        }
        let mut ent = String::new();
        for _ in 0..32 {
            match chars.next() {
                Some(';') => break,
                Some(c) => ent.push(c),
                None => return Err("unterminated XML entity".into()),
            }
        }
        match ent.as_str() {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other if other.starts_with('#') => {
                let num = if let Some(hex) = other
                    .strip_prefix("#x")
                    .or_else(|| other.strip_prefix("#X"))
                {
                    u32::from_str_radix(hex, 16).map_err(|_| "bad hex char ref")?
                } else if let Some(dec) = other.strip_prefix('#') {
                    dec.parse::<u32>().map_err(|_| "bad dec char ref")?
                } else {
                    return Err("bad character reference".into());
                };
                out.push(char::from_u32(num).ok_or("invalid char ref")?);
            }
            _ => {
                return Err(format!(
                    "unsupported / disallowed XML entity '&{ent};' (XXE protection)"
                ));
            }
        }
        if out.len() > MAX_TEXT_NODE {
            return Err("decoded text too large".into());
        }
    }
    Ok(out)
}

fn find_slice(hay: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    hay[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| from + p)
}

fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn require_attr(attrs: &[(String, String)], key: &str) -> Result<String, String> {
    attr_val(attrs, key).ok_or_else(|| format!("missing attribute {key}"))
}

fn attr_val(attrs: &[(String, String)], key: &str) -> Option<String> {
    attrs
        .iter()
        .find(|(k, _)| local(k).eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn attr_bool(attrs: &[(String, String)], key: &str) -> Result<Option<bool>, String> {
    match attr_val(attrs, key) {
        None => Ok(None),
        Some(v) => match v.as_str() {
            "true" | "1" | "yes" => Ok(Some(true)),
            "false" | "0" | "no" => Ok(Some(false)),
            other => Err(format!("invalid boolean for {key}: {other}")),
        },
    }
}

fn xml_attr(s: &str) -> String {
    xml_text(s)
}

fn xml_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && c != '\t' && c != '\n' && c != '\r' => {}
            c => out.push(c),
        }
    }
    out
}

fn skip_element(events: &[Event], start: usize, name: &str) -> Result<usize, String> {
    match &events[start] {
        Event::Empty(n, _) if local(n) == name => Ok(start + 1),
        Event::Start(n, _) if local(n) == name => {
            let mut depth = 1usize;
            let mut i = start + 1;
            while i < events.len() {
                match &events[i] {
                    Event::Start(n, _) if local(n) == name => depth += 1,
                    Event::End(n) if local(n) == name => {
                        depth -= 1;
                        if depth == 0 {
                            return Ok(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            Err(format!("unclosed <{name}>"))
        }
        _ => Err(format!("expected <{name}>")),
    }
}

fn parse_attr_children(
    events: &[Event],
    i: &mut usize,
    end_name: &str,
    dn: &str,
) -> Result<Entry, String> {
    let mut attrs: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    while *i < events.len() {
        match &events[*i] {
            Event::End(n) if local(n) == end_name => {
                *i += 1;
                break;
            }
            Event::Start(n, a) if local(n) == "attr" => {
                let name = require_attr(a, "name")?;
                if !valid_attribute(&name) {
                    return Err(format!("invalid attribute description: {name}"));
                }
                *i += 1;
                let values = parse_values(events, i, "attr")?;
                attrs.entry(name).or_default().extend(values);
            }
            Event::Empty(n, a) if local(n) == "attr" => {
                let name = require_attr(a, "name")?;
                attrs.entry(name).or_default();
                *i += 1;
            }
            Event::Text(t) if t.chars().all(|c| c.is_whitespace()) => *i += 1,
            Event::Start(n, _) if local(n) == "control" => {
                *i = skip_element(events, *i, "control")?;
            }
            other => {
                return Err(format!(
                    "unexpected content in {end_name}: {}",
                    event_kind(other)
                ));
            }
        }
    }
    Ok(Entry {
        dn: dn.to_string(),
        attrs,
    })
}

fn event_kind(event: &Event) -> &'static str {
    match event {
        Event::Start(_, _) => "start",
        Event::End(_) => "end",
        Event::Empty(_, _) => "empty",
        Event::Text(_) => "text",
    }
}

fn parse_modifications(events: &[Event], i: &mut usize) -> Result<Vec<AttributeChange>, String> {
    let mut changes = Vec::new();
    while *i < events.len() {
        match &events[*i] {
            Event::End(n) if local(n) == "modifyRequest" => {
                *i += 1;
                break;
            }
            Event::Start(n, a) if local(n) == "modification" => {
                let name = require_attr(a, "name")?;
                if !valid_attribute(&name) {
                    return Err(format!("invalid attribute description: {name}"));
                }
                let op = require_attr(a, "operation")?;
                *i += 1;
                let values = parse_values(events, i, "modification")?;
                let change = match op.as_str() {
                    "add" => AttributeChange::Add(name, values),
                    "delete" => AttributeChange::Delete(name, values),
                    "replace" => AttributeChange::Replace(name, values),
                    other => return Err(format!("unknown modification operation: {other}")),
                };
                changes.push(change);
            }
            Event::Empty(n, a) if local(n) == "modification" => {
                let name = require_attr(a, "name")?;
                let op = require_attr(a, "operation")?;
                let change = match op.as_str() {
                    "add" => AttributeChange::Add(name, vec![]),
                    "delete" => AttributeChange::Delete(name, vec![]),
                    "replace" => AttributeChange::Replace(name, vec![]),
                    other => return Err(format!("unknown modification operation: {other}")),
                };
                changes.push(change);
                *i += 1;
            }
            Event::Text(t) if t.chars().all(|c| c.is_whitespace()) => *i += 1,
            Event::Start(n, _) if local(n) == "control" => {
                *i = skip_element(events, *i, "control")?;
            }
            other => {
                return Err(format!(
                    "unexpected content in modifyRequest: {}",
                    event_kind(other)
                ));
            }
        }
    }
    Ok(changes)
}

fn parse_values(events: &[Event], i: &mut usize, end_name: &str) -> Result<Vec<Vec<u8>>, String> {
    let mut values = Vec::new();
    while *i < events.len() {
        match &events[*i] {
            Event::End(n) if local(n) == end_name => {
                *i += 1;
                break;
            }
            Event::Start(n, attrs) if local(n) == "value" => {
                let is_b64 = attrs.iter().any(|(k, v)| {
                    local(k) == "type"
                        && (v.ends_with("base64Binary")
                            || v.eq_ignore_ascii_case("xsd:base64Binary"))
                });
                *i += 1;
                let mut text = String::new();
                while *i < events.len() {
                    match &events[*i] {
                        Event::Text(t) => {
                            text.push_str(t);
                            *i += 1;
                        }
                        Event::End(n) if local(n) == "value" => {
                            *i += 1;
                            break;
                        }
                        other => {
                            return Err(format!(
                                "unexpected content in value: {}",
                                event_kind(other)
                            ));
                        }
                    }
                }
                if text.len() > MAX_TEXT_NODE {
                    return Err("value too large".into());
                }
                if is_b64 {
                    let decoded = STANDARD
                        .decode(text.trim())
                        .map_err(|_| "invalid base64 value")?;
                    values.push(decoded);
                } else {
                    values.push(text.into_bytes());
                }
            }
            Event::Empty(n, _) if local(n) == "value" => {
                values.push(Vec::new());
                *i += 1;
            }
            Event::Text(t) if t.chars().all(|c| c.is_whitespace()) => *i += 1,
            other => {
                return Err(format!(
                    "unexpected content waiting for value: {}",
                    event_kind(other)
                ));
            }
        }
        if values.len() > 4_096 {
            return Err("too many values".into());
        }
    }
    Ok(values)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch() -> &'static str {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<batchRequest xmlns="urn:oasis:names:tc:DSML:2:0:core">
  <addRequest dn="cn=Ada,dc=example">
    <attr name="objectClass"><value>person</value></attr>
    <attr name="cn"><value>Ada</value></attr>
    <attr name="sn"><value>Lovelace</value></attr>
  </addRequest>
  <modifyRequest dn="cn=Ada,dc=example">
    <modification name="description" operation="replace">
      <value>pioneer</value>
    </modification>
  </modifyRequest>
  <modDNRequest dn="cn=Ada,dc=example" newrdn="cn=Ada2" deleteoldrdn="true" newSuperior="ou=People,dc=example"/>
  <delRequest dn="cn=gone,dc=example"/>
</batchRequest>
"#
    }

    #[test]
    fn parses_batch_request_operations() {
        let reqs = parse_batch_request(sample_batch()).unwrap();
        assert_eq!(reqs.len(), 4);
        assert!(
            matches!(&reqs[0], DsmlRequest::Add(e) if e.dn == "cn=Ada,dc=example" && e.values("cn") == ["Ada"])
        );
        assert!(matches!(&reqs[1], DsmlRequest::Modify { .. }));
        assert!(matches!(
            &reqs[2],
            DsmlRequest::ModDn {
                new_rdn,
                new_superior: Some(sup),
                ..
            } if new_rdn == "cn=Ada2" && sup == "ou=People,dc=example"
        ));
        assert!(matches!(&reqs[3], DsmlRequest::Delete { dn } if dn == "cn=gone,dc=example"));
    }

    #[test]
    fn round_trips_add_modify_delete_export() {
        let reqs = parse_batch_request(sample_batch()).unwrap();
        let without_moddn: Vec<_> = reqs
            .into_iter()
            .filter(|r| !matches!(r, DsmlRequest::ModDn { .. }))
            .collect();
        let xml = export_batch_request(&without_moddn, false).unwrap();
        let again = parse_batch_request(&xml).unwrap();
        assert_eq!(again.len(), 3);
    }

    #[test]
    fn export_masks_credentials_by_default() {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"x".to_vec()]);
        attrs.insert("userPassword".into(), vec![b"{SSHA}secret".to_vec()]);
        let reqs = [DsmlRequest::Add(Entry {
            dn: "cn=x,dc=example".into(),
            attrs,
        })];
        let masked = export_batch_request(&reqs, false).unwrap();
        assert!(!masked.contains("{SSHA}secret"));
        assert!(!masked.contains("userPassword"));
        let open = export_batch_request(&reqs, true).unwrap();
        assert!(open.contains("{SSHA}secret"));
        assert!(open.contains("userPassword"));
    }

    #[test]
    fn search_entry_export_and_base64_value() {
        let mut attrs = BTreeMap::new();
        attrs.insert("cn".into(), vec![b"bin".to_vec()]);
        attrs.insert("jpegPhoto".into(), vec![vec![0xff, 0xd8, 0x00]]);
        let entries = [Entry {
            dn: "cn=bin,dc=example".into(),
            attrs,
        }];
        let xml = export_search_entries(&entries, false).unwrap();
        assert!(xml.contains("searchResultEntry"));
        assert!(xml.contains("base64Binary"));
        assert!(xml.contains(&STANDARD.encode([0xff, 0xd8, 0x00])));
    }

    #[test]
    fn rejects_xxe_doctype_and_entity() {
        let xxe = r#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<batchRequest><delRequest dn="&xxe;"/></batchRequest>"#;
        match parse_batch_request(xxe) {
            Ok(_) => panic!("expected XXE rejection"),
            Err(err) => assert!(err.to_ascii_lowercase().contains("xxe") || err.contains("DTD")),
        }
    }

    #[test]
    fn rejects_custom_entity_reference() {
        let xml = r#"<batchRequest><delRequest dn="&xxe;"/></batchRequest>"#;
        assert!(parse_batch_request(xml).is_err());
    }

    #[test]
    fn rejects_deep_nesting() {
        let mut xml = String::from("<batchRequest>");
        for _ in 0..MAX_DEPTH + 5 {
            xml.push_str("<addRequest dn=\"cn=x\"><attr name=\"cn\">");
        }
        xml.push_str("<value>x</value>");
        for _ in 0..MAX_DEPTH + 5 {
            xml.push_str("</attr></addRequest>");
        }
        xml.push_str("</batchRequest>");
        assert!(parse_batch_request(&xml).is_err());
    }

    #[test]
    fn rejects_oversized_document() {
        let huge = format!("<batchRequest>{}</batchRequest>", " ".repeat(MAX_BYTES + 1));
        assert!(parse_batch_request(&huge).is_err());
    }

    #[test]
    fn moddn_does_not_map_to_ldif_change_yet() {
        let req = DsmlRequest::ModDn {
            dn: "cn=a,dc=example".into(),
            new_rdn: "cn=b".into(),
            delete_old_rdn: true,
            new_superior: None,
        };
        assert!(req.into_change().is_err());
    }

    #[test]
    fn to_ldif_changes_maps_add_delete_modify() {
        let reqs = parse_batch_request(
            r#"<batchRequest>
              <addRequest dn="cn=a,dc=example"><attr name="cn"><value>a</value></attr></addRequest>
              <delRequest dn="cn=b,dc=example"/>
            </batchRequest>"#,
        )
        .unwrap();
        let changes = to_ldif_changes(&reqs).unwrap();
        assert_eq!(changes.len(), 2);
    }

    #[test]
    fn secops_dsml_must_reject_mismatched_xml_tags() {
        let xml = r#"<batchRequest><delRequest dn="cn=target,dc=example"/></notBatchRequest>"#;
        assert!(
            parse_batch_request(xml).is_err(),
            "malformed XML accepted as a delete request"
        );
    }

    #[test]
    fn secops_dsml_must_reject_invalid_deleteoldrdn() {
        let xml = r#"<batchRequest><modDNRequest dn="cn=a,dc=example" newrdn="cn=b" deleteoldrdn="not-a-boolean"/></batchRequest>"#;
        assert!(
            parse_batch_request(xml).is_err(),
            "invalid boolean silently interpreted as false"
        );
    }

    #[test]
    fn secops_dsml_must_reject_trailing_content_after_envelope() {
        let xml = r#"<batchRequest><delRequest dn="cn=a,dc=example"/></batchRequest><delRequest dn="cn=b,dc=example"/>"#;
        assert!(parse_batch_request(xml).is_err());
    }

    #[test]
    fn secops_dsml_declared_resource_bounds_reject_oversize() {
        let records = format!(
            "<batchRequest>{}</batchRequest>",
            r#"<delRequest dn="cn=x,dc=example"/>"#.repeat(MAX_RECORDS + 1)
        );
        assert!(parse_batch_request(&records).is_err());
        let text = format!(
            r#"<batchRequest><addRequest dn="cn=x,dc=example"><attr name="cn"><value>{}</value></attr></addRequest></batchRequest>"#,
            "x".repeat(MAX_TEXT_NODE + 1)
        );
        assert!(parse_batch_request(&text).is_err());
        let attrs = (0..=MAX_ATTRIBUTES)
            .map(|i| format!(" a{i}=\"x\""))
            .collect::<String>();
        assert!(parse_batch_request(&format!("<batchRequest{attrs}/>")).is_err());
    }
}
