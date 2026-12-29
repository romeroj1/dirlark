//! ACI / ACL parsers for ApacheDS and OpenLDAP.
//!
//! Parses `prescriptiveACI` / `entryACI` (X.501-style) and OpenLDAP `olcAccess`
//! / `access to` directives into structured [`AclRule`] values for inspection
//! and later visual editing. This is a tolerant best-effort parser — unknown
//! fragments are retained in `raw` / `notes` rather than rejected.

use std::collections::BTreeSet;

/// Source attribute / dialect of a parsed rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclDialect {
    /// ApacheDS / X.501 ACIItem (`prescriptiveACI`, `entryACI`, `subentryACI`).
    ApacheDsAci,
    /// OpenLDAP `olcAccess` / slapd `access to` directive.
    OpenLdapAccess,
}

/// High-level permission / access level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Permission {
    /// Named OpenLDAP level or privilege string (`read`, `write`, `=xw`, …).
    Level(String),
    /// ApacheDS micro-operation grant (`grantRead`, …).
    Grant(String),
    /// ApacheDS micro-operation denial (`denyRead`, …).
    Deny(String),
}

/// Who the rule applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// Subject selector text (`self`, `anonymous`, `allUsers`, `dn.exact="…"`, …).
    pub selector: String,
    /// Optional trailing control (`stop` / `continue` / `break`) for OpenLDAP.
    pub control: Option<String>,
}

/// What the rule targets.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Target {
    /// DN / scope expression (`*`, `dn.subtree="…"`, empty for ACI entry scope).
    pub scope: Option<String>,
    /// Attribute list when present (`attrs=…` or ACI `attributeType { … }`).
    pub attrs: Vec<String>,
    /// LDAP filter when present (`filter=…`).
    pub filter: Option<String>,
    /// Free-form protected-item tokens from ApacheDS ACI.
    pub protected_items: Vec<String>,
}

/// One structured ACL / ACI rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclRule {
    pub dialect: AclDialect,
    /// Optional human tag (`identificationTag` or `{N}` olcAccess index).
    pub tag: Option<String>,
    /// ApacheDS precedence integer when present.
    pub precedence: Option<u32>,
    /// ApacheDS `authenticationLevel` (`none` / `simple` / `strong`).
    pub auth_level: Option<String>,
    pub target: Target,
    pub subjects: Vec<Subject>,
    pub permissions: Vec<Permission>,
    /// Original input (trimmed).
    pub raw: String,
    /// Non-fatal parse notes.
    pub notes: Vec<String>,
}

/// Parse a single OpenLDAP `olcAccess` / `access to` value.
///
/// Accepts optional `{N}` prefix used by `cn=config`.
pub fn parse_olc_access(input: &str) -> Result<AclRule, String> {
    let raw = collapse_ws(input);
    if raw.is_empty() {
        return Err("Empty olcAccess value".into());
    }
    let (index, rest) = strip_olc_index(&raw);
    let body = rest
        .strip_prefix("access ")
        .map(str::trim_start)
        .unwrap_or(rest.as_str());
    let body = body
        .strip_prefix("to ")
        .map(str::trim_start)
        .ok_or_else(|| "olcAccess must start with 'to'".to_string())?;

    let (what, by_clause) = split_first_by(body);
    let mut target = Target::default();
    parse_olc_what(what, &mut target);

    let mut subjects = Vec::new();
    let mut permissions = Vec::new();
    let mut notes = Vec::new();
    if by_clause.is_empty() {
        notes.push("No 'by' clauses".into());
    } else {
        for clause in split_by_clauses(by_clause) {
            match parse_by_clause(&clause) {
                Ok((subject, perm)) => {
                    if let Some(p) = perm {
                        permissions.push(Permission::Level(p));
                    }
                    subjects.push(subject);
                }
                Err(e) => notes.push(e),
            }
        }
    }

    Ok(AclRule {
        dialect: AclDialect::OpenLdapAccess,
        tag: index.map(|n| n.to_string()),
        precedence: index,
        auth_level: None,
        target,
        subjects,
        permissions,
        raw,
        notes,
    })
}

/// Parse a single ApacheDS ACIItem string (`prescriptiveACI` / `entryACI` value).
pub fn parse_aci(input: &str) -> Result<AclRule, String> {
    let raw = input.trim().to_string();
    if raw.is_empty() {
        return Err("Empty ACI value".into());
    }
    let mut notes = Vec::new();
    let tag = extract_quoted_after(&raw, "identificationTag");
    let precedence = extract_int_after(&raw, "precedence");
    let auth_level = extract_token_after(&raw, "authenticationLevel");

    let mut target = Target::default();
    if let Some(items) = extract_brace_list_after(&raw, "protectedItems") {
        for item in items {
            if item.starts_with("attributeType") {
                if let Some(attrs) = extract_inner_brace_idents(&item) {
                    target.attrs.extend(attrs);
                } else {
                    target.protected_items.push(item);
                }
            } else {
                target.protected_items.push(item);
            }
        }
    } else {
        notes.push("No protectedItems block found".into());
    }

    let mut subjects = Vec::new();
    if let Some(classes) = extract_brace_list_after(&raw, "userClasses") {
        for c in classes {
            subjects.push(Subject {
                selector: c,
                control: None,
            });
        }
    } else {
        notes.push("No userClasses block found".into());
    }

    let mut permissions = Vec::new();
    if let Some(gad) = extract_brace_list_after(&raw, "grantsAndDenials") {
        for p in gad {
            if let Some(name) = p.strip_prefix("grant") {
                permissions.push(Permission::Grant(name.to_string()));
            } else if let Some(name) = p.strip_prefix("deny") {
                permissions.push(Permission::Deny(name.to_string()));
            } else {
                permissions.push(Permission::Level(p));
            }
        }
    } else {
        notes.push("No grantsAndDenials block found".into());
    }

    if !raw.contains("itemOrUserFirst") {
        notes.push("Missing itemOrUserFirst".into());
    }

    Ok(AclRule {
        dialect: AclDialect::ApacheDsAci,
        tag,
        precedence,
        auth_level,
        target,
        subjects,
        permissions,
        raw,
        notes,
    })
}

/// Parse every `olcAccess` / ACI-like attribute value on an entry.
pub fn parse_entry_acls(
    attrs: &[(impl AsRef<str>, impl AsRef<str>)],
) -> Vec<Result<AclRule, String>> {
    let mut out = Vec::new();
    for (name, value) in attrs {
        let n = name.as_ref();
        let v = value.as_ref();
        let lower = n.to_ascii_lowercase();
        if lower == "olcaccess" {
            out.push(parse_olc_access(v));
        } else if matches!(
            lower.as_str(),
            "prescriptiveaci" | "entryaci" | "subentryaci"
        ) {
            out.push(parse_aci(v));
        }
    }
    out
}

/// Convenience: parse a newline-joined slapd-style access block.
pub fn parse_access_block(block: &str) -> Result<Vec<AclRule>, String> {
    let mut rules = Vec::new();
    let mut current = String::new();
    for line in block.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if t.starts_with("access ")
            || t.starts_with("to ")
            || t.starts_with('{')
            || t.starts_with("olcAccess:")
        {
            if !current.trim().is_empty() {
                rules.push(parse_olc_access(&strip_olc_attr_prefix(&current))?);
                current.clear();
            }
            let body = t.strip_prefix("olcAccess:").map(str::trim).unwrap_or(t);
            current.push_str(body);
        } else {
            if !current.is_empty() {
                current.push(' ');
            }
            current.push_str(t);
        }
    }
    if !current.trim().is_empty() {
        rules.push(parse_olc_access(&strip_olc_attr_prefix(&current))?);
    }
    Ok(rules)
}

fn strip_olc_attr_prefix(s: &str) -> String {
    s.trim()
        .strip_prefix("olcAccess:")
        .map(str::trim)
        .unwrap_or(s.trim())
        .to_string()
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut prev_space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            if !prev_space && !out.is_empty() {
                out.push(' ');
            }
            prev_space = true;
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out.trim().to_string()
}

fn strip_olc_index(s: &str) -> (Option<u32>, String) {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix('{')
        && let Some((num, after)) = rest.split_once('}')
        && let Ok(n) = num.trim().parse::<u32>()
    {
        return (Some(n), after.trim_start().to_string());
    }
    (None, t.to_string())
}

fn split_first_by(body: &str) -> (&str, &str) {
    // Find first " by " that is not inside quotes.
    let bytes = body.as_bytes();
    let mut i = 0;
    let mut in_quote = false;
    while i + 4 <= bytes.len() {
        let c = bytes[i] as char;
        if c == '"' {
            in_quote = !in_quote;
            i += 1;
            continue;
        }
        if !in_quote && body[i..].starts_with(" by ") {
            return (body[..i].trim(), body[i + 1..].trim()); // keep leading "by "
        }
        i += 1;
    }
    (body.trim(), "")
}

fn parse_olc_what(what: &str, target: &mut Target) {
    let what = what.trim();
    if what == "*" {
        target.scope = Some("*".into());
        return;
    }
    // Tokenize on spaces outside quotes; attrs= may be its own token.
    for tok in tokenize_spaced(what) {
        if let Some(attrs) = tok.strip_prefix("attrs=") {
            target.attrs = attrs.split(',').map(|s| s.trim().to_string()).collect();
        } else if let Some(f) = tok.strip_prefix("filter=") {
            target.filter = Some(unquote(f));
        } else if tok.starts_with("dn") || tok == "*" || target.scope.is_none() {
            target.scope = Some(tok);
        }
    }
}

fn split_by_clauses(by_clause: &str) -> Vec<String> {
    // Input starts with "by ... by ..."
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let chars: Vec<char> = by_clause.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '"' {
            in_quote = !in_quote;
            cur.push('"');
            i += 1;
            continue;
        }
        if !in_quote && remaining_starts_with_by(&chars[i..]) {
            if !cur.trim().is_empty() {
                out.push(cur.trim().to_string());
            }
            cur.clear();
            // skip "by"
            i += 2;
            while i < chars.len() && chars[i].is_whitespace() {
                i += 1;
            }
            continue;
        }
        cur.push(chars[i]);
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn remaining_starts_with_by(chars: &[char]) -> bool {
    if chars.len() < 2 {
        return false;
    }
    if !(chars[0] == 'b' || chars[0] == 'B') || !(chars[1] == 'y' || chars[1] == 'Y') {
        return false;
    }
    // Must be at start or preceded by whitespace (caller ensures position),
    // and followed by whitespace or end.
    chars.len() == 2 || chars[2].is_whitespace()
}

fn parse_by_clause(clause: &str) -> Result<(Subject, Option<String>), String> {
    let clause = clause.trim();
    if clause.is_empty() {
        return Err("Empty by clause".into());
    }
    // clause is "who [access] [control]" — who may contain = "quoted".
    let tokens = tokenize_spaced(clause);
    if tokens.is_empty() {
        return Err("Empty by clause".into());
    }
    let mut who = tokens[0].clone();
    let mut idx = 1;
    // dn.exact="..." may have been split if quotes were odd; rejoin quoted tails.
    while idx < tokens.len() && who.matches('"').count() % 2 == 1 {
        who.push(' ');
        who.push_str(&tokens[idx]);
        idx += 1;
    }
    let mut access = None;
    let mut control = None;
    if idx < tokens.len() {
        let t = &tokens[idx];
        if matches!(t.as_str(), "stop" | "continue" | "break") {
            control = Some(t.clone());
        } else {
            access = Some(t.clone());
            idx += 1;
            if idx < tokens.len() && matches!(tokens[idx].as_str(), "stop" | "continue" | "break") {
                control = Some(tokens[idx].clone());
            }
        }
    }
    Ok((
        Subject {
            selector: who,
            control,
        },
        access,
    ))
}

fn tokenize_spaced(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for ch in s.chars() {
        if ch == '"' {
            in_quote = !in_quote;
            cur.push(ch);
            continue;
        }
        if ch.is_whitespace() && !in_quote {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            continue;
        }
        cur.push(ch);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
        inner.to_string()
    } else {
        t.to_string()
    }
}

fn extract_quoted_after(s: &str, key: &str) -> Option<String> {
    let idx = s.find(key)?;
    let after = s[idx + key.len()..].trim_start();
    let rest = after.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_token_after(s: &str, key: &str) -> Option<String> {
    let idx = s.find(key)?;
    let after = s[idx + key.len()..].trim_start();
    let token: String = after
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if token.is_empty() { None } else { Some(token) }
}

fn extract_int_after(s: &str, key: &str) -> Option<u32> {
    let tok = extract_token_after(s, key)?;
    tok.parse().ok()
}

/// Extract comma-separated items inside the first `{…}` that follows `key`.
fn extract_brace_list_after(s: &str, key: &str) -> Option<Vec<String>> {
    let idx = s.find(key)?;
    let after = &s[idx + key.len()..];
    let start = after.find('{')?;
    let inner = slice_matching_brace(&after[start..])?;
    Some(split_top_level_comma(inner))
}

fn extract_inner_brace_idents(item: &str) -> Option<Vec<String>> {
    let start = item.find('{')?;
    let inner = slice_matching_brace(&item[start..])?;
    Some(
        split_top_level_comma(inner)
            .into_iter()
            .map(|s| s.trim().trim_matches('"').to_string())
            .filter(|s| !s.is_empty())
            .collect(),
    )
}

fn slice_matching_brace(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'{') {
        return None;
    }
    let mut depth = 0i32;
    let mut in_quote = false;
    for (i, &b) in bytes.iter().enumerate() {
        let c = b as char;
        if c == '"' {
            in_quote = !in_quote;
            continue;
        }
        if in_quote {
            continue;
        }
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(s[1..i].trim());
                }
            }
            _ => {}
        }
    }
    None
}

fn split_top_level_comma(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    let mut in_quote = false;
    for ch in s.chars() {
        if ch == '"' {
            in_quote = !in_quote;
            cur.push(ch);
            continue;
        }
        if !in_quote {
            match ch {
                '{' => {
                    depth += 1;
                    cur.push(ch);
                    continue;
                }
                '}' => {
                    depth -= 1;
                    cur.push(ch);
                    continue;
                }
                ',' if depth == 0 => {
                    let t = cur.trim().to_string();
                    if !t.is_empty() {
                        out.push(t);
                    }
                    cur.clear();
                    continue;
                }
                _ => {}
            }
        }
        cur.push(ch);
    }
    let t = cur.trim().to_string();
    if !t.is_empty() {
        out.push(t);
    }
    out
}

/// Unique attribute names referenced across rules (for UI chips).
pub fn referenced_attrs(rules: &[AclRule]) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for r in rules {
        for a in &r.target.attrs {
            set.insert(a.clone());
        }
    }
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_olc_access_password_rule() {
        let rule =
            parse_olc_access("{0}to attrs=userPassword by self write by anonymous auth by * none")
                .unwrap();
        assert_eq!(rule.dialect, AclDialect::OpenLdapAccess);
        assert_eq!(rule.tag.as_deref(), Some("0"));
        assert_eq!(rule.target.attrs, vec!["userPassword"]);
        assert_eq!(rule.subjects.len(), 3);
        assert_eq!(rule.subjects[0].selector, "self");
        assert_eq!(rule.subjects[1].selector, "anonymous");
        assert_eq!(rule.subjects[2].selector, "*");
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Level(l) if l == "write"))
        );
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Level(l) if l == "auth"))
        );
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Level(l) if l == "none"))
        );
    }

    #[test]
    fn parses_olc_subtree_and_filter() {
        let rule = parse_olc_access(
            r#"to dn.subtree="ou=people,dc=example,dc=com" attrs=mail,telephoneNumber by self write by users read by * none"#,
        )
        .unwrap();
        assert_eq!(
            rule.target.scope.as_deref(),
            Some(r#"dn.subtree="ou=people,dc=example,dc=com""#)
        );
        assert_eq!(rule.target.attrs, vec!["mail", "telephoneNumber"]);
        assert_eq!(rule.subjects[1].selector, "users");
    }

    #[test]
    fn parses_access_block() {
        let block = r#"
access to attrs=userPassword
    by self write
    by anonymous auth
    by * none
access to *
    by self write
    by users read
    by * none
"#;
        let rules = parse_access_block(block).unwrap();
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].target.scope.as_deref(), Some("*"));
    }

    #[test]
    fn parses_apacheds_aci() {
        let aci = r#"{
  identificationTag "allUsersSearchAndCompareACI",
  precedence 10,
  authenticationLevel simple,
  itemOrUserFirst userFirst:
  {
    userClasses { allUsers },
    userPermissions {
      {
        protectedItems { entry, allUserAttributeTypesAndValues },
        grantsAndDenials {
          grantRead, grantBrowse, grantReturnDN,
          grantCompare, grantFilterMatch, grantDiscloseOnError
        }
      }
    }
  }
}"#;
        let rule = parse_aci(aci).unwrap();
        assert_eq!(rule.dialect, AclDialect::ApacheDsAci);
        assert_eq!(rule.tag.as_deref(), Some("allUsersSearchAndCompareACI"));
        assert_eq!(rule.precedence, Some(10));
        assert_eq!(rule.auth_level.as_deref(), Some("simple"));
        assert_eq!(rule.subjects[0].selector, "allUsers");
        assert!(rule.target.protected_items.iter().any(|p| p == "entry"));
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Grant(g) if g == "Read"))
        );
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Grant(g) if g == "Browse"))
        );
    }

    #[test]
    fn parses_aci_attribute_type_denials() {
        let aci = r#"{ identificationTag "denyPwd", precedence 10, authenticationLevel simple,
          itemOrUserFirst userFirst: { userClasses { allUsers },
          userPermissions { { protectedItems { attributeType { userPassword } },
          grantsAndDenials { denyRead, denyCompare, denyFilterMatch } } } } }"#;
        let rule = parse_aci(aci).unwrap();
        assert_eq!(rule.target.attrs, vec!["userPassword"]);
        assert!(
            rule.permissions
                .iter()
                .any(|p| matches!(p, Permission::Deny(d) if d == "Read"))
        );
    }

    #[test]
    fn parse_entry_acls_dispatches() {
        let attrs = [
            ("olcAccess", "{1}to * by * read"),
            (
                "prescriptiveACI",
                r#"{ identificationTag "t", precedence 1, authenticationLevel none,
                   itemOrUserFirst userFirst: { userClasses { allUsers },
                   userPermissions { { protectedItems { entry },
                   grantsAndDenials { grantBrowse } } } } }"#,
            ),
        ];
        let results = parse_entry_acls(&attrs);
        assert_eq!(results.len(), 2);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        let rules = [
            results[0].as_ref().unwrap().clone(),
            results[1].as_ref().unwrap().clone(),
        ];
        assert!(referenced_attrs(&rules).is_empty());
    }
}
