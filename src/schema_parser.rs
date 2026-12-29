//! Structured RFC 4512 schema parser for LDAP subschema values.
//!
//! Parses `objectClasses`, `attributeTypes`, `ldapSyntaxes`, `matchingRules`,
//! and `matchingRuleUse` definition strings into typed records. Used by the
//! New Entry wizard and structured schema browser; does not talk to the network.

use crate::model::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// Refuse definitions larger than this (bytes of UTF-8 source).
pub const MAX_DEFINITION_BYTES: usize = 16 * 1024;
/// Cap how many definition strings we accept per kind while parsing a schema entry.
pub const MAX_DEFINITIONS_PER_KIND: usize = 8_192;
/// Cap superior-class walk depth for `must_may_for`.
pub const MAX_SUPERIOR_DEPTH: usize = 64;

/// Object class kind from RFC 4512 §4.1.1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ObjectClassKind {
    Abstract,
    #[default]
    Structural,
    Auxiliary,
}

/// Parsed `ObjectClassDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectClass {
    pub oid: String,
    pub names: Vec<String>,
    pub desc: Option<String>,
    pub obsolete: bool,
    pub superiors: Vec<String>,
    pub kind: ObjectClassKind,
    pub must: Vec<String>,
    pub may: Vec<String>,
}

/// Parsed `AttributeTypeDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeType {
    pub oid: String,
    pub names: Vec<String>,
    pub desc: Option<String>,
    pub obsolete: bool,
    pub superior: Option<String>,
    pub equality: Option<String>,
    pub ordering: Option<String>,
    pub substr: Option<String>,
    pub syntax: Option<String>,
    pub syntax_len: Option<u64>,
    pub single_value: bool,
    pub collective: bool,
    pub no_user_modification: bool,
    pub usage: Option<String>,
}

/// Parsed `SyntaxDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapSyntax {
    pub oid: String,
    pub desc: Option<String>,
}

/// Parsed `MatchingRuleDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchingRule {
    pub oid: String,
    pub names: Vec<String>,
    pub desc: Option<String>,
    pub obsolete: bool,
    pub syntax: String,
}

/// Parsed `MatchingRuleUseDescription`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchingRuleUse {
    pub oid: String,
    pub names: Vec<String>,
    pub desc: Option<String>,
    pub obsolete: bool,
    pub applies: Vec<String>,
}

/// Aggregated schema parsed from one or more subschema entries.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Schema {
    pub object_classes: Vec<ObjectClass>,
    pub attribute_types: Vec<AttributeType>,
    pub ldap_syntaxes: Vec<LdapSyntax>,
    pub matching_rules: Vec<MatchingRule>,
    pub matching_rule_uses: Vec<MatchingRuleUse>,
    /// Definition strings that failed to parse (kind, raw, reason).
    pub errors: Vec<(String, String, String)>,
}

impl Schema {
    /// Parse schema attribute values from subschema search results.
    pub fn parse(entries: &[Entry]) -> Self {
        let mut schema = Self::default();
        for entry in entries {
            schema.extend_from_entry(entry);
        }
        schema
    }

    /// Parse a single subschema entry's definition attributes.
    pub fn parse_entry(entry: &Entry) -> Self {
        let mut schema = Self::default();
        schema.extend_from_entry(entry);
        schema
    }

    fn extend_from_entry(&mut self, entry: &Entry) {
        for raw in definition_strings(entry, "objectClasses", &mut self.errors) {
            match parse_object_class(&raw) {
                Ok(oc) => self.object_classes.push(oc),
                Err(reason) => self.errors.push((
                    "objectClasses".into(),
                    raw.chars().take(120).collect(),
                    reason,
                )),
            }
        }
        for raw in definition_strings(entry, "attributeTypes", &mut self.errors) {
            match parse_attribute_type(&raw) {
                Ok(at) => self.attribute_types.push(at),
                Err(reason) => self.errors.push((
                    "attributeTypes".into(),
                    raw.chars().take(120).collect(),
                    reason,
                )),
            }
        }
        for raw in definition_strings(entry, "ldapSyntaxes", &mut self.errors) {
            match parse_ldap_syntax(&raw) {
                Ok(sx) => self.ldap_syntaxes.push(sx),
                Err(reason) => self.errors.push((
                    "ldapSyntaxes".into(),
                    raw.chars().take(120).collect(),
                    reason,
                )),
            }
        }
        for raw in definition_strings(entry, "matchingRules", &mut self.errors) {
            match parse_matching_rule(&raw) {
                Ok(mr) => self.matching_rules.push(mr),
                Err(reason) => self.errors.push((
                    "matchingRules".into(),
                    raw.chars().take(120).collect(),
                    reason,
                )),
            }
        }
        for raw in definition_strings(entry, "matchingRuleUse", &mut self.errors) {
            match parse_matching_rule_use(&raw) {
                Ok(mru) => self.matching_rule_uses.push(mru),
                Err(reason) => self.errors.push((
                    "matchingRuleUse".into(),
                    raw.chars().take(120).collect(),
                    reason,
                )),
            }
        }
    }

    /// Look up an object class by name or OID (case-insensitive for names).
    pub fn object_class(&self, name_or_oid: &str) -> Option<&ObjectClass> {
        self.object_classes
            .iter()
            .find(|oc| matches_name_or_oid(&oc.names, &oc.oid, name_or_oid))
    }

    /// Look up an attribute type by name or OID.
    pub fn attribute_type(&self, name_or_oid: &str) -> Option<&AttributeType> {
        self.attribute_types
            .iter()
            .find(|at| matches_name_or_oid(&at.names, &at.oid, name_or_oid))
    }

    /// Collect inherited MUST and MAY attribute names for the given object classes.
    ///
    /// MUST wins over MAY when both appear. Unknown class names are ignored.
    /// Returns `(must, may)` with names taken from the schema definitions
    /// (preferring the first NAME when present, else the OID).
    pub fn must_may_for(
        &self,
        object_classes: &[impl AsRef<str>],
    ) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut must = BTreeSet::new();
        let mut may = BTreeSet::new();
        let mut visited = BTreeSet::new();

        for name in object_classes {
            self.collect_must_may(name.as_ref(), &mut must, &mut may, &mut visited, 0);
        }

        for attr in &must {
            may.remove(attr);
        }
        (must, may)
    }

    fn collect_must_may(
        &self,
        name_or_oid: &str,
        must: &mut BTreeSet<String>,
        may: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        depth: usize,
    ) {
        if depth > MAX_SUPERIOR_DEPTH {
            return;
        }
        let key = name_or_oid.to_ascii_lowercase();
        if !visited.insert(key) {
            return;
        }
        let Some(oc) = self.object_class(name_or_oid) else {
            return;
        };
        for attr in &oc.must {
            must.insert(attr.clone());
        }
        for attr in &oc.may {
            may.insert(attr.clone());
        }
        for superior in &oc.superiors {
            self.collect_must_may(superior, must, may, visited, depth + 1);
        }
    }
}

fn matches_name_or_oid(names: &[String], oid: &str, needle: &str) -> bool {
    oid.eq_ignore_ascii_case(needle) || names.iter().any(|n| n.eq_ignore_ascii_case(needle))
}

fn definition_strings(
    entry: &Entry,
    attr: &str,
    errors: &mut Vec<(String, String, String)>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (count, value) in entry
        .attrs
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case(attr))
        .flat_map(|(_, values)| values.iter())
        .enumerate()
    {
        if count >= MAX_DEFINITIONS_PER_KIND {
            errors.push((
                attr.into(),
                String::new(),
                format!("more than {MAX_DEFINITIONS_PER_KIND} definitions"),
            ));
            break;
        }
        if value.len() > MAX_DEFINITION_BYTES {
            errors.push((
                attr.into(),
                String::new(),
                format!("definition exceeds {MAX_DEFINITION_BYTES} bytes"),
            ));
            continue;
        }
        match std::str::from_utf8(value) {
            Ok(raw) => out.push(raw.to_string()),
            Err(_) => errors.push((attr.into(), String::new(), "definition is not UTF-8".into())),
        }
    }
    out
}

// --- Parser -----------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Dollar,
    Kw(String),
    Str(String),
    Num(String),
}

struct Lexer<'a> {
    bytes: &'a [u8],
    i: usize,
}

impl<'a> Lexer<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            bytes: s.as_bytes(),
            i: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.i < self.bytes.len() {
            match self.bytes[self.i] {
                b' ' | b'\t' | b'\r' | b'\n' => self.i += 1,
                b'#' => {
                    // comment to end of line (common OpenLDAP extension)
                    while self.i < self.bytes.len() && self.bytes[self.i] != b'\n' {
                        self.i += 1;
                    }
                }
                _ => break,
            }
        }
    }

    fn next(&mut self) -> Result<Option<Tok>, String> {
        self.skip_ws();
        if self.i >= self.bytes.len() {
            return Ok(None);
        }
        let b = self.bytes[self.i];
        match b {
            b'(' => {
                self.i += 1;
                Ok(Some(Tok::LParen))
            }
            b')' => {
                self.i += 1;
                Ok(Some(Tok::RParen))
            }
            b'$' => {
                self.i += 1;
                Ok(Some(Tok::Dollar))
            }
            b'\'' => self.read_qdstring(),
            b'0'..=b'9' => self.read_numericoid_or_number(),
            b'a'..=b'z' | b'A'..=b'Z' => self.read_keyword(),
            b'-' if self.peek_is_keyword_continue() => self.read_keyword(),
            other => Err(format!(
                "unexpected byte 0x{other:02x} at offset {}",
                self.i
            )),
        }
    }

    fn peek_is_keyword_continue(&self) -> bool {
        self.bytes
            .get(self.i + 1)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'-')
    }

    fn read_qdstring(&mut self) -> Result<Option<Tok>, String> {
        // ' qdstringcontent '  with \' escape (RFC 4512)
        self.i += 1; // opening '
        let mut out = String::new();
        while self.i < self.bytes.len() {
            let b = self.bytes[self.i];
            if b == b'\'' {
                self.i += 1;
                return Ok(Some(Tok::Str(out)));
            }
            if b == b'\\' {
                self.i += 1;
                let Some(esc) = self.bytes.get(self.i).copied() else {
                    return Err("truncated escape in quoted string".into());
                };
                out.push(esc as char);
                self.i += 1;
                continue;
            }
            if !b.is_ascii() {
                return Err("non-ASCII byte in quoted string".into());
            }
            out.push(b as char);
            self.i += 1;
            if out.len() > MAX_DEFINITION_BYTES {
                return Err("quoted string too long".into());
            }
        }
        Err("unclosed quoted string".into())
    }

    fn read_numericoid_or_number(&mut self) -> Result<Option<Tok>, String> {
        let start = self.i;
        while self.i < self.bytes.len()
            && (self.bytes[self.i].is_ascii_digit() || self.bytes[self.i] == b'.')
        {
            self.i += 1;
        }
        // SYNTAX may append {len} immediately after the oid.
        if self.bytes.get(self.i) == Some(&b'{') {
            self.i += 1;
            let len_start = self.i;
            while self.i < self.bytes.len() && self.bytes[self.i].is_ascii_digit() {
                self.i += 1;
            }
            if self.bytes.get(self.i) != Some(&b'}') {
                return Err("unclosed SYNTAX length brace".into());
            }
            if self.i == len_start {
                return Err("empty SYNTAX length".into());
            }
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.i])
            .map_err(|_| "invalid UTF-8 in numericoid")?
            .to_string();
        Ok(Some(Tok::Num(s)))
    }

    fn read_keyword(&mut self) -> Result<Option<Tok>, String> {
        let start = self.i;
        while self.i < self.bytes.len() {
            let b = self.bytes[self.i];
            if b.is_ascii_alphanumeric() || b == b'-' {
                self.i += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.i])
            .map_err(|_| "invalid UTF-8 in keyword")?
            .to_string();
        Ok(Some(Tok::Kw(s)))
    }
}

struct Parser {
    tokens: Vec<Tok>,
    i: usize,
}

impl Parser {
    fn tokenize(s: &str) -> Result<Self, String> {
        let mut lex = Lexer::new(s);
        let mut tokens = Vec::new();
        while let Some(tok) = lex.next()? {
            tokens.push(tok);
            if tokens.len() > 4_096 {
                return Err("too many tokens in definition".into());
            }
        }
        Ok(Self { tokens, i: 0 })
    }

    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.i)
    }

    fn bump(&mut self) -> Option<Tok> {
        if self.i < self.tokens.len() {
            let t = self.tokens[self.i].clone();
            self.i += 1;
            Some(t)
        } else {
            None
        }
    }

    fn expect_lparen(&mut self) -> Result<(), String> {
        match self.bump() {
            Some(Tok::LParen) => Ok(()),
            other => Err(format!("expected '(', got {other:?}")),
        }
    }

    fn take_oid(&mut self) -> Result<String, String> {
        match self.bump() {
            Some(Tok::Num(s)) | Some(Tok::Kw(s)) => Ok(s),
            other => Err(format!("expected oid, got {other:?}")),
        }
    }

    fn take_qdescrs(&mut self) -> Result<Vec<String>, String> {
        match self.peek() {
            Some(Tok::Str(_)) => {
                let Tok::Str(s) = self.bump().unwrap() else {
                    unreachable!()
                };
                Ok(vec![s])
            }
            Some(Tok::LParen) => {
                self.bump();
                let mut names = Vec::new();
                loop {
                    match self.bump() {
                        Some(Tok::Str(s)) => names.push(s),
                        Some(Tok::RParen) => break,
                        other => return Err(format!("expected name or ')', got {other:?}")),
                    }
                    if names.len() > 64 {
                        return Err("too many names".into());
                    }
                }
                Ok(names)
            }
            other => Err(format!("expected NAME value, got {other:?}")),
        }
    }

    fn take_qdstring(&mut self) -> Result<String, String> {
        match self.bump() {
            Some(Tok::Str(s)) => Ok(s),
            other => Err(format!("expected quoted string, got {other:?}")),
        }
    }

    /// oids = oid / ( oid $ oid … )
    fn take_oids(&mut self) -> Result<Vec<String>, String> {
        match self.peek() {
            Some(Tok::LParen) => {
                self.bump();
                let mut out = Vec::new();
                loop {
                    match self.peek() {
                        Some(Tok::RParen) => {
                            self.bump();
                            break;
                        }
                        Some(Tok::Dollar) => {
                            self.bump();
                        }
                        Some(Tok::Num(_)) | Some(Tok::Kw(_)) => {
                            out.push(self.take_oid()?);
                            if out.len() > 1_024 {
                                return Err("too many oids".into());
                            }
                        }
                        other => return Err(format!("expected oid list, got {other:?}")),
                    }
                }
                Ok(out)
            }
            Some(Tok::Num(_)) | Some(Tok::Kw(_)) => Ok(vec![self.take_oid()?]),
            other => Err(format!("expected oid(s), got {other:?}")),
        }
    }

    fn take_syntax(&mut self) -> Result<(String, Option<u64>), String> {
        let oid = self.take_oid()?;
        // optional {len} glued or as following tokens — lexer keeps digits.digits in Num;
        // OpenLDAP often writes SYNTAX 1.3.6…{256} as one Num token already split, or
        // as Num then Kw-like. Handle trailing `{n}` on the oid string.
        if let Some((base, rest)) = oid.split_once('{') {
            let len_str = rest.strip_suffix('}').ok_or("malformed SYNTAX length")?;
            let len: u64 = len_str
                .parse()
                .map_err(|_| "SYNTAX length is not an integer")?;
            return Ok((base.to_string(), Some(len)));
        }
        // Also accept separate `{` `n` `}` if a future lexer split appears — not needed now.
        Ok((oid, None))
    }

    fn remaining_empty(&self) -> Result<(), String> {
        if self.i >= self.tokens.len() {
            Ok(())
        } else {
            Err(format!(
                "trailing tokens after definition: {:?}",
                &self.tokens[self.i..]
            ))
        }
    }
}

/// Parse one ObjectClassDescription string.
pub fn parse_object_class(raw: &str) -> Result<ObjectClass, String> {
    let mut p = Parser::tokenize(raw)?;
    p.expect_lparen()?;
    let oid = p.take_oid()?;
    let mut names = Vec::new();
    let mut desc = None;
    let mut obsolete = false;
    let mut superiors = Vec::new();
    let mut kind = ObjectClassKind::Structural;
    let mut must = Vec::new();
    let mut may = Vec::new();

    let mut closed = false;
    while let Some(tok) = p.peek().cloned() {
        match tok {
            Tok::RParen => {
                p.bump();
                closed = true;
                break;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("NAME") => {
                p.bump();
                names = p.take_qdescrs()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("DESC") => {
                p.bump();
                desc = Some(p.take_qdstring()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("OBSOLETE") => {
                p.bump();
                obsolete = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SUP") => {
                p.bump();
                superiors = p.take_oids()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("ABSTRACT") => {
                p.bump();
                kind = ObjectClassKind::Abstract;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("STRUCTURAL") => {
                p.bump();
                kind = ObjectClassKind::Structural;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("AUXILIARY") => {
                p.bump();
                kind = ObjectClassKind::Auxiliary;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("MUST") => {
                p.bump();
                must = p.take_oids()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("MAY") => {
                p.bump();
                may = p.take_oids()?;
            }
            Tok::Kw(ref kw) if kw.starts_with('X') || kw.starts_with('x') => {
                // X- extensions: skip keyword + value (string, oid, or parenthesized list)
                p.bump();
                skip_extension_value(&mut p)?;
            }
            other => return Err(format!("unexpected token in objectClass: {other:?}")),
        }
    }
    if !closed {
        return Err("unclosed objectClass definition".into());
    }
    p.remaining_empty()?;
    Ok(ObjectClass {
        oid,
        names,
        desc,
        obsolete,
        superiors,
        kind,
        must,
        may,
    })
}

/// Parse one AttributeTypeDescription string.
pub fn parse_attribute_type(raw: &str) -> Result<AttributeType, String> {
    let mut p = Parser::tokenize(raw)?;
    p.expect_lparen()?;
    let oid = p.take_oid()?;
    let mut names = Vec::new();
    let mut desc = None;
    let mut obsolete = false;
    let mut superior = None;
    let mut equality = None;
    let mut ordering = None;
    let mut substr = None;
    let mut syntax = None;
    let mut syntax_len = None;
    let mut single_value = false;
    let mut collective = false;
    let mut no_user_modification = false;
    let mut usage = None;

    let mut closed = false;
    while let Some(tok) = p.peek().cloned() {
        match tok {
            Tok::RParen => {
                p.bump();
                closed = true;
                break;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("NAME") => {
                p.bump();
                names = p.take_qdescrs()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("DESC") => {
                p.bump();
                desc = Some(p.take_qdstring()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("OBSOLETE") => {
                p.bump();
                obsolete = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SUP") => {
                p.bump();
                let oids = p.take_oids()?;
                superior = oids.into_iter().next();
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("EQUALITY") => {
                p.bump();
                equality = Some(p.take_oid()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("ORDERING") => {
                p.bump();
                ordering = Some(p.take_oid()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SUBSTR") => {
                p.bump();
                substr = Some(p.take_oid()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SYNTAX") => {
                p.bump();
                let (oid, len) = p.take_syntax()?;
                syntax = Some(oid);
                syntax_len = len;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SINGLE-VALUE") => {
                p.bump();
                single_value = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("COLLECTIVE") => {
                p.bump();
                collective = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("NO-USER-MODIFICATION") => {
                p.bump();
                no_user_modification = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("USAGE") => {
                p.bump();
                usage = Some(p.take_oid()?);
            }
            Tok::Kw(ref kw) if kw.starts_with('X') || kw.starts_with('x') => {
                p.bump();
                skip_extension_value(&mut p)?;
            }
            other => return Err(format!("unexpected token in attributeType: {other:?}")),
        }
    }
    if !closed {
        return Err("unclosed attributeType definition".into());
    }
    p.remaining_empty()?;
    Ok(AttributeType {
        oid,
        names,
        desc,
        obsolete,
        superior,
        equality,
        ordering,
        substr,
        syntax,
        syntax_len,
        single_value,
        collective,
        no_user_modification,
        usage,
    })
}

/// Parse one SyntaxDescription string.
pub fn parse_ldap_syntax(raw: &str) -> Result<LdapSyntax, String> {
    let mut p = Parser::tokenize(raw)?;
    p.expect_lparen()?;
    let oid = p.take_oid()?;
    let mut desc = None;
    let mut closed = false;
    while let Some(tok) = p.peek().cloned() {
        match tok {
            Tok::RParen => {
                p.bump();
                closed = true;
                break;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("DESC") => {
                p.bump();
                desc = Some(p.take_qdstring()?);
            }
            Tok::Kw(ref kw) if kw.starts_with('X') || kw.starts_with('x') => {
                p.bump();
                skip_extension_value(&mut p)?;
            }
            other => return Err(format!("unexpected token in ldapSyntax: {other:?}")),
        }
    }
    if !closed {
        return Err("unclosed ldapSyntax definition".into());
    }
    p.remaining_empty()?;
    Ok(LdapSyntax { oid, desc })
}

/// Parse one MatchingRuleDescription string.
pub fn parse_matching_rule(raw: &str) -> Result<MatchingRule, String> {
    let mut p = Parser::tokenize(raw)?;
    p.expect_lparen()?;
    let oid = p.take_oid()?;
    let mut names = Vec::new();
    let mut desc = None;
    let mut obsolete = false;
    let mut syntax = None;
    let mut closed = false;
    while let Some(tok) = p.peek().cloned() {
        match tok {
            Tok::RParen => {
                p.bump();
                closed = true;
                break;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("NAME") => {
                p.bump();
                names = p.take_qdescrs()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("DESC") => {
                p.bump();
                desc = Some(p.take_qdstring()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("OBSOLETE") => {
                p.bump();
                obsolete = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("SYNTAX") => {
                p.bump();
                syntax = Some(p.take_oid()?);
            }
            Tok::Kw(ref kw) if kw.starts_with('X') || kw.starts_with('x') => {
                p.bump();
                skip_extension_value(&mut p)?;
            }
            other => return Err(format!("unexpected token in matchingRule: {other:?}")),
        }
    }
    if !closed {
        return Err("unclosed matchingRule definition".into());
    }
    p.remaining_empty()?;
    let syntax = syntax.ok_or_else(|| "matchingRule missing SYNTAX".to_string())?;
    Ok(MatchingRule {
        oid,
        names,
        desc,
        obsolete,
        syntax,
    })
}

/// Parse one MatchingRuleUseDescription string.
pub fn parse_matching_rule_use(raw: &str) -> Result<MatchingRuleUse, String> {
    let mut p = Parser::tokenize(raw)?;
    p.expect_lparen()?;
    let oid = p.take_oid()?;
    let mut names = Vec::new();
    let mut desc = None;
    let mut obsolete = false;
    let mut applies = Vec::new();
    let mut closed = false;
    while let Some(tok) = p.peek().cloned() {
        match tok {
            Tok::RParen => {
                p.bump();
                closed = true;
                break;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("NAME") => {
                p.bump();
                names = p.take_qdescrs()?;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("DESC") => {
                p.bump();
                desc = Some(p.take_qdstring()?);
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("OBSOLETE") => {
                p.bump();
                obsolete = true;
            }
            Tok::Kw(ref kw) if kw.eq_ignore_ascii_case("APPLIES") => {
                p.bump();
                applies = p.take_oids()?;
            }
            Tok::Kw(ref kw) if kw.starts_with('X') || kw.starts_with('x') => {
                p.bump();
                skip_extension_value(&mut p)?;
            }
            other => return Err(format!("unexpected token in matchingRuleUse: {other:?}")),
        }
    }
    if !closed {
        return Err("unclosed matchingRuleUse definition".into());
    }
    p.remaining_empty()?;
    if applies.is_empty() {
        return Err("matchingRuleUse missing APPLIES".into());
    }
    Ok(MatchingRuleUse {
        oid,
        names,
        desc,
        obsolete,
        applies,
    })
}

fn skip_extension_value(p: &mut Parser) -> Result<(), String> {
    match p.peek() {
        Some(Tok::Str(_)) | Some(Tok::Num(_)) | Some(Tok::Kw(_)) => {
            p.bump();
            Ok(())
        }
        Some(Tok::LParen) => {
            // consume balanced paren list
            p.bump();
            let mut depth = 1usize;
            while depth > 0 {
                match p.bump() {
                    Some(Tok::LParen) => depth += 1,
                    Some(Tok::RParen) => depth -= 1,
                    Some(_) => {}
                    None => return Err("unclosed extension value".into()),
                }
            }
            Ok(())
        }
        // flag-only extension
        Some(Tok::RParen) | None => Ok(()),
        other => Err(format!("bad extension value {other:?}")),
    }
}

/// Build a name→definition index for object classes (first NAME, lowercased).
pub fn object_class_index(schema: &Schema) -> BTreeMap<String, &ObjectClass> {
    let mut map = BTreeMap::new();
    for oc in &schema.object_classes {
        map.insert(oc.oid.to_ascii_lowercase(), oc);
        for name in &oc.names {
            map.insert(name.to_ascii_lowercase(), oc);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn entry_with(attrs: &[(&str, &[&str])]) -> Entry {
        let mut map = BTreeMap::new();
        for (k, values) in attrs {
            map.insert(
                (*k).into(),
                values.iter().map(|v| v.as_bytes().to_vec()).collect(),
            );
        }
        Entry {
            dn: "cn=schema".into(),
            attrs: map,
        }
    }

    #[test]
    fn parses_person_object_class() {
        let raw = "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) \
                   MAY ( userPassword $ telephoneNumber $ seeAlso $ description ) )";
        let oc = parse_object_class(raw).unwrap();
        assert_eq!(oc.oid, "2.5.6.6");
        assert_eq!(oc.names, vec!["person"]);
        assert_eq!(oc.superiors, vec!["top"]);
        assert_eq!(oc.kind, ObjectClassKind::Structural);
        assert_eq!(oc.must, vec!["sn", "cn"]);
        assert_eq!(
            oc.may,
            vec!["userPassword", "telephoneNumber", "seeAlso", "description"]
        );
    }

    #[test]
    fn parses_attribute_type_with_syntax_len_and_flags() {
        let raw = "( 2.5.4.3 NAME ( 'cn' 'commonName' ) SUP name EQUALITY caseIgnoreMatch \
                   SUBSTR caseIgnoreSubstringsMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15{32768} )";
        let at = parse_attribute_type(raw).unwrap();
        assert_eq!(at.oid, "2.5.4.3");
        assert_eq!(at.names, vec!["cn", "commonName"]);
        assert_eq!(at.superior.as_deref(), Some("name"));
        assert_eq!(at.equality.as_deref(), Some("caseIgnoreMatch"));
        assert_eq!(at.substr.as_deref(), Some("caseIgnoreSubstringsMatch"));
        assert_eq!(at.syntax.as_deref(), Some("1.3.6.1.4.1.1466.115.121.1.15"));
        assert_eq!(at.syntax_len, Some(32768));
    }

    #[test]
    fn parses_single_value_flag() {
        let raw = "( 0.9.2342.19200300.100.1.1 NAME 'uid' EQUALITY caseIgnoreMatch \
                   SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 SINGLE-VALUE )";
        let at = parse_attribute_type(raw).unwrap();
        assert!(at.single_value);
        assert_eq!(at.names, vec!["uid"]);
    }

    #[test]
    fn parses_ldap_syntax_and_matching_rule() {
        let sx =
            parse_ldap_syntax("( 1.3.6.1.4.1.1466.115.121.1.15 DESC 'Directory String' )").unwrap();
        assert_eq!(sx.oid, "1.3.6.1.4.1.1466.115.121.1.15");
        assert_eq!(sx.desc.as_deref(), Some("Directory String"));

        let mr = parse_matching_rule(
            "( 2.5.13.2 NAME 'caseIgnoreMatch' SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
        )
        .unwrap();
        assert_eq!(mr.names, vec!["caseIgnoreMatch"]);
        assert_eq!(mr.syntax, "1.3.6.1.4.1.1466.115.121.1.15");
    }

    #[test]
    fn parses_matching_rule_use() {
        let mru =
            parse_matching_rule_use("( 2.5.13.2 NAME 'caseIgnoreMatch' APPLIES ( cn $ sn $ ou ) )")
                .unwrap();
        assert_eq!(mru.applies, vec!["cn", "sn", "ou"]);
    }

    #[test]
    fn must_may_for_walks_superiors() {
        let entry = entry_with(&[
            (
                "objectClasses",
                &[
                    "( 2.5.6.0 NAME 'top' ABSTRACT MUST objectClass )",
                    "( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST ( sn $ cn ) MAY ( userPassword $ description ) )",
                    "( 2.5.6.7 NAME 'organizationalPerson' SUP person STRUCTURAL MAY ( title $ ou ) )",
                ],
            ),
            (
                "attributeTypes",
                &[
                    "( 2.5.4.3 NAME 'cn' EQUALITY caseIgnoreMatch SYNTAX 1.3.6.1.4.1.1466.115.121.1.15 )",
                ],
            ),
        ]);
        let schema = Schema::parse(&[entry]);
        assert!(schema.errors.is_empty(), "{:?}", schema.errors);
        assert_eq!(schema.object_classes.len(), 3);

        let (must, may) = schema.must_may_for(&["organizationalPerson"]);
        assert!(must.contains("objectClass"));
        assert!(must.contains("sn"));
        assert!(must.contains("cn"));
        assert!(may.contains("description"));
        assert!(may.contains("title"));
        assert!(may.contains("ou"));
        // MUST removes from MAY
        assert!(!may.contains("objectClass"));
        assert!(!may.contains("sn"));
    }

    #[test]
    fn must_may_for_unknown_class_is_empty() {
        let schema = Schema::default();
        let (must, may) = schema.must_may_for(&["noSuchClass"]);
        assert!(must.is_empty());
        assert!(may.is_empty());
    }

    #[test]
    fn rejects_oversized_definition() {
        let huge = format!("( 1.2.3 NAME '{}' )", "x".repeat(MAX_DEFINITION_BYTES));
        let entry = entry_with(&[("objectClasses", &[&huge])]);
        let schema = Schema::parse(&[entry]);
        assert!(schema.object_classes.is_empty());
        assert!(!schema.errors.is_empty());
    }

    #[test]
    fn skips_x_extensions() {
        let raw = "( 1.2.3 NAME 'ext' STRUCTURAL X-ORIGIN 'RFC4519' X-ORDERED 'VALUES' )";
        let oc = parse_object_class(raw).unwrap();
        assert_eq!(oc.names, vec!["ext"]);
    }

    #[test]
    fn quoted_escape_in_desc() {
        let raw = r"( 1.2.3 NAME 'x' DESC 'say \'hi\'' ABSTRACT )";
        let oc = parse_object_class(raw).unwrap();
        assert_eq!(oc.desc.as_deref(), Some("say 'hi'"));
        assert_eq!(oc.kind, ObjectClassKind::Abstract);
    }

    #[test]
    fn malformed_definition_recorded_as_error() {
        let entry = entry_with(&[("objectClasses", &["( not-a-valid-def"])]);
        let schema = Schema::parse_entry(&entry);
        assert!(schema.object_classes.is_empty());
        assert_eq!(schema.errors.len(), 1);
        assert_eq!(schema.errors[0].0, "objectClasses");
    }

    #[test]
    fn lookup_is_case_insensitive() {
        let entry = entry_with(&[(
            "objectClasses",
            &["( 2.5.6.6 NAME 'person' SUP top STRUCTURAL MUST cn )"],
        )]);
        let schema = Schema::parse(&[entry]);
        assert!(schema.object_class("PERSON").is_some());
        assert!(schema.object_class("2.5.6.6").is_some());
    }
}
