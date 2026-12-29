//! Bounded objectClass metadata for entry drafts; the server remains authoritative.
use crate::model::{Entry, valid_attribute};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Default)]
pub struct ObjectClass {
    pub name: String,
    pub superiors: Vec<String>,
    pub must: BTreeSet<String>,
    pub may: BTreeSet<String>,
}
#[derive(Default)]
pub struct Catalog {
    pub classes: BTreeMap<String, std::sync::Arc<ObjectClass>>,
}
fn tokens(raw: &str) -> Result<Vec<String>, String> {
    if raw.len() > 64 * 1024 {
        return Err("Schema definition exceeds 64 KiB".into());
    }
    let mut out = Vec::new();
    let mut text = raw.chars().peekable();
    while let Some(c) = text.next() {
        if c.is_whitespace() {
            continue;
        }
        let mut value = c.to_string();
        if c == '\'' {
            loop {
                let next = text.next().ok_or("Unterminated schema string")?;
                value.push(next);
                if next == '\\' {
                    value.push(text.next().ok_or("Incomplete schema escape")?);
                } else if next == '\'' {
                    break;
                }
            }
        } else if !matches!(c, '(' | ')' | '$') {
            while text
                .peek()
                .is_some_and(|c| !c.is_whitespace() && !matches!(c, '(' | ')' | '$'))
            {
                value.push(text.next().unwrap());
            }
        }
        out.push(value);
    }
    Ok(out)
}
fn list(tokens: &[String], index: &mut usize) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let grouped = tokens.get(*index).is_some_and(|t| t == "(");
    if grouped {
        *index += 1;
    }
    loop {
        let token = tokens.get(*index).ok_or("Incomplete schema field")?;
        *index += 1;
        if grouped && token == ")" {
            break;
        }
        if token != "$" {
            let value = token.trim_matches('\'').to_ascii_lowercase();
            if !valid_attribute(&value) {
                return Err("Invalid schema identifier".into());
            }
            out.push(value);
        }
        if out.len() > 256 {
            return Err("Schema list exceeds 256 identifiers".into());
        }
        if !grouped {
            break;
        }
    }
    Ok(out)
}
impl Catalog {
    pub fn from_entries(entries: &[Entry]) -> Result<Self, String> {
        let mut result = Self::default();
        let mut bytes = 0usize;
        for raw in entries.iter().flat_map(|e| e.values("objectClasses")) {
            bytes += raw.len();
            if bytes > 2 * 1024 * 1024 || result.classes.len() >= 4096 {
                return Err("Schema catalog exceeds its bounds".into());
            }
            let tokens = tokens(&raw)?;
            if tokens.first().is_none_or(|t| t != "(") {
                return Err("Invalid objectClass definition".into());
            }
            let oid = tokens.get(1).ok_or("Missing objectClass OID")?.clone();
            let mut class = ObjectClass::default();
            let mut names = Vec::new();
            let mut index = 2;
            while index < tokens.len() {
                let token = &tokens[index];
                index += 1;
                match token.to_ascii_uppercase().as_str() {
                    "NAME" => names = list(&tokens, &mut index)?,
                    "SUP" => class.superiors = list(&tokens, &mut index)?,
                    "MUST" => class.must.extend(list(&tokens, &mut index)?),
                    "MAY" => class.may.extend(list(&tokens, &mut index)?),
                    _ => {}
                }
            }
            class.name = names.first().cloned().unwrap_or_else(|| oid.clone());
            if names.len() > 32
                || class.superiors.len() > 32
                || result.classes.len() + names.len() + 1 > 4096
            {
                return Err("Schema names or inheritance exceed their bounds".into());
            }
            let class = std::sync::Arc::new(class);
            for name in names.into_iter().chain([oid]) {
                result.classes.insert(name, class.clone());
            }
        }
        Ok(result)
    }
    pub fn attributes(
        &self,
        selected: &[String],
    ) -> Result<(BTreeSet<String>, BTreeSet<String>), String> {
        let mut must = BTreeSet::new();
        let mut may = BTreeSet::new();
        let mut visited = BTreeSet::new();
        let mut pending = selected.to_vec();
        while let Some(name) = pending.pop() {
            if visited.len() >= 4096 {
                return Err("Schema inheritance exceeds its bound".into());
            }
            if !visited.insert(name.to_ascii_lowercase()) {
                continue;
            }
            if let Some(class) = self.classes.get(&name.to_ascii_lowercase()) {
                must.extend(class.must.clone());
                may.extend(class.may.clone());
                pending.extend(class.superiors.clone());
            }
        }
        may.retain(|name| !must.contains(name));
        Ok((must, may))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inherited_must_may_and_aliases_are_available() {
        let mut entry = Entry::default();
        entry.attrs.insert("objectClasses".into(), vec![
            b"( 1 NAME 'top' ABSTRACT MUST objectClass )".to_vec(),
            b"( 2 NAME ( 'person' 'personAlias' ) SUP top STRUCTURAL MUST ( cn $ sn ) MAY description )".to_vec(),
        ]);
        let catalog = Catalog::from_entries(&[entry]).unwrap();
        let (must, may) = catalog.attributes(&["personAlias".into()]).unwrap();
        assert!(must.contains("cn") && must.contains("sn") && must.contains("objectclass"));
        assert!(may.contains("description"));
    }
}
