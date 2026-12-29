//! Bounded RFC 4514 names used for write targets and subtree remapping.
use crate::model::{protected_attribute, valid_attribute};

pub const MAX_DN_BYTES: usize = 4096;

fn split(input: &str, separator: u8) -> Result<Vec<&str>, String> {
    if input.len() > MAX_DN_BYTES || input.chars().any(char::is_control) {
        return Err("Invalid or oversized distinguished name".into());
    }
    let bytes = input.as_bytes();
    let mut result = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index == bytes.len() {
                    return Err("Incomplete DN escape".into());
                }
                if bytes[index].is_ascii_hexdigit() {
                    if index + 1 >= bytes.len() || !bytes[index + 1].is_ascii_hexdigit() {
                        return Err("DN hex escapes require two digits".into());
                    }
                    index += 1;
                }
            }
            b'"' => return Err("Use RFC 4514 escaping instead of quoted DN values".into()),
            value if value == separator => {
                result.push(&input[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        index += 1;
    }
    result.push(&input[start..]);
    Ok(result)
}

pub fn rdn_values(rdn: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    if rdn.is_empty() || split(rdn, b',')?.len() != 1 {
        return Err("Enter one nonempty relative distinguished name".into());
    }
    let mut values = Vec::new();
    for ava in split(rdn, b'+')? {
        let (attribute, raw) = ava.split_once('=').ok_or("RDN requires attribute=value")?;
        if !valid_attribute(attribute) || attribute.contains(';') || raw.is_empty() {
            return Err("Invalid RDN attribute or empty value".into());
        }
        if raw.starts_with(' ') || raw.ends_with(' ') && !raw.ends_with("\\ ") {
            return Err("Escape leading or trailing RDN spaces".into());
        }
        let mut value = Vec::new();
        if let Some(hex) = raw.strip_prefix('#') {
            if hex.is_empty() || hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("Invalid hexadecimal RDN value".into());
            }
            for pair in hex.as_bytes().chunks_exact(2) {
                value.push(u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap());
            }
        } else {
            let bytes = raw.as_bytes();
            let mut index = 0;
            while index < bytes.len() {
                if bytes[index] == b'\\' {
                    index += 1;
                    let byte = *bytes.get(index).ok_or("Incomplete DN escape")?;
                    if byte.is_ascii_hexdigit() {
                        let hex = bytes.get(index..index + 2).ok_or("Incomplete DN escape")?;
                        value.push(
                            u8::from_str_radix(std::str::from_utf8(hex).unwrap_or(""), 16)
                                .map_err(|_| "Invalid DN escape")?,
                        );
                        index += 2;
                        continue;
                    }
                    if !b" ,+\"\\<>;=#".contains(&byte) {
                        return Err("Unsupported DN escape".into());
                    }
                    value.push(byte);
                } else {
                    if b",+\"\\<>;=".contains(&bytes[index]) {
                        return Err("Escape special characters in RDN values".into());
                    }
                    value.push(bytes[index]);
                }
                index += 1;
            }
        }
        values.push((attribute.to_ascii_lowercase(), value));
    }
    Ok(values)
}

pub fn components(dn: &str) -> Result<Vec<&str>, String> {
    if dn.is_empty() {
        return Ok(Vec::new());
    }
    let parts = split(dn, b',')?;
    for part in &parts {
        rdn_values(part)?;
    }
    Ok(parts)
}

fn key(rdn: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut values = rdn_values(rdn)?;
    for (_, value) in &mut values {
        value.make_ascii_lowercase();
    }
    values.sort();
    Ok(values)
}

pub fn within(dn: &str, base: &str) -> Result<bool, String> {
    let dn = components(dn)?;
    let base = components(base)?;
    if dn.len() < base.len() {
        return Ok(false);
    }
    for (left, right) in dn[dn.len() - base.len()..].iter().zip(base) {
        if key(left)? != key(right)? {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn parent(dn: &str) -> Result<String, String> {
    Ok(components(dn)?
        .into_iter()
        .skip(1)
        .collect::<Vec<_>>()
        .join(","))
}

pub fn join(rdn: &str, parent: &str) -> Result<String, String> {
    rdn_values(rdn)?;
    components(parent)?;
    let dn = if parent.is_empty() {
        rdn.to_owned()
    } else {
        format!("{rdn},{parent}")
    };
    components(&dn)?;
    Ok(dn)
}

pub fn renamed(dn: &str, rdn: &str, superior: Option<&str>) -> Result<String, String> {
    let parts = components(dn)?;
    let old = parts.first().ok_or("Root DSE writes are forbidden")?;
    for (attribute, _) in rdn_values(old)?.into_iter().chain(rdn_values(rdn)?) {
        if protected_attribute(&attribute) {
            return Err("Protected attributes cannot be used for rename".into());
        }
    }
    let parent = superior
        .map(str::to_owned)
        .unwrap_or_else(|| parts[1..].join(","));
    if within(&parent, dn)? {
        return Err("Cannot move an entry into its own subtree".into());
    }
    join(rdn, &parent)
}

pub fn remap(dn: &str, source: &str, target: &str) -> Result<String, String> {
    if source.is_empty() || target.is_empty() || !within(dn, source)? {
        return Err("Copy entry is outside the selected subtree".into());
    }
    let parts = components(dn)?;
    let source_len = components(source)?.len();
    let mut target_parts = parts[..parts.len() - source_len].to_vec();
    target_parts.push(target);
    let result = target_parts.join(",");
    components(&result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn escaped_multi_valued_names_remap_without_splitting_values() {
        let source = r"cn=One\, Two+uid=42,dc=example,dc=org";
        assert_eq!(parent(source).unwrap(), "dc=example,dc=org");
        assert!(within(r"ou=Child,uid=42+cn=One\2c Two,dc=example,dc=org", source).unwrap());
        assert_eq!(
            remap(
                &format!("ou=Child,{source}"),
                source,
                "cn=Copy,dc=example,dc=org"
            )
            .unwrap(),
            "ou=Child,cn=Copy,dc=example,dc=org"
        );
        assert!(renamed(source, "cn=Copy", Some(&format!("ou=Child,{source}"))).is_err());
        for bad in ["", "cn=x,ou=y", "cn=x+", "cn=x\\", "cn=x\\q", "cn=x\\a"] {
            assert!(rdn_values(bad).is_err(), "{bad}");
        }
    }
}
