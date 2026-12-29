//! LDAP-style password hash generation and verification.
//!
//! Uses the existing direct `ring` dependency (SHA-1 legacy for `{SSHA}`/`{SHA}`,
//! SHA-256, and PBKDF2-HMAC-SHA256). Plaintext is accepted as
//! [`zeroize::Zeroizing`] and is never logged.

use base64::{Engine, engine::general_purpose::STANDARD};
use ring::digest;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use std::num::NonZeroU32;
use zeroize::Zeroizing;

const SSHA_SALT_LEN: usize = 8;
const SSHA256_SALT_LEN: usize = 8;
const PBKDF2_SALT_LEN: usize = 16;
const PBKDF2_DK_LEN: usize = 32;
const DEFAULT_PBKDF2_ITERS: u32 = 10_000;

/// Supported scheme identifiers (including braces).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scheme {
    Sha,
    #[default]
    Ssha,
    Sha256,
    Ssha256,
    Pbkdf2Sha256,
}

impl Scheme {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Sha => "{SHA}",
            Self::Ssha => "{SSHA}",
            Self::Sha256 => "{SHA256}",
            Self::Ssha256 => "{SSHA256}",
            Self::Pbkdf2Sha256 => "{PBKDF2-SHA256}",
        }
    }

    /// Schemes offered in the password-hash helper UI (legacy `{SHA}` omitted).
    pub fn ui_schemes() -> &'static [Scheme] {
        &[Self::Ssha, Self::Sha256, Self::Ssha256, Self::Pbkdf2Sha256]
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Sha => "SHA",
            Self::Ssha => "SSHA",
            Self::Sha256 => "SHA256",
            Self::Ssha256 => "SSHA256",
            Self::Pbkdf2Sha256 => "PBKDF2-SHA256",
        }
    }

    pub fn parse_prefix(s: &str) -> Option<(Self, &str)> {
        let upper = s.to_ascii_uppercase();
        for scheme in [
            Self::Pbkdf2Sha256,
            Self::Ssha256,
            Self::Sha256,
            Self::Ssha,
            Self::Sha,
        ] {
            let p = scheme.prefix();
            if upper.starts_with(&p.to_ascii_uppercase()) {
                return Some((scheme, &s[p.len()..]));
            }
        }
        None
    }
}

/// Hash `password` with `scheme`, returning `{SCHEME}…` suitable for `userPassword`.
pub fn hash(password: &Zeroizing<String>, scheme: Scheme) -> Result<String, String> {
    hash_bytes(password.as_bytes(), scheme)
}

/// Byte-oriented hash (tests / non-UTF8 edge cases).
///
/// Salted schemes feed password then salt into a streaming digest context so
/// plaintext is never copied into an ordinary `Vec<u8>` scratch buffer.
pub fn hash_bytes(password: &[u8], scheme: Scheme) -> Result<String, String> {
    if password.len() > 1024 {
        return Err("password exceeds 1 KiB".into());
    }
    match scheme {
        Scheme::Sha => {
            let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password);
            Ok(format!(
                "{}{}",
                scheme.prefix(),
                STANDARD.encode(d.as_ref())
            ))
        }
        Scheme::Ssha => {
            let salt = random_bytes(SSHA_SALT_LEN)?;
            let d = digest_password_then_salt(
                &digest::SHA1_FOR_LEGACY_USE_ONLY,
                password,
                salt.as_ref(),
            );
            let mut out = Vec::with_capacity(d.as_ref().len() + salt.len());
            out.extend_from_slice(d.as_ref());
            out.extend_from_slice(salt.as_ref());
            Ok(format!("{}{}", scheme.prefix(), STANDARD.encode(out)))
        }
        Scheme::Sha256 => {
            let d = digest::digest(&digest::SHA256, password);
            Ok(format!(
                "{}{}",
                scheme.prefix(),
                STANDARD.encode(d.as_ref())
            ))
        }
        Scheme::Ssha256 => {
            let salt = random_bytes(SSHA256_SALT_LEN)?;
            let d = digest_password_then_salt(&digest::SHA256, password, salt.as_ref());
            let mut out = Vec::with_capacity(d.as_ref().len() + salt.len());
            out.extend_from_slice(d.as_ref());
            out.extend_from_slice(salt.as_ref());
            Ok(format!("{}{}", scheme.prefix(), STANDARD.encode(out)))
        }
        Scheme::Pbkdf2Sha256 => {
            let salt = random_bytes(PBKDF2_SALT_LEN)?;
            let iters = NonZeroU32::new(DEFAULT_PBKDF2_ITERS).unwrap();
            let mut dk = Zeroizing::new([0u8; PBKDF2_DK_LEN]);
            pbkdf2::derive(
                pbkdf2::PBKDF2_HMAC_SHA256,
                iters,
                salt.as_ref(),
                password,
                dk.as_mut(),
            );
            Ok(format!(
                "{}{}${}${}",
                scheme.prefix(),
                DEFAULT_PBKDF2_ITERS,
                STANDARD.encode(salt.as_slice()),
                STANDARD.encode(dk.as_slice())
            ))
        }
    }
}

/// Verify `password` against a stored `{SCHEME}…` value.
pub fn verify(password: &Zeroizing<String>, stored: &str) -> Result<bool, String> {
    verify_bytes(password.as_bytes(), stored)
}

pub fn verify_bytes(password: &[u8], stored: &str) -> Result<bool, String> {
    if stored.len() > 8_192 {
        return Err("stored hash too large".into());
    }
    let Some((scheme, rest)) = Scheme::parse_prefix(stored.trim()) else {
        return Err("unsupported or missing password scheme prefix".into());
    };
    match scheme {
        Scheme::Sha => {
            let want = STANDARD.decode(rest).map_err(|_| "invalid {SHA} base64")?;
            let got = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, password);
            Ok(constant_eq(got.as_ref(), &want))
        }
        Scheme::Ssha => {
            let raw = STANDARD.decode(rest).map_err(|_| "invalid {SSHA} base64")?;
            if raw.len() <= 20 {
                return Err("{SSHA} payload too short".into());
            }
            let (digest_bytes, salt) = raw.split_at(20);
            let got = digest_password_then_salt(&digest::SHA1_FOR_LEGACY_USE_ONLY, password, salt);
            Ok(constant_eq(got.as_ref(), digest_bytes))
        }
        Scheme::Sha256 => {
            let want = STANDARD
                .decode(rest)
                .map_err(|_| "invalid {SHA256} base64")?;
            let got = digest::digest(&digest::SHA256, password);
            Ok(constant_eq(got.as_ref(), &want))
        }
        Scheme::Ssha256 => {
            let raw = STANDARD
                .decode(rest)
                .map_err(|_| "invalid {SSHA256} base64")?;
            if raw.len() <= 32 {
                return Err("{SSHA256} payload too short".into());
            }
            let (digest_bytes, salt) = raw.split_at(32);
            let got = digest_password_then_salt(&digest::SHA256, password, salt);
            Ok(constant_eq(got.as_ref(), digest_bytes))
        }
        Scheme::Pbkdf2Sha256 => {
            let mut parts = rest.splitn(3, '$');
            let iters: u32 = parts
                .next()
                .ok_or("missing PBKDF2 iterations")?
                .parse()
                .map_err(|_| "invalid PBKDF2 iterations")?;
            let salt = STANDARD
                .decode(parts.next().ok_or("missing PBKDF2 salt")?)
                .map_err(|_| "invalid PBKDF2 salt base64")?;
            let want = STANDARD
                .decode(parts.next().ok_or("missing PBKDF2 dk")?)
                .map_err(|_| "invalid PBKDF2 dk base64")?;
            if !(1..=5_000_000).contains(&iters) {
                return Err("PBKDF2 iteration count out of range".into());
            }
            if salt.len() > 256 || want.len() > 128 {
                return Err("PBKDF2 salt/dk too large".into());
            }
            let iters = NonZeroU32::new(iters).ok_or("PBKDF2 iterations must be non-zero")?;
            Ok(pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, iters, &salt, password, &want).is_ok())
        }
    }
}

/// Stream password then salt into the digest without owning a concatenated copy.
fn digest_password_then_salt(
    algorithm: &'static digest::Algorithm,
    password: &[u8],
    salt: &[u8],
) -> digest::Digest {
    let mut ctx = digest::Context::new(algorithm);
    ctx.update(password);
    ctx.update(salt);
    ctx.finish()
}

fn random_bytes(len: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let rng = SystemRandom::new();
    let mut buf = Zeroizing::new(vec![0u8; len]);
    rng.fill(buf.as_mut())
        .map_err(|_| "system RNG unavailable".to_string())?;
    Ok(buf)
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssha_round_trip() {
        let pw = Zeroizing::new("correct horse battery staple".into());
        let stored = hash(&pw, Scheme::Ssha).unwrap();
        assert!(stored.starts_with("{SSHA}"));
        assert!(verify(&pw, &stored).unwrap());
        assert!(!verify(&Zeroizing::new("wrong".into()), &stored).unwrap());
    }

    #[test]
    fn sha_and_sha256_round_trip() {
        let pw = Zeroizing::new("secret".into());
        for scheme in [Scheme::Sha, Scheme::Sha256, Scheme::Ssha256] {
            let stored = hash(&pw, scheme).unwrap();
            assert!(stored.starts_with(scheme.prefix()));
            assert!(verify(&pw, &stored).unwrap());
        }
    }

    #[test]
    fn pbkdf2_sha256_round_trip() {
        let pw = Zeroizing::new("p@ssw0rd".into());
        let stored = hash(&pw, Scheme::Pbkdf2Sha256).unwrap();
        assert!(stored.starts_with("{PBKDF2-SHA256}"));
        assert!(verify(&pw, &stored).unwrap());
        assert!(!verify(&Zeroizing::new("nope".into()), &stored).unwrap());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(verify(&Zeroizing::new("x".into()), "{CRYPT}x").is_err());
    }

    #[test]
    fn known_sha_vector() {
        let d = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, b"secret");
        let stored = format!("{{SHA}}{}", STANDARD.encode(d.as_ref()));
        assert!(verify_bytes(b"secret", &stored).unwrap());
        assert!(!verify_bytes(b"Secret", &stored).unwrap());
    }

    #[test]
    fn secops_salted_paths_match_streaming_digest_without_owned_plaintext_concat() {
        // Streaming Context(password||salt) must match a one-shot digest of the
        // same inputs; hash/verify round-trips prove the production path uses it.
        let password = b"streaming-plaintext";
        let salt = b"saltsalt";
        let streamed = digest_password_then_salt(&digest::SHA256, password, salt);
        let mut concat = Vec::from(password.as_slice());
        concat.extend_from_slice(salt);
        let oneshot = digest::digest(&digest::SHA256, &concat);
        assert_eq!(streamed.as_ref(), oneshot.as_ref());
        for scheme in [Scheme::Ssha, Scheme::Ssha256, Scheme::Pbkdf2Sha256] {
            let pw = Zeroizing::new("end-to-end".into());
            let stored = hash(&pw, scheme).unwrap();
            assert!(verify(&pw, &stored).unwrap());
        }
    }
}
