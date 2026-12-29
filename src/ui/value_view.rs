//! Specialized read-only / preview value viewers for LDAP attribute values.
//!
//! Hex dump, image (`jpegPhoto` / PNG / JPEG), GeneralizedTime formatting, and
//! DN detection helpers. Never unmasks `credential_attribute` values.

use crate::model::credential_attribute;
use eframe::egui;
use std::fmt::Write as _;

/// Maximum raw bytes shown in a hex dump preview (remainder summarized).
pub const HEX_PREVIEW_BYTES: usize = 4_096;
/// Absolute ceiling for hex formatting work (refuse larger inputs).
pub const HEX_HARD_LIMIT: usize = 256 * 1024;
/// Maximum decoded image bytes accepted for preview.
pub const IMAGE_MAX_BYTES: usize = 2 * 1024 * 1024;
/// Maximum decoded pixel count (width * height) for preview textures.
pub const IMAGE_MAX_PIXELS: usize = 4_096 * 4_096;
/// Maximum display width for an image preview inside egui.
pub const IMAGE_PREVIEW_MAX_SIDE: f32 = 320.0;

/// One line of a classic hex + ASCII dump.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexLine {
    pub offset: usize,
    pub hex: String,
    pub ascii: String,
}

/// Bounded hex dump of `bytes`. Returns `None` when the input exceeds [`HEX_HARD_LIMIT`].
pub fn hex_dump(bytes: &[u8], max_preview: usize) -> Option<(Vec<HexLine>, usize)> {
    if bytes.len() > HEX_HARD_LIMIT {
        return None;
    }
    let preview_len = bytes.len().min(max_preview);
    let slice = &bytes[..preview_len];
    let mut lines = Vec::with_capacity(preview_len.div_ceil(16));
    for (chunk_index, chunk) in slice.chunks(16).enumerate() {
        let offset = chunk_index * 16;
        let mut hex = String::with_capacity(16 * 3);
        let mut ascii = String::with_capacity(16);
        for (i, b) in chunk.iter().enumerate() {
            if i > 0 {
                hex.push(' ');
            }
            if i == 8 {
                hex.push(' ');
            }
            let _ = write!(hex, "{b:02x}");
            ascii.push(if (0x20..0x7f).contains(b) {
                *b as char
            } else {
                '.'
            });
        }
        // pad hex column for short final lines so ASCII lines up
        let missing = 16 - chunk.len();
        for i in 0..missing {
            hex.push_str("   ");
            if chunk.len() + i == 8 {
                hex.push(' ');
            }
        }
        lines.push(HexLine { offset, hex, ascii });
    }
    Some((lines, bytes.len()))
}

/// Format a hex dump as plain text (for copy / tests).
pub fn format_hex_dump(bytes: &[u8], max_preview: usize) -> Option<String> {
    let (lines, total) = hex_dump(bytes, max_preview)?;
    let mut out = String::new();
    for line in &lines {
        let _ = writeln!(out, "{:08x}  {}  |{}|", line.offset, line.hex, line.ascii);
    }
    if total > lines.len().saturating_mul(16).min(max_preview) || total > max_preview {
        let _ = writeln!(
            out,
            "… {total} bytes total; showing first {} bytes",
            total.min(max_preview)
        );
    }
    Some(out)
}

/// Render a monospace hex dump into `ui`. Returns `false` if the value was refused.
pub fn show_hex_dump(ui: &mut egui::Ui, attribute: &str, bytes: &[u8]) -> bool {
    if credential_attribute(attribute) {
        ui.label("[credential value hidden]");
        return false;
    }
    match hex_dump(bytes, HEX_PREVIEW_BYTES) {
        None => {
            ui.label(format!(
                "OctetString too large for hex preview ({} bytes; limit {HEX_HARD_LIMIT})",
                bytes.len()
            ));
            false
        }
        Some((lines, total)) => {
            if ui.small_button("Copy hex preview").clicked()
                && let Some(text) = format_hex_dump(bytes, HEX_PREVIEW_BYTES)
            {
                ui.ctx().copy_text(text);
            }
            ui.label(format!(
                "OctetString · {total} bytes{}",
                if total > HEX_PREVIEW_BYTES {
                    format!(" · preview first {HEX_PREVIEW_BYTES}")
                } else {
                    String::new()
                }
            ));
            egui::ScrollArea::vertical()
                .max_height(240.0)
                .show(ui, |ui| {
                    ui.style_mut().override_font_id = Some(egui::FontId::monospace(12.0));
                    for line in &lines {
                        ui.label(format!(
                            "{:08x}  {}  |{}|",
                            line.offset, line.hex, line.ascii
                        ));
                    }
                });
            true
        }
    }
}

/// Decode PNG/JPEG bytes into an egui [`ColorImage`], bounded by size and pixels.
pub fn decode_image(bytes: &[u8]) -> Result<egui::ColorImage, String> {
    if bytes.is_empty() {
        return Err("empty image".into());
    }
    if bytes.len() > IMAGE_MAX_BYTES {
        return Err(format!(
            "image exceeds {IMAGE_MAX_BYTES} byte preview limit ({} bytes)",
            bytes.len()
        ));
    }
    let reader = || {
        image::ImageReader::new(std::io::Cursor::new(bytes))
            .with_guessed_format()
            .map_err(|_| "Unrecognized image format".to_string())
    };
    let (width, height) = reader()?
        .into_dimensions()
        .map_err(|_| "Invalid image dimensions")?;
    if u64::from(width).saturating_mul(u64::from(height)) > IMAGE_MAX_PIXELS as u64 {
        return Err("Image exceeds preview pixel limit".into());
    }
    let mut reader = reader()?;
    let mut limits = image::Limits::default();
    limits.max_alloc = Some((IMAGE_MAX_PIXELS * 4) as u64);
    reader.limits(limits);
    let img = reader
        .decode()
        .map_err(|e| format!("image decode failed: {e}"))?;
    let rgba = img.to_rgba8();
    let width = rgba.width() as usize;
    let height = rgba.height() as usize;
    if width.saturating_mul(height) > IMAGE_MAX_PIXELS {
        return Err(format!(
            "image resolution {width}×{height} exceeds pixel limit {IMAGE_MAX_PIXELS}"
        ));
    }
    Ok(egui::ColorImage::from_rgba_unmultiplied(
        [width, height],
        rgba.as_raw(),
    ))
}

/// Whether this attribute description is commonly used for JPEG/PNG photos.
pub fn is_image_attribute(attribute: &str) -> bool {
    let base = attribute
        .split(';')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "jpegphoto" | "thumbnailphoto" | "photo" | "thumbnaillogo"
    )
}

/// Render a bounded image preview. Returns `false` when refused or decode fails.
pub fn show_image(ui: &mut egui::Ui, attribute: &str, bytes: &[u8]) -> bool {
    if credential_attribute(attribute) {
        ui.label("[credential value hidden]");
        return false;
    }
    match decode_image(bytes) {
        Ok(color) => {
            let [w, h] = color.resolution();
            let scale = (IMAGE_PREVIEW_MAX_SIDE / w.max(1) as f32)
                .min(IMAGE_PREVIEW_MAX_SIDE / h.max(1) as f32)
                .min(1.0);
            let display = egui::vec2(w as f32 * scale, h as f32 * scale);
            ui.label(format!("Image · {w}×{h} · {} bytes", bytes.len()));
            let texture = ui.ctx().load_texture(
                format!("dirlark-image-{attribute}-{}", bytes.len()),
                color,
                Default::default(),
            );
            ui.image((texture.id(), display));
            true
        }
        Err(err) => {
            ui.label(err);
            false
        }
    }
}

/// Parsed LDAP GeneralizedTime (`YYYYMMDDHHMMSS[.f…][Z|+HHMM|-HHMM]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneralizedTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub fraction: Option<String>,
    /// Offset minutes east of UTC; `None` means UTC (`Z`).
    pub offset_minutes: Option<i32>,
}

impl GeneralizedTime {
    /// Parse an LDAP GeneralizedTime string (RFC 4517).
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim();
        if s.len() < 15 || s.len() > 64 {
            return Err("GeneralizedTime length out of range".into());
        }
        if !s.is_ascii() {
            return Err("GeneralizedTime must be ASCII".into());
        }
        let bytes = s.as_bytes();
        let year: u16 = digits(bytes, 0, 4)?;
        let month: u8 = digits(bytes, 4, 2)?;
        let day: u8 = digits(bytes, 6, 2)?;
        let hour: u8 = digits(bytes, 8, 2)?;
        let minute: u8 = digits(bytes, 10, 2)?;
        let second: u8 = digits(bytes, 12, 2)?;
        if !(1..=12).contains(&month) {
            return Err("invalid month".into());
        }
        if !(1..=31).contains(&day) {
            return Err("invalid day".into());
        }
        if hour > 23 || minute > 59 || second > 60 {
            return Err("invalid time-of-day".into());
        }

        let mut i = 14;
        let mut fraction = None;
        if bytes.get(i) == Some(&b'.') || bytes.get(i) == Some(&b',') {
            i += 1;
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == start {
                return Err("empty fractional second".into());
            }
            fraction = Some(s[start..i].to_string());
        }

        let offset_minutes = match bytes.get(i) {
            Some(b'Z') if i + 1 == bytes.len() => None,
            Some(b'+') | Some(b'-') => {
                let sign: i32 = if bytes[i] == b'+' { 1 } else { -1 };
                i += 1;
                if i + 4 > bytes.len() {
                    return Err("truncated timezone offset".into());
                }
                let oh: i32 = digits::<u8>(bytes, i, 2)? as i32;
                let om: i32 = digits::<u8>(bytes, i + 2, 2)? as i32;
                i += 4;
                if i != bytes.len() {
                    return Err("trailing junk after timezone".into());
                }
                if oh > 23 || om > 59 {
                    return Err("invalid timezone offset".into());
                }
                Some(sign * (oh * 60 + om))
            }
            Some(_) => return Err("expected Z or timezone offset".into()),
            None => return Err("missing timezone (Z or ±HHMM)".into()),
        };

        Ok(Self {
            year,
            month,
            day,
            hour,
            minute,
            second,
            fraction,
            offset_minutes,
        })
    }

    /// Human-readable form, e.g. `2024-01-15 12:34:56.789 UTC` or with offset.
    pub fn format_human(&self) -> String {
        let mut out = format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        );
        if let Some(frac) = &self.fraction {
            out.push('.');
            out.push_str(frac);
        }
        match self.offset_minutes {
            None => out.push_str(" UTC"),
            Some(0) => out.push_str(" UTC"),
            Some(mins) => {
                let sign = if mins >= 0 { '+' } else { '-' };
                let abs = mins.unsigned_abs();
                let _ = write!(out, " {}{:02}:{:02}", sign, abs / 60, abs % 60);
            }
        }
        out
    }
}

fn digits<T: std::str::FromStr>(bytes: &[u8], start: usize, len: usize) -> Result<T, String>
where
    T::Err: std::fmt::Display,
{
    let end = start + len;
    if end > bytes.len() {
        return Err("truncated GeneralizedTime".into());
    }
    let slice = &bytes[start..end];
    if !slice.iter().all(|b| b.is_ascii_digit()) {
        return Err("expected digits in GeneralizedTime".into());
    }
    let s = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8")?;
    s.parse::<T>().map_err(|e| format!("parse digits: {e}"))
}

/// Format a GeneralizedTime value for display; returns the original on parse failure.
pub fn format_generalized_time(raw: &str) -> String {
    match GeneralizedTime::parse(raw) {
        Ok(gt) => format!("{} ({raw})", gt.format_human()),
        Err(_) => raw.to_string(),
    }
}

/// Heuristic: does this UTF-8 string look like an LDAP DN?
///
/// Requires at least one `type=value` RDN component separated by unescaped commas,
/// with a plausible attribute type (alpha / numericoid).
pub fn is_likely_dn(value: &str) -> bool {
    let s = value.trim();
    if s.is_empty() || s.len() > 2_048 || !s.is_ascii() {
        return false;
    }
    // Must contain '=' and look like attr=value[,attr=value…]
    if !s.contains('=') {
        return false;
    }
    let mut parts = 0usize;
    for rdn in split_dn_rdns(s) {
        let rdn = rdn.trim();
        if rdn.is_empty() {
            return false;
        }
        // multi-valued RDN: attr=val+attr=val
        for ava in rdn.split('+') {
            let ava = ava.trim();
            let Some((attr, val)) = ava.split_once('=') else {
                return false;
            };
            if !is_plausible_attr_type(attr.trim()) || val.is_empty() {
                return false;
            }
        }
        parts += 1;
        if parts > 64 {
            return false;
        }
    }
    parts >= 1
}

fn split_dn_rdns(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b',' {
            out.push(&s[start..i]);
            start = i + 1;
        }
        i += 1;
    }
    out.push(&s[start..]);
    out
}

fn is_plausible_attr_type(attr: &str) -> bool {
    if attr.is_empty() || attr.len() > 64 {
        return false;
    }
    // descriptor: leading alpha then alnum / hyphen; or numericoid
    let bytes = attr.as_bytes();
    if bytes[0].is_ascii_digit() {
        return bytes.iter().all(|b| b.is_ascii_digit() || *b == b'.') && attr.contains('.');
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
}

/// Show a DN value as a clickable link. Returns `true` when the user clicked.
///
/// Callers typically navigate with `Action::SelectDn`. Credential attributes are refused.
pub fn show_dn_link(ui: &mut egui::Ui, attribute: &str, value: &str) -> bool {
    if credential_attribute(attribute) {
        ui.label("[credential value hidden]");
        return false;
    }
    if !is_likely_dn(value) {
        ui.label(value);
        return false;
    }
    ui.link(value).on_hover_text("Open DN").clicked()
}

/// Show the best read-only preview for a value given its attribute name.
///
/// Credential attributes are always masked. Image attributes try image decode;
/// GeneralizedTime-looking values are formatted; likely DNs become links;
/// non-UTF-8 values fall back to hex.
pub fn show_value_preview(ui: &mut egui::Ui, attribute: &str, bytes: &[u8]) -> ValuePreviewAction {
    if credential_attribute(attribute) {
        ui.label("[credential value hidden]");
        return ValuePreviewAction::Hidden;
    }

    if is_image_attribute(attribute) {
        let _ = show_image(ui, attribute, bytes);
        return ValuePreviewAction::Image;
    }

    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if looks_like_generalized_time(trimmed) {
            ui.label(format_generalized_time(trimmed));
            return ValuePreviewAction::GeneralizedTime;
        }
        if is_likely_dn(trimmed) {
            if show_dn_link(ui, attribute, trimmed) {
                return ValuePreviewAction::OpenDn(trimmed.to_string());
            }
            return ValuePreviewAction::Dn;
        }
        ui.label(text);
        return ValuePreviewAction::Text;
    }

    let _ = show_hex_dump(ui, attribute, bytes);
    ValuePreviewAction::Hex
}

fn looks_like_generalized_time(s: &str) -> bool {
    s.len() >= 15
        && s.as_bytes()
            .get(..14)
            .is_some_and(|b| b.iter().all(|c| c.is_ascii_digit()))
        && GeneralizedTime::parse(s).is_ok()
}

/// Result of [`show_value_preview`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValuePreviewAction {
    Hidden,
    Text,
    Hex,
    Image,
    GeneralizedTime,
    Dn,
    OpenDn(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_dimensions_are_rejected_before_decoding_pixels() {
        use image::ImageEncoder;
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(&[0, 0, 0, 255], 1, 1, image::ExtendedColorType::Rgba8)
            .unwrap();
        png[16..20].copy_from_slice(&65535u32.to_be_bytes());
        png[20..24].copy_from_slice(&65535u32.to_be_bytes());
        let mut crc = !0u32;
        for byte in &png[12..29] {
            crc ^= u32::from(*byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb88320 } else { 0 };
            }
        }
        png[29..33].copy_from_slice(&(!crc).to_be_bytes());
        assert_eq!(
            decode_image(&png).err().as_deref(),
            Some("Image exceeds preview pixel limit")
        );
    }

    #[test]
    fn hex_dump_formats_classic_layout() {
        let bytes = b"Hello, LDAP!\n\x00\xff";
        let text = format_hex_dump(bytes, HEX_PREVIEW_BYTES).unwrap();
        assert!(text.contains("00000000"));
        assert!(text.contains("48 65 6c 6c 6f"));
        assert!(text.contains("|Hello, LDAP!..|") || text.contains("Hello"));
    }

    #[test]
    fn hex_dump_bounds_preview() {
        let bytes = vec![0u8; HEX_PREVIEW_BYTES + 32];
        let (lines, total) = hex_dump(&bytes, HEX_PREVIEW_BYTES).unwrap();
        assert_eq!(total, HEX_PREVIEW_BYTES + 32);
        assert_eq!(lines.len(), HEX_PREVIEW_BYTES / 16);
    }

    #[test]
    fn hex_dump_refuses_hard_limit() {
        let bytes = vec![0u8; HEX_HARD_LIMIT + 1];
        assert!(hex_dump(&bytes, HEX_PREVIEW_BYTES).is_none());
    }

    #[test]
    fn generalized_time_zulu_and_offset() {
        let z = GeneralizedTime::parse("20240115123456Z").unwrap();
        assert_eq!(z.format_human(), "2024-01-15 12:34:56 UTC");

        let frac = GeneralizedTime::parse("20240115123456.789Z").unwrap();
        assert_eq!(frac.fraction.as_deref(), Some("789"));
        assert_eq!(frac.format_human(), "2024-01-15 12:34:56.789 UTC");

        let off = GeneralizedTime::parse("20240101020000+0200").unwrap();
        assert_eq!(off.offset_minutes, Some(120));
        assert_eq!(off.format_human(), "2024-01-01 02:00:00 +02:00");

        let neg = GeneralizedTime::parse("20291231190000-0500").unwrap();
        assert_eq!(neg.offset_minutes, Some(-300));
    }

    #[test]
    fn generalized_time_rejects_garbage() {
        assert!(GeneralizedTime::parse("").is_err());
        assert!(GeneralizedTime::parse("20241301120000Z").is_err());
        assert!(GeneralizedTime::parse("20240115123456").is_err());
        assert!(GeneralizedTime::parse("not-a-time").is_err());
    }

    #[test]
    fn is_likely_dn_accepts_common_forms() {
        assert!(is_likely_dn("cn=Pilot,dc=example,dc=org"));
        assert!(is_likely_dn("uid=jdoe,ou=People,dc=example,dc=com"));
        assert!(is_likely_dn("CN=Admin,OU=Users,DC=Example,DC=Com"));
        assert!(is_likely_dn("1.2.3=foo,dc=example"));
        assert!(is_likely_dn("cn=A+sn=B,dc=example"));
    }

    #[test]
    fn is_likely_dn_rejects_non_dns() {
        assert!(!is_likely_dn(""));
        assert!(!is_likely_dn("hello world"));
        assert!(!is_likely_dn("cn="));
        assert!(!is_likely_dn("=value"));
        assert!(!is_likely_dn("no-equals-here"));
        assert!(!is_likely_dn(&"x".repeat(3000)));
    }

    #[test]
    fn decode_tiny_png() {
        use image::ImageEncoder;
        let mut png = Vec::new();
        image::codecs::png::PngEncoder::new(&mut png)
            .write_image(&[255, 0, 0, 255], 1, 1, image::ExtendedColorType::Rgba8)
            .expect("encode png");
        let img = decode_image(&png).expect("png");
        assert_eq!(img.resolution(), [1, 1]);
    }

    #[test]
    fn decode_image_refuses_huge_buffer() {
        let huge = vec![0u8; IMAGE_MAX_BYTES + 1];
        assert!(decode_image(&huge).is_err());
    }

    #[test]
    fn image_attribute_detection() {
        assert!(is_image_attribute("jpegPhoto"));
        assert!(is_image_attribute("jpegPhoto;binary"));
        assert!(is_image_attribute("thumbnailPhoto"));
        assert!(!is_image_attribute("cn"));
        assert!(!is_image_attribute("userPassword"));
    }

    #[test]
    fn format_generalized_time_keeps_raw_on_failure() {
        assert_eq!(format_generalized_time("nope"), "nope");
        let ok = format_generalized_time("20240115123456Z");
        assert!(ok.contains("2024-01-15"));
        assert!(ok.contains("20240115123456Z"));
    }
}
