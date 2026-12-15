//! Strict QR profile schema shared by the LuckyFox build script and its tests.
//!
//! The build script owns parsing; the binary includes this file only under
//! `cfg(test)` so the exact production schema is exercised without adding a
//! library target or a TOML dependency to the carrier.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextMode {
    Byte,
    Alphanumeric,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Density {
    pub fragment_len: usize,
    pub version: u8,
    pub module_px: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Speed {
    pub dwell_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QrProfile {
    pub text_mode: TextMode,
    pub default_density: u8,
    pub default_speed: u8,
    pub d2: Density,
    pub d3: Density,
    pub s1: Speed,
    pub s2: Speed,
    pub s3: Speed,
}

pub const DEFAULT_PROFILE: &str = "cake-d2d3";

pub fn select_profile_name(raw: Option<&str>) -> Result<&str, String> {
    match raw {
        None => Ok(DEFAULT_PROFILE),
        Some("none") => Err(
            "SHLOSILO_QR_PROFILE=none is not valid for LuckyFox; name a qr/<name>.toml profile"
                .to_string(),
        ),
        Some(name) => {
            validate_profile_name(name)?;
            Ok(name)
        }
    }
}

pub fn validate_profile_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(format!(
            "illegal QR profile name {name:?}; expected lowercase letters, digits and '-'"
        ));
    }
    Ok(())
}

pub fn parse_profile(text: &str) -> Result<QrProfile, String> {
    validate_ascii_subset(text)?;
    let mut top: BTreeMap<String, String> = BTreeMap::new();
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut section = String::new();

    for (index, raw_line) in text.lines().enumerate() {
        let line = trim_ascii_ws(strip_comment(raw_line));
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') || line[1..line.len() - 1].contains('[') {
                return Err(format!("line {}: malformed section header", index + 1));
            }
            let name = trim_ascii_ws(&line[1..line.len() - 1]).to_string();
            match name.as_str() {
                "density.d2" | "density.d3" | "speed.s1" | "speed.s2" | "speed.s3" => {}
                _ => return Err(format!("unknown section `[{name}]`")),
            }
            if sections.contains_key(&name) {
                return Err(format!("duplicate section `[{name}]`"));
            }
            sections.insert(name.clone(), BTreeMap::new());
            section = name;
            continue;
        }

        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("line {}: expected `key = value`", index + 1))?;
        let key = trim_ascii_ws(key);
        let value = trim_ascii_ws(value);
        if key.is_empty() || value.is_empty() {
            return Err(format!("line {}: expected `key = value`", index + 1));
        }
        let allowed: &[&str] = if section.is_empty() {
            &[
                "schema_version",
                "text_mode",
                "default_density",
                "default_speed",
            ]
        } else {
            match section.as_str() {
                "density.d2" | "density.d3" => &["fragment_len", "version", "module_px"],
                "speed.s1" | "speed.s2" | "speed.s3" => &["dwell_ms"],
                _ => unreachable!("sections are validated above"),
            }
        };
        if !allowed.contains(&key) {
            let path = if section.is_empty() {
                key.to_string()
            } else {
                format!("{section}.{key}")
            };
            return Err(format!("unknown key `{path}`"));
        }
        let table = if section.is_empty() {
            &mut top
        } else {
            sections.get_mut(&section).expect("section inserted above")
        };
        if table.insert(key.to_string(), value.to_string()).is_some() {
            let path = if section.is_empty() {
                key.to_string()
            } else {
                format!("{section}.{key}")
            };
            return Err(format!("duplicate key `{path}`"));
        }
    }

    for key in [
        "schema_version",
        "text_mode",
        "default_density",
        "default_speed",
    ] {
        if !top.contains_key(key) {
            return Err(format!("missing key `{key}`"));
        }
    }
    for name in [
        "density.d2",
        "density.d3",
        "speed.s1",
        "speed.s2",
        "speed.s3",
    ] {
        if !sections.contains_key(name) {
            return Err(format!("missing section `[{name}]`"));
        }
    }

    let schema_version = parse_u64(&top, "schema_version")?;
    if schema_version != 1 {
        return Err(format!("schema_version must be 1 (got {schema_version})"));
    }
    let text_mode = match parse_string(&top, "text_mode")?.as_str() {
        "byte" => TextMode::Byte,
        "alphanumeric" => TextMode::Alphanumeric,
        other => {
            return Err(format!(
                "text_mode must be `byte` or `alphanumeric` (got {other:?})"
            ))
        }
    };
    let default_density = match parse_string(&top, "default_density")?.as_str() {
        "d2" => 2,
        "d3" => 3,
        other => {
            return Err(format!(
                "default_density must name d2 or d3 (got {other:?})"
            ))
        }
    };
    let default_speed = match parse_string(&top, "default_speed")?.as_str() {
        "s1" => 1,
        "s2" => 2,
        "s3" => 3,
        other => {
            return Err(format!(
                "default_speed must name s1, s2 or s3 (got {other:?})"
            ))
        }
    };

    let d2 = parse_density(&sections, "density.d2")?;
    let d3 = parse_density(&sections, "density.d3")?;
    let s1 = parse_speed(&sections, "speed.s1")?;
    let s2 = parse_speed(&sections, "speed.s2")?;
    let s3 = parse_speed(&sections, "speed.s3")?;
    Ok(QrProfile {
        text_mode,
        default_density,
        default_speed,
        d2,
        d3,
        s1,
        s2,
        s3,
    })
}

fn validate_ascii_subset(text: &str) -> Result<(), String> {
    for (index, byte) in text.bytes().enumerate() {
        if byte >= 0x80 {
            return Err(format!(
                "QR profile must be ASCII only (non-ASCII byte at offset {index})"
            ));
        }
        if (byte < 0x20 && byte != b'\n' && byte != b'\t') || byte == 0x7f {
            return Err(format!(
                "QR profile must not contain control characters (byte 0x{byte:02x} at offset {index})"
            ));
        }
    }
    Ok(())
}

fn trim_ascii_ws(value: &str) -> &str {
    value.trim_matches(|ch| ch == ' ' || ch == '\t')
}

fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    let mut escaped = false;
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' && quote == Some('"') {
            escaped = true;
            continue;
        }
        if let Some(active) = quote {
            if ch == active {
                quote = None;
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return &line[..index];
        }
    }
    line
}

fn parse_string(values: &BTreeMap<String, String>, key: &str) -> Result<String, String> {
    let raw = values
        .get(key)
        .ok_or_else(|| format!("missing key `{key}`"))?;
    let quote = raw
        .chars()
        .next()
        .ok_or_else(|| format!("{key} must be a quoted string"))?;
    if (quote != '"' && quote != '\'') || raw.len() < 2 || !raw.ends_with(quote) {
        return Err(format!("{key} must be a quoted string"));
    }
    let inner = &raw[quote.len_utf8()..raw.len() - quote.len_utf8()];
    if inner.contains(quote) || inner.contains('\\') || inner.contains('\n') {
        return Err(format!(
            "{key} must be a plain quoted string without escapes"
        ));
    }
    Ok(inner.to_string())
}

fn parse_ascii_u64(raw: &str, path: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!("{path} must be a non-negative integer"));
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return Err(format!("{path} must not contain leading zeros"));
    }
    raw.parse()
        .map_err(|_| format!("{path} integer is out of range"))
}

fn parse_u64(values: &BTreeMap<String, String>, key: &str) -> Result<u64, String> {
    let raw = values
        .get(key)
        .ok_or_else(|| format!("missing key `{key}`"))?;
    parse_ascii_u64(raw, key)
}

fn required<'a>(
    values: &'a BTreeMap<String, String>,
    section: &str,
    key: &str,
) -> Result<&'a str, String> {
    values
        .get(key)
        .map(String::as_str)
        .ok_or_else(|| format!("missing key `{section}.{key}`"))
}

fn positive_usize(raw: &str, path: &str) -> Result<usize, String> {
    let value = usize::try_from(parse_ascii_u64(raw, path)?)
        .map_err(|_| format!("{path} integer is out of range"))?;
    if value == 0 {
        return Err(format!("{path} must be greater than zero"));
    }
    Ok(value)
}

fn parse_density(
    sections: &BTreeMap<String, BTreeMap<String, String>>,
    section: &str,
) -> Result<Density, String> {
    let values = sections
        .get(section)
        .ok_or_else(|| format!("missing section `[{section}]`"))?;
    let fragment_len = positive_usize(
        required(values, section, "fragment_len")?,
        &format!("{section}.fragment_len"),
    )?;
    let version = parse_u64(values, "version").map_err(|error| format!("{section}.{error}"))?;
    if !(1..=40).contains(&version) {
        return Err(format!(
            "{section}.version must be in 1..=40 (got {version})"
        ));
    }
    let module_px = positive_usize(
        required(values, section, "module_px")?,
        &format!("{section}.module_px"),
    )?;
    Ok(Density {
        fragment_len,
        version: version as u8,
        module_px,
    })
}

fn parse_speed(
    sections: &BTreeMap<String, BTreeMap<String, String>>,
    section: &str,
) -> Result<Speed, String> {
    let values = sections
        .get(section)
        .ok_or_else(|| format!("missing section `[{section}]`"))?;
    let raw = required(values, section, "dwell_ms")?;
    let dwell_ms = parse_ascii_u64(raw, &format!("{section}.dwell_ms"))?;
    if dwell_ms == 0 {
        return Err(format!("{section}.dwell_ms must be greater than zero"));
    }
    Ok(Speed { dwell_ms })
}

pub fn validate_geometry(
    profile: &QrProfile,
    encode_fragment_len: usize,
    glass_px: usize,
    quiet_min_px: usize,
) -> Result<(), String> {
    for (name, density) in [("d2", profile.d2), ("d3", profile.d3)] {
        if density.fragment_len == 0 || density.fragment_len > encode_fragment_len {
            return Err(format!(
                "density.{name}.fragment_len ({}) must be in 1..={encode_fragment_len}",
                density.fragment_len
            ));
        }
        if density.version == 0 || density.version > 40 {
            return Err(format!(
                "density.{name}.version ({}) must be in 1..=40",
                density.version
            ));
        }
        if density.module_px == 0 {
            return Err(format!(
                "density.{name}.module_px must be greater than zero"
            ));
        }
        let modules = 4 * usize::from(density.version) + 17;
        let drawn = modules
            .checked_mul(density.module_px)
            .ok_or_else(|| format!("density.{name} glass geometry overflows"))?;
        let needed = drawn
            .checked_add(
                quiet_min_px
                    .checked_mul(2)
                    .ok_or_else(|| format!("density.{name} glass geometry overflows"))?,
            )
            .ok_or_else(|| format!("density.{name} glass geometry overflows"))?;
        if needed > glass_px {
            return Err(format!(
                "density.{name} needs {needed} px on the {glass_px} px glass with {quiet_min_px} px quiet zones"
            ));
        }
    }
    Ok(())
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    let mut padded = bytes.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut words = [0u32; 64];
        for (index, word) in chunk.as_chunks::<4>().0.iter().enumerate() {
            words[index] = u32::from_be_bytes(*word);
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for index in 0..64 {
            let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let choose = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(sum1)
                .wrapping_add(choose)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = sum0.wrapping_add(majority);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    let mut out = String::with_capacity(64);
    for word in state {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const CAKE: &str = r#"
schema_version = 1
text_mode = "byte"
default_density = "d3"
default_speed = "s2"

[density.d2]
fragment_len = 99
version = 10
module_px = 2

[density.d3]
fragment_len = 570
version = 25
module_px = 1

[speed.s1]
dwell_ms = 400

[speed.s2]
dwell_ms = 120

[speed.s3]
dwell_ms = 80
"#;

    const ALPHANUMERIC: &str = r#"
schema_version = 1
text_mode = "alphanumeric"
default_density = "d3"
default_speed = "s2"

[density.d2]
fragment_len = 107
version = 10
module_px = 2

[density.d3]
fragment_len = 580
version = 25
module_px = 1

[speed.s1]
dwell_ms = 400

[speed.s2]
dwell_ms = 120

[speed.s3]
dwell_ms = 80
"#;

    fn parse_valid(text: &str) -> QrProfile {
        parse_profile(text).expect("valid QR profile")
    }

    fn reject(text: &str, expected: &str) {
        let error = parse_profile(text).expect_err("invalid QR profile must be rejected");
        assert!(
            error.contains(expected),
            "expected {expected:?} in {error:?}"
        );
    }

    #[test]
    fn qr_profile_parses_cake_and_alphanumeric_values() {
        let cake = parse_valid(CAKE);
        assert_eq!(cake.text_mode, TextMode::Byte);
        assert_eq!((cake.default_density, cake.default_speed), (3, 2));
        assert_eq!(cake.d2.fragment_len, 99);
        assert_eq!(cake.d3.fragment_len, 570);
        assert_eq!((cake.d2.version, cake.d3.version), (10, 25));
        assert_eq!((cake.d2.module_px, cake.d3.module_px), (2, 1));
        assert_eq!(
            (cake.s1.dwell_ms, cake.s2.dwell_ms, cake.s3.dwell_ms),
            (400, 120, 80)
        );

        let alphanumeric = parse_valid(ALPHANUMERIC);
        assert_eq!(alphanumeric.text_mode, TextMode::Alphanumeric);
        assert_eq!(alphanumeric.d2.fragment_len, 107);
        assert_eq!(alphanumeric.d3.fragment_len, 580);
    }

    #[test]
    fn qr_profile_rejects_unknown_keys_and_sections() {
        reject(
            &CAKE.replace("schema_version = 1", "schema_version = 1\nextra = 1"),
            "unknown key `extra`",
        );
        reject(
            &CAKE.replace("[density.d2]", "[density.extra]"),
            "unknown section `[density.extra]`",
        );
        reject(
            &CAKE.replace("fragment_len = 99", "fragment_len = 99\nextra = 1"),
            "unknown key `density.d2.extra`",
        );
    }

    #[test]
    fn qr_profile_rejects_missing_density_and_speed_entries() {
        reject(
            &CAKE.replace("[density.d3]", "[density.other]"),
            "unknown section",
        );
        let without_d3 = CAKE.replace(
            "[density.d3]\nfragment_len = 570\nversion = 25\nmodule_px = 1\n",
            "",
        );
        reject(&without_d3, "missing section `[density.d3]`");
        let without_s3 = CAKE.replace("[speed.s3]\ndwell_ms = 80\n", "");
        reject(&without_s3, "missing section `[speed.s3]`");
    }

    #[test]
    fn qr_profile_rejects_invalid_defaults_and_enums() {
        reject(
            &CAKE.replace("default_density = \"d3\"", "default_density = \"d1\""),
            "default_density",
        );
        reject(
            &CAKE.replace("default_speed = \"s2\"", "default_speed = \"s4\""),
            "default_speed",
        );
        reject(
            &CAKE.replace("text_mode = \"byte\"", "text_mode = \"numeric\""),
            "text_mode",
        );
        reject(
            &CAKE.replace("schema_version = 1", "schema_version = 2"),
            "schema_version",
        );
    }

    #[test]
    fn qr_profile_rejects_zero_values() {
        for (from, to, field) in [
            (
                "fragment_len = 99",
                "fragment_len = 0",
                "density.d2.fragment_len",
            ),
            ("version = 10", "version = 0", "density.d2.version"),
            ("module_px = 2", "module_px = 0", "density.d2.module_px"),
            ("dwell_ms = 400", "dwell_ms = 0", "speed.s1.dwell_ms"),
        ] {
            reject(&CAKE.replace(from, to), field);
        }
    }

    #[test]
    fn qr_profile_rejects_duplicate_fields_and_malformed_lines() {
        reject(
            &CAKE.replace(
                "schema_version = 1",
                "schema_version = 1\nschema_version = 1",
            ),
            "duplicate key `schema_version`",
        );
        reject(
            &CAKE.replace("schema_version = 1", "schema_version 1"),
            "expected `key = value`",
        );
    }

    #[test]
    fn qr_profile_rejects_non_ascii_control_and_leading_zero() {
        reject(
            &CAKE.replace("schema_version = 1", "schema_version = 01"),
            "leading zero",
        );
        reject(
            &CAKE.replace("schema_version", "schema_version\u{00a0}"),
            "ASCII",
        );
        reject(
            &CAKE.replace("schema_version = 1", "schema_version = 1 # comment\0"),
            "control character",
        );
    }

    #[test]
    fn qr_profile_geometry_enforces_caps_and_glass() {
        let profile = parse_valid(ALPHANUMERIC);
        validate_geometry(&profile, 580, 128, 5).expect("approved geometry fits");
        let error = validate_geometry(&profile, 570, 128, 5).expect_err("fragment cap");
        assert!(error.contains("fragment_len"), "{error}");
        let mut bad = profile;
        bad.d2.version = 41;
        let error = parse_profile(&ALPHANUMERIC.replace("version = 10", "version = 41"))
            .expect_err("version domain");
        assert!(error.contains("version"), "{error}");
        let error = validate_geometry(&bad, 580, 128, 5).expect_err("version domain");
        assert!(error.contains("version"), "{error}");
        bad = profile;
        bad.d2.module_px = 20;
        let error = validate_geometry(&bad, 580, 128, 5).expect_err("glass geometry");
        assert!(error.contains("glass"), "{error}");
    }

    #[test]
    fn qr_profile_selection_defaults_only_when_absent() {
        assert_eq!(select_profile_name(None), Ok(DEFAULT_PROFILE));
        assert_eq!(
            select_profile_name(Some("alphanumeric-d2d3")),
            Ok("alphanumeric-d2d3")
        );
        assert!(select_profile_name(Some("none"))
            .unwrap_err()
            .contains("none"));
        assert!(select_profile_name(Some("")).is_err());
        assert!(select_profile_name(Some("../cake")).is_err());
    }

    #[test]
    fn qr_profile_sha256_matches_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn qr_profile_files_match_the_approved_schema_and_values() {
        let cake =
            parse_profile(include_str!("../../../qr/cake-d2d3.toml")).expect("qr/cake-d2d3.toml");
        let alphanumeric = parse_profile(include_str!("../../../qr/alphanumeric-d2d3.toml"))
            .expect("qr/alphanumeric-d2d3.toml");
        assert_eq!(cake, parse_valid(CAKE));
        assert_eq!(alphanumeric, parse_valid(ALPHANUMERIC));
        assert_eq!(
            sha256_hex(include_bytes!("../../../qr/cake-d2d3.toml")).len(),
            64
        );
        assert_eq!(
            sha256_hex(include_bytes!("../../../qr/alphanumeric-d2d3.toml")).len(),
            64
        );
    }
}
