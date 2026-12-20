//! GeoIP / GeoSite / `filter.dat` streaming `.dat` loader and low-RAM domain & CIDR matchers.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use sc_types::{ScError, Result};
use ipnet::{Ipv4Net, Ipv6Net};
use prost::Message;
use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder};

const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 256 * 1024;
const MAX_FALLBACK_REGEX_PATTERNS: usize = 512;

/// Protobuf `Domain.Type` enum (`common/geodata/geodat.proto`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum DomainType {
    /// Substring match (`Substr` / legacy `Plain`).
    Plain = 0,
    /// Regular expression match (`Regex`).
    Regex = 1,
    /// Domain and subdomain suffix match (`Domain` / legacy `RootDomain`).
    RootDomain = 2,
    /// Exact full-domain match (`Full`).
    Full = 3,
}

impl DomainType {
    pub const SUBSTR: Self = Self::Plain;
    pub const DOMAIN: Self = Self::RootDomain;
}

#[derive(Clone, PartialEq, prost::Oneof)]
pub enum AttributeTypedValue {
    #[prost(bool, tag = "2")]
    BoolValue(bool),
    #[prost(int64, tag = "3")]
    IntValue(i64),
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Attribute {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(oneof = "AttributeTypedValue", tags = "2, 3")]
    pub typed_value: Option<AttributeTypedValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Domain {
    #[prost(enumeration = "DomainType", tag = "1")]
    pub r#type: i32,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(message, repeated, tag = "3")]
    pub attribute: Vec<Attribute>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoSite {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub domain: Vec<Domain>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoSiteList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoSite>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct Cidr {
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    #[prost(uint32, tag = "2")]
    pub prefix: u32,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoIp {
    #[prost(string, tag = "1")]
    pub code: String,
    #[prost(message, repeated, tag = "2")]
    pub cidr: Vec<Cidr>,
    #[prost(bool, tag = "3")]
    pub reverse_match: bool,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GeoIpList {
    #[prost(message, repeated, tag = "1")]
    pub entry: Vec<GeoIp>,
}

/// Resolve safe `.dat` path inside `asset_dir` (rejecting path traversal or absolute filenames).
pub fn resolve_asset_file(filename: &str, asset_dir: Option<&Path>) -> Result<PathBuf> {
    if filename.is_empty() {
        return Err(ScError::Config("empty geodata filename".into()));
    }
    let rel = Path::new(filename);
    let mut comps = rel.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(ScError::Config(format!(
                "invalid geodata filename (must be relative basename): {filename}"
            )));
        }
    }

    let base = if let Some(dir) = asset_dir {
        dir.to_path_buf()
    } else if let Ok(env_dir) =
        std::env::var("xray.location.asset").or_else(|_| std::env::var("XRAY_LOCATION_ASSET"))
    {
        if env_dir.is_empty() {
            return Err(ScError::Config(format!(
                "asset directory not configured for {filename}"
            )));
        }
        PathBuf::from(env_dir)
    } else {
        return Err(ScError::Config(format!(
            "asset directory not configured for {filename}"
        )));
    };

    Ok(base.join(rel))
}

fn read_raw_varint<R: Read>(r: &mut R) -> std::io::Result<Option<(u64, usize)>> {
    let mut first = [0u8; 1];
    match r.read(&mut first)? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let mut val = (first[0] & 0x7f) as u64;
    if (first[0] & 0x80) == 0 {
        return Ok(Some((val, 1)));
    }
    let mut shift = 7u32;
    let mut count = 1usize;
    loop {
        if shift >= 64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "protobuf varint overflow",
            ));
        }
        let mut b = [0u8; 1];
        r.read_exact(&mut b)?;
        count += 1;
        val |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return Ok(Some((val, count)));
        }
        shift += 7;
    }
}

fn encode_varint_to_slice(mut v: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0;
    while v >= 0x80 {
        out[i] = ((v as u8) & 0x7f) | 0x80;
        v >>= 7;
        i += 1;
    }
    out[i] = v as u8;
    i + 1
}

fn skip_bytes<R: Read + Seek>(r: &mut R, n: u64) -> std::io::Result<()> {
    if n == 0 {
        return Ok(());
    }
    let step = i64::try_from(n)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "entry skip overflow"))?;
    r.seek(SeekFrom::Current(step))?;
    Ok(())
}

fn skip_wire_field<R: Read + Seek>(r: &mut R, wire_type: u64) -> std::io::Result<()> {
    match wire_type {
        0 => {
            let _ = read_raw_varint(r)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in varint")
            })?;
            Ok(())
        }
        1 => skip_bytes(r, 8),
        2 => {
            let (len, _) = read_raw_varint(r)?.ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in length")
            })?;
            skip_bytes(r, len)
        }
        5 => skip_bytes(r, 4),
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("unsupported protobuf wire type {wire_type}"),
        )),
    }
}

/// Hard upper bound (64 MiB) on any single protobuf `GeoIP` / `GeoSite` entry in a `.dat` file,
/// preventing corrupt varints from triggering huge heap allocations on mobile Jetsam budgets.
const MAX_GEODATA_ENTRY_BYTES: u64 = 64 * 1024 * 1024;

/// Stream-scan a `GeoSiteList` or `GeoIPList` `.dat` file and return the raw protobuf bytes
/// of the single matching `GeoSite` / `GeoIP` entry without loading the rest of the file into RAM.
fn seek_dat_entry_bytes(path: &Path, code: &str) -> Result<Vec<u8>> {
    let target_upper = code.to_ascii_uppercase();
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("geodata.dat");
    let file =
        File::open(path).map_err(|e| ScError::Config(format!("failed to open {filename}: {e}")))?;
    let file_len = file
        .metadata()
        .map_err(|e| ScError::Config(format!("failed to stat {filename}: {e}")))?
        .len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);

    while let Some((tag, _)) = read_raw_varint(&mut reader)
        .map_err(|e| ScError::Config(format!("failed reading {filename}: {e}")))?
    {
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num != 1 || wire_type != 2 {
            skip_wire_field(&mut reader, wire_type)
                .map_err(|e| ScError::Config(format!("corrupt {filename}: {e}")))?;
            continue;
        }

        let (entry_len_u64, _) = read_raw_varint(&mut reader)
            .map_err(|e| ScError::Config(format!("corrupt {filename}: {e}")))?
            .ok_or_else(|| ScError::Config(format!("unexpected EOF in {filename}")))?;
        if entry_len_u64 > file_len || entry_len_u64 > MAX_GEODATA_ENTRY_BYTES {
            return Err(ScError::Config(format!("oversized entry in {filename}")));
        }
        let entry_len = usize::try_from(entry_len_u64)
            .map_err(|_| ScError::Config(format!("oversized entry in {filename}")))?;
        if entry_len == 0 {
            continue;
        }

        // Fast path: field 1 (`code`, tag byte 0x0a) comes first in every standard `.dat` entry.
        let mut first_tag = [0u8; 1];
        reader
            .read_exact(&mut first_tag)
            .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;

        if first_tag[0] == 0x0a {
            let (code_len_u64, code_len_varint_bytes) = read_raw_varint(&mut reader)
                .map_err(|e| ScError::Config(format!("corrupt code length in {filename}: {e}")))?
                .ok_or_else(|| ScError::Config(format!("unexpected EOF in {filename}")))?;
            let code_len = usize::try_from(code_len_u64)
                .map_err(|_| ScError::Config(format!("oversized code in {filename}")))?;
            if code_len > 1024 {
                return Err(ScError::Config(format!(
                    "malformed entry header in {filename}"
                )));
            }
            let header_consumed = 1 + code_len_varint_bytes + code_len;
            if header_consumed > entry_len {
                return Err(ScError::Config(format!(
                    "malformed entry header in {filename}"
                )));
            }
            let mut code_buf = vec![0u8; code_len];
            reader
                .read_exact(&mut code_buf)
                .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;

            let remaining = entry_len - header_consumed;
            if code_buf.eq_ignore_ascii_case(target_upper.as_bytes()) {
                let mut vbuf = [0u8; 10];
                let vlen = encode_varint_to_slice(code_len_u64, &mut vbuf);
                let mut full_entry = Vec::with_capacity(1 + vlen + code_len + remaining);
                full_entry.push(0x0a);
                full_entry.extend_from_slice(&vbuf[..vlen]);
                full_entry.extend_from_slice(&code_buf);
                let offset = full_entry.len();
                full_entry.resize(offset + remaining, 0);
                reader
                    .read_exact(&mut full_entry[offset..])
                    .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;
                return Ok(full_entry);
            } else {
                skip_bytes(&mut reader, remaining as u64)
                    .map_err(|e| ScError::Config(format!("seek failed in {filename}: {e}")))?;
            }
        } else {
            // Fallback for non-canonical field order: read entry and inspect `code` field.
            let mut full_entry = vec![0u8; entry_len];
            full_entry[0] = first_tag[0];
            reader
                .read_exact(&mut full_entry[1..])
                .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;
            if let Some(found_code) = extract_code_field(&full_entry)
                && found_code.eq_ignore_ascii_case(&target_upper)
            {
                return Ok(full_entry);
            }
        }
    }

    Err(ScError::Config(format!(
        "failed to check code {target_upper} from {filename}"
    )))
}

fn extract_code_field(entry_bytes: &[u8]) -> Option<&str> {
    let mut cur = std::io::Cursor::new(entry_bytes);
    while let Ok(Some((tag, _))) = read_raw_varint(&mut cur) {
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 1 && wire_type == 2 {
            let (len, _) = read_raw_varint(&mut cur).ok()??;
            let len_usize = usize::try_from(len).ok()?;
            let pos = cur.position() as usize;
            let end = pos.checked_add(len_usize)?;
            if end <= entry_bytes.len() {
                return std::str::from_utf8(&entry_bytes[pos..end]).ok();
            }
            return None;
        }
        skip_wire_field(&mut cur, wire_type).ok()?;
    }
    None
}

/// Load a single `GeoSite` category on demand from a `.dat` file (`geosite.dat`, `filter.dat`, etc.).
pub fn load_geosite_entry(path: &Path, code: &str) -> Result<GeoSite> {
    let raw = seek_dat_entry_bytes(path, code)?;
    GeoSite::decode(raw.as_slice())
        .map_err(|e| ScError::Config(format!("failed to decode geosite {code}: {e}")))
}

/// Load a single `GeoIp` category on demand from a `.dat` file (`geoip.dat`, etc.).
pub fn load_geoip_entry(path: &Path, code: &str) -> Result<GeoIp> {
    let raw = seek_dat_entry_bytes(path, code)?;
    GeoIp::decode(raw.as_slice())
        .map_err(|e| ScError::Config(format!("failed to decode geoip {code}: {e}")))
}

/// List all uppercase category codes in a `GeoSiteList` or `GeoIPList` `.dat` file without decoding bodies.
pub fn list_dat_codes(path: &Path) -> Result<Vec<String>> {
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("geodata.dat");
    let file =
        File::open(path).map_err(|e| ScError::Config(format!("failed to open {filename}: {e}")))?;
    let file_len = file
        .metadata()
        .map_err(|e| ScError::Config(format!("failed to stat {filename}: {e}")))?
        .len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut codes = Vec::new();

    while let Some((tag, _)) = read_raw_varint(&mut reader)
        .map_err(|e| ScError::Config(format!("failed reading {filename}: {e}")))?
    {
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num != 1 || wire_type != 2 {
            skip_wire_field(&mut reader, wire_type)
                .map_err(|e| ScError::Config(format!("corrupt {filename}: {e}")))?;
            continue;
        }
        let (entry_len_u64, _) = read_raw_varint(&mut reader)
            .map_err(|e| ScError::Config(format!("corrupt {filename}: {e}")))?
            .ok_or_else(|| ScError::Config(format!("unexpected EOF in {filename}")))?;
        if entry_len_u64 > file_len || entry_len_u64 > MAX_GEODATA_ENTRY_BYTES {
            return Err(ScError::Config(format!("oversized entry in {filename}")));
        }
        let entry_len = usize::try_from(entry_len_u64)
            .map_err(|_| ScError::Config(format!("oversized entry in {filename}")))?;
        if entry_len == 0 {
            continue;
        }
        let mut first_tag = [0u8; 1];
        reader
            .read_exact(&mut first_tag)
            .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;
        if first_tag[0] == 0x0a {
            let (code_len_u64, vbytes) = read_raw_varint(&mut reader)
                .map_err(|e| ScError::Config(format!("corrupt {filename}: {e}")))?
                .ok_or_else(|| ScError::Config(format!("unexpected EOF in {filename}")))?;
            let code_len = usize::try_from(code_len_u64)
                .map_err(|_| ScError::Config(format!("oversized code in {filename}")))?;
            if code_len > 1024 {
                return Err(ScError::Config(format!("malformed header in {filename}")));
            }
            let consumed = 1 + vbytes + code_len;
            if consumed > entry_len {
                return Err(ScError::Config(format!("malformed header in {filename}")));
            }
            let mut code_buf = vec![0u8; code_len];
            reader
                .read_exact(&mut code_buf)
                .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;
            let code_str = String::from_utf8(code_buf)
                .map_err(|e| ScError::Config(format!("invalid UTF-8 code in {filename}: {e}")))?;
            codes.push(code_str.to_ascii_uppercase());
            skip_bytes(&mut reader, (entry_len - consumed) as u64)
                .map_err(|e| ScError::Config(format!("seek failed in {filename}: {e}")))?;
        } else {
            let mut full_entry = vec![0u8; entry_len];
            full_entry[0] = first_tag[0];
            reader
                .read_exact(&mut full_entry[1..])
                .map_err(|e| ScError::Config(format!("unexpected EOF in {filename}: {e}")))?;
            if let Some(c) = extract_code_field(&full_entry) {
                codes.push(c.to_ascii_uppercase());
            }
        }
    }
    Ok(codes)
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GeoDataCodeCount {
    code: String,
    rule_count: usize,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GeoDataCountsFile {
    category_count: usize,
    rule_count: usize,
    codes: Vec<GeoDataCodeCount>,
}

/// Stream-read `<dat_dir>/<name>.dat`, count rules per category code (and per `code@attr`
/// attribute for `"domain"` files), and write `<dat_dir>/<name>.json` sorted lexicographically.
pub fn count_geo_data_file(dat_dir: &Path, name: &str, geo_type: &str) -> Result<()> {
    let raw_type = geo_type.trim().to_ascii_lowercase();
    let raw_name = name.trim();
    let stripped_name = if raw_name.len() >= 4
        && raw_name[raw_name.len() - 4..].eq_ignore_ascii_case(".dat")
    {
        &raw_name[..raw_name.len() - 4]
    } else {
        raw_name
    };

    let resolved_type = if raw_type.is_empty() {
        if stripped_name.eq_ignore_ascii_case("geoip") {
            "ip"
        } else {
            "domain"
        }
    } else if raw_type == "ip" || raw_type == "domain" {
        raw_type.as_str()
    } else {
        return Err(ScError::Config(format!(
            "unsupported geoType '{geo_type}' (expected 'ip' or 'domain')"
        )));
    };

    let resolved_name = if raw_name.is_empty() {
        if resolved_type == "ip" {
            "geoip"
        } else {
            "geosite"
        }
    } else {
        stripped_name
    };

    if resolved_name.is_empty()
        || resolved_name.contains('/')
        || resolved_name.contains('\\')
        || resolved_name.contains("..")
        || resolved_name.contains('\0')
    {
        return Err(ScError::Config(format!(
            "invalid geodata name '{name}'"
        )));
    }
    let mut comps = Path::new(resolved_name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(ScError::Config(format!(
                "invalid geodata name '{name}'"
            )));
        }
    }

    let dat_filename = format!("{resolved_name}.dat");
    let dat_path = dat_dir.join(&dat_filename);
    let json_path = dat_dir.join(format!("{resolved_name}.json"));

    let file = File::open(&dat_path)
        .map_err(|e| ScError::Config(format!("failed to open {dat_filename}: {e}")))?;
    let file_len = file
        .metadata()
        .map_err(|e| ScError::Config(format!("failed to stat {dat_filename}: {e}")))?
        .len();
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut base_categories: HashSet<String> = HashSet::new();
    let mut total_base_rules: usize = 0;

    while let Some((tag, _)) = read_raw_varint(&mut reader)
        .map_err(|e| ScError::Config(format!("failed reading {dat_filename}: {e}")))?
    {
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num != 1 || wire_type != 2 {
            skip_wire_field(&mut reader, wire_type)
                .map_err(|e| ScError::Config(format!("corrupt {dat_filename}: {e}")))?;
            continue;
        }
        let (entry_len_u64, _) = read_raw_varint(&mut reader)
            .map_err(|e| ScError::Config(format!("corrupt {dat_filename}: {e}")))?
            .ok_or_else(|| ScError::Config(format!("unexpected EOF in {dat_filename}")))?;
        if entry_len_u64 > file_len || entry_len_u64 > MAX_GEODATA_ENTRY_BYTES {
            return Err(ScError::Config(format!("oversized entry in {dat_filename}")));
        }
        let entry_len = usize::try_from(entry_len_u64)
            .map_err(|_| ScError::Config(format!("oversized entry in {dat_filename}")))?;
        let mut entry_buf = vec![0u8; entry_len];
        reader
            .read_exact(&mut entry_buf)
            .map_err(|e| ScError::Config(format!("unexpected EOF in {dat_filename}: {e}")))?;

        if resolved_type == "ip" {
            let entry = GeoIp::decode(entry_buf.as_slice())
                .map_err(|e| ScError::Config(format!("failed to decode geoip entry: {e}")))?;
            let code = entry.code.to_uppercase();
            base_categories.insert(code.clone());
            total_base_rules += entry.cidr.len();
            *counts.entry(code).or_insert(0) += entry.cidr.len();
        } else {
            let entry = GeoSite::decode(entry_buf.as_slice())
                .map_err(|e| ScError::Config(format!("failed to decode geosite entry: {e}")))?;
            base_categories.insert(entry.code.clone());
            total_base_rules += entry.domain.len();
            *counts.entry(entry.code.clone()).or_insert(0) += entry.domain.len();
            for dom in &entry.domain {
                if dom.attribute.is_empty() {
                    continue;
                }
                let mut seen_attrs = HashSet::new();
                for attr in &dom.attribute {
                    if !attr.key.is_empty() && seen_attrs.insert(attr.key.as_str()) {
                        let attr_code = format!("{}@{}", entry.code, attr.key);
                        *counts.entry(attr_code).or_insert(0) += 1;
                    }
                }
            }
        }
    }

    let payload = GeoDataCountsFile {
        category_count: base_categories.len(),
        rule_count: total_base_rules,
        codes: counts
            .into_iter()
            .map(|(code, rule_count)| GeoDataCodeCount { code, rule_count })
            .collect(),
    };
    let encoded = serde_json::to_vec(&payload)
        .map_err(|e| ScError::Config(format!("failed to encode geodata counts json: {e}")))?;
    std::fs::write(&json_path, encoded)
        .map_err(|e| ScError::Config(format!("failed to write {}: {e}", json_path.display())))?;
    Ok(())
}

/// Parse `<code_with_attrs>` (e.g. `"category-ads-all@ads@cn"`) into `(UPPER_CODE, vec!["ads", "cn"])`.
fn parse_code_and_attrs(raw: &str) -> Result<(String, Vec<String>)> {
    if raw.is_empty() {
        return Err(ScError::Config("empty geosite code".into()));
    }
    let mut parts = raw.split('@');
    let code = parts.next().unwrap_or("");
    if code.is_empty() {
        return Err(ScError::Config(format!(
            "empty geosite code in rule '{raw}'"
        )));
    }
    let mut attrs = Vec::new();
    for attr in parts {
        if attr.is_empty() {
            return Err(ScError::Config(format!(
                "empty attribute in geosite rule '{raw}'"
            )));
        }
        attrs.push(attr.to_ascii_lowercase());
    }
    Ok((code.to_ascii_uppercase(), attrs))
}

fn domain_has_all_attrs(domain: &Domain, attrs: &[String]) -> bool {
    attrs.iter().all(|req| {
        domain
            .attribute
            .iter()
            .any(|a| a.key.eq_ignore_ascii_case(req))
    })
}

/// Stream-visit all `(DomainType, pattern)` items produced by a single Xray domain rule string
/// without allocating an intermediate `Vec<(DomainType, String)>`.
fn visit_domain_rule<F>(
    rule: &str,
    default_type: DomainType,
    asset_dir: Option<&Path>,
    mut on_item: F,
) -> Result<()>
where
    F: FnMut(DomainType, String) -> Result<()>,
{
    let trimmed = rule.trim();
    if trimmed.is_empty() {
        return Err(ScError::Config("empty domain rule".into()));
    }

    if let Some(rest) = trimmed.strip_prefix("geosite:") {
        return visit_ext_domains("geosite.dat", rest, asset_dir, &mut on_item);
    }

    for prefix in ["ext:", "ext-domain:", "ext-site:"] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let (file, code_with_attrs) = rest.split_once(':').ok_or_else(|| {
                ScError::Config(format!("invalid ext domain rule syntax: {trimmed}"))
            })?;
            return visit_ext_domains(file, code_with_attrs, asset_dir, &mut on_item);
        }
    }

    if let Some(pat) = trimmed.strip_prefix("regexp:") {
        return on_item(DomainType::Regex, pat.to_string());
    }
    if let Some(pat) = trimmed.strip_prefix("domain:") {
        return on_item(DomainType::RootDomain, pat.to_string());
    }
    if let Some(pat) = trimmed.strip_prefix("full:") {
        return on_item(DomainType::Full, pat.to_string());
    }
    if let Some(pat) = trimmed
        .strip_prefix("keyword:")
        .or_else(|| trimmed.strip_prefix("plain:"))
    {
        return on_item(DomainType::Plain, pat.to_string());
    }
    if let Some(substr) = trimmed.strip_prefix("dotless:") {
        if substr.contains('.') {
            return Err(ScError::Config(format!(
                "dotless domain rule must not contain '.': {trimmed}"
            )));
        }
        let pat = if substr.is_empty() {
            "^[^.]*$".to_string()
        } else {
            format!("^[^.]*{substr}[^.]*$")
        };
        return on_item(DomainType::Regex, pat);
    }

    on_item(default_type, trimmed.to_string())
}

/// Expand a single Xray domain rule string into `(DomainType, pattern)` items.
pub fn expand_domain_rule(
    rule: &str,
    default_type: DomainType,
    asset_dir: Option<&Path>,
) -> Result<Vec<(DomainType, String)>> {
    let mut out = Vec::new();
    visit_domain_rule(rule, default_type, asset_dir, |dtype, val| {
        out.push((dtype, val));
        Ok(())
    })?;
    Ok(out)
}

fn visit_ext_domains<F>(
    file: &str,
    code_with_attrs: &str,
    asset_dir: Option<&Path>,
    on_item: &mut F,
) -> Result<()>
where
    F: FnMut(DomainType, String) -> Result<()>,
{
    let (code, attrs) = parse_code_and_attrs(code_with_attrs)?;
    let path = resolve_asset_file(file, asset_dir)?;
    let site = load_geosite_entry(&path, &code)?;
    for d in site.domain {
        if !attrs.is_empty() && !domain_has_all_attrs(&d, &attrs) {
            continue;
        }
        let dtype = match DomainType::try_from(d.r#type) {
            Ok(t) => t,
            Err(_) => DomainType::Plain,
        };
        if !d.value.is_empty() {
            on_item(dtype, d.value)?;
        }
    }
    Ok(())
}

fn compile_case_insensitive_regex_bounded(
    pat: &str,
    size_limit: usize,
    dfa_size_limit: usize,
) -> Result<Regex> {
    RegexBuilder::new(pat)
        .case_insensitive(true)
        .unicode(false)
        .size_limit(size_limit)
        .dfa_size_limit(dfa_size_limit)
        .build()
        .or_else(|_| {
            RegexBuilder::new(pat)
                .case_insensitive(true)
                .size_limit(size_limit)
                .dfa_size_limit(dfa_size_limit)
                .build()
        })
        .map_err(|e| ScError::Config(format!("invalid or oversized domain regex '{pat}': {e}")))
}

#[derive(Default)]
struct DomainMatcherBuilder {
    full: HashSet<Box<str>>,
    root: HashSet<Box<str>>,
    subdomain_only: HashSet<Box<str>>,
    substrs_set: HashSet<Box<str>>,
    regex_patterns: Vec<String>,
}

impl DomainMatcherBuilder {
    fn insert(&mut self, dtype: DomainType, raw_val: String) {
        if raw_val.is_empty() {
            return;
        }
        match dtype {
            DomainType::Full => {
                let norm = raw_val.trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    self.full.insert(norm.into_boxed_str());
                }
            }
            DomainType::RootDomain => {
                let norm = raw_val.trim_end_matches('.').to_ascii_lowercase();
                if let Some(stripped) = norm.strip_prefix('.') {
                    // Leading dot `.example.com`: matches `.example.com` literal and `*.example.com`, NOT `example.com`.
                    if !stripped.is_empty() {
                        self.subdomain_only
                            .insert(stripped.to_string().into_boxed_str());
                    }
                    self.full.insert(norm.into_boxed_str());
                } else if !norm.is_empty() {
                    self.root.insert(norm.into_boxed_str());
                }
            }
            DomainType::Plain => {
                let norm = raw_val.to_ascii_lowercase();
                self.substrs_set.insert(norm.into_boxed_str());
            }
            DomainType::Regex => {
                self.regex_patterns.push(raw_val);
            }
        }
    }

    fn finish(mut self) -> Result<DomainMatcher> {
        self.full.shrink_to_fit();
        self.root.shrink_to_fit();
        self.subdomain_only.shrink_to_fit();

        let substr_count = self.substrs_set.len();
        let substr_ac = if self.substrs_set.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .ascii_case_insensitive(true)
                .build(self.substrs_set.iter().map(|s| s.as_ref()))
                .map_err(|e| ScError::Config(format!("failed to compile keyword matcher: {e}")))?;
            Some(ac)
        };
        drop(self.substrs_set);

        if !self.regex_patterns.is_empty() {
            let mut seen_rx = HashSet::with_capacity(self.regex_patterns.len());
            self.regex_patterns.retain(|p| seen_rx.insert(p.clone()));
        }

        let (regex_set, regex_fallback) = if self.regex_patterns.is_empty() {
            (None, Vec::new())
        } else {
            match RegexSetBuilder::new(&self.regex_patterns)
                .case_insensitive(true)
                .unicode(false)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                .build()
            {
                Ok(set) => (Some(set), Vec::new()),
                Err(_) => {
                    let count = self.regex_patterns.len();
                    if count > MAX_FALLBACK_REGEX_PATTERNS {
                        return Err(ScError::Config(format!(
                            "domain regex fallback count {count} exceeds memory safety limit {MAX_FALLBACK_REGEX_PATTERNS}"
                        )));
                    }
                    // Partition the total 2 MiB NFA + 256 KiB DFA budget across `count`
                    // fallback regexes so total compiled regex memory stays strictly bounded!
                    let per_size_limit = (REGEX_SIZE_LIMIT / count).max(2048);
                    let per_dfa_limit = (REGEX_DFA_SIZE_LIMIT / count).max(2048);
                    let mut list = Vec::with_capacity(count);
                    for p in &self.regex_patterns {
                        list.push(compile_case_insensitive_regex_bounded(
                            p,
                            per_size_limit,
                            per_dfa_limit,
                        )?);
                    }
                    (None, list)
                }
            }
        };

        Ok(DomainMatcher {
            full: self.full,
            root: self.root,
            subdomain_only: self.subdomain_only,
            substr_ac,
            substr_count,
            regex_set,
            regex_fallback,
        })
    }
}

/// Compact, O(labels + length)-lookup domain matcher supporting `Plain` (`AhoCorasick`),
/// `Regex` (`unicode(false)` bounded DFA), `RootDomain`/`Domain`, and `Full`.
#[derive(Clone, Debug, Default)]
pub struct DomainMatcher {
    full: HashSet<Box<str>>,
    root: HashSet<Box<str>>,
    subdomain_only: HashSet<Box<str>>,
    substr_ac: Option<AhoCorasick>,
    substr_count: usize,
    regex_set: Option<RegexSet>,
    regex_fallback: Vec<Regex>,
}

impl DomainMatcher {
    pub fn from_rules(
        rules: &[String],
        default_type: DomainType,
        asset_dir: Option<&Path>,
    ) -> Result<Self> {
        let mut builder = DomainMatcherBuilder::default();
        for rule in rules {
            visit_domain_rule(rule, default_type, asset_dir, |dtype, val| {
                builder.insert(dtype, val);
                Ok(())
            })?;
        }
        builder.finish()
    }

    pub fn from_pairs(pairs: impl IntoIterator<Item = (DomainType, String)>) -> Result<Self> {
        let mut builder = DomainMatcherBuilder::default();
        for (dtype, raw_val) in pairs {
            builder.insert(dtype, raw_val);
        }
        builder.finish()
    }

    pub fn is_empty(&self) -> bool {
        self.full.is_empty()
            && self.root.is_empty()
            && self.subdomain_only.is_empty()
            && self.substr_count == 0
            && self.regex_set.is_none()
            && self.regex_fallback.is_empty()
    }

    pub fn domain_count_estimate(&self) -> usize {
        self.full.len()
            + self.root.len()
            + self.subdomain_only.len()
            + self.substr_count
            + self
                .regex_set
                .as_ref()
                .map_or(self.regex_fallback.len(), |s| s.len())
    }

    /// Case-insensitive domain match (strips optional trailing DNS dot).
    pub fn matches(&self, raw_domain: &str) -> bool {
        let trimmed = raw_domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let lower_cow = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let domain: &str = &lower_cow;

        if self.full.contains(domain) || self.root.contains(domain) {
            return true;
        }

        if (!self.root.is_empty() || !self.subdomain_only.is_empty()) && domain.contains('.') {
            for (idx, b) in domain.bytes().enumerate() {
                if b == b'.' {
                    let suffix = &domain[idx + 1..];
                    if self.root.contains(suffix) || self.subdomain_only.contains(suffix) {
                        return true;
                    }
                }
            }
        }

        if let Some(ref ac) = self.substr_ac
            && ac.is_match(domain)
        {
            return true;
        }

        if let Some(ref set) = self.regex_set
            && set.is_match(domain)
        {
            return true;
        }
        for re in &self.regex_fallback {
            if re.is_match(domain) {
                return true;
            }
        }

        false
    }
}

#[derive(Clone, Debug)]
enum LinearDomainRule {
    Substr(Box<str>),
    Regex(Regex),
}

fn is_strict_subdomain_of(domain: &str, parent: &str) -> bool {
    domain.len() > parent.len()
        && domain.ends_with(parent)
        && domain.as_bytes()[domain.len() - parent.len() - 1] == b'.'
}

/// Memory-compact domain-to-value lookup table used for `dns.hosts` (e.g. `ext:filter.dat:safesearch-*`).
#[derive(Clone, Debug)]
pub struct DomainMap<V> {
    values: Vec<V>,
    full: HashMap<Box<str>, u32>,
    root: HashMap<Box<str>, u32>,
    subdomain_only: HashMap<Box<str>, u32>,
    linear: Vec<(LinearDomainRule, u32)>,
}

impl<V> Default for DomainMap<V> {
    fn default() -> Self {
        Self {
            values: Vec::new(),
            full: HashMap::new(),
            root: HashMap::new(),
            subdomain_only: HashMap::new(),
            linear: Vec::new(),
        }
    }
}

impl<V> DomainMap<V> {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_rule(
        &mut self,
        rule: &str,
        default_type: DomainType,
        asset_dir: Option<&Path>,
        value: V,
    ) -> Result<()> {
        self.insert_rule_inner(rule, default_type, asset_dir, value, false)
    }

    /// Insert a high-priority rule (such as `ext:filter.dat:safesearch-*`) after normal `hosts`
    /// entries so earlier exact/subdomain rules for covered domains are superseded.
    pub fn insert_priority_rule(
        &mut self,
        rule: &str,
        default_type: DomainType,
        asset_dir: Option<&Path>,
        value: V,
    ) -> Result<()> {
        self.insert_rule_inner(rule, default_type, asset_dir, value, true)
    }

    fn insert_rule_inner(
        &mut self,
        rule: &str,
        default_type: DomainType,
        asset_dir: Option<&Path>,
        value: V,
        supersede_specific: bool,
    ) -> Result<()> {
        let val_idx = u32::try_from(self.values.len())
            .map_err(|_| ScError::Config("too many domain map entries".into()))?;
        self.values.push(value);

        visit_domain_rule(rule, default_type, asset_dir, |dtype, raw_val| {
            if raw_val.is_empty() {
                return Ok(());
            }
            match dtype {
                DomainType::Full => {
                    let norm = raw_val.trim_end_matches('.').to_ascii_lowercase();
                    if !norm.is_empty() {
                        self.full.insert(norm.into_boxed_str(), val_idx);
                    }
                }
                DomainType::RootDomain => {
                    let norm = raw_val.trim_end_matches('.').to_ascii_lowercase();
                    if let Some(stripped) = norm.strip_prefix('.') {
                        let sub = stripped.to_string();
                        if supersede_specific && !sub.is_empty() {
                            self.full.retain(|k, _| !is_strict_subdomain_of(k, &sub));
                            self.root.retain(|k, _| !is_strict_subdomain_of(k, &sub));
                        }
                        self.full.insert(norm.into_boxed_str(), val_idx);
                        if !sub.is_empty() {
                            self.subdomain_only.insert(sub.into_boxed_str(), val_idx);
                        }
                    } else if !norm.is_empty() {
                        self.full.remove(norm.as_str());
                        if supersede_specific {
                            self.full.retain(|k, _| !is_strict_subdomain_of(k, &norm));
                            self.subdomain_only.retain(|k, _| {
                                k.as_ref() != norm && !is_strict_subdomain_of(k, &norm)
                            });
                        }
                        self.root.insert(norm.into_boxed_str(), val_idx);
                    }
                }
                DomainType::Plain => {
                    let norm = raw_val.to_ascii_lowercase();
                    if supersede_specific {
                        self.full.retain(|k, _| !k.contains(norm.as_str()));
                        self.root.retain(|k, _| !k.contains(norm.as_str()));
                    }
                    // Prepend priority linear rules so they win over earlier linear rules.
                    let item = (LinearDomainRule::Substr(norm.into_boxed_str()), val_idx);
                    if supersede_specific {
                        self.linear.insert(0, item);
                    } else {
                        self.linear.push(item);
                    }
                }
                DomainType::Regex => {
                    let rx_existing = self
                        .linear
                        .iter()
                        .filter(|(r, _)| matches!(r, LinearDomainRule::Regex(_)))
                        .count();
                    if rx_existing >= MAX_FALLBACK_REGEX_PATTERNS {
                        return Err(ScError::Config(format!(
                            "domain map regex count exceeds limit {MAX_FALLBACK_REGEX_PATTERNS}"
                        )));
                    }
                    let divisor = (rx_existing + 1).max(1);
                    let re = compile_case_insensitive_regex_bounded(
                        &raw_val,
                        (REGEX_SIZE_LIMIT / divisor).max(4096),
                        (REGEX_DFA_SIZE_LIMIT / divisor).max(2048),
                    )?;
                    if supersede_specific {
                        self.full.retain(|k, _| !re.is_match(k));
                        self.root.retain(|k, _| !re.is_match(k));
                    }
                    let item = (LinearDomainRule::Regex(re), val_idx);
                    if supersede_specific {
                        self.linear.insert(0, item);
                    } else {
                        self.linear.push(item);
                    }
                }
            }
            Ok(())
        })
    }

    pub fn shrink_to_fit(&mut self) {
        self.values.shrink_to_fit();
        self.full.shrink_to_fit();
        self.root.shrink_to_fit();
        self.subdomain_only.shrink_to_fit();
        self.linear.shrink_to_fit();
    }

    pub fn get_exact(&self, raw_domain: &str) -> Option<&V> {
        let trimmed = raw_domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        let lower_cow = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let idx = *self.full.get(lower_cow.as_ref())?;
        self.values.get(idx as usize)
    }

    pub fn get(&self, raw_domain: &str) -> Option<&V> {
        let trimmed = raw_domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return None;
        }
        let lower_cow = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let domain: &str = &lower_cow;

        if let Some(&idx) = self.full.get(domain) {
            return self.values.get(idx as usize);
        }
        if let Some(&idx) = self.root.get(domain) {
            return self.values.get(idx as usize);
        }
        if !self.root.is_empty() || !self.subdomain_only.is_empty() {
            for (pos, b) in domain.bytes().enumerate() {
                if b == b'.' {
                    let suffix = &domain[pos + 1..];
                    if let Some(&idx) = self.root.get(suffix) {
                        return self.values.get(idx as usize);
                    }
                    if let Some(&idx) = self.subdomain_only.get(suffix) {
                        return self.values.get(idx as usize);
                    }
                }
            }
        }
        for (rule, idx) in &self.linear {
            let matched = match rule {
                LinearDomainRule::Substr(s) => domain.contains(&**s),
                LinearDomainRule::Regex(re) => re.is_match(domain),
            };
            if matched {
                return self.values.get(*idx as usize);
            }
        }
        None
    }
}

/// Sorted, coalesced CIDR prefix interval table for O(log N) lookup and low RAM.
#[derive(Clone, Debug, Default)]
pub struct SortedCidrSet {
    v4_ranges: Vec<(u32, u32)>,
    v6_ranges: Vec<(u128, u128)>,
}

impl SortedCidrSet {
    pub fn from_nets(v4_nets: Vec<Ipv4Net>, v6_nets: Vec<Ipv6Net>) -> Self {
        let mut v4_ranges: Vec<(u32, u32)> = v4_nets
            .into_iter()
            .map(|n| {
                let t = n.trunc();
                (u32::from(t.network()), u32::from(t.broadcast()))
            })
            .collect();
        v4_ranges.sort_unstable_by_key(|&(start, _)| start);
        let mut merged_v4: Vec<(u32, u32)> = Vec::with_capacity(v4_ranges.len());
        for (start, end) in v4_ranges {
            if let Some(last) = merged_v4.last_mut()
                && start <= last.1.saturating_add(1)
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged_v4.push((start, end));
        }
        merged_v4.shrink_to_fit();

        let mut v6_ranges: Vec<(u128, u128)> = v6_nets
            .into_iter()
            .map(|n| {
                let t = n.trunc();
                (u128::from(t.network()), u128::from(t.broadcast()))
            })
            .collect();
        v6_ranges.sort_unstable_by_key(|&(start, _)| start);
        let mut merged_v6: Vec<(u128, u128)> = Vec::with_capacity(v6_ranges.len());
        for (start, end) in v6_ranges {
            if let Some(last) = merged_v6.last_mut()
                && start <= last.1.saturating_add(1)
            {
                if end > last.1 {
                    last.1 = end;
                }
                continue;
            }
            merged_v6.push((start, end));
        }
        merged_v6.shrink_to_fit();

        Self {
            v4_ranges: merged_v4,
            v6_ranges: merged_v6,
        }
    }

    pub fn has_v4(&self) -> bool {
        !self.v4_ranges.is_empty()
    }

    pub fn has_v6(&self) -> bool {
        !self.v6_ranges.is_empty()
    }

    pub fn is_empty(&self) -> bool {
        self.v4_ranges.is_empty() && self.v6_ranges.is_empty()
    }

    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let val = u32::from(ip);
        let idx = self.v4_ranges.partition_point(|&(start, _)| start <= val);
        idx > 0 && self.v4_ranges[idx - 1].1 >= val
    }

    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let val = u128::from(ip);
        let idx = self.v6_ranges.partition_point(|&(start, _)| start <= val);
        idx > 0 && self.v6_ranges[idx - 1].1 >= val
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => {
                if self.contains_v6(v6) {
                    return true;
                }
                if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                    return self.contains_v4(mapped_v4);
                }
                false
            }
        }
    }
}

/// IP rule matcher supporting CIDR (`ipnet::Ipv4Net` / `Ipv6Net`), `geoip:<code>`, `ext:<file>:<code>`, and `!` negation.
#[derive(Clone, Debug, Default)]
pub struct IpMatcher {
    positive: SortedCidrSet,
    negated: Vec<SortedCidrSet>,
}

impl IpMatcher {
    pub fn from_rules(rules: &[String], asset_dir: Option<&Path>) -> Result<Self> {
        let mut pos_v4 = Vec::new();
        let mut pos_v6 = Vec::new();
        let mut negated = Vec::new();

        for raw_rule in rules {
            let trimmed = raw_rule.trim();
            if trimmed.is_empty() {
                return Err(ScError::Config("empty IP rule".into()));
            }
            let mut reverse = false;
            let mut rest = trimmed;
            while let Some(stripped) = rest.strip_prefix('!') {
                reverse = !reverse;
                rest = stripped;
            }

            let (rule_rev, v4s, v6s) = parse_single_ip_source(rest, asset_dir)?;
            let final_rev = reverse ^ rule_rev;
            if final_rev {
                negated.push(SortedCidrSet::from_nets(v4s, v6s));
            } else {
                pos_v4.extend(v4s);
                pos_v6.extend(v6s);
            }
        }

        Ok(Self {
            positive: SortedCidrSet::from_nets(pos_v4, pos_v6),
            negated,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.positive.is_empty() && self.negated.is_empty()
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        if self.positive.contains(ip) {
            return true;
        }
        for neg in &self.negated {
            let matched = match ip {
                IpAddr::V4(v4) => neg.has_v4() && !neg.contains_v4(v4),
                IpAddr::V6(v6) => neg.has_v6() && !neg.contains_v6(v6),
            };
            if matched {
                return true;
            }
        }
        false
    }
}

fn parse_single_ip_source(
    rule: &str,
    asset_dir: Option<&Path>,
) -> Result<(bool, Vec<Ipv4Net>, Vec<Ipv6Net>)> {
    if let Some(code_raw) = rule.strip_prefix("geoip:") {
        return load_ext_ips("geoip.dat", code_raw, asset_dir);
    }
    for prefix in ["ext:", "ext-ip:"] {
        if let Some(rest) = rule.strip_prefix(prefix) {
            let (file, code_raw) = rest
                .split_once(':')
                .ok_or_else(|| ScError::Config(format!("invalid ext IP rule syntax: {rule}")))?;
            return load_ext_ips(file, code_raw, asset_dir);
        }
    }

    if let Ok(net4) = rule.parse::<Ipv4Net>() {
        return Ok((false, vec![net4.trunc()], Vec::new()));
    }
    if let Ok(net6) = rule.parse::<Ipv6Net>() {
        return Ok((false, Vec::new(), vec![net6.trunc()]));
    }
    if let Ok(ip4) = rule.parse::<Ipv4Addr>() {
        let net = Ipv4Net::new(ip4, 32).map_err(|e| ScError::Config(e.to_string()))?;
        return Ok((false, vec![net], Vec::new()));
    }
    if let Ok(ip6) = rule.parse::<Ipv6Addr>() {
        let net = Ipv6Net::new(ip6, 128).map_err(|e| ScError::Config(e.to_string()))?;
        return Ok((false, Vec::new(), vec![net]));
    }

    Err(ScError::Config(format!("invalid IP/CIDR rule: {rule}")))
}

fn load_ext_ips(
    file: &str,
    code_raw: &str,
    asset_dir: Option<&Path>,
) -> Result<(bool, Vec<Ipv4Net>, Vec<Ipv6Net>)> {
    let mut reverse = false;
    let mut rest = code_raw;
    while let Some(stripped) = rest.strip_prefix('!') {
        reverse = !reverse;
        rest = stripped;
    }
    if rest.is_empty() {
        return Err(ScError::Config(format!("empty GeoIP code in {file}")));
    }
    let path = resolve_asset_file(file, asset_dir)?;
    let geoip = load_geoip_entry(&path, &rest.to_ascii_uppercase())?;

    let mut v4s = Vec::new();
    let mut v6s = Vec::new();
    for cidr in geoip.cidr {
        match cidr.ip.len() {
            4 => {
                let ip = Ipv4Addr::new(cidr.ip[0], cidr.ip[1], cidr.ip[2], cidr.ip[3]);
                if cidr.prefix <= 32
                    && let Ok(net) = Ipv4Net::new(ip, cidr.prefix as u8)
                {
                    v4s.push(net.trunc());
                }
            }
            16 => {
                let mut arr = [0u8; 16];
                arr.copy_from_slice(&cidr.ip);
                let ip = Ipv6Addr::from(arr);
                if cidr.prefix <= 128
                    && let Ok(net) = Ipv6Net::new(ip, cidr.prefix as u8)
                {
                    v6s.push(net.trunc());
                }
            }
            _ => {}
        }
    }
    Ok((reverse, v4s, v6s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_domain_matcher_regex_fallback_enforces_shared_memory_budget() {
        // 1. Valid multi-regex rules (including fallback if needed) compile and match case-insensitively
        let valid_rules: Vec<String> = (0..24)
            .map(|i| format!("regexp:^node-{i:02}\\.example\\.org$"))
            .collect();
        let matcher = DomainMatcher::from_rules(&valid_rules, DomainType::Full, None).unwrap();
        assert!(matcher.matches("NODE-07.example.org"));
        assert!(!matcher.matches("node-99.example.org"));

        // 2. 60 heavy character-class repetition regexes exceed the shared 2 MiB budget:
        //    previously `regex_fallback` compiled each with an individual 2 MiB limit (~120 MiB total);
        //    now the shared `REGEX_SIZE_LIMIT / count` budget rejects the oversized set cleanly!
        let heavy_rules: Vec<String> = (0..60)
            .map(|i| format!("regexp:^(?:[a-z0-9]{{40,80}}\\.){{8}}shard{i}\\.example\\.com$"))
            .collect();
        let res = DomainMatcher::from_rules(&heavy_rules, DomainType::Full, None);
        assert!(
            res.is_err(),
            "expected oversized multi-regex fallback set to fail within shared 2 MiB memory cap"
        );
    }
}
