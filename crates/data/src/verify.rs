//! Opening the data set: the envelope's signature with a pinned key, the manifest's sequence and time, then each
//! shard's size and hash. Everything fails closed: a reader keeps its last good data and says how old it is.

use crate::model::{Advisory, Envelope, Manifest, Row, Shard, ShardInfo, Status, Versions, SCHEMA};
use crate::version::{line_parts, Scheme};
use sha2::{Digest, Sha256};
use std::io::Read;

/// The largest `current.json` read.
pub const ENVELOPE_MAX: usize = 1 << 20;
/// The largest shard, compressed and decompressed.
pub const SHARD_MAX: u64 = 64 << 20;
pub const SHARD_RAW_MAX: u64 = 256 << 20;
/// How far ahead a manifest's `not_after` may lie: the publisher writes 72 h; a day's slack for a clock that is off.
pub const NOT_AFTER_MAX_S: i64 = 8 * 24 * 3600;
/// The trusted comment's word.
pub const LABEL: &str = "ssc-device-data";

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// The trusted comment that a manifest's signature carries.
pub fn trusted_comment(seq: u64, manifest: &[u8]) -> String {
    format!("{LABEL} {seq} {}", sha256_hex(manifest))
}

/// What [`open`] found: the manifest, its exact text and the key that signed it.
#[derive(Debug, Clone)]
pub struct Opened {
    pub manifest: Manifest,
    pub text: String,
    pub signer: String,
}

/// The manifest in `envelope` (the bytes of `current.json`), if it is signed by one of `keys` (minisign public keys,
/// base64), its `seq` is at least `highest_seen` and it holds at `now` (unix seconds).
pub fn open(envelope: &[u8], keys: &[&str], highest_seen: u64, now: i64) -> Result<Opened, String> {
    let o = open_signed(envelope, keys)?;
    check_manifest(&o.manifest, highest_seen, now)?;
    Ok(o)
}

/// The manifest in `envelope` if it is signed by one of `keys`, whatever its age: the publisher reads the last one's
/// sequence number with it, even after an outage has let it expire. Readers use [`open`].
pub fn open_signed(envelope: &[u8], keys: &[&str]) -> Result<Opened, String> {
    if keys.is_empty() {
        return Err("no device data key in this build".into());
    }
    if envelope.len() > ENVELOPE_MAX {
        return Err("the device data manifest is too large".into());
    }
    let e: Envelope = serde_json::from_slice(envelope).map_err(|e| format!("the device data manifest is unreadable: {e}"))?;
    let sig = minisign_verify::Signature::decode(&e.minisig).map_err(|e| format!("the device data signature is unreadable: {e}"))?;
    let bytes = e.manifest.as_bytes();
    let signer = keys
        .iter()
        .find(|k| minisign_verify::PublicKey::from_base64(k).is_ok_and(|pk| pk.verify(bytes, &sig, false).is_ok()))
        .ok_or("the device data is not signed with a device data key")?
        .to_string();
    let m: Manifest = serde_json::from_slice(bytes).map_err(|e| format!("the device data manifest is unreadable: {e}"))?;
    if m.schema != SCHEMA {
        return Err(format!("unknown device data schema {}", m.schema));
    }
    let want = trusted_comment(m.seq, bytes);
    if sig.trusted_comment() != want {
        return Err(format!("the device data signature is for “{}”, not “{want}”", sig.trusted_comment()));
    }
    Ok(Opened { manifest: m, text: e.manifest, signer })
}

/// The manifest's own rules (also checked by the publisher before it signs).
pub fn check_manifest(m: &Manifest, highest_seen: u64, now: i64) -> Result<(), String> {
    if m.seq == 0 {
        return Err("the device data manifest has no sequence number".into());
    }
    if m.seq < highest_seen {
        return Err(format!("the device data manifest {} is older than one already seen ({highest_seen})", m.seq));
    }
    if now > m.not_after {
        return Err("the device data manifest has expired".into());
    }
    if m.not_after - now > NOT_AFTER_MAX_S || m.not_after <= m.generated_at {
        return Err("the device data manifest names an invalid validity".into());
    }
    let mut names: Vec<&str> = m.shards.iter().map(|s| s.name.as_str()).collect();
    names.sort_unstable();
    names.dedup();
    if names.len() != m.shards.len() || m.shards.is_empty() {
        return Err("the device data manifest names its shards twice or not at all".into());
    }
    for s in &m.shards {
        check_shard_info(s)?;
    }
    Ok(())
}

fn check_shard_info(s: &ShardInfo) -> Result<(), String> {
    let name_ok = (1..=16).contains(&s.name.len()) && s.name.bytes().all(|b| b.is_ascii_lowercase());
    let path_ok = s
        .path
        .strip_prefix("v1/shards/")
        .and_then(|p| p.strip_prefix(s.name.as_str()))
        .and_then(|p| p.strip_prefix('-'))
        .and_then(|p| p.strip_suffix(".json.zst"))
        .is_some_and(|n| (1..=20).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()));
    let hash_ok = s.sha256.len() == 64 && s.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !name_ok || !path_ok || !hash_ok || s.size == 0 || s.size > SHARD_MAX || s.raw_size == 0 || s.raw_size > SHARD_RAW_MAX {
        return Err(format!("the device data manifest names an invalid shard “{}”", s.name));
    }
    Ok(())
}

/// The shard in `bytes` (the file the manifest's `info` names), if it is exactly that file.
pub fn open_shard(bytes: &[u8], info: &ShardInfo) -> Result<Shard, String> {
    if bytes.len() as u64 != info.size || sha256_hex(bytes) != info.sha256 {
        return Err(format!("the device data shard “{}” is not the one the manifest names", info.name));
    }
    let mut raw = Vec::new();
    zstd::stream::read::Decoder::new(bytes)
        .map_err(|e| format!("the device data shard “{}” is unreadable: {e}", info.name))?
        .take(info.raw_size + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("the device data shard “{}” is unreadable: {e}", info.name))?;
    if raw.len() as u64 != info.raw_size {
        return Err(format!("the device data shard “{}” is not the size the manifest names", info.name));
    }
    let shard: Shard = serde_json::from_slice(&raw).map_err(|e| format!("the device data shard “{}” is unreadable: {e}", info.name))?;
    if shard.schema != SCHEMA || shard.advisories.len() as u64 != info.advisories {
        return Err(format!("the device data shard “{}” does not match its manifest", info.name));
    }
    for a in &shard.advisories {
        check_advisory(a)?;
    }
    Ok(shard)
}

fn printable(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

fn date(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 10 && b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
}

/// An advisory's own rules: what the publisher writes and every reader checks.
pub fn check_advisory(a: &Advisory) -> Result<(), String> {
    let bad = |what: &str| Err(format!("the device data advisory “{}” has an invalid {what}", a.id.chars().take(40).collect::<String>()));
    if !printable(&a.id, 40) || !a.id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-:_".contains(&b)) {
        return bad("id");
    }
    if !(a.vendor == "synology" || a.vendor == "qnap") {
        return bad("vendor");
    }
    if !printable(&a.url, 300) || !a.url.starts_with("https://") {
        return bad("link");
    }
    if !date(&a.published) || !date(&a.updated) {
        return bad("date");
    }
    if a.cves.len() > 500 || !a.cves.iter().all(|c| cve(c)) {
        return bad("CVE id");
    }
    if a.rows.is_empty() || a.rows.len() > 500 {
        return bad("product list");
    }
    for r in &a.rows {
        if !row_ok(r, &a.vendor) {
            return bad("product row");
        }
    }
    Ok(())
}

/// `CVE-YYYY-NNNN…`
pub fn cve(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else { return false };
    let Some((y, n)) = rest.split_once('-') else { return false };
    y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) && (4..=10).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
}

fn row_ok(r: &Row, vendor: &str) -> bool {
    let key_ok = r.product.strip_prefix(vendor).and_then(|p| p.strip_prefix('/')).is_some_and(|p| {
        (1..=80).contains(&p.len()) && p.split('/').all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    });
    let scheme_ok = matches!((vendor, r.scheme), ("synology", Scheme::Synology) | ("qnap", Scheme::Qnap));
    let model_ok =
        r.model.as_deref().is_none_or(|m| (2..=32).contains(&m.len()) && m.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-".contains(&b)));
    let host_ok = r.host.as_ref().is_none_or(|h| {
        h.product.strip_prefix(vendor).is_some_and(|p| p.starts_with('/') && !p.contains("/pkg/") && !p.contains("/client/"))
            && versions_ok(r.scheme, &h.versions)
            && (h.versions != Versions::All || r.status == Status::HostFixed)
    });
    let fixed_ok = match (r.status, &r.fixed) {
        (Status::Fixed, Some(f)) => r.scheme.parse(f).is_some(),
        (Status::HostFixed, Some(f)) => r.host.is_some() && r.scheme.parse(f).is_some(),
        (Status::Fixed | Status::HostFixed, None) => false,
        (_, f) => f.is_none(),
    };
    key_ok && scheme_ok && versions_ok(r.scheme, &r.versions) && fixed_ok && model_ok && host_ok
}

fn versions_ok(scheme: Scheme, v: &Versions) -> bool {
    match v {
        Versions::Line(x) | Versions::Upto(x) | Versions::From(x) => line_parts(scheme, x).is_some(),
        Versions::Between(a, b) => line_parts(scheme, a).is_some() && line_parts(scheme, b).is_some(),
        Versions::All => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Severity, SourceInfo};

    pub fn sample_manifest(seq: u64, now: i64) -> Manifest {
        Manifest {
            schema: 1,
            seq,
            generated_at: now - 60,
            not_after: now + 72 * 3600,
            shards: vec![ShardInfo {
                name: "nas".into(),
                path: format!("v1/shards/nas-{seq}.json.zst"),
                size: 1,
                sha256: "0".repeat(64),
                raw_size: 1,
                advisories: 0,
            }],
            sources: vec![SourceInfo { id: "synology".into(), fetched_at: now - 60, ok: true, advisories: 0 }],
            notice: "test".into(),
        }
    }

    fn seal(m: &Manifest, comment: Option<String>) -> (Vec<u8>, String) {
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let text = serde_json::to_string(m).unwrap();
        let comment = comment.unwrap_or_else(|| trusted_comment(m.seq, text.as_bytes()));
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(text.as_bytes()), Some(&comment), Some("test")).unwrap();
        let env = serde_json::to_vec(&Envelope { manifest: text, minisig: sig.into_string() }).unwrap();
        (env, kp.pk.to_base64())
    }

    const NOW: i64 = 1_795_000_000;

    #[test]
    fn opens_a_good_manifest_and_names_its_signer() {
        let (env, pk) = seal(&sample_manifest(NOW as u64, NOW), None);
        let o = open(&env, &["RWQf6LRCGA9i53mlYecO4IzT51TGPpvWucNSCh1CBM0QTaLn73Y7GFO3", &pk], 0, NOW).unwrap();
        assert_eq!(o.signer, pk);
        assert_eq!(o.manifest.seq, NOW as u64);
    }

    #[test]
    fn refuses_what_it_must() {
        let m = sample_manifest(100, NOW);
        let (env, pk) = seal(&m, None);
        let (other_env, _) = seal(&m, None);
        assert!(open(&other_env, &[&pk], 0, NOW).unwrap_err().contains("not signed"));
        assert!(open(&env, &[], 0, NOW).is_err());
        assert!(open(&env, &[&pk], 101, NOW).unwrap_err().contains("older"));
        assert!(open(&env, &[&pk], 100, NOW).is_ok());
        assert!(open(&env, &[&pk], 0, m.not_after + 1).unwrap_err().contains("expired"));
        let (env2, pk2) = seal(&m, Some("ssc-device-data 99 x".into()));
        assert!(open(&env2, &[&pk2], 0, NOW).unwrap_err().contains("is for"));
        // the bytes changed after signing
        let mut e: Envelope = serde_json::from_slice(&env).unwrap();
        e.manifest = e.manifest.replace("\"seq\":100", "\"seq\":1000");
        assert!(open(&serde_json::to_vec(&e).unwrap(), &[&pk], 0, NOW).is_err());
        // a manifest that never expires
        let mut long = sample_manifest(100, NOW);
        long.not_after = NOW + 30 * 24 * 3600;
        let (env3, pk3) = seal(&long, None);
        assert!(open(&env3, &[&pk3], 0, NOW).unwrap_err().contains("validity"));
        // a shard path that leaves its folder
        let mut evil = sample_manifest(100, NOW);
        evil.shards[0].path = "v1/shards/nas-../../x.json.zst".into();
        let (env4, pk4) = seal(&evil, None);
        assert!(open(&env4, &[&pk4], 0, NOW).unwrap_err().contains("invalid shard"));
        assert!(open(&vec![b' '; ENVELOPE_MAX + 1], &[&pk], 0, NOW).unwrap_err().contains("too large"));
    }

    fn advisory() -> Advisory {
        Advisory {
            id: "Synology-SA-26:21".into(),
            vendor: "synology".into(),
            url: "https://www.synology.com/en-global/security/advisory/Synology_SA_26_21".into(),
            published: "2026-10-20".into(),
            updated: "2026-11-02".into(),
            severity: Severity::Critical,
            cves: vec!["CVE-2026-120382".into()],
            rows: vec![Row {
                product: "synology/dsm".into(),
                scheme: Scheme::Synology,
                versions: Versions::Line("7.2.2".into()),
                status: Status::Fixed,
                fixed: Some("7.2.2-72806-11".into()),
                severity: None,
                model: None,
                host: None,
            }],
        }
    }

    fn pack(shard: &Shard) -> (Vec<u8>, ShardInfo) {
        let raw = serde_json::to_vec(shard).unwrap();
        let z = zstd::encode_all(&raw[..], 19).unwrap();
        let info = ShardInfo {
            name: "nas".into(),
            path: "v1/shards/nas-1.json.zst".into(),
            size: z.len() as u64,
            sha256: sha256_hex(&z),
            raw_size: raw.len() as u64,
            advisories: shard.advisories.len() as u64,
        };
        (z, info)
    }

    #[test]
    fn opens_a_shard_only_as_named() {
        let shard = Shard { schema: 1, advisories: vec![advisory()] };
        let (z, info) = pack(&shard);
        assert_eq!(open_shard(&z, &info).unwrap(), shard);
        let mut wrong = info.clone();
        wrong.sha256 = "a".repeat(64);
        assert!(open_shard(&z, &wrong).is_err());
        let mut short = info.clone();
        short.raw_size -= 1;
        assert!(open_shard(&z, &short).is_err());
        let mut count = info;
        count.advisories = 2;
        assert!(open_shard(&z, &count).is_err());
    }

    #[test]
    fn advisory_rules() {
        assert!(check_advisory(&advisory()).is_ok());
        let mut a = advisory();
        a.rows[0].fixed = Some("seven".into());
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.rows[0].product = "qnap/qts".into();
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.rows[0].status = Status::NotAffected;
        assert!(check_advisory(&a).is_err(), "a fix on a row that is not affected");
        let mut a = advisory();
        a.url = "http://example.com".into();
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.cves.push("CVE-26-1".into());
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.rows[0].product = "synology/pkg/Synology Photos".into();
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.rows[0].product = "synology/pkg/synology-photos".into();
        assert!(check_advisory(&a).is_ok());
        a.rows[0].host = Some(crate::model::Host { product: "synology/dsm".into(), versions: Versions::From("7.2".into()) });
        assert!(check_advisory(&a).is_ok());
        a.rows[0].host = Some(crate::model::Host { product: "synology/pkg/php".into(), versions: Versions::From("7.2".into()) });
        assert!(check_advisory(&a).is_err(), "an app is no host");
        a.rows[0].host = Some(crate::model::Host { product: "synology/dsm".into(), versions: Versions::Between("7.0".into(), "x".into()) });
        assert!(check_advisory(&a).is_err());
        let mut a = advisory();
        a.rows[0].model = Some("DS920+".into());
        assert!(check_advisory(&a).is_err(), "models are lowercase");
        a.rows[0].model = Some("ds920+".into());
        assert!(check_advisory(&a).is_ok());
    }
}
