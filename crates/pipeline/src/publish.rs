//! Building the data set from `data/`, and sealing it once signed:
//!
//! 1. [`build`]: the shard (zstd) and the manifest, checked by the same rules every reader applies.
//! 2. CI signs `manifest.json` with minisign; its trusted comment is [`ssc_device_data::verify::trusted_comment`].
//! 3. [`seal`]: the signature checked with the pinned keys, then the site tree that is uploaded:
//!    `v1/current.json`, `v1/manifests/<seq>.json` with its `.minisig`, and `v1/shards/nas-<seq>.json.zst`.

use crate::store;
use ssc_device_data::model::{Advisory, Envelope, Manifest, Shard, ShardInfo, SourceInfo, CURRENT, SCHEMA};
use ssc_device_data::verify;
use std::path::Path;

/// How long a manifest holds: three days, so that a day-long outage of the pipeline leaves readers' data valid.
pub const VALID_S: i64 = 72 * 3600;
/// A data set may lose at most this share of the last one's advisories (a vendor's page changed and the parser read
/// less): anything more stops the run for a person to look.
pub const SHRINK_MAX: f64 = 0.10;

pub const NOTICE: &str = "Facts taken from the vendors' public security advisories (Synology, QNAP): advisory ids, dates, \
CVE ids, severities, the product versions named and their fixes, and a link to each advisory. No advisory text is \
copied. Not endorsed by the vendors. Built by Server Security Center's device data pipeline \
(https://github.com/smaramwbc/ssc-device-data).";

/// Every advisory in `data/`, sorted by vendor and id.
pub fn advisories(data: &Path) -> Result<Vec<Advisory>, String> {
    let mut out = Vec::new();
    for vendor in ["qnap", "synology"] {
        out.extend(store::load(data, vendor)?.into_values().map(|s| s.advisory));
    }
    Ok(out)
}

/// The previous published manifest, if `envelope` is one signed by `keys` (any age).
pub fn previous(envelope: Option<&[u8]>, keys: &[&str]) -> Result<Option<Manifest>, String> {
    match envelope {
        None => Ok(None),
        Some(e) => verify::open_signed(e, keys).map(|o| Some(o.manifest)).map_err(|e| format!("the published data set: {e}")),
    }
}

/// What [`build`] wrote.
#[derive(Debug)]
pub struct Built {
    pub manifest: Manifest,
}

/// The shard and the unsigned manifest in `out/`: `out/manifest.json`, `out/v1/shards/nas-<seq>.json.zst`.
pub fn build(data: &Path, sources: Vec<SourceInfo>, previous: Option<&Manifest>, now: i64, out: &Path) -> Result<Built, String> {
    let advisories = advisories(data)?;
    if advisories.is_empty() {
        return Err("no advisories in data/".into());
    }
    let mut ids: Vec<(&str, &str)> = advisories.iter().map(|a| (a.vendor.as_str(), a.id.as_str())).collect();
    ids.dedup();
    if ids.len() != advisories.len() {
        return Err("an advisory is in data/ twice".into());
    }
    if let Some(p) = previous {
        let before = p.shards.iter().find(|s| s.name == "nas").map_or(0, |s| s.advisories) as f64;
        if (advisories.len() as f64) < before * (1.0 - SHRINK_MAX) {
            return Err(format!("the data set would shrink from {before} to {} advisories – stopped for a person to look", advisories.len()));
        }
    }
    let seq = match previous {
        Some(p) if p.seq >= now as u64 => p.seq + 1,
        _ => now as u64,
    };
    let shard = Shard { schema: SCHEMA, advisories };
    let raw = serde_json::to_vec(&shard).map_err(|e| format!("shard: {e}"))?;
    let z = zstd::encode_all(&raw[..], 19).map_err(|e| format!("shard: {e}"))?;
    let info = ShardInfo {
        name: "nas".into(),
        path: format!("v1/shards/nas-{seq}.json.zst"),
        size: z.len() as u64,
        sha256: verify::sha256_hex(&z),
        raw_size: raw.len() as u64,
        advisories: shard.advisories.len() as u64,
    };
    // the reader's own checks, before anything is signed
    verify::open_shard(&z, &info)?;
    let manifest = Manifest { schema: SCHEMA, seq, generated_at: now, not_after: now + VALID_S, shards: vec![info.clone()], sources, notice: NOTICE.into() };
    verify::check_manifest(&manifest, previous.map_or(0, |p| p.seq + 1), now)?;
    let text = serde_json::to_string(&manifest).map_err(|e| format!("manifest: {e}"))?;
    write(&out.join(&info.path), &z)?;
    write(&out.join("manifest.json"), text.as_bytes())?;
    Ok(Built { manifest })
}

fn write(p: &Path, b: &[u8]) -> Result<(), String> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(p, b).map_err(|e| format!("{}: {e}", p.display()))
}

/// `out/manifest.json` with CI's signature `out/manifest.json.minisig`, checked with `keys`, as the site tree
/// `out/site/`; the manifest.
pub fn seal(out: &Path, keys: &[&str], previous: Option<&Manifest>, now: i64) -> Result<Manifest, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
    let text = String::from_utf8(read(&out.join("manifest.json"))?).map_err(|_| "manifest.json: not UTF-8".to_string())?;
    let minisig = String::from_utf8(read(&out.join("manifest.json.minisig"))?).map_err(|_| "manifest.json.minisig: not UTF-8".to_string())?;
    let envelope = serde_json::to_vec(&Envelope { manifest: text.clone(), minisig: minisig.clone() }).map_err(|e| format!("envelope: {e}"))?;
    let opened = verify::open(&envelope, keys, previous.map_or(0, |p| p.seq + 1), now)?;
    let m = opened.manifest;
    let site = out.join("site");
    for s in &m.shards {
        let z = read(&out.join(&s.path))?;
        verify::open_shard(&z, s)?;
        write(&site.join(&s.path), &z)?;
    }
    write(&site.join(format!("v1/manifests/{}.json", m.seq)), text.as_bytes())?;
    write(&site.join(format!("v1/manifests/{}.json.minisig", m.seq)), minisig.as_bytes())?;
    write(&site.join(CURRENT), &envelope)?;
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Stored;
    use ssc_device_data::model::{Row, Severity, Status, Versions};
    use ssc_device_data::version::Scheme;

    fn stored(n: u32) -> Stored {
        Stored {
            open: false,
            problems: vec![],
            advisory: Advisory {
                id: format!("QSA-99-{n:02}"),
                vendor: "qnap".into(),
                url: "https://www.qnap.com/en/security-advisory/qsa-99-01".into(),
                published: "2099-01-01".into(),
                updated: "2099-01-01".into(),
                severity: Severity::Moderate,
                cves: vec![],
                rows: vec![Row {
                    product: "qnap/qts".into(),
                    scheme: Scheme::Qnap,
                    versions: Versions::Line("5.2".into()),
                    status: Status::Fixed,
                    fixed: Some("5.2.1.2930 build 20240902".into()),
                    severity: None,
                    model: None,
                    host: None,
                }],
            },
        }
    }

    const NOW: i64 = 4_073_000_000;

    fn sign(out: &Path, kp: &minisign::KeyPair) {
        let text = std::fs::read(out.join("manifest.json")).unwrap();
        let m: Manifest = serde_json::from_slice(&text).unwrap();
        let sig = minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(&text), Some(&verify::trusted_comment(m.seq, &text)), Some("test")).unwrap();
        std::fs::write(out.join("manifest.json.minisig"), sig.into_string()).unwrap();
    }

    #[test]
    fn build_sign_seal_and_read_back() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-publish-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (data, out) = (d.join("data"), d.join("out"));
        for n in 1..=10 {
            store::save(&data, &stored(n)).unwrap();
        }
        let sources = vec![SourceInfo { id: "qnap".into(), fetched_at: NOW, ok: true, advisories: 10 }];
        let b = build(&data, sources.clone(), None, NOW, &out).unwrap();
        assert_eq!((b.manifest.seq, b.manifest.shards[0].advisories), (NOW as u64, 10));
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pk = kp.pk.to_base64();
        sign(&out, &kp);
        let other = minisign::KeyPair::generate_unencrypted_keypair().unwrap().pk.to_base64();
        assert!(seal(&out, &[&other], None, NOW).is_err(), "an unpinned key");
        let m = seal(&out, &[&pk], None, NOW).unwrap();
        // what a reader does with the uploaded tree
        let site = out.join("site");
        let env = std::fs::read(site.join(CURRENT)).unwrap();
        let o = verify::open(&env, &[&pk], 0, NOW + 60).unwrap();
        assert_eq!(o.manifest, m);
        let z = std::fs::read(site.join(&m.shards[0].path)).unwrap();
        let shard = verify::open_shard(&z, &m.shards[0]).unwrap();
        let dev = ssc_device_data::matching::Device { product: "qnap/qts", version: "5.2.0.2800 build 20240101", model: None, host: None };
        assert_eq!(ssc_device_data::matching::assess(&shard, &dev).findings.len(), 10);
        // the next run: a higher seq even in the same second; a shrunk data set stops
        let b2 = build(&data, sources.clone(), Some(&m), NOW, &out).unwrap();
        assert_eq!(b2.manifest.seq, m.seq + 1);
        assert!(seal(&out, &[&pk], Some(&b2.manifest), NOW).is_err(), "the signature is still the old manifest's");
        for n in 2..=10 {
            std::fs::remove_file(data.join(format!("qnap/QSA-99-{n:02}.json"))).unwrap();
        }
        assert!(build(&data, sources, Some(&m), NOW + 1, &out).unwrap_err().contains("shrink"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
