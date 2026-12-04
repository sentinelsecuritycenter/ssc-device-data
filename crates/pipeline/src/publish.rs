//! Building the data set from `data/`, and sealing it once signed:
//!
//! 1. [`build`]: the shards (zstd) and the manifest, checked by the same rules every reader applies: the advisories
//!    (`nas`), their names ([`crate::names`]: what a device's facts map to them with), the makers' end-of-support
//!    statements ([`crate::eos`], from the hand-kept tables in `data/eos/`), and the Ubuntu status tables.
//! 2. CI signs `manifest.json` with minisign; its trusted comment is [`ssc_device_data::verify::trusted_comment`].
//! 3. [`seal`]: the signature checked with the pinned keys, then the site tree that is uploaded:
//!    `v1/current.json`, `v1/manifests/<seq>.json` with its `.minisig`, and `v1/shards/<name>-<seq>.json.zst`.
//!
//! The Ubuntu status tables go in only with their licence notices: `data/ubuntu-status/NOTICE` beside the tables, and
//! `data/ubuntu-status/MANIFEST_NOTICE`, which is then the manifest's whole notice, as written.

use crate::{eos, names, store, ubuntu};
use ssc_device_data::eos::EOS;
use ssc_device_data::model::{Advisory, Envelope, Manifest, Shard, ShardInfo, SourceInfo, CURRENT, SCHEMA, STATUS_PREFIX};
use ssc_device_data::names::NAMES;
use ssc_device_data::verify;
use std::path::Path;

/// How long a manifest holds: three days, so that a day-long outage of the pipeline leaves readers' data valid.
pub const VALID_S: i64 = 72 * 3600;
/// A data set may lose at most this share of the last one's advisories (a vendor's page changed and the parser read
/// less): anything more stops the run for a person to look.
pub const SHRINK_MAX: f64 = 0.10;

pub const NOTICE: &str = "Facts from Synology's and QNAP's public security advisories. Not endorsed by Synology or QNAP.";
/// The Ubuntu tables' licence notices, in `data/`: without them the tables are not published.
pub const UBUNTU_NOTICE: &str = "ubuntu-status/NOTICE";
pub const UBUNTU_MANIFEST_NOTICE: &str = "ubuntu-status/MANIFEST_NOTICE";
/// A notice at most.
const UBUNTU_NOTICE_MAX: usize = 1000;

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
    /// why the Ubuntu tables were left out, if they were
    pub ubuntu_left_out: Option<String>,
    /// the eos shard's months and ended rows for the released reader: "published", or what was left out; None without
    /// tables
    pub eos_months_and_ended: Option<String>,
}

/// A notice file's one paragraph; None where there is no file.
fn paragraph(p: &Path) -> Result<Option<String>, String> {
    let Ok(text) = std::fs::read_to_string(p) else { return Ok(None) };
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.is_empty() || text.len() > UBUNTU_NOTICE_MAX || text.chars().any(char::is_control) {
        return Err(format!("{}: one paragraph of at most {UBUNTU_NOTICE_MAX} bytes", p.display()));
    }
    Ok(Some(text))
}

/// The manifest's notice with the Ubuntu tables in, if both their notices are there; one without the other is an error.
fn ubuntu_notice(data: &Path) -> Result<Option<String>, String> {
    match (paragraph(&data.join(UBUNTU_NOTICE))?, paragraph(&data.join(UBUNTU_MANIFEST_NOTICE))?) {
        (Some(_), Some(manifest)) => Ok(Some(manifest)),
        (None, None) => Ok(None),
        _ => Err(format!("data/{UBUNTU_NOTICE} and data/{UBUNTU_MANIFEST_NOTICE}: both or neither")),
    }
}

/// A shard may lose at most SHRINK_MAX of what the last data set's shard of that name held.
fn shrink_guard(name: &str, count: usize, previous: Option<&Manifest>) -> Result<(), String> {
    let Some(before) = previous.and_then(|p| p.shards.iter().find(|s| s.name == name)).map(|s| s.advisories as f64) else { return Ok(()) };
    if (count as f64) < before * (1.0 - SHRINK_MAX) {
        return Err(format!("the shard “{name}” would shrink from {before} to {count} – stopped for a person to look"));
    }
    Ok(())
}

/// A shard file as its kind's reader opens it (`reader::open_all`'s choice by name): the names and eos shards by their
/// own openers, the advisory and status shards as the crate's `check_shard_file` opens them. `generated_at`: the
/// manifest's, against which the eos rows' dates are read.
fn check_file(z: &[u8], info: &ShardInfo, generated_at: i64) -> Result<(), String> {
    match info.name.as_str() {
        NAMES => verify::open_names_shard(z, info).map(|_| ()),
        EOS => verify::open_eos_shard(z, info, generated_at).map(|_| ()),
        _ => verify::check_shard_file(z, info),
    }
}

/// A shard file: compressed, named and checked as its readers check it.
fn shard_file(name: &str, seq: u64, raw: &[u8], count: usize, generated_at: i64) -> Result<(ShardInfo, Vec<u8>), String> {
    let z = zstd::encode_all(raw, 19).map_err(|e| format!("{name}: {e}"))?;
    let info = ShardInfo {
        name: name.into(),
        path: format!("v1/shards/{name}-{seq}.json.zst"),
        size: z.len() as u64,
        sha256: verify::sha256_hex(&z),
        raw_size: raw.len() as u64,
        advisories: count as u64,
    };
    check_file(&z, &info, generated_at)?;
    Ok((info, z))
}

/// The shards and the unsigned manifest in `out/`: `out/manifest.json`, `out/v1/shards/nas-<seq>.json.zst`,
/// `out/v1/shards/names-<seq>.json.zst`, `out/v1/shards/eos-<seq>.json.zst` when `data/eos/` holds tables, and one
/// `ubuntu-status-<release>-<seq>.json.zst` per Ubuntu table. A set that had eos rows and has no tables now stops.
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
    shrink_guard("nas", advisories.len(), previous)?;
    let seq = match previous {
        Some(p) if p.seq >= now as u64 => p.seq + 1,
        _ => now as u64,
    };
    let count = advisories.len();
    // the names of the same set: built from its advisories, before they go into the shard
    let names = names::build(&advisories)?;
    shrink_guard(NAMES, names.products.len(), previous)?;
    let raw = serde_json::to_vec(&Shard { schema: SCHEMA, advisories }).map_err(|e| format!("shard: {e}"))?;
    // the readers' own checks, before anything is signed
    let mut files = vec![shard_file("nas", seq, &raw, count, now)?];
    let raw = serde_json::to_vec(&names).map_err(|e| format!("{NAMES}: {e}"))?;
    files.push(shard_file(NAMES, seq, &raw, names.products.len(), now)?);
    let mut eos_months_and_ended = None;
    match eos::load(data)? {
        Some((shard, left_out)) => {
            eos_months_and_ended = Some(left_out.line(eos::READER_READS_MONTHS_AND_ENDED));
            shrink_guard(EOS, shard.rows.len(), previous)?;
            let raw = serde_json::to_vec(&shard).map_err(|e| format!("{EOS}: {e}"))?;
            files.push(shard_file(EOS, seq, &raw, shard.rows.len(), now)?);
        }
        // no tables: a set that had rows may not lose them unseen
        None => shrink_guard(EOS, 0, previous)?,
    }
    let mut notice = NOTICE.to_string();
    let mut sources = sources;
    let ubuntu_left_out = match ubuntu_notice(data)? {
        None => {
            sources.retain(|s| s.id != "ubuntu");
            Some(format!("data/{UBUNTU_NOTICE} and data/{UBUNTU_MANIFEST_NOTICE} (their licence notices) are missing"))
        }
        Some(text) => {
            for release in ubuntu::RELEASES {
                let Some(table) = ubuntu::load(data, release)? else { continue };
                let shard = table.shard()?;
                let name = format!("{STATUS_PREFIX}{release}");
                shrink_guard(&name, shard.rows.len(), previous)?;
                let raw = serde_json::to_vec(&shard).map_err(|e| format!("{name}: {e}"))?;
                files.push(shard_file(&name, seq, &raw, shard.rows.len(), now)?);
            }
            notice = text;
            None
        }
    };
    let shards = files.iter().map(|(info, _)| info.clone()).collect();
    let manifest = Manifest { schema: SCHEMA, seq, generated_at: now, not_after: now + VALID_S, shards, sources, notice };
    verify::check_manifest(&manifest, previous.map_or(0, |p| p.seq + 1), now)?;
    let text = serde_json::to_string(&manifest).map_err(|e| format!("manifest: {e}"))?;
    for (info, z) in &files {
        write(&out.join(&info.path), z)?;
    }
    write(&out.join("manifest.json"), text.as_bytes())?;
    Ok(Built { manifest, ubuntu_left_out, eos_months_and_ended })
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
        check_file(&z, s, m.generated_at)?;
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

    /// The C4 cross-check: a set built and sealed here, opened as the app opens it – the envelope with the signing key,
    /// then every shard the manifest names by its kind's opener (`reader::open_all`'s choice by name; `open_all` itself
    /// trusts only the pinned keys, never a test's) – and a device's facts taken through the BUILT names shard to the
    /// BUILT advisories, as the app's assessment does.
    #[test]
    fn the_built_set_as_the_app_reads_it() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-publish-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (data, out) = (d.join("data"), d.join("out"));
        for n in 1..=3 {
            store::save(&data, &stored(n)).unwrap();
        }
        let mut dsm = stored(4);
        dsm.advisory = Advisory {
            id: "Synology-SA-99:01".into(),
            vendor: "synology".into(),
            url: "https://www.synology.com/en-global/security/advisory/Synology_SA_99_01".into(),
            ..dsm.advisory
        };
        dsm.advisory.rows[0] = Row {
            product: "synology/dsm".into(),
            scheme: Scheme::Synology,
            versions: Versions::Line("7.2".into()),
            fixed: Some("7.2.2-72806".into()),
            ..dsm.advisory.rows[0].clone()
        };
        store::save(&data, &dsm).unwrap();
        std::fs::create_dir_all(data.join(eos::DIR)).unwrap();
        std::fs::write(data.join(eos::DIR).join("qnap.json"), eos::tests::table(&[("TS-0464", "2023-12-31")])).unwrap();
        let sources = vec![
            SourceInfo { id: "qnap".into(), fetched_at: NOW, ok: true, advisories: 3 },
            SourceInfo { id: "synology".into(), fetched_at: NOW, ok: true, advisories: 1 },
        ];
        build(&data, sources.clone(), None, NOW, &out).unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let pk = kp.pk.to_base64();
        sign(&out, &kp);
        seal(&out, &[&pk], None, NOW).unwrap();
        let site = out.join("site");
        let m = verify::open(&std::fs::read(site.join(CURRENT)).unwrap(), &[&pk], 0, NOW + 60).unwrap().manifest;
        assert_eq!(m.shards.iter().map(|s| (s.name.as_str(), s.advisories)).collect::<Vec<_>>(), [("nas", 4), (NAMES, 2), (EOS, 1)]);
        let file = |name: &str| {
            let info = m.shards.iter().find(|s| s.name == name).unwrap();
            (std::fs::read(site.join(&info.path)).unwrap(), info.clone())
        };
        let (z, info) = file("nas");
        let nas = verify::open_shard(&z, &info).unwrap();
        let (z, info) = file(NAMES);
        let names = verify::open_names_shard(&z, &info).unwrap();
        assert_eq!(names.products.iter().map(|p| p.product.as_str()).collect::<Vec<_>>(), ["qnap/qts", "synology/dsm"]);
        let (z, info) = file(EOS);
        let eos = verify::open_eos_shard(&z, &info, m.generated_at).unwrap();
        // the app's path for the end of support: the device's model, the maker's name dropped, then the row
        let model = names.model("qnap", "QNAP TS-0464").unwrap();
        let row = eos.row("qnap", &model).unwrap();
        assert_eq!((row.security(NOW), row.support(NOW)), (ssc_device_data::eos::Said::Ended, ssc_device_data::eos::Said::Ended));
        assert!(eos.row("qnap", "TS-0465").is_none(), "a model the table does not name: not known");
        // the app's path: maker → vendor, software string → product and version, model, then the assessment
        let assess = |maker: &str, software: &str, model: Option<&str>| {
            let vendor = names.vendor(maker)?;
            let (p, version) = names.software(vendor, software)?;
            let model = model.and_then(|m| names.model(vendor, m));
            let dev = ssc_device_data::matching::Device { product: &p.product, version: &version, model: model.as_deref(), host: None };
            Some(ssc_device_data::matching::assess(&nas, &dev).findings.iter().map(|f| f.advisory.id.clone()).collect::<Vec<_>>())
        };
        assert_eq!(
            assess("QNAP Systems, Inc.", "QTS 5.2.0.2800 build 20240101", Some("QNAP TS-464")),
            Some(vec!["QSA-99-01".into(), "QSA-99-02".into(), "QSA-99-03".into()])
        );
        assert_eq!(assess("QNAP Systems, Inc.", "QTS 5.2.1.2930 build 20240902", None), Some(vec![]), "fixed");
        assert_eq!(assess("Synology Inc.", "DSM 7.2.1-69057", Some("Synology DS918+")), Some(vec!["Synology-SA-99:01".into()]));
        assert_eq!(assess("Synology Inc.", "SRM 1.3.1-9346", None), None, "a system the set has no row for is not known");
        assert_eq!(assess("Other Maker", "DSM 7.2.1-69057", None), None);
        // a names file that is not what the manifest names is refused, as a reader refuses it
        let (mut z, info) = file(NAMES);
        let mid = z.len() / 2;
        z[mid] ^= 1;
        assert!(verify::open_names_shard(&z, &info).is_err());
        // the tables gone: a set that had eos rows stops for a person to look
        std::fs::remove_dir_all(data.join(eos::DIR)).unwrap();
        assert!(build(&data, sources, Some(&m), NOW + 1, &out).unwrap_err().contains("“eos” would shrink"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    fn noble_table(cves: usize) -> ubuntu::TableFile {
        use ssc_device_data::model::UbuntuStatus;
        let mut by_status = std::collections::BTreeMap::new();
        by_status.insert(UbuntuStatus::Needed, (0..cves).map(|n| format!("CVE-2099-{:04}", 1000 + n)).collect());
        ubuntu::TableFile {
            schema: 1,
            distro: "ubuntu".into(),
            release: "noble".into(),
            source_modified: "2099-01-24T00:00:00Z".into(),
            packages: [("openssl".to_string(), by_status)].into(),
        }
    }

    #[test]
    fn the_ubuntu_tables_go_in_only_with_their_licence_notice() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-publish-ubuntu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (data, out) = (d.join("data"), d.join("out"));
        store::save(&data, &stored(1)).unwrap();
        std::fs::create_dir_all(ubuntu::dir(&data)).unwrap();
        std::fs::write(ubuntu::dir(&data).join("noble.json"), serde_json::to_vec(&noble_table(10)).unwrap()).unwrap();
        let sources = vec![
            SourceInfo { id: "qnap".into(), fetched_at: NOW, ok: true, advisories: 1 },
            SourceInfo { id: "ubuntu".into(), fetched_at: NOW, ok: true, advisories: 10 },
        ];
        // no notice: the NAS shard and its names alone, and the source is not named
        let b = build(&data, sources.clone(), None, NOW, &out).unwrap();
        assert_eq!(b.manifest.shards.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["nas", NAMES]);
        assert!(b.ubuntu_left_out.is_some());
        assert!(b.manifest.sources.iter().all(|s| s.id != "ubuntu"));
        assert_eq!(b.manifest.notice, NOTICE);
        // one notice without the other stops the build
        std::fs::write(data.join(UBUNTU_NOTICE), "Adapted from a test source.\n").unwrap();
        assert!(build(&data, sources.clone(), None, NOW, &out).unwrap_err().contains("both or neither"));
        // with both: one shard per release that has a table, and the manifest's notice as written
        std::fs::write(data.join(UBUNTU_MANIFEST_NOTICE), "Facts from a test source,\n  and a test adaptation.\n").unwrap();
        let b = build(&data, sources.clone(), None, NOW, &out).unwrap();
        assert_eq!(b.ubuntu_left_out, None);
        let s = &b.manifest.shards[2];
        assert_eq!(
            (s.name.as_str(), s.path.as_str(), s.advisories),
            ("ubuntu-status-noble", format!("v1/shards/ubuntu-status-noble-{NOW}.json.zst").as_str(), 10)
        );
        assert_eq!(b.manifest.notice, "Facts from a test source, and a test adaptation.");
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        sign(&out, &kp);
        let m = seal(&out, &[&kp.pk.to_base64()], None, NOW).unwrap();
        let z = std::fs::read(out.join("site").join(&m.shards[2].path)).unwrap();
        let shard = verify::open_status_shard(&z, &m.shards[2]).unwrap();
        assert_eq!((shard.release.as_str(), shard.rows.len(), shard.rows[0].cve.as_str()), ("noble", 10, "CVE-2099-1000"));
        // a release's table may not shrink unseen
        std::fs::write(ubuntu::dir(&data).join("noble.json"), serde_json::to_vec(&noble_table(5)).unwrap()).unwrap();
        assert!(build(&data, sources, Some(&m), NOW + 1, &out).unwrap_err().contains("ubuntu-status-noble"));
        std::fs::write(data.join(UBUNTU_NOTICE), "two\u{7}lines").unwrap();
        assert!(build(&data, vec![], None, NOW, &out).unwrap_err().contains("one paragraph"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
