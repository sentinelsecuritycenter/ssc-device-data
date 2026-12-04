//! The app's one door to the device data: the bytes it fetched go in, checked data comes out. The keys are the pinned
//! ones ([`crate::keys::KEYS`]), never the caller's, and nothing of a manifest or a shard reaches the caller before its
//! signature, sequence, validity, size and hash are checked.
//!
//! 1. [`shard_paths`]: from the bytes of `current.json`, what to fetch – each shard's name and path, nothing else; or
//!    [`manifest`]: the checked manifest itself, for a caller that judges its sequence and dates before any fetch.
//! 2. [`open_all`]: the same bytes and the shard files fetched, by name: the checked data set, or an error and nothing
//!    (the app keeps its last good data and says how old it is).

use crate::eos::{EosShard, EOS};
use crate::model::{Manifest, Shard, SourceInfo, StatusShard, STATUS_PREFIX};
use crate::names::{NamesShard, NAMES};
use crate::verify::{open, open_eos_shard_within, open_names_shard_within, open_shard_within, open_status_shard_within, Opened, SHARD_RAW_MAX};
use std::collections::BTreeMap;

/// The most the shards of one [`open_all`] may hold decompressed together (each one at most
/// [`crate::verify::SHARD_RAW_MAX`]): the sum of the sizes the manifest names for the files given, checked before
/// anything is decompressed – so a desktop never holds more than this of one data set.
pub const DATASET_RAW_MAX: u64 = 512 << 20;

/// A checked data set: the manifest's numbers and the shards the caller fetched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataSet {
    /// the manifest's sequence: the caller keeps the highest seen and passes it to the next call
    pub seq: u64,
    /// unix seconds
    pub generated_at: i64,
    /// unix seconds: the data is refused after it
    pub not_after: i64,
    /// each source's state at publishing
    pub sources: Vec<SourceInfo>,
    /// the advisory shards (`nas`), by name
    pub advisories: BTreeMap<String, Shard>,
    /// the status shards (`ubuntu-status-<codename>`), by name
    pub status: BTreeMap<String, StatusShard>,
    /// the `names` shard: the names a device's facts carry, mapped to the advisory rows' product ids of the same
    /// sequence; None when it was not fetched – every name is then "not known"
    pub names: Option<NamesShard>,
    /// the `eos` shard: what the makers state about the end of their models' support; None when it was not fetched –
    /// every model "not known"
    pub eos: Option<EosShard>,
}

/// One shard as the manifest names it: what to fetch, and the sizes its signature covers – the caller refuses a shard
/// over its own ceiling before fetching it, and cuts the download at `size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardRef {
    pub name: String,
    /// relative to the host's root: `v1/shards/<name>-<seq>.json.zst`
    pub path: String,
    /// the file's bytes, compressed
    pub size: u64,
    /// its bytes decompressed
    pub raw_size: u64,
}

/// The caller's own ceilings on the decompressed sizes: one shard's, and all the files of one [`open_all_within`]
/// together. They can only lower the crate's ([`SHARD_RAW_MAX`], [`DATASET_RAW_MAX`]), never raise them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    pub shard_raw_max: u64,
    pub sum_raw_max: u64,
}

impl Bounds {
    /// The crate's own: what [`open_all`] uses.
    pub const CRATE: Bounds = Bounds { shard_raw_max: SHARD_RAW_MAX, sum_raw_max: DATASET_RAW_MAX };

    fn lowered(self) -> Bounds {
        Bounds { shard_raw_max: self.shard_raw_max.min(SHARD_RAW_MAX), sum_raw_max: self.sum_raw_max.min(DATASET_RAW_MAX) }
    }
}

/// What to fetch: each shard of the manifest in `envelope` (the bytes of `current.json`) with its signed sizes, once it
/// is signed by a pinned key, at least `highest_seen` and valid at `now` (unix seconds).
pub fn shard_paths(envelope: &[u8], highest_seen: u64, now: i64) -> Result<Vec<ShardRef>, String> {
    shard_paths_with(envelope, &crate::keys::trusted(), highest_seen, now)
}

/// The data set in `envelope` and `shards` (each fetched file's bytes, by the shard's name), checked:
/// - the manifest as [`shard_paths`] checks it;
/// - every file given is a shard the manifest names, exactly the file it names, and holds what its kind may.
///
/// A shard the manifest names but the caller did not fetch is not in the result. Together the files given hold at most
/// [`DATASET_RAW_MAX`] decompressed, by the manifest's sizes. One failure anywhere: an error and nothing.
pub fn open_all(envelope: &[u8], shards: &BTreeMap<String, Vec<u8>>, highest_seen: u64, now: i64) -> Result<DataSet, String> {
    open_all_within(envelope, shards, highest_seen, now, Bounds::CRATE)
}

/// [`open_all`] within the caller's own, lower ceilings ([`Bounds`]): a shard whose signed decompressed size is over
/// `shard_raw_max` is refused before it is decompressed, and no more than that is read of it; the files given together
/// may hold at most `sum_raw_max`. A bound above the crate's counts as the crate's.
pub fn open_all_within(envelope: &[u8], shards: &BTreeMap<String, Vec<u8>>, highest_seen: u64, now: i64, bounds: Bounds) -> Result<DataSet, String> {
    open_all_bounded(envelope, &crate::keys::trusted(), shards, highest_seen, now, bounds)
}

pub(crate) fn shard_paths_with(envelope: &[u8], keys: &[&str], highest_seen: u64, now: i64) -> Result<Vec<ShardRef>, String> {
    let manifest = manifest_with(envelope, keys, highest_seen, now)?;
    Ok(manifest.shards.into_iter().map(|s| ShardRef { name: s.name, path: s.path, size: s.size, raw_size: s.raw_size }).collect())
}

/// The manifest in `envelope` (the bytes of `current.json`) itself, checked exactly as [`shard_paths`] checks it – signed
/// by a pinned key (in a fuzzing build the fuzz target's too, as every door here), at least `highest_seen`, valid at
/// `now` –: for a caller that must judge its own fields, its sequence and its dates, before it fetches any shard.
pub fn manifest(envelope: &[u8], highest_seen: u64, now: i64) -> Result<Manifest, String> {
    manifest_with(envelope, &crate::keys::trusted(), highest_seen, now)
}

pub(crate) fn manifest_with(envelope: &[u8], keys: &[&str], highest_seen: u64, now: i64) -> Result<Manifest, String> {
    let Opened { manifest, .. } = open(envelope, keys, highest_seen, now)?;
    Ok(manifest)
}

#[cfg(test)]
pub(crate) fn open_all_with(envelope: &[u8], keys: &[&str], shards: &BTreeMap<String, Vec<u8>>, highest_seen: u64, now: i64) -> Result<DataSet, String> {
    open_all_bounded(envelope, keys, shards, highest_seen, now, Bounds::CRATE)
}

fn open_all_bounded(
    envelope: &[u8],
    keys: &[&str],
    shards: &BTreeMap<String, Vec<u8>>,
    highest_seen: u64,
    now: i64,
    bounds: Bounds,
) -> Result<DataSet, String> {
    let b = bounds.lowered();
    let Opened { manifest: m, .. } = open(envelope, keys, highest_seen, now)?;
    // the whole set's size first, by the manifest (each name checked below): nothing decompressed past the bound
    let total = shards.keys().filter_map(|n| m.shards.iter().find(|s| s.name == *n)).fold(0u64, |t, s| t.saturating_add(s.raw_size));
    if total > b.sum_raw_max {
        return Err("the device data set is too large".into());
    }
    let mut set = DataSet {
        seq: m.seq,
        generated_at: m.generated_at,
        not_after: m.not_after,
        sources: m.sources,
        advisories: BTreeMap::new(),
        status: BTreeMap::new(),
        names: None,
        eos: None,
    };
    for (name, bytes) in shards {
        let Some(info) = m.shards.iter().find(|s| s.name == *name) else {
            return Err(format!("the device data manifest names no shard “{}”", name.chars().take(40).collect::<String>()));
        };
        if name == EOS {
            set.eos = Some(open_eos_shard_within(bytes, info, m.generated_at, b.shard_raw_max)?);
        } else if name == NAMES {
            set.names = Some(open_names_shard_within(bytes, info, b.shard_raw_max)?);
        } else if name.starts_with(STATUS_PREFIX) {
            set.status.insert(name.clone(), open_status_shard_within(bytes, info, b.shard_raw_max)?);
        } else {
            set.advisories.insert(name.clone(), open_shard_within(bytes, info, b.shard_raw_max)?);
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Shard, UbuntuStatus};
    use crate::verify::tests::{advisory, pack, pack_status, sample_manifest, seal, status, NOW};

    /// A manifest naming a `nas` shard and a status shard, sealed with a key made for the test, and the two files.
    fn published() -> (Vec<u8>, String, BTreeMap<String, Vec<u8>>, Shard) {
        let shard = Shard { schema: 1, advisories: vec![advisory()] };
        let (z, info) = pack(&shard);
        let (zs, info_s) = pack_status(&status(&[("CVE-2026-0001", "openssl", UbuntuStatus::Needed)]), "ubuntu-status-noble");
        let mut m = sample_manifest(100, NOW);
        m.shards = vec![info, info_s];
        let (env, pk) = seal(&m, None);
        let files = BTreeMap::from([("nas".to_string(), z), ("ubuntu-status-noble".to_string(), zs)]);
        (env, pk, files, shard)
    }

    #[test]
    fn opens_what_was_fetched_and_nothing_else() {
        let (env, pk, files, shard) = published();
        assert_eq!(
            shard_paths_with(&env, &[&pk], 0, NOW).unwrap().into_iter().map(|r| (r.name, r.path)).collect::<Vec<_>>(),
            vec![
                ("nas".to_string(), "v1/shards/nas-1.json.zst".to_string()),
                ("ubuntu-status-noble".to_string(), "v1/shards/ubuntu-status-noble-1.json.zst".to_string())
            ]
        );
        let set = open_all_with(&env, &[&pk], &files, 0, NOW).unwrap();
        assert_eq!((set.seq, set.advisories.get("nas"), set.status.len()), (100, Some(&shard), 1));
        // the manifest itself, checked the same way: its numbers before any shard is fetched
        let m = manifest_with(&env, &[&pk], 0, NOW).unwrap();
        assert_eq!((m.seq, m.generated_at, m.not_after, m.shards.len()), (set.seq, set.generated_at, set.not_after, 2));
        // only the status shard fetched: the advisories are not in the result
        let some = BTreeMap::from([("ubuntu-status-noble".to_string(), files["ubuntu-status-noble"].clone())]);
        let set = open_all_with(&env, &[&pk], &some, 0, NOW).unwrap();
        assert!(set.advisories.is_empty() && set.status.contains_key("ubuntu-status-noble"));
    }

    #[test]
    fn one_failure_gives_nothing() {
        let (env, pk, files, _) = published();
        // a file the manifest does not name
        let mut extra = files.clone();
        extra.insert("qnap".into(), files["nas"].clone());
        assert!(open_all_with(&env, &[&pk], &extra, 0, NOW).unwrap_err().contains("names no shard"));
        // a file that is not the one named
        let mut swapped = files.clone();
        swapped.insert("nas".into(), files["ubuntu-status-noble"].clone());
        assert!(open_all_with(&env, &[&pk], &swapped, 0, NOW).unwrap_err().contains("not the one the manifest names"));
        // an older manifest than one seen, or an expired one
        assert!(open_all_with(&env, &[&pk], &files, 101, NOW).unwrap_err().contains("older"));
        assert!(shard_paths_with(&env, &[&pk], 101, NOW).unwrap_err().contains("older"));
        assert!(manifest_with(&env, &[&pk], 101, NOW).unwrap_err().contains("older"));
        assert!(manifest_with(&env, &[&pk], 0, NOW + 73 * 3600).unwrap_err().contains("expired"));
        assert!(open_all_with(&env, &[&pk], &files, 0, NOW + 73 * 3600).unwrap_err().contains("expired"));
    }

    #[test]
    fn the_whole_set_is_bounded_before_anything_is_decompressed() {
        // three shards the manifest says are 200 MiB each (each within SHARD_RAW_MAX): 600 MiB together – refused
        // before a single file's hash or contents is looked at (the files are not even shards)
        let mut m = sample_manifest(100, NOW);
        let base = m.shards[0].clone();
        let big = |name: &str| crate::model::ShardInfo { name: name.into(), path: format!("v1/shards/{name}-1.json.zst"), raw_size: 200 << 20, ..base.clone() };
        m.shards = vec![big("nas"), big("firmware"), big("ubuntu-status-noble")];
        let (env, pk) = seal(&m, None);
        let files: BTreeMap<String, Vec<u8>> = ["nas", "firmware", "ubuntu-status-noble"].into_iter().map(|n| (n.to_string(), b"x".to_vec())).collect();
        assert!(open_all_with(&env, &[&pk], &files, 0, NOW).unwrap_err().contains("too large"));
        // two of them: 400 MiB, within the bound – then the file is checked, and is not the one named
        let two: BTreeMap<String, Vec<u8>> = files.into_iter().take(2).collect();
        assert!(open_all_with(&env, &[&pk], &two, 0, NOW).unwrap_err().contains("not the one the manifest names"));
    }

    #[test]
    fn the_names_shard_comes_with_the_set_or_nothing_does() {
        let names = crate::names::tests::fixture();
        let raw = serde_json::to_vec(&names).unwrap();
        let z = zstd::encode_all(&raw[..], 19).unwrap();
        let info = crate::model::ShardInfo {
            name: "names".into(),
            path: "v1/shards/names-1.json.zst".into(),
            size: z.len() as u64,
            sha256: crate::verify::sha256_hex(&z),
            raw_size: raw.len() as u64,
            advisories: names.products.len() as u64,
        };
        let mut m = sample_manifest(100, NOW);
        m.shards = vec![info];
        let (env, pk) = seal(&m, None);
        let files = BTreeMap::from([("names".to_string(), z)]);
        let set = open_all_with(&env, &[&pk], &files, 0, NOW).unwrap();
        assert_eq!(set.names.as_ref().and_then(|n| n.product("synology", "DSM")).map(|p| p.product.as_str()), Some("synology/dsm"));
        assert!(set.advisories.is_empty() && set.status.is_empty(), "the names shard is neither");
        // not fetched: no names – every name "not known"
        assert_eq!(open_all_with(&env, &[&pk], &BTreeMap::new(), 0, NOW).unwrap().names, None);
        // its count not the manifest's: refused, and nothing of the set
        m.shards[0].advisories += 1;
        let (env, pk) = seal(&m, None);
        assert!(open_all_with(&env, &[&pk], &files, 0, NOW).unwrap_err().contains("does not match"));
    }

    #[test]
    fn the_signed_sizes_and_the_callers_lower_ceilings() {
        let (env, pk, files, _) = published();
        let refs = shard_paths_with(&env, &[&pk], 0, NOW).unwrap();
        assert!(refs.iter().all(|r| r.size == files[&r.name].len() as u64 && r.raw_size > 0), "the signed sizes, as fetched");
        let raw = |n: &str| refs.iter().find(|r| r.name == n).unwrap().raw_size;
        let within = |b: Bounds| open_all_bounded(&env, &[&pk], &files, 0, NOW, b);
        assert!(within(Bounds::CRATE).is_ok());
        // a shard over the caller's ceiling: refused before it is decompressed
        let small = Bounds { shard_raw_max: raw("nas") - 1, ..Bounds::CRATE };
        assert!(within(small).unwrap_err().contains("larger than allowed"));
        // the files together over the caller's sum
        let sum = Bounds { sum_raw_max: raw("nas") + raw("ubuntu-status-noble") - 1, ..Bounds::CRATE };
        assert!(within(sum).unwrap_err().contains("too large"));
        assert!(within(Bounds { sum_raw_max: raw("nas") + raw("ubuntu-status-noble"), ..Bounds::CRATE }).is_ok(), "exactly at it");
        // a caller can never raise the crate's: the 600 MiB set is refused with any bound
        let mut m = sample_manifest(100, NOW);
        let base = m.shards[0].clone();
        let big = |name: &str| crate::model::ShardInfo { name: name.into(), path: format!("v1/shards/{name}-1.json.zst"), raw_size: 200 << 20, ..base.clone() };
        m.shards = vec![big("nas"), big("firmware"), big("ubuntu-status-noble")];
        let (env, pk) = seal(&m, None);
        let all: BTreeMap<String, Vec<u8>> = ["nas", "firmware", "ubuntu-status-noble"].into_iter().map(|n| (n.to_string(), b"x".to_vec())).collect();
        let any = Bounds { shard_raw_max: u64::MAX, sum_raw_max: u64::MAX };
        assert!(open_all_bounded(&env, &[&pk], &all, 0, NOW, any).unwrap_err().contains("too large"));
        assert_eq!(any.lowered(), Bounds::CRATE);
    }

    #[test]
    fn only_the_pinned_keys_open_it() {
        // sealed with a key made here: not one of keys::KEYS, so the public doors refuse it
        let (env, _, files, _) = published();
        assert!(shard_paths(&env, 0, NOW).unwrap_err().contains("not signed"));
        assert!(manifest(&env, 0, NOW).unwrap_err().contains("not signed"));
        assert!(open_all(&env, &files, 0, NOW).unwrap_err().contains("not signed"));
    }
}
