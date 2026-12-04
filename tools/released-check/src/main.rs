//! The publisher's guard (SECURITY, 4 Dec 2026): before anything is uploaded, the built set in `out/site/` is opened by
//! the reader each RELEASED app pins – with that app's own calls (`reader::shard_paths`, `reader::open_all`) and its
//! pinned keys – and every file is written again with that revision's types and compared as JSON values: a field the
//! released app would not know, refused or silently passed over, stops the publish as surely as a file it refuses.
//! Exit 0: every released reader reads the set as it is; 1: one does not – nothing may be uploaded; 2: usage.
//!
//!   ssc-released-check <out/site>

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, site] = args.as_slice() else {
        eprintln!("usage: ssc-released-check <out/site>");
        return ExitCode::from(2);
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    match check_1_7(Path::new(site), now) {
        Ok(said) => {
            println!("the released 1.7 reader reads this set as it is: {said}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("::error::the released 1.7 reader does not read this set as it is – not published: {e}");
            ExitCode::from(1)
        }
    }
}

fn read(p: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The set's files as the manifest names them: the envelope (`v1/current.json`) and each shard by name.
type Files = (Vec<u8>, BTreeMap<String, Vec<u8>>);

/// The 1.7 app's own door to the set – copied from the app (src-tauri/src/discovery/local/devdata/open.rs, DI5 carrier A,
/// at a67cba84355effb8e9ac664f62b43f2e1fb1b015), not shared: the app is no dependency of this tool. Change these with the
/// app's file, never alone.
mod app_1_7 {
    /// the shards 1.7 reads – exactly these must be listed, and it fetches no other
    pub const SHARDS: &[&str] = &["nas", "names", "eos"];
    /// a shard's compressed size at most (`SHARD_MAX`)
    pub const SHARD_MAX: u64 = 8 << 20;
    /// the decompressed sizes at most: a shard, and the shards it reads together (`BOUNDS`)
    pub const SHARD_RAW_MAX: u64 = 32 << 20;
    pub const SUM_RAW_MAX: u64 = 64 << 20;
    /// a sequence more than this past now is refused (`AHEAD_MAX`)
    pub const AHEAD_MAX: i64 = 24 * 3600;
}

/// The app's door on what the signed manifest lists (`paths` in the app): the sequence not past the ceiling, each shard
/// of SHARDS listed and within the app's sizes, the three within its sum – the refs to fetch, or the app's refusal.
fn door_1_7(seq: u64, listed: &[released_1_7::reader::ShardRef], now: i64) -> Result<Vec<released_1_7::reader::ShardRef>, String> {
    use app_1_7::*;
    if i64::try_from(seq).map_or(true, |s| s > now.saturating_add(AHEAD_MAX)) {
        return Err("the device data manifest's sequence lies too far ahead".into());
    }
    let mut out = Vec::with_capacity(SHARDS.len());
    for name in SHARDS {
        let Some(s) = listed.iter().find(|s| s.name == *name) else {
            return Err(format!("the device data manifest lists no shard “{name}”"));
        };
        if s.size > SHARD_MAX || s.raw_size > SHARD_RAW_MAX {
            return Err(format!("the device data shard “{name}” is too large"));
        }
        out.push(s.clone());
    }
    if out.iter().fold(0u64, |t, s| t.saturating_add(s.raw_size)) > SUM_RAW_MAX {
        return Err("the device data set is too large".into());
    }
    Ok(out)
}

/// The 1.7 app's reader on the set in `site`: its own door and calls with its pinned keys – the manifest, the shards it
/// reads within its sizes, ONE `open_all_within` with its bounds, the ceiling again –, then every file the manifest
/// lists, read by the released reader's opener of its kind and written again by its types.
fn check_1_7(site: &Path, now: i64) -> Result<String, String> {
    use released_1_7 as r;
    let envelope = read(&site.join(r::model::CURRENT))?;
    let manifest = r::reader::manifest(&envelope, 0, now)?;
    let listed = r::reader::shard_paths(&envelope, 0, now)?;
    let mut files = BTreeMap::new();
    for s in door_1_7(manifest.seq, &listed, now)? {
        files.insert(s.name.clone(), read(&site.join(&s.path))?);
    }
    let bounds = r::reader::Bounds { shard_raw_max: app_1_7::SHARD_RAW_MAX, sum_raw_max: app_1_7::SUM_RAW_MAX };
    let set = r::reader::open_all_within(&envelope, &files, 0, now, bounds)?;
    door_1_7(set.seq, &listed, now)?;
    let mut shards = BTreeMap::new();
    for s in &listed {
        shards.insert(s.name.clone(), read(&site.join(&s.path))?);
    }
    same_1_7(&(envelope, shards))?;
    Ok(format!(
        "seq {}, {} advisory shard(s), {} status shard(s), names {}, eos {}",
        set.seq,
        set.advisories.len(),
        set.status.len(),
        if set.names.is_some() { "yes" } else { "no" },
        if set.eos.is_some() { "yes" } else { "no" }
    ))
}

/// Every file of the set opened by the 1.7 reader's own opener of its kind (its rules on every row: dates, makers,
/// names – the same checks `open_all` makes, here without the keys, so that a test sees them) and written again by the
/// 1.7 types: the same JSON value, or the file and the first place that is not. The shards were opened within the
/// reader's own bounds before (`open_all`), so they are decompressed here whole.
fn same_1_7((envelope, shards): &Files) -> Result<(), String> {
    use released_1_7 as r;
    let e: r::model::Envelope = rewritten("v1/current.json", envelope)?;
    let m: r::model::Manifest = rewritten("the manifest", e.manifest.as_bytes())?;
    for (name, z) in shards {
        let info = m.shards.iter().find(|s| s.name == *name).ok_or_else(|| format!("the manifest names no shard “{name}”"))?;
        match name.as_str() {
            r::eos::EOS => r::verify::open_eos_shard(z, info, m.generated_at).map(|_| ()),
            r::names::NAMES => r::verify::open_names_shard(z, info).map(|_| ()),
            n if n.starts_with(r::model::STATUS_PREFIX) => r::verify::open_status_shard(z, info).map(|_| ()),
            _ => r::verify::open_shard(z, info).map(|_| ()),
        }?;
        let raw = zstd::decode_all(&z[..]).map_err(|e| format!("the shard “{name}”: {e}"))?;
        let what = format!("the shard “{name}”");
        match name.as_str() {
            r::eos::EOS => rewritten::<r::eos::EosShard>(&what, &raw).map(|_| ())?,
            r::names::NAMES => rewritten::<r::names::NamesShard>(&what, &raw).map(|_| ())?,
            n if n.starts_with(r::model::STATUS_PREFIX) => rewritten::<r::model::StatusShard>(&what, &raw).map(|_| ())?,
            _ => rewritten::<r::model::Shard>(&what, &raw).map(|_| ())?,
        }
    }
    Ok(())
}

/// `bytes` read by `T` and written again: equal as JSON values (never as bytes – spacing and key order are no
/// difference), or where they first differ.
fn rewritten<T: serde::de::DeserializeOwned + serde::Serialize>(what: &str, bytes: &[u8]) -> Result<T, String> {
    let original: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| format!("{what}: {e}"))?;
    let typed: T = serde_json::from_value(original.clone()).map_err(|e| format!("{what}: {e}"))?;
    let again = serde_json::to_value(&typed).map_err(|e| format!("{what}: {e}"))?;
    match first_difference(&original, &again, String::new()) {
        None => Ok(typed),
        Some(at) => Err(format!("{what} holds what the released reader does not read as written, at “{at}”")),
    }
}

/// The JSON pointer of the first place `a` and `b` differ; None when they are equal.
fn first_difference(a: &serde_json::Value, b: &serde_json::Value, at: String) -> Option<String> {
    use serde_json::Value::{Array, Object};
    match (a, b) {
        (Object(x), Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            keys.into_iter().find_map(|k| match (x.get(k), y.get(k)) {
                (Some(p), Some(q)) => first_difference(p, q, format!("{at}/{k}")),
                _ => Some(format!("{at}/{k}")),
            })
        }
        (Array(x), Array(y)) if x.len() == y.len() => x.iter().zip(y).enumerate().find_map(|(i, (p, q))| first_difference(p, q, format!("{at}/{i}"))),
        _ if a == b => None,
        _ => Some(if at.is_empty() { "/".into() } else { at }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use r::model::{Advisory, Envelope, Manifest, Row, Severity, Shard, ShardInfo, SourceInfo, Status, Versions, CURRENT, SCHEMA};
    use released_1_7 as r;

    const NOW: i64 = 1_796_385_600;

    fn advisory() -> Advisory {
        Advisory {
            id: "Synology-SA-99:01".into(),
            vendor: "synology".into(),
            url: "https://www.synology.com/en-global/security/advisory/Synology_SA_99_01".into(),
            published: "2026-10-20".into(),
            updated: "2026-11-02".into(),
            severity: Severity::Critical,
            cves: vec!["CVE-2026-0001".into()],
            rows: vec![Row {
                product: "synology/dsm".into(),
                scheme: r::version::Scheme::Synology,
                versions: Versions::Line("7.2".into()),
                status: Status::Fixed,
                fixed: Some("7.2.2-72806".into()),
                severity: None,
                model: None,
                host: None,
            }],
        }
    }

    /// A made-up set signed by a key made here: the envelope and its one advisory shard, the shard's JSON as `shard`
    /// gives it (a test changes it before it is packed and signed, as a publisher ahead of the app would).
    fn set(shard: serde_json::Value) -> (Files, String) {
        set_of(&[("nas", shard, 1)])
    }

    /// The same with shards of any kind: (name, JSON, the count the manifest names).
    fn set_of(given: &[(&str, serde_json::Value, u64)]) -> (Files, String) {
        let mut infos = Vec::new();
        let mut files = BTreeMap::new();
        for (name, value, count) in given {
            let raw = serde_json::to_vec(value).unwrap();
            let z = zstd::encode_all(&raw[..], 3).unwrap();
            infos.push(ShardInfo {
                name: name.to_string(),
                path: format!("v1/shards/{name}-7.json.zst"),
                size: z.len() as u64,
                sha256: r::verify::sha256_hex(&z),
                raw_size: raw.len() as u64,
                advisories: *count,
            });
            files.insert(name.to_string(), z);
        }
        let m = Manifest {
            schema: SCHEMA,
            seq: 7,
            generated_at: NOW - 60,
            not_after: NOW + 72 * 3600,
            shards: infos,
            sources: vec![SourceInfo { id: "synology".into(), fetched_at: NOW - 60, ok: true, advisories: 1 }],
            notice: "test".into(),
        };
        let text = serde_json::to_string(&m).unwrap();
        let kp = minisign::KeyPair::generate_unencrypted_keypair().unwrap();
        let sig =
            minisign::sign(Some(&kp.pk), &kp.sk, std::io::Cursor::new(text.as_bytes()), Some(&r::verify::trusted_comment(7, text.as_bytes())), None).unwrap();
        let envelope = serde_json::to_vec(&Envelope { manifest: text, minisig: sig.into_string() }).unwrap();
        ((envelope, files), kp.pk.to_base64())
    }

    fn good() -> serde_json::Value {
        serde_json::to_value(Shard { schema: SCHEMA, advisories: vec![advisory()] }).unwrap()
    }

    /// The set as published today: the released reader opens it with the signing key, and every file reads as written.
    #[test]
    fn a_set_the_released_reader_reads_as_written_passes() {
        let ((env, shards), pk) = set(good());
        let o = r::verify::open(&env, &[&pk], 0, NOW).unwrap();
        assert_eq!(r::verify::open_shard(&shards["nas"], &o.manifest.shards[0]).map(|s| s.advisories.len()), Ok(1));
        assert_eq!(same_1_7(&(env, shards)), Ok(()));
    }

    /// The proof that the guard does not rest on the reader's strictness (SECURITY): a field in an advisory ROW – a
    /// struct the reader at 45174e3d reads without a word, passing the field over – is a difference here, and stops.
    #[test]
    fn a_field_the_released_reader_would_pass_over_stops_the_publish() {
        let mut v = good();
        v["advisories"][0]["rows"][0]["only_on_hardware"] = serde_json::json!("rev B");
        let ((env, shards), pk) = set(v);
        let o = r::verify::open(&env, &[&pk], 0, NOW).unwrap();
        let read = r::verify::open_shard(&shards["nas"], &o.manifest.shards[0]);
        let err = same_1_7(&(env, shards)).unwrap_err();
        assert!(err.contains("/advisories/0/rows/0/only_on_hardware"), "{err}");
        // what the reader itself does with it, printed beside: at 45174e3d it opens (the field passed over)
        println!("the released reader alone on that shard: {:?}", read.map(|s| s.advisories.len()));
    }

    /// Spacing and key order are no difference: the same values written otherwise pass.
    #[test]
    fn spacing_and_key_order_are_no_difference() {
        let text = serde_json::to_string_pretty(&good()).unwrap();
        let reordered: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut keys: Vec<(String, serde_json::Value)> = reordered.as_object().unwrap().clone().into_iter().collect();
        keys.reverse();
        let shuffled = format!("{{\n  {}\n}}", keys.iter().map(|(k, v)| format!("\"{k}\" :  {v}")).collect::<Vec<_>>().join(" ,\n "));
        assert!(rewritten::<Shard>("x", shuffled.as_bytes()).is_ok());
        assert_eq!(first_difference(&serde_json::json!({"a": [1, 2]}), &serde_json::json!({"a": [1, 2]}), String::new()), None);
        assert_eq!(first_difference(&serde_json::json!({"a": [1, 2]}), &serde_json::json!({"a": [1, 3]}), String::new()).as_deref(), Some("/a/1"));
    }

    /// An end-of-support row as the publisher writes it (made up): `extra` is merged into it.
    fn eos_row(extra: serde_json::Value) -> serde_json::Value {
        let mut row = serde_json::json!({
            "maker": "qnap", "models": ["TS-0001"], "source_url": "https://www.qnap.com/en/product/status", "stated_at": "2026-12-04"
        });
        row.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
        serde_json::json!({ "schema": SCHEMA, "rows": [row] })
    }

    /// What the publisher of a newer revision may write and the released reader (45174e3d) does not read – a month as
    /// the date, a side ended without one – stops the publish by the released reader's own rules; a day passes.
    #[test]
    fn what_only_a_newer_reader_reads_stops_the_publish() {
        let day = eos_row(serde_json::json!({ "security_until": "2022-10-31", "support_until": "2022-10-31" }));
        let ((env, shards), _) = set_of(&[("nas", good(), 1), ("eos", day, 1)]);
        assert_eq!(same_1_7(&(env, shards)), Ok(()), "a day: the released reader reads it");
        let month = eos_row(serde_json::json!({ "security_until": "2022-10", "support_until": "2022-10" }));
        let ((env, shards), _) = set_of(&[("nas", good(), 1), ("eos", month, 1)]);
        let err = same_1_7(&(env, shards)).unwrap_err();
        assert!(err.contains("invalid row 0: date"), "a month: {err}");
        let ended = eos_row(serde_json::json!({ "security_ended": true }));
        let ((env, shards), _) = set_of(&[("nas", good(), 1), ("eos", ended, 1)]);
        let err = same_1_7(&(env, shards)).unwrap_err();
        assert!(err.contains("security_ended"), "ended without a date: {err}");
    }

    fn listed(name: &str, size: u64, raw_size: u64) -> r::reader::ShardRef {
        r::reader::ShardRef { name: name.into(), path: format!("v1/shards/{name}-7.json.zst"), size, raw_size }
    }

    /// The 1.7 app's door (its open.rs): a set it would refuse is refused here, before anything else – a set without
    /// one of its three shards, a shard over its sizes, the three over its sum, a sequence more than a day ahead.
    #[test]
    fn the_apps_own_door_refuses_what_every_1_7_app_refuses() {
        let three = || vec![listed("nas", 1000, 4000), listed("names", 100, 400), listed("eos", 100, 400), listed("ubuntu-status-noble", 9 << 20, 40 << 20)];
        let seq = NOW as u64;
        assert_eq!(
            door_1_7(seq, &three(), NOW).map(|r| r.into_iter().map(|s| s.name).collect::<Vec<_>>()),
            Ok(vec!["nas".into(), "names".into(), "eos".into()]),
            "only the three it reads, whatever else is listed"
        );
        let without_names: Vec<_> = three().into_iter().filter(|s| s.name != "names").collect();
        assert_eq!(door_1_7(seq, &without_names, NOW), Err("the device data manifest lists no shard “names”".into()));
        let mut big = three();
        big[0].size = (8 << 20) + 1;
        assert_eq!(door_1_7(seq, &big, NOW), Err("the device data shard “nas” is too large".into()), "over 8 MiB compressed");
        let mut raw = three();
        raw[2].raw_size = (32 << 20) + 1;
        assert_eq!(door_1_7(seq, &raw, NOW), Err("the device data shard “eos” is too large".into()), "over 32 MiB raw");
        let mut sum = three();
        (sum[0].raw_size, sum[1].raw_size, sum[2].raw_size) = (30 << 20, 30 << 20, 5 << 20);
        assert_eq!(door_1_7(seq, &sum, NOW), Err("the device data set is too large".into()), "over 64 MiB together");
        assert_eq!(door_1_7(seq + 24 * 3600, &three(), NOW).map(|r| r.len()), Ok(3), "a day ahead: still in");
        assert_eq!(door_1_7(seq + 2 * 24 * 3600, &three(), NOW), Err("the device data manifest's sequence lies too far ahead".into()), "two days ahead");
    }

    /// The app's own calls: a set signed by a key the release does not pin is refused, whatever its files say.
    #[test]
    fn a_set_signed_by_an_unpinned_key_is_refused() {
        let ((env, shards), _) = set(good());
        let d = std::env::temp_dir().join(format!("ssc-released-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("v1/shards")).unwrap();
        std::fs::write(d.join(CURRENT), &env).unwrap();
        std::fs::write(d.join("v1/shards/nas-7.json.zst"), &shards["nas"]).unwrap();
        // the released reader's own refusal, from its pinned keys – never a refusal of the guard's making
        assert_eq!(check_1_7(&d, NOW), Err("the device data is not signed with a device data key".to_string()));
        assert_eq!(same_1_7(&(env, shards)), Ok(()), "the files themselves read as written");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
