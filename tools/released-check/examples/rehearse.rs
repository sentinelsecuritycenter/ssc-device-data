//! The offline rehearsal (SECURITY, 4 Dec 2026), by hand, never in CI: a set `mirror build` made from this repository's
//! REAL data/ – unsigned, nothing uploaded – through the 1.7 app's door and every file's opener and rewrite at the
//! released revision, as the guard checks a published set. The signature is the one part it cannot show (no real key
//! here): that is the published run's.
//!
//!   cargo run --manifest-path tools/released-check/Cargo.toml --example rehearse -- <the built set's out/>
//!
//! Exit 0: the set would pass; 1: what would stop it; 2: usage.

use released_1_7 as r;
use ssc_released_check::{door_1_7, same_1_7};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, out] = args.as_slice() else {
        eprintln!("usage: rehearse <the built set's out/>");
        return ExitCode::from(2);
    };
    match rehearse(PathBuf::from(out)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rehearsal: would stop the publish: {e}");
            ExitCode::from(1)
        }
    }
}

fn rehearse(out: PathBuf) -> Result<(), String> {
    let text = std::fs::read_to_string(out.join("manifest.json")).map_err(|e| format!("manifest.json: {e}"))?;
    let m: r::model::Manifest = serde_json::from_str(&text).map_err(|e| format!("manifest.json: {e}"))?;
    // the moment just after the build: the app's ceiling on the sequence and the manifest's validity as then
    let now = m.generated_at + 60;
    let listed: Vec<r::reader::ShardRef> =
        m.shards.iter().map(|s| r::reader::ShardRef { name: s.name.clone(), path: s.path.clone(), size: s.size, raw_size: s.raw_size }).collect();
    let wanted = door_1_7(m.seq, &listed, now)?;
    let mut shards = BTreeMap::new();
    for s in &m.shards {
        shards.insert(s.name.clone(), std::fs::read(out.join(&s.path)).map_err(|e| format!("{}: {e}", s.path))?);
    }
    let envelope = serde_json::to_vec(&r::model::Envelope { manifest: text, minisig: "unsigned: an offline rehearsal".into() }).map_err(|e| e.to_string())?;
    same_1_7(&(envelope, shards))?;
    for s in &m.shards {
        println!("rehearsal: {} – {} entries, {} bytes, {} raw", s.name, s.advisories, s.size, s.raw_size);
    }
    println!(
        "rehearsal: seq {}; the 1.7 app's door takes {:?}; every file read as written by the released reader",
        m.seq,
        wanted.iter().map(|s| s.name.as_str()).collect::<Vec<_>>()
    );
    Ok(())
}
