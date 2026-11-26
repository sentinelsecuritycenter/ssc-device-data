//! `mirror`: fetches the vendors' advisories, keeps their facts in `data/`, and builds the signed device data set.
//!
//! ```text
//! mirror fetch   [--full] [--saved <synology dir> <qnap dir>]    data/, reports/, out/sources.json
//! mirror build   [--first]                                       out/manifest.json, out/v1/shards/…
//! mirror comment                                                 the trusted comment for minisign -t
//! mirror seal    [--first]                                       out/site/v1/… (after CI has signed)
//! mirror check   <current.json> [--min-seq <n>]                  a published data set, as a reader sees it
//! mirror assess  <product> <version> [--model <m>] [--host <product> <version>]
//!                                                                what the built data set says of one device
//! ```
//!
//! Every command takes `--previous <current.json>` (the data set published last, default `out/previous.json`) and
//! `--keys <dir>` (the public keys, default `keys/`). Paths are relative to the repository.

mod fetch;
mod http;
mod publish;
mod qnap;
mod store;
mod synology;
mod text;

use ssc_device_data::model::{Manifest, SourceInfo};
use std::path::{Path, PathBuf};

struct Args {
    rest: Vec<String>,
    full: bool,
    first: bool,
    saved: Option<(PathBuf, PathBuf)>,
    previous: PathBuf,
    keys: PathBuf,
    min_seq: u64,
    model: Option<String>,
    host: Option<(String, String)>,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        rest: Vec::new(),
        full: false,
        first: false,
        saved: None,
        previous: "out/previous.json".into(),
        keys: "keys".into(),
        min_seq: 0,
        model: None,
        host: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        let mut value = |name: &str| it.next().ok_or_else(|| format!("{name} needs a value"));
        match x.as_str() {
            "--full" => a.full = true,
            "--first" => a.first = true,
            "--saved" => a.saved = Some((value("--saved")?.into(), value("--saved")?.into())),
            "--previous" => a.previous = value("--previous")?.into(),
            "--keys" => a.keys = value("--keys")?.into(),
            "--min-seq" => a.min_seq = value("--min-seq")?.parse().map_err(|_| "--min-seq: a number")?,
            "--model" => a.model = Some(value("--model")?),
            "--host" => a.host = Some((value("--host")?, value("--host")?)),
            _ if x.starts_with("--") => return Err(format!("unknown option {x}")),
            _ => a.rest.push(x),
        }
    }
    Ok(a)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("✗ {e}");
        std::process::exit(1);
    }
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

const DATA: &str = "data";
const REPORTS: &str = "reports";
const OUT: &str = "out";

fn run() -> Result<(), String> {
    let a = args()?;
    let keys = keys(&a.keys)?;
    let keys: Vec<&str> = keys.iter().map(String::as_str).collect();
    let previous = || -> Result<Option<Manifest>, String> {
        let bytes = std::fs::read(&a.previous).ok().filter(|b| !b.is_empty());
        let p = publish::previous(bytes.as_deref(), &keys)?;
        match (&p, a.first) {
            (None, false) => Err(format!("{}: no published data set – pass --first for the very first one", a.previous.display())),
            (Some(_), true) => Err("--first, but a data set is published already".into()),
            _ => Ok(p),
        }
    };
    match a.rest.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["fetch"] => {
            let prev = std::fs::read(&a.previous).ok().filter(|b| !b.is_empty());
            let prev = publish::previous(prev.as_deref(), &keys).ok().flatten();
            fetch_all(&a, prev.as_ref())
        }
        ["build"] => {
            let path = Path::new(OUT).join("sources.json");
            let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let sources: Vec<SourceInfo> = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            let b = publish::build(Path::new(DATA), sources, previous()?.as_ref(), now(), Path::new(OUT))?;
            println!("seq={}", b.manifest.seq);
            println!("advisories={}", b.manifest.shards[0].advisories);
            Ok(())
        }
        ["comment"] => {
            let path = Path::new(OUT).join("manifest.json");
            let text = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let m: Manifest = serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            println!("{}", ssc_device_data::verify::trusted_comment(m.seq, &text));
            Ok(())
        }
        ["seal"] => {
            let m = publish::seal(Path::new(OUT), &keys, previous()?.as_ref(), now())?;
            println!("seq={}", m.seq);
            Ok(())
        }
        ["check", file] => {
            let env = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let o = ssc_device_data::verify::open(&env, &keys, a.min_seq, now())?;
            let m = &o.manifest;
            println!("seq={} generated_at={} not_after={} signer={}", m.seq, m.generated_at, m.not_after, o.signer);
            for s in &m.sources {
                println!("source {} ok={} fetched_at={} advisories={}", s.id, s.ok, s.fetched_at, s.advisories);
            }
            Ok(())
        }
        ["assess", product, version] => assess(&a, product, version),
        _ => Err("usage: mirror fetch|build|comment|seal|check|assess – see the comment at the top of src/main.rs".into()),
    }
}

/// The built (unsigned) data set in `out/` against one device, as the app would match it.
fn assess(a: &Args, product: &str, version: &str) -> Result<(), String> {
    let path = Path::new(OUT).join("manifest.json");
    let m: Manifest = serde_json::from_slice(&std::fs::read(&path).map_err(|e| format!("{}: {e} – run mirror build first", path.display()))?)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let device =
        ssc_device_data::matching::Device { product, version, model: a.model.as_deref(), host: a.host.as_ref().map(|(p, v)| (p.as_str(), v.as_str())) };
    for info in &m.shards {
        let z = std::fs::read(Path::new(OUT).join(&info.path)).map_err(|e| format!("{}: {e}", info.path))?;
        let shard = ssc_device_data::verify::open_shard(&z, info)?;
        let r = ssc_device_data::matching::assess(&shard, &device);
        println!("{}: {} advisories name {product}, {} speak of {version}, {} findings", info.name, r.named, r.covered, r.findings.len());
        if r.unreadable_version {
            println!("  the version is not one of its vendor's");
        }
        for f in &r.findings {
            println!("  {:?} {:?} {} – fixed in {} – {}", f.state, f.severity(), f.advisory.id, f.row.fixed.as_deref().unwrap_or("–"), f.advisory.url);
        }
    }
    Ok(())
}

/// The public keys in `dir` (`mirror-current.pub`, `mirror-next.pub`, as minisign writes them), and those built in.
fn keys(dir: &Path) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = ssc_device_data::keys::KEYS.iter().map(|k| k.to_string()).collect();
    for name in ["mirror-current.pub", "mirror-next.pub"] {
        let p = dir.join(name);
        let Ok(t) = std::fs::read_to_string(&p) else { continue };
        let key = t
            .lines()
            .nth(1)
            .map(str::trim)
            .filter(|k| minisign_verify::PublicKey::from_base64(k).is_ok())
            .ok_or_else(|| format!("{}: not a minisign public key", p.display()))?;
        if !out.iter().any(|k| k == key) {
            out.push(key.to_string());
        }
    }
    Ok(out)
}

fn fetch_all(a: &Args, previous: Option<&Manifest>) -> Result<(), String> {
    let data = Path::new(DATA);
    let mut pages: Box<dyn fetch::Pages> = match &a.saved {
        Some((s, q)) => Box::new(fetch::Saved { synology: s.clone(), qnap: q.clone() }),
        None => Box::new(http::Client::new()?),
    };
    let t = now();
    let mut sources = Vec::new();
    for vendor in ["synology", "qnap"] {
        let run = match vendor {
            "synology" => fetch::synology(pages.as_mut(), data, a.full, t),
            _ => fetch::qnap(pages.as_mut(), data, a.full),
        };
        let last = previous.and_then(|m| m.sources.iter().find(|s| s.id == vendor)).map_or(0, |s| s.fetched_at);
        let info = match run {
            Ok(r) => {
                println!("{vendor}: ok={} advisories={} fetched={} changed={}", r.ok, r.advisories, r.fetched, r.changed);
                for p in &r.problems {
                    println!("  {p}");
                }
                std::fs::create_dir_all(REPORTS).map_err(|e| format!("{REPORTS}: {e}"))?;
                std::fs::write(Path::new(REPORTS).join(format!("{vendor}.md")), fetch::report(data, vendor)?).map_err(|e| format!("{REPORTS}: {e}"))?;
                SourceInfo { id: vendor.into(), fetched_at: if r.ok { t } else { last }, ok: r.ok, advisories: r.advisories as u64 }
            }
            Err(e) => {
                println!("{vendor}: ok=false – {e} (last facts kept)");
                let kept = store::load(data, vendor)?.len() as u64;
                SourceInfo { id: vendor.into(), fetched_at: last, ok: false, advisories: kept }
            }
        };
        sources.push(info);
    }
    std::fs::create_dir_all(OUT).map_err(|e| format!("{OUT}: {e}"))?;
    let json = serde_json::to_vec_pretty(&sources).map_err(|e| format!("sources: {e}"))?;
    std::fs::write(Path::new(OUT).join("sources.json"), json).map_err(|e| format!("out/sources.json: {e}"))
}
