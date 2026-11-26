//! `data/`: the facts kept from each vendor, one JSON file per advisory, plus each vendor's list of advisories read
//! without a product. The files change only when the facts do, so the repository's history is the data's history.

use serde::{Deserialize, Serialize};
use ssc_device_data::model::Advisory;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The largest file read from `data/`.
const FILE_MAX: u64 = 1 << 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stored {
    /// the vendor's status was not final: read again on every run
    pub open: bool,
    pub advisory: Advisory,
    /// rows of the page this pipeline did not understand (left out of the data, listed in the report)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub problems: Vec<String>,
}

/// Advisories read without a product row this pipeline understands (cloud services, old prose bulletins), with the
/// vendor's last revision date where it gives one: read again only when that changes, or in the weekly full run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skipped {
    pub ids: BTreeMap<String, Skip>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Skip {
    /// the vendor's last revision date, where its list gives one
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revised: String,
    /// why: "no device product", or what could not be read
    pub reason: String,
}

pub fn vendor_dir(data: &Path, vendor: &str) -> PathBuf {
    data.join(vendor)
}

/// `Synology-SA-26:21` → `Synology-SA-26-21.json`
pub fn file_name(id: &str) -> String {
    format!("{}.json", id.replace(':', "-"))
}

fn read_limited(p: &Path) -> Result<String, String> {
    let meta = std::fs::symlink_metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
    if !meta.is_file() || meta.len() > FILE_MAX {
        return Err(format!("{}: not a plain file of at most {FILE_MAX} bytes", p.display()));
    }
    std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Every stored advisory of `vendor`, by id.
pub fn load(data: &Path, vendor: &str) -> Result<BTreeMap<String, Stored>, String> {
    let dir = vendor_dir(data, vendor);
    let mut out = BTreeMap::new();
    let Ok(entries) = std::fs::read_dir(&dir) else { return Ok(out) };
    for e in entries {
        let p = e.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        if name.starts_with('_') || !name.ends_with(".json") {
            continue;
        }
        let s: Stored = serde_json::from_str(&read_limited(&p)?).map_err(|e| format!("{}: {e}", p.display()))?;
        ssc_device_data::verify::check_advisory(&s.advisory).map_err(|e| format!("{}: {e}", p.display()))?;
        if s.advisory.vendor != vendor || file_name(&s.advisory.id) != name {
            return Err(format!("{}: holds {} of {}", p.display(), s.advisory.id, s.advisory.vendor));
        }
        out.insert(s.advisory.id.clone(), s);
    }
    Ok(out)
}

fn write_if_changed(p: &Path, text: &str) -> Result<bool, String> {
    if std::fs::read_to_string(p).is_ok_and(|old| old == text) {
        return Ok(false);
    }
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, p).map_err(|e| format!("{}: {e}", p.display()))?;
    Ok(true)
}

fn pretty<T: Serialize>(v: &T) -> String {
    let mut s = serde_json::to_string_pretty(v).expect("json");
    s.push('\n');
    s
}

/// Writes `s` unless the file already holds it; whether it changed.
pub fn save(data: &Path, s: &Stored) -> Result<bool, String> {
    write_if_changed(&vendor_dir(data, &s.advisory.vendor).join(file_name(&s.advisory.id)), &pretty(s))
}

pub fn load_skipped(data: &Path, vendor: &str) -> Result<Skipped, String> {
    let p = vendor_dir(data, vendor).join("_skipped.json");
    if !p.exists() {
        return Ok(Skipped::default());
    }
    serde_json::from_str(&read_limited(&p)?).map_err(|e| format!("{}: {e}", p.display()))
}

pub fn save_skipped(data: &Path, vendor: &str, s: &Skipped) -> Result<bool, String> {
    write_if_changed(&vendor_dir(data, vendor).join("_skipped.json"), &pretty(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssc_device_data::model::{Row, Severity, Status, Versions};
    use ssc_device_data::version::Scheme;

    fn stored(id: &str) -> Stored {
        Stored {
            open: false,
            problems: vec![],
            advisory: Advisory {
                id: id.into(),
                vendor: "synology".into(),
                url: "https://www.synology.com/en-global/security/advisory/x".into(),
                published: "2099-01-01".into(),
                updated: "2099-01-02".into(),
                severity: Severity::Low,
                cves: vec![],
                rows: vec![Row {
                    product: "synology/dsm".into(),
                    scheme: Scheme::Synology,
                    versions: Versions::All,
                    status: Status::NoFix,
                    fixed: None,
                    severity: None,
                    model: None,
                    host: None,
                }],
            },
        }
    }

    #[test]
    fn round_trip_and_writes_only_changes() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let s = stored("Synology-SA-99:01");
        assert!(save(&d, &s).unwrap());
        assert!(!save(&d, &s).unwrap());
        assert!(d.join("synology/Synology-SA-99-01.json").is_file());
        assert_eq!(load(&d, "synology").unwrap().get("Synology-SA-99:01"), Some(&s));
        // a file under another advisory's name is refused
        std::fs::copy(d.join("synology/Synology-SA-99-01.json"), d.join("synology/Synology-SA-99-02.json")).unwrap();
        assert!(load(&d, "synology").is_err());
        std::fs::remove_file(d.join("synology/Synology-SA-99-02.json")).unwrap();
        let mut sk = Skipped::default();
        sk.ids.insert("Synology-SA-17:40".into(), Skip { revised: String::new(), reason: "no device product".into() });
        assert!(save_skipped(&d, "synology", &sk).unwrap());
        assert_eq!(load_skipped(&d, "synology").unwrap(), sk);
        assert_eq!(load(&d, "synology").unwrap().len(), 1);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
