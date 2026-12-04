//! The data set: a signed manifest naming its shards – the NAS advisories, and one status table per Ubuntu release.
//!
//! Only facts are kept from a vendor's advisory: its id, dates, CVE ids, severities, the product versions it names
//! with their fixes, and a link to the vendor's page. No text of the advisory is copied. From Ubuntu's security data
//! only the status of a CVE in a release's source package is kept, where it is not fixed.

use crate::version::Scheme;
use serde::{Deserialize, Serialize};

/// The schema of the manifest and of every shard. A reader refuses another one.
pub const SCHEMA: u32 = 1;

/// `v1/current.json`: the manifest and its minisign signature in one object, so that no reader ever sees a manifest
/// next to another manifest's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    /// the manifest's JSON text, exactly as signed (its UTF-8 bytes are what the signature covers)
    pub manifest: String,
    /// the minisign signature of those bytes; its trusted comment is `ssc-device-data <seq> <sha256 of the bytes>`
    pub minisig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    /// higher than every manifest published before (the publisher uses `generated_at`)
    pub seq: u64,
    /// unix seconds
    pub generated_at: i64,
    /// unix seconds: a reader refuses the manifest after it
    pub not_after: i64,
    pub shards: Vec<ShardInfo>,
    pub sources: Vec<SourceInfo>,
    /// what the data is and where it comes from
    pub notice: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShardInfo {
    /// `nas`, or `ubuntu-status-<codename>` ([`STATUS_PREFIX`])
    pub name: String,
    /// relative to the host's root: `v1/shards/<name>-<seq>.json.zst`
    pub path: String,
    /// bytes of the compressed file
    pub size: u64,
    /// SHA-256 of the compressed file, lowercase hex
    pub sha256: String,
    /// bytes once decompressed
    pub raw_size: u64,
    /// the advisories of a `nas` shard; the rows of a status shard
    pub advisories: u64,
}

/// One source's state at publishing: a source that failed keeps its last good data, and says how old it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceInfo {
    /// `synology`, `qnap`, `ubuntu`
    pub id: String,
    /// unix seconds of its last complete fetch
    pub fetched_at: i64,
    /// whether this run's fetch was complete
    pub ok: bool,
    /// the advisories kept; for `ubuntu` the CVE documents read
    pub advisories: u64,
}

/// A shard, decompressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Shard {
    pub schema: u32,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Advisory {
    /// the vendor's id: `Synology-SA-26:21`, `QSA-26-18`
    pub id: String,
    /// `synology`, `qnap`
    pub vendor: String,
    /// the vendor's page
    pub url: String,
    /// `YYYY-MM-DD`
    pub published: String,
    /// `YYYY-MM-DD`, the vendor's last revision
    pub updated: String,
    /// the vendor's overall severity
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cves: Vec<String>,
    pub rows: Vec<Row>,
}

/// One product line the advisory names, and what it says about it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    /// `synology/dsm`, `synology/pkg/synology-photos`, `qnap/qts`, `qnap/quts-hero`, `qnap/qpkg/notes-station-3`, …
    pub product: String,
    pub scheme: Scheme,
    pub versions: Versions,
    pub status: Status,
    /// the first version with the fix (status `fixed`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixed: Option<String>,
    /// the row's own severity, where it differs from the advisory's
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// only on this hardware model (lowercase: `rt2600ac`, `ds3622xs+`)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// only on this system: an app's row for "DSM 7.2" holds only where the app runs on DSM 7.2
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<Host>,
}

/// The system an app's row is bound to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    /// `synology/dsm`, `synology/srm`, `qnap/qts`, …
    pub product: String,
    pub versions: Versions,
}

/// Which versions a row speaks of. Lines are dotted prefixes: `7.2` covers 7.2, 7.2.1, 7.2.2 and their builds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Versions {
    /// a line and all its builds: `7.2.2`, QNAP's `h6.0.x` as `6.0`
    Line(String),
    /// that line and every earlier one (QNAP's "5.2.11 and earlier")
    Upto(String),
    /// that line and every later one (Synology's "DSM 7.2 or above")
    From(String),
    /// the lines from the first to the second, both included (Synology's "DSM 7.0 – 7.1")
    Between(String, String),
    /// every version
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// fixed in `fixed`
    Fixed,
    /// fixed by the system's upgrade: `fixed` is a version of the row's `host` (Synology's "Upgrade to DSM 6.2.2-24922
    /// or above" for an app)
    HostFixed,
    /// affected, and no fix is out (Synology's "Ongoing", QNAP's "Fixing", a line that gets none)
    NoFix,
    NotAffected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// the vendor names none, or "Information"
    None,
    Low,
    Moderate,
    Important,
    Critical,
}

/// The name of a status shard before its release's codename: `ubuntu-status-noble`.
pub const STATUS_PREFIX: &str = "ubuntu-status-";

/// A status shard, decompressed: Ubuntu's status of every CVE in every source package of one release, where it is not
/// fixed (the fixed versions come from OSV). Sorted by CVE id, then package (byte order), each pair once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusShard {
    pub schema: u32,
    /// `ubuntu`
    pub distro: String,
    /// the release's codename: `noble`
    pub release: String,
    /// the source archive's Last-Modified, RFC 3339 (`2026-11-26T18:26:39Z`)
    pub source_modified: String,
    pub rows: Vec<StatusRow>,
}

/// One CVE in one source package: written as `["CVE-2026-3909", "webkit2gtk", "pending"]`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(from = "(String, String, UbuntuStatus)", into = "(String, String, UbuntuStatus)")]
pub struct StatusRow {
    pub cve: String,
    /// the Ubuntu source package
    pub package: String,
    pub status: UbuntuStatus,
}

impl From<(String, String, UbuntuStatus)> for StatusRow {
    fn from((cve, package, status): (String, String, UbuntuStatus)) -> Self {
        StatusRow { cve, package, status }
    }
}

impl From<StatusRow> for (String, String, UbuntuStatus) {
    fn from(r: StatusRow) -> Self {
        (r.cve, r.package, r.status)
    }
}

/// Ubuntu's status of a CVE in a release's package, where it is not fixed – the most open first (a pair with two of them
/// keeps the first).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UbuntuStatus {
    /// affected, and a fix is being worked on
    Pending,
    /// affected, and it needs a fix
    Needed,
    /// affected and understood, and its fix is put off
    Deferred,
    /// not yet triaged
    UnderInvestigation,
    /// affected, and the release no longer gets fixes for the package: upgrade the release
    EndOfLife,
    /// affected, and Ubuntu decided not to fix it
    Ignored,
    NotAffected,
}

/// The host and the object the app reads first: the mirror's own host, serving only `v1/current.json` and
/// `v1/shards/*`, no cookies.
pub const HOST: &str = "https://data.sentinelsecuritycenter.com";
pub const CURRENT: &str = "v1/current.json";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verify::tests::{advisory, sample_manifest, status};

    /// `v` with a field no reader knows, put into the object at the JSON pointer `at`.
    fn with_unknown(mut v: serde_json::Value, at: &str) -> serde_json::Value {
        v.pointer_mut(at).and_then(|o| o.as_object_mut()).expect(at).insert("unknown_field".into(), serde_json::json!(true));
        v
    }

    /// Every struct of a published set refuses a field it does not know (v1 is frozen: a field a reader passed over
    /// could make its answer calmer than the truth) – read as it was written, it opens.
    #[test]
    fn every_struct_of_the_set_refuses_a_field_it_does_not_know() {
        let m = serde_json::to_value(sample_manifest(7, 1_795_000_000)).unwrap();
        assert!(serde_json::from_value::<Manifest>(m.clone()).is_ok());
        for at in ["", "/shards/0", "/sources/0"] {
            assert!(serde_json::from_value::<Manifest>(with_unknown(m.clone(), at)).is_err(), "manifest {at:?}");
        }
        let mut a = advisory();
        a.rows[0].host = Some(Host { product: "synology/dsm".into(), versions: Versions::From("7.2".into()) });
        let s = serde_json::to_value(Shard { schema: SCHEMA, advisories: vec![a] }).unwrap();
        assert!(serde_json::from_value::<Shard>(s.clone()).is_ok());
        for at in ["", "/advisories/0", "/advisories/0/rows/0", "/advisories/0/rows/0/host"] {
            assert!(serde_json::from_value::<Shard>(with_unknown(s.clone(), at)).is_err(), "advisory shard {at:?}");
        }
        let st = serde_json::to_value(status(&[("CVE-2026-0001", "openssl", UbuntuStatus::Needed)])).unwrap();
        assert!(serde_json::from_value::<StatusShard>(st.clone()).is_ok());
        assert!(serde_json::from_value::<StatusShard>(with_unknown(st.clone(), "")).is_err(), "status shard");
        let e = serde_json::json!({ "manifest": "{}", "minisig": "x" });
        assert!(serde_json::from_value::<Envelope>(with_unknown(e, "")).is_err(), "envelope");
    }

    /// The tuple forms are strict by their length: a status row of four, a `between` of three, an enum object with a
    /// second key – refused.
    #[test]
    fn the_tuple_forms_refuse_an_element_they_do_not_know() {
        assert!(serde_json::from_str::<StatusRow>(r#"["CVE-2026-0001", "openssl", "needed"]"#).is_ok());
        assert!(serde_json::from_str::<StatusRow>(r#"["CVE-2026-0001", "openssl", "needed", "more"]"#).is_err());
        assert!(serde_json::from_str::<Versions>(r#"{ "between": ["7.0", "7.1"] }"#).is_ok());
        assert!(serde_json::from_str::<Versions>(r#"{ "between": ["7.0", "7.1", "7.2"] }"#).is_err());
        assert!(serde_json::from_str::<Versions>(r#"{ "line": "7.2", "unknown_field": true }"#).is_err());
        assert!(serde_json::from_str::<Versions>(r#""all""#).is_ok());
    }
}
