//! The data set: a signed manifest naming its shards, and the shards' advisories.
//!
//! Only facts are kept from a vendor's advisory: its id, dates, CVE ids, severities, the product versions it names
//! with their fixes, and a link to the vendor's page. No text of the advisory is copied.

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
pub struct ShardInfo {
    /// `nas`, later `firmware`
    pub name: String,
    /// relative to the host's root: `v1/shards/nas-<seq>.json.zst`
    pub path: String,
    /// bytes of the compressed file
    pub size: u64,
    /// SHA-256 of the compressed file, lowercase hex
    pub sha256: String,
    /// bytes once decompressed
    pub raw_size: u64,
    pub advisories: u64,
}

/// One source's state at publishing: a source that failed keeps its last good data, and says how old it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfo {
    /// `synology`, `qnap`
    pub id: String,
    /// unix seconds of its last complete fetch
    pub fetched_at: i64,
    /// whether this run's fetch was complete
    pub ok: bool,
    pub advisories: u64,
}

/// A shard, decompressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Shard {
    pub schema: u32,
    pub advisories: Vec<Advisory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// The host and the object the app reads first.
pub const HOST: &str = "https://data.serversecuritycenter.com";
pub const CURRENT: &str = "v1/current.json";
