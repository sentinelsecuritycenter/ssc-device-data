//! Ubuntu's status of each CVE in the source packages of each release it supports, from Canonical's VEX data: one
//! archive (`vex-all.tar.xz`, about 80 MB, 30 GB of JSON), read once per run as a stream – never unpacked to disk – and
//! kept as one table per release in `data/ubuntu-status/<codename>.json`. Only what is not fixed is kept; the fixed
//! versions come from OSV.
//!
//! - A statement counts for a product `pkg:deb/ubuntu/<package>@<version>?arch=source&distro=<codename>` of a release
//!   in [`RELEASES`]; binary packages, other releases and the ESM, FIPS and other pockets are left out.
//! - Its status is read from Ubuntu's exact wording ([`said`]); a wording no rule knows stops the run, so a new one is
//!   never taken for another status unseen.
//! - A package of a release with a `fixed` statement for any of its versions keeps no other status for that CVE: the
//!   others are older builds, and the fix exists.
//! - Two other statuses for one package keep the most open ([`UbuntuStatus`]'s order); the run reports them.
//! - "Not affected" because the release has no such package is left out: no device has it from that release.

use crate::http::{Download, Validators};
use serde::{Deserialize, Serialize};
use ssc_device_data::model::{StatusRow, StatusShard, UbuntuStatus, SCHEMA};
use ssc_device_data::verify;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const ARCHIVE: &str = "https://security-metadata.canonical.com/vex/vex-all.tar.xz";
/// The releases kept: every one Ubuntu still supports, standard or ESM, and the current interim release.
pub const RELEASES: &[&str] = &["xenial", "bionic", "focal", "jammy", "noble", "resolute", "stonking"];
/// The archive at most, compressed (about 80 MB in 2026).
pub const ARCHIVE_MAX: u64 = 1 << 30;
/// A document at most (the largest was 17 MB in 2026).
pub const DOC_MAX: u64 = 64 << 20;
/// The CVE documents at most (about 76,000 in 2026).
pub const DOCS_MAX: usize = 1_000_000;
/// The conflicts and problems a report lists by name (all are counted).
const LISTED: usize = 200;

/// A release's table: package → CVE → status.
pub type Table = BTreeMap<String, BTreeMap<String, UbuntuStatus>>;

/// What one read of the archive found.
#[derive(Debug, Default)]
pub struct Found {
    pub tables: BTreeMap<String, Table>,
    pub docs: usize,
    /// packages of a release whose other statuses a `fixed` statement dropped
    pub dropped_by_fix: usize,
    /// packages of a release with two statuses other than fixed: `CVE package release: a, b`
    pub conflicts: Vec<String>,
    /// statements left out, and why (a package name that is no Debian source name)
    pub problems: Vec<String>,
}

#[derive(Deserialize)]
struct Doc {
    #[serde(rename = "@id")]
    id: Option<String>,
    #[serde(default)]
    statements: Vec<Statement>,
}

#[derive(Deserialize)]
struct Statement {
    #[serde(default)]
    products: Vec<Product>,
    status: String,
    #[serde(default)]
    justification: Option<String>,
    #[serde(default)]
    action_statement: Option<String>,
    #[serde(default)]
    status_notes: Option<String>,
}

#[derive(Deserialize)]
struct Product {
    #[serde(rename = "@id")]
    id: String,
}

/// What a statement says of its products.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    Fixed,
    Status(UbuntuStatus),
    /// not affected because the release has no such package
    Absent,
}

const PACKAGE: &str = "This package (for the given release) ";

/// The text with its whitespace collapsed.
fn words(s: Option<&str>) -> String {
    s.unwrap_or_default().split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `Ubuntu Security Team classified this CVE as of Medium priority.`
fn triaged_priority(notes: &str) -> bool {
    notes
        .strip_prefix("Ubuntu Security Team classified this CVE as of ")
        .and_then(|r| r.strip_suffix(" priority."))
        .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphabetic()))
}

/// A statement's status from Ubuntu's wording; Err for a status, justification or wording no rule knows.
fn said(s: &Statement) -> Result<Said, String> {
    let action = words(s.action_statement.as_deref());
    let notes = words(s.status_notes.as_deref());
    let starts = |text: &str, rest: &str| text.strip_prefix(PACKAGE).is_some_and(|t| t.starts_with(rest));
    match (s.status.as_str(), s.justification.as_deref()) {
        ("fixed", _) => Ok(Said::Fixed),
        ("not_affected", Some("vulnerable_code_not_present")) => Ok(Said::Status(UbuntuStatus::NotAffected)),
        ("not_affected", Some("component_not_present")) => Ok(Said::Absent),
        ("affected", _) if starts(&action, "is vulnerable to the CVE, needs fixing, and it is being actively worked on.") => {
            Ok(Said::Status(UbuntuStatus::Pending))
        }
        ("affected", _) if starts(&action, "is vulnerable to the CVE and needs fixing.") => Ok(Said::Status(UbuntuStatus::Needed)),
        ("affected", _) if starts(&action, "is vulnerable to the CVE, the problem is understood, but the Ubuntu Security Team decided to not fix it.") => {
            Ok(Said::Status(UbuntuStatus::Ignored))
        }
        ("affected", _) if starts(&action, "is no longer supported. Please upgrade your system.") => Ok(Said::Status(UbuntuStatus::EndOfLife)),
        ("under_investigation", _) if starts(&notes, "is vulnerable to the CVE, the problem is understood, but it is currently deferred.") => {
            Ok(Said::Status(UbuntuStatus::Deferred))
        }
        ("under_investigation", _)
            if triaged_priority(&notes) || notes == "The vulnerability of this package (for the given release) is not known and needs to be evaluated." =>
        {
            Ok(Said::Status(UbuntuStatus::UnderInvestigation))
        }
        ("affected", _) => Err(format!("an unknown wording of “affected”: “{}”", action.chars().take(160).collect::<String>())),
        ("under_investigation", _) => Err(format!("an unknown wording of “under_investigation”: “{}”", notes.chars().take(160).collect::<String>())),
        ("not_affected", j) => Err(format!("an unknown justification of “not_affected”: {j:?}")),
        (other, _) => Err(format!("an unknown status “{}”", other.chars().take(40).collect::<String>())),
    }
}

/// `%2B` and the like decoded; None for a broken escape or text that is no UTF-8.
fn percent_decoded(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = b.get(i + 1..i + 3).filter(|h| h.iter().all(u8::is_ascii_hexdigit))?;
            out.push(u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// The source package and the release of `pkg:deb/ubuntu/<package>@<version>?arch=source&distro=<codename>`; None for a
/// binary package, another pocket (`esm-infra/focal`) or anything else. The package as written, decoded.
fn source_product(purl: &str) -> Option<(String, &str)> {
    let rest = purl.strip_prefix("pkg:deb/ubuntu/")?;
    let (name_version, query) = rest.split_once('?')?;
    let name = name_version.split_once('@').map_or(name_version, |(n, _)| n);
    let mut arch = None;
    let mut distro = None;
    for kv in query.split('&') {
        match kv.split_once('=') {
            Some(("arch", v)) => arch = Some(v),
            Some(("distro", v)) => distro = Some(v),
            _ => {}
        }
    }
    (arch == Some("source")).then_some(())?;
    Some((percent_decoded(name)?, distro?))
}

/// The CVE id of an archive member `vex/cve/<year>/<CVE>.json`; None for everything else (the USN documents).
pub fn member_cve(path: &str) -> Option<&str> {
    let (year, file) = path.strip_prefix("vex/cve/")?.split_once('/')?;
    let cve = file.strip_suffix(".json")?;
    (year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit())).then_some(cve)
}

/// One CVE document into `found`. A document whose own id names another CVE, and a status no rule reads, are errors.
pub fn read_doc(cve: &str, json: &[u8], found: &mut Found) -> Result<(), String> {
    if !verify::cve(cve) {
        return Err(format!("a document named “{}” is no CVE", cve.chars().take(40).collect::<String>()));
    }
    let doc: Doc = serde_json::from_slice(json).map_err(|e| format!("{cve}: unreadable: {e}"))?;
    if let Some(id) = &doc.id {
        if id.rsplit('/').next() != Some(cve) {
            return Err(format!("{cve}: the document names itself “{}”", id.chars().take(120).collect::<String>()));
        }
    }
    // (release, package) → whether a version is fixed, and the other statuses said
    let mut said_of: BTreeMap<(&str, String), (bool, BTreeSet<UbuntuStatus>)> = BTreeMap::new();
    for s in &doc.statements {
        let what = said(s).map_err(|e| format!("{cve}: {e}"))?;
        for p in &s.products {
            let Some((package, release)) = source_product(&p.id) else { continue };
            let Some(&release) = RELEASES.iter().find(|r| **r == release) else { continue };
            if !verify::source_package(&package) {
                found.problems.push(format!("{cve} {release}: “{}” is no Debian source package name", package.chars().take(80).collect::<String>()));
                continue;
            }
            let e = said_of.entry((release, package)).or_default();
            match what {
                Said::Fixed => e.0 = true,
                Said::Status(st) => {
                    e.1.insert(st);
                }
                Said::Absent => {}
            }
        }
    }
    for ((release, package), (fixed, statuses)) in said_of {
        let Some(&first) = statuses.first() else { continue };
        if fixed {
            found.dropped_by_fix += 1;
            continue;
        }
        if statuses.len() > 1 {
            let all: Vec<String> = statuses.iter().map(|s| status_name(*s)).collect();
            found.conflicts.push(format!("{cve} {package} {release}: {}", all.join(", ")));
        }
        let table = found.tables.entry(release.to_string()).or_default();
        if table.entry(package).or_default().insert(cve.to_string(), first).is_some() {
            return Err(format!("{cve}: in the archive twice"));
        }
    }
    found.docs += 1;
    Ok(())
}

/// A status as the tables write it (`end_of_life`).
pub fn status_name(s: UbuntuStatus) -> String {
    serde_json::to_value(s).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default()
}

/// The archive in `body` (xz, then tar): every CVE document in it, read one after the other.
pub fn read_archive(body: impl Read) -> Result<Found, String> {
    let mut found = Found::default();
    let mut ar = tar::Archive::new(xz2::read::XzDecoder::new_multi_decoder(body));
    for entry in ar.entries().map_err(|e| format!("the Ubuntu archive: {e}"))? {
        let mut e = entry.map_err(|e| format!("the Ubuntu archive: {e}"))?;
        if !e.header().entry_type().is_file() {
            continue;
        }
        let path = e.path().map_err(|e| format!("the Ubuntu archive: {e}"))?.to_string_lossy().into_owned();
        let Some(cve) = member_cve(&path) else { continue };
        let cve = cve.to_string();
        if e.size() > DOC_MAX {
            return Err(format!("{cve}: a document larger than {DOC_MAX} bytes"));
        }
        let mut json = Vec::with_capacity(e.size() as usize);
        (&mut e).take(DOC_MAX + 1).read_to_end(&mut json).map_err(|e| format!("{cve}: {e}"))?;
        read_doc(&cve, &json, &mut found)?;
        if found.docs > DOCS_MAX {
            return Err(format!("the Ubuntu archive holds more than {DOCS_MAX} CVE documents"));
        }
    }
    if found.docs == 0 {
        return Err("the Ubuntu archive holds no CVE document".into());
    }
    Ok(found)
}

// ---------------------------------------------------------------- data/ubuntu-status

pub fn dir(data: &Path) -> PathBuf {
    data.join("ubuntu-status")
}

fn table_path(data: &Path, release: &str) -> PathBuf {
    dir(data).join(format!("{release}.json"))
}

/// `data/ubuntu-status/_source.json`: what identifies the archive read last, and what it held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    #[serde(flatten)]
    pub validators: Validators,
    /// the archive's Last-Modified, RFC 3339
    pub source_modified: String,
    /// unix seconds of the last complete read
    pub fetched_at: i64,
    pub docs: u64,
}

/// A release's table as `data/` keeps it: by package, then by status, the CVE ids sorted – one package per line, so
/// that a diff shows what changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableFile {
    pub schema: u32,
    pub distro: String,
    pub release: String,
    pub source_modified: String,
    pub packages: BTreeMap<String, BTreeMap<UbuntuStatus, Vec<String>>>,
}

impl TableFile {
    fn of(release: &str, source_modified: &str, table: &Table) -> TableFile {
        let mut packages: BTreeMap<String, BTreeMap<UbuntuStatus, Vec<String>>> = BTreeMap::new();
        for (package, cves) in table {
            let by_status = packages.entry(package.clone()).or_default();
            for (cve, status) in cves {
                by_status.entry(*status).or_default().push(cve.clone());
            }
        }
        TableFile { schema: SCHEMA, distro: "ubuntu".into(), release: release.into(), source_modified: source_modified.into(), packages }
    }

    /// The text written: the header's fields, then one package per line.
    fn text(&self) -> Result<String, String> {
        let j = |v: &str| serde_json::to_string(v).map_err(|e| format!("{}: {e}", self.release));
        let mut s = format!(
            "{{\n  \"schema\": {},\n  \"distro\": {},\n  \"release\": {},\n  \"source_modified\": {},\n  \"packages\": {{",
            self.schema,
            j(&self.distro)?,
            j(&self.release)?,
            j(&self.source_modified)?
        );
        for (i, (package, statuses)) in self.packages.iter().enumerate() {
            s.push_str(if i == 0 { "\n    " } else { ",\n    " });
            s.push_str(&j(package)?);
            s.push_str(": ");
            s.push_str(&serde_json::to_string(statuses).map_err(|e| format!("{}: {e}", self.release))?);
        }
        s.push_str(if self.packages.is_empty() { "}\n}\n" } else { "\n  }\n}\n" });
        Ok(s)
    }

    /// The shard's rows: sorted by CVE, then package, each pair once.
    pub fn shard(&self) -> Result<StatusShard, String> {
        let mut rows = Vec::new();
        for (package, statuses) in &self.packages {
            for (status, cves) in statuses {
                rows.extend(cves.iter().map(|cve| StatusRow { cve: cve.clone(), package: package.clone(), status: *status }));
            }
        }
        rows.sort_by(|a, b| (&a.cve, &a.package).cmp(&(&b.cve, &b.package)));
        if rows.windows(2).any(|w| (&w[0].cve, &w[0].package) == (&w[1].cve, &w[1].package)) {
            return Err(format!("data/ubuntu-status/{}.json names a package twice for one CVE", self.release));
        }
        Ok(StatusShard { schema: self.schema, distro: self.distro.clone(), release: self.release.clone(), source_modified: self.source_modified.clone(), rows })
    }
}

/// The table of `release` kept in `data/`; None where there is none yet.
pub fn load(data: &Path, release: &str) -> Result<Option<TableFile>, String> {
    let p = table_path(data, release);
    let Ok(meta) = std::fs::symlink_metadata(&p) else { return Ok(None) };
    if !meta.is_file() || meta.len() > verify::SHARD_RAW_MAX {
        return Err(format!("{}: not a plain file of at most {} bytes", p.display(), verify::SHARD_RAW_MAX));
    }
    let t: TableFile = serde_json::from_slice(&std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?).map_err(|e| format!("{}: {e}", p.display()))?;
    if t.release != release {
        return Err(format!("{}: holds the table of {}", p.display(), t.release));
    }
    Ok(Some(t))
}

pub fn load_source(data: &Path) -> Result<Source, String> {
    let p = dir(data).join("_source.json");
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display())),
        Err(_) => Ok(Source::default()),
    }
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

// ---------------------------------------------------------------- the run

/// Where the archive comes from: the web, or a saved copy.
pub trait Archive {
    /// The archive, unless it is still the one `since` names (None).
    fn open(&mut self, since: &Validators) -> Result<Option<Download>, String>;
}

impl Archive for crate::http::Client {
    fn open(&mut self, since: &Validators) -> Result<Option<Download>, String> {
        self.get_stream(ARCHIVE, since, ARCHIVE_MAX)
    }
}

/// A saved copy of the archive (to rebuild `data/` without asking again); its Last-Modified is its file's.
pub struct Saved(pub PathBuf);

impl Archive for Saved {
    fn open(&mut self, _since: &Validators) -> Result<Option<Download>, String> {
        let f = std::fs::File::open(&self.0).map_err(|e| format!("{}: {e}", self.0.display()))?;
        let modified = f.metadata().and_then(|m| m.modified()).ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64);
        Ok(Some(Download { body: Box::new(f), validators: Validators { etag: None, last_modified: modified.map(http_date) } }))
    }
}

/// What one run did: the archive read to its end, or unchanged.
#[derive(Debug, Default)]
pub struct Run {
    pub unchanged: bool,
    pub docs: u64,
    /// rows per release
    pub rows: BTreeMap<String, usize>,
    pub dropped_by_fix: usize,
    pub conflicts: Vec<String>,
    pub problems: Vec<String>,
}

/// The archive into `data/ubuntu-status/` – asked only if it changed since the last complete read (`full`: always). An
/// archive that cannot be fetched or read keeps the last tables.
pub fn fetch(archive: &mut dyn Archive, data: &Path, full: bool, now: i64) -> Result<Run, String> {
    let last = load_source(data)?;
    let since = if full { Validators::default() } else { last.validators.clone() };
    let Some(download) = archive.open(&since)? else {
        let mut rows = BTreeMap::new();
        for r in RELEASES {
            if let Some(t) = load(data, r)? {
                rows.insert(r.to_string(), t.packages.values().flat_map(|s| s.values()).map(Vec::len).sum());
            }
        }
        return Ok(Run { unchanged: true, docs: last.docs, rows, ..Run::default() });
    };
    let source_modified = download.validators.last_modified.as_deref().and_then(rfc3339_of_http_date).unwrap_or_else(|| rfc3339(now));
    let found = read_archive(download.body)?;
    let mut run = Run { docs: found.docs as u64, dropped_by_fix: found.dropped_by_fix, conflicts: found.conflicts, problems: found.problems, ..Run::default() };
    let empty = Table::new();
    for r in RELEASES {
        let table = found.tables.get(*r).unwrap_or(&empty);
        let file = TableFile::of(r, &source_modified, table);
        run.rows.insert(r.to_string(), table.values().map(BTreeMap::len).sum());
        write_if_changed(&table_path(data, r), &file.text()?)?;
    }
    let source = Source { validators: download.validators, source_modified, fetched_at: now, docs: found.docs as u64 };
    let text = serde_json::to_string_pretty(&source).map_err(|e| format!("ubuntu source: {e}"))? + "\n";
    write_if_changed(&dir(data).join("_source.json"), &text)?;
    Ok(run)
}

/// `reports/ubuntu.md` from one run.
pub fn report(run: &Run) -> String {
    let mut s = format!("# ubuntu\n\nCVE documents read: {}.", run.docs);
    if run.unchanged {
        s.push_str(" The archive is unchanged since the last read.");
    }
    s.push_str("\n\n| Release | Rows |\n|---|---|\n");
    for (r, n) in &run.rows {
        s.push_str(&format!("| {r} | {n} |\n"));
    }
    s.push_str(&format!("\nPackages whose other statuses a fix dropped: {}.\n", run.dropped_by_fix));
    for (title, list) in [("Packages with two statuses (the most open kept)", &run.conflicts), ("Statements left out", &run.problems)] {
        s.push_str(&format!("\n## {title}: {}\n\n", list.len()));
        if list.is_empty() {
            s.push_str("None.\n");
        }
        for x in list.iter().take(LISTED) {
            s.push_str(&format!("- {x}\n"));
        }
        if list.len() > LISTED {
            s.push_str(&format!("- … and {} more\n", list.len() - LISTED));
        }
    }
    s
}

// ---------------------------------------------------------------- dates

/// `YYYY-MM-DD` of a day number since 1970-01-01.
fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// Unix seconds as `2026-11-26T18:26:39Z`.
pub fn rfc3339(t: i64) -> String {
    let (y, m, d) = civil(t.div_euclid(86_400));
    let s = t.rem_euclid(86_400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

/// Unix seconds as an HTTP date: `Thu, 26 Nov 2026 18:26:39 GMT`.
pub fn http_date(t: i64) -> String {
    let days = t.div_euclid(86_400);
    let (y, m, d) = civil(days);
    let s = t.rem_euclid(86_400);
    format!("{}, {d:02} {} {y:04} {:02}:{:02}:{:02} GMT", WEEKDAYS[days.rem_euclid(7) as usize], MONTHS[(m - 1) as usize], s / 3600, s / 60 % 60, s % 60)
}

/// An HTTP date (`Thu, 26 Nov 2026 18:26:39 GMT`) as RFC 3339; None for any other form.
pub fn rfc3339_of_http_date(s: &str) -> Option<String> {
    let mut w = s.split_whitespace();
    let (_, d, mon, y, hms, zone) = (w.next()?, w.next()?, w.next()?, w.next()?, w.next()?, w.next()?);
    if w.next().is_some() || zone != "GMT" {
        return None;
    }
    let m = MONTHS.iter().position(|x| *x == mon)? + 1;
    let num = |x: &str, len: usize| (x.len() == len && x.bytes().all(|b| b.is_ascii_digit())).then(|| x.parse::<u32>().ok()).flatten();
    let (d, y) = (num(d, 2)?, num(y, 4)?);
    let mut t = hms.split(':');
    let (h, mi, se) = (num(t.next()?, 2)?, num(t.next()?, 2)?, num(t.next()?, 2)?);
    if t.next().is_some() || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    Some(format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{se:02}Z"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const NOT_FIX: &str = "This package (for the given release) is vulnerable to the CVE, the problem is understood, but the Ubuntu Security Team decided to not fix it. CVE Notes / justification: none";
    const NEEDS: &str = "This package (for the given release) is vulnerable to the CVE and needs fixing.";
    const WORKED: &str = "This package (for the given release) is vulnerable to the CVE, needs fixing, and it is being actively worked on.";
    const EOL: &str = "This package (for the given release) is no longer supported. Please upgrade your system.";
    const DEFERRED: &str = "This package (for the given release) is vulnerable to the CVE, the problem is understood, but it is currently deferred. CVE Notes / justification: later";
    const TRIAGE: &str = "Ubuntu Security Team classified this CVE as of Medium priority.";
    const UNKNOWN: &str = "The vulnerability of this package (for the given release) is not known and needs to be evaluated.";

    fn src(pkg: &str, release: &str) -> String {
        format!("pkg:deb/ubuntu/{pkg}@1.0-1ubuntu1?arch=source&distro={release}")
    }

    fn st(status: &str, products: &[String], extra: serde_json::Value) -> serde_json::Value {
        let mut v = serde_json::json!({
            "vulnerability": {"name": "x"},
            "status": status,
            "products": products.iter().map(|p| serde_json::json!({"@id": p})).collect::<Vec<_>>(),
        });
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    }

    fn doc(cve: &str, statements: Vec<serde_json::Value>) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": format!("https://github.com/canonical/ubuntu-security-notices/blob/main/vex/cve/2026/{cve}"),
            "statements": statements,
        }))
        .unwrap()
    }

    /// Every wording, and what is left out: binary packages, other pockets and releases, a package the release lacks.
    fn sample() -> Vec<(String, Vec<u8>)> {
        let a = |text: &str| serde_json::json!({"action_statement": text});
        let n = |text: &str| serde_json::json!({"status_notes": text});
        let j = |why: &str| serde_json::json!({"justification": why, "impact_statement": "…"});
        vec![
            (
                "CVE-2026-1000".into(),
                doc(
                    "CVE-2026-1000",
                    vec![
                        st("affected", &[src("openssl", "noble"), "pkg:deb/ubuntu/openssl@1.0?arch=amd64&distro=noble".into()], a(NEEDS)),
                        st("affected", &[src("openssl", "jammy"), src("openssl", "esm-infra/focal"), src("openssl", "questing")], a(WORKED)),
                        st("affected", &[src("zlib", "noble")], a(NOT_FIX)),
                        st("affected", &[src("zlib", "xenial")], a(EOL)),
                        st("under_investigation", &[src("libsigc%2B%2B-2.0", "noble")], n(TRIAGE)),
                        st("under_investigation", &[src("curl", "noble")], n(DEFERRED)),
                        st("under_investigation", &[src("curl", "jammy")], n(UNKNOWN)),
                        st("not_affected", &[src("bash", "noble")], j("vulnerable_code_not_present")),
                        st("not_affected", &[src("absent", "noble")], j("component_not_present")),
                    ],
                ),
            ),
            (
                "CVE-2026-2000".into(),
                doc(
                    "CVE-2026-2000",
                    vec![
                        // a fix for one version: the older builds' "needed" goes
                        st("fixed", &[src("openssl", "noble")], serde_json::json!({})),
                        st("affected", &[src("openssl", "noble")], a(NEEDS)),
                        // two open statuses: the most open is kept, and reported
                        st("affected", &[src("zlib", "noble")], a(NOT_FIX)),
                        st("affected", &[src("zlib", "noble")], a(WORKED)),
                    ],
                ),
            ),
        ]
    }

    fn archive(docs: &[(String, Vec<u8>)]) -> Vec<u8> {
        let mut tar = tar::Builder::new(Vec::new());
        let mut add = |path: &str, bytes: &[u8]| {
            let mut h = tar::Header::new_gnu();
            h.set_size(bytes.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            tar.append_data(&mut h, path, bytes).unwrap();
        };
        add("vex/usn/USN-1-1.json", b"{\"not\": \"a cve document\"}");
        for (cve, bytes) in docs {
            add(&format!("vex/cve/2026/{cve}.json"), bytes);
        }
        let raw = tar.into_inner().unwrap();
        let mut xz = xz2::write::XzEncoder::new(Vec::new(), 6);
        xz.write_all(&raw).unwrap();
        xz.finish().unwrap()
    }

    #[test]
    fn every_wording_maps_and_the_rest_is_left_out() {
        let found = read_archive(&archive(&sample())[..]).unwrap();
        assert_eq!(found.docs, 2);
        let noble = &found.tables["noble"];
        use UbuntuStatus::*;
        assert_eq!(noble["openssl"], BTreeMap::from([("CVE-2026-1000".to_string(), Needed)]), "CVE-2026-2000 is fixed for openssl on noble");
        assert_eq!(noble["zlib"], BTreeMap::from([("CVE-2026-1000".to_string(), Ignored), ("CVE-2026-2000".to_string(), Pending)]));
        assert_eq!(noble["libsigc++-2.0"]["CVE-2026-1000"], UnderInvestigation, "the package name decoded");
        assert_eq!(noble["curl"]["CVE-2026-1000"], Deferred);
        assert_eq!(noble["bash"]["CVE-2026-1000"], NotAffected);
        assert!(!noble.contains_key("absent"), "a package the release has not");
        assert_eq!(found.tables["jammy"]["openssl"]["CVE-2026-1000"], Pending);
        assert_eq!(found.tables["jammy"]["curl"]["CVE-2026-1000"], UnderInvestigation);
        assert_eq!(found.tables["xenial"]["zlib"]["CVE-2026-1000"], EndOfLife);
        assert!(!found.tables.contains_key("questing") && !found.tables.contains_key("esm-infra/focal"));
        assert_eq!(found.dropped_by_fix, 1);
        assert_eq!(found.conflicts, ["CVE-2026-2000 zlib noble: pending, ignored"]);
        assert!(found.problems.is_empty());
    }

    #[test]
    fn a_wording_no_rule_knows_stops_the_run() {
        for (status, extra) in [
            ("affected", serde_json::json!({"action_statement": "This package (for the given release) is vulnerable to the CVE in a new way."})),
            ("under_investigation", serde_json::json!({"status_notes": "Something else."})),
            ("not_affected", serde_json::json!({"justification": "inline_mitigations_already_exist"})),
            ("recalled", serde_json::json!({})),
        ] {
            let d = doc("CVE-2026-3000", vec![st(status, &[src("openssl", "noble")], extra)]);
            let e = read_doc("CVE-2026-3000", &d, &mut Found::default()).unwrap_err();
            assert!(e.starts_with("CVE-2026-3000: an unknown"), "{e}");
        }
        // even for a product that is left out: the wording is new
        let d = doc("CVE-2026-3000", vec![st("affected", &[src("openssl", "trusty")], serde_json::json!({"action_statement": "New."}))]);
        assert!(read_doc("CVE-2026-3000", &d, &mut Found::default()).is_err());
    }

    #[test]
    fn a_document_must_be_the_cve_it_is_named_for() {
        let d = doc("CVE-2026-1000", vec![]);
        assert!(read_doc("CVE-2026-1001", &d, &mut Found::default()).unwrap_err().contains("names itself"));
        assert!(read_doc("CVE-26-1", &d, &mut Found::default()).unwrap_err().contains("no CVE"));
        let no_id = serde_json::to_vec(&serde_json::json!({"statements": []})).unwrap();
        assert!(read_doc("CVE-2026-1000", &no_id, &mut Found::default()).is_ok());
        let needed = |pkg: &str| doc("CVE-2026-1000", vec![st("affected", &[src(pkg, "noble")], serde_json::json!({"action_statement": NEEDS}))]);
        let mut f = Found::default();
        read_doc("CVE-2026-1000", &needed("a-b"), &mut f).unwrap();
        assert!(read_doc("CVE-2026-1000", &needed("a-b"), &mut f).unwrap_err().contains("twice"));
        // a name no reader accepts is left out and reported
        let mut f = Found::default();
        read_doc("CVE-2026-1000", &needed("Bad%20Name"), &mut f).unwrap();
        assert_eq!(f.problems.len(), 1);
        assert!(f.tables.is_empty());
    }

    #[test]
    fn products_and_members() {
        assert_eq!(source_product("pkg:deb/ubuntu/openssl@3.0.2?arch=source&distro=jammy"), Some(("openssl".into(), "jammy")));
        assert_eq!(source_product("pkg:deb/ubuntu/openssl@3.0.2?distro=jammy&arch=source"), Some(("openssl".into(), "jammy")));
        assert_eq!(source_product("pkg:deb/ubuntu/openssl@3.0.2?arch=amd64&distro=jammy"), None);
        assert_eq!(source_product("pkg:deb/debian/openssl@3?arch=source&distro=bookworm"), None);
        assert_eq!(source_product("pkg:deb/ubuntu/bad%2@1?arch=source&distro=jammy"), None);
        assert_eq!(source_product("pkg:deb/ubuntu/bad%+1@1?arch=source&distro=jammy"), None, "two hex digits, no sign");
        assert_eq!(source_product("pkg:deb/ubuntu/a%2b@1?arch=source&distro=jammy"), Some(("a+".into(), "jammy")));
        assert_eq!(member_cve("vex/cve/2026/CVE-2026-1000.json"), Some("CVE-2026-1000"));
        assert_eq!(member_cve("vex/usn/USN-1-1.json"), None);
        assert_eq!(member_cve("vex/cve/README.json"), None);
    }

    #[test]
    fn dates() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_795_717_599), "2026-11-26T18:26:39Z");
        assert_eq!(http_date(1_795_717_599), "Thu, 26 Nov 2026 18:26:39 GMT");
        assert_eq!(rfc3339_of_http_date("Thu, 26 Nov 2026 18:26:39 GMT").as_deref(), Some("2026-11-26T18:26:39Z"));
        assert_eq!(rfc3339_of_http_date(&http_date(951_782_400)).as_deref(), Some(rfc3339(951_782_400).as_str()), "2000-02-29");
        for bad in ["", "Thu, 26 Nov 2026 18:26:39 CET", "Thu, 26 Xyz 2026 18:26:39 GMT", "Thu, 6 Nov 2026 18:26:39 GMT", "Thu, 26 Nov 2026 18:26 GMT"] {
            assert_eq!(rfc3339_of_http_date(bad), None, "{bad}");
        }
    }

    struct Memory(Vec<u8>, Option<Validators>, Vec<Validators>);
    impl Archive for Memory {
        fn open(&mut self, since: &Validators) -> Result<Option<Download>, String> {
            self.2.push(since.clone());
            if self.1.as_ref().is_some_and(|v| v == since) {
                return Ok(None);
            }
            let v = Validators { etag: Some("\"e1\"".into()), last_modified: Some("Thu, 26 Nov 2026 18:26:39 GMT".into()) };
            self.1 = Some(v.clone());
            Ok(Some(Download { body: Box::new(std::io::Cursor::new(self.0.clone())), validators: v }))
        }
    }

    #[test]
    fn a_run_keeps_tables_asks_again_only_when_changed_and_builds_the_rows() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-ubuntu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut site = Memory(archive(&sample()), None, Vec::new());
        let r = fetch(&mut site, &d, false, 1_795_720_000).unwrap();
        assert!(!r.unchanged);
        assert_eq!((r.docs, r.rows["noble"], r.rows["jammy"], r.rows["focal"]), (2, 6, 2, 0));
        let noble = load(&d, "noble").unwrap().unwrap();
        assert_eq!(noble.source_modified, "2026-11-26T18:26:39Z");
        let text = std::fs::read_to_string(table_path(&d, "noble")).unwrap();
        assert!(
            text.contains("\n    \"zlib\": {\"pending\":[\"CVE-2026-2000\"],\"ignored\":[\"CVE-2026-1000\"]}\n"),
            "one package per line, statuses in their order:\n{text}"
        );
        let shard = noble.shard().unwrap();
        assert_eq!(shard.rows.len(), 6);
        assert_eq!((shard.rows[0].cve.as_str(), shard.rows[0].package.as_str()), ("CVE-2026-1000", "bash"));
        // the same archive: the second run asks with its validators and keeps everything
        let r2 = fetch(&mut site, &d, false, 1_795_720_060).unwrap();
        assert!(r2.unchanged);
        assert_eq!((r2.docs, r2.rows["noble"]), (2, 6));
        assert_eq!(site.2[1].etag.as_deref(), Some("\"e1\""));
        // the full run asks without them
        fetch(&mut site, &d, true, 1_795_720_120).unwrap();
        assert_eq!(site.2[2], Validators::default());
        // an archive that does not read keeps the last tables
        let mut broken = Memory(b"not xz".to_vec(), None, Vec::new());
        assert!(fetch(&mut broken, &d, true, 1_795_720_180).is_err());
        assert_eq!(load(&d, "noble").unwrap().unwrap(), noble);
        assert!(report(&r).contains("| noble | 6 |") && report(&r).contains("CVE-2026-2000 zlib noble: pending, ignored"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
