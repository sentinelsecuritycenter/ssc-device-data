//! Synology's security advisories: the list from its RSS feed, then each advisory's page, of which only facts are
//! kept: the id, dates, overall severity, CVE ids, and the "Affected Products" table (product, severity, fix).

use crate::text::{clean, cves, iso_date, slug, text};
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use ssc_device_data::model::{Advisory, Host, Row, Severity, Status, Versions};
use ssc_device_data::version::Scheme;
use std::sync::LazyLock;

pub const RSS: &str = "https://www.synology.com/api/rssfeed/security/en-global";
const PAGE: &str = "https://www.synology.com/en-global/security/advisory/";

/// `Synology-SA-26:21`
pub fn valid_id(id: &str) -> bool {
    let Some((y, n)) = id.strip_prefix("Synology-SA-").and_then(|r| r.split_once(':')) else { return false };
    let ok = |s: &str| (2..=3).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    ok(y) && ok(n)
}

/// An advisory in the feed: its id and its page (the feed's link, on the advisory pages' current path).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub url: String,
}

/// The advisories in the RSS feed, newest first. Items that are no `Synology-SA-` advisory (old hotfix notes) are
/// left out.
pub fn list(rss: &str) -> Result<Vec<Item>, String> {
    let doc = roxmltree::Document::parse(rss).map_err(|e| format!("Synology RSS: {e}"))?;
    let mut out: Vec<Item> = Vec::new();
    for item in doc.descendants().filter(|n| n.has_tag_name("item")) {
        let field = |name: &str| item.children().find(|c| c.has_tag_name(name)).and_then(|t| t.text()).unwrap_or("").trim().to_string();
        let title = field("title");
        let Some(id) = title.split_whitespace().next().filter(|w| valid_id(w)) else { continue };
        // the page's name: the link's last part (`Synology_SA_26_21`, older ones `Synology_SA_17_40_libsoup`)
        let link = field("link");
        let slug = link.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        if !slug.starts_with("Synology_SA_") || slug.len() > 80 || !slug.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        if !out.iter().any(|o| o.id == id) {
            out.push(Item { id: id.to_string(), url: format!("{PAGE}{slug}") });
        }
    }
    if out.is_empty() {
        return Err("Synology RSS: no advisories".into());
    }
    Ok(out)
}

/// An advisory read from its page.
#[derive(Debug)]
pub struct Parsed {
    pub advisory: Advisory,
    /// the page's status is not "Resolved": it is read again on every run
    pub open: bool,
    /// table rows that were not understood (left out, reported)
    pub problems: Vec<String>,
}

static SEL_H1: LazyLock<Selector> = LazyLock::new(|| Selector::parse("h1").expect("selector"));
static SEL_P: LazyLock<Selector> = LazyLock::new(|| Selector::parse("p").expect("selector"));
static SEL_TABLE: LazyLock<Selector> = LazyLock::new(|| Selector::parse("table").expect("selector"));
static SEL_TR: LazyLock<Selector> = LazyLock::new(|| Selector::parse("tr").expect("selector"));
static SEL_CELL: LazyLock<Selector> = LazyLock::new(|| Selector::parse("td, th").expect("selector"));

/// The page's visible text after the title (no scripts, no styles).
fn body_text(doc: &Html) -> String {
    let mut out = String::new();
    for node in doc.root_element().descendants() {
        if let Some(t) = node.value().as_text() {
            let hidden = node.ancestors().any(|a| a.value().as_element().is_some_and(|e| matches!(e.name(), "script" | "style" | "noscript" | "template")));
            if !hidden {
                let t = clean(t);
                if !t.is_empty() {
                    out.push_str(&t);
                    out.push('\n');
                }
            }
        }
    }
    out
}

pub fn severity(s: &str) -> Option<Severity> {
    Some(match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "important" | "high" => Severity::Important,
        "moderate" | "medium" => Severity::Moderate,
        "low" => Severity::Low,
        "not affected" | "none" | "n/a" | "information" => Severity::None,
        _ => return None,
    })
}

/// The table of affected products: each row's cells, the fix cell's parts joined by " | ".
fn product_table(doc: &Html) -> Option<Vec<[String; 3]>> {
    for table in doc.select(&SEL_TABLE) {
        let mut rows = table.select(&SEL_TR);
        let head: Vec<String> = rows.next()?.select(&SEL_CELL).map(|c| text(c, " ")).collect();
        if head.len() >= 3 && head[0] == "Product" && head[1] == "Severity" && head[2].starts_with("Fixed Release") {
            let out = rows
                .map(|r| r.select(&SEL_CELL).collect::<Vec<ElementRef>>())
                .filter(|c| c.len() >= 3)
                .map(|c| [text(c[0], " "), text(c[1], " "), text(c[2], " | ")])
                .collect();
            return Some(out);
        }
    }
    None
}

/// The advisory on `html` (the page at `url`), or `None` if its table names no product (a cloud service's advisory).
pub fn parse(html: &str, id: &str, url: &str) -> Result<Option<Parsed>, String> {
    if !valid_id(id) || !url.starts_with(PAGE) {
        return Err(format!("{id}: not a Synology advisory"));
    }
    let url = url.to_string();
    let doc = Html::parse_document(html);
    let title = doc.select(&SEL_H1).map(|h| text(h, " ")).find(|t| t.starts_with(id)).ok_or_else(|| format!("{id}: the page is not this advisory"))?;
    let mut published = None;
    let mut updated = None;
    for p in doc.select(&SEL_P) {
        let t = text(p, " ");
        if let Some(d) = t.strip_prefix("Publish Time:") {
            published = published.or_else(|| iso_date(d));
        } else if let Some(d) = t.strip_prefix("Last Updated:") {
            updated = updated.or_else(|| iso_date(d));
        }
    }
    let published = published.ok_or_else(|| format!("{id}: no publish time"))?;
    let updated = updated.unwrap_or_else(|| published.clone());
    let body = body_text(&doc);
    let after = body.split_once(&title).map(|(_, a)| a).unwrap_or(&body);
    static SEV: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^Severity\n([A-Za-z ]+)\n").expect("regex"));
    static STATUS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^Status\n([A-Za-z ]+)\n").expect("regex"));
    let overall = SEV.captures(after).and_then(|c| severity(&c[1])).ok_or_else(|| format!("{id}: no severity"))?;
    let status = STATUS.captures(after).map(|c| c[1].trim().to_ascii_lowercase()).unwrap_or_default();
    let table = product_table(&doc).ok_or_else(|| format!("{id}: no table of affected products"))?;
    let mut rows = Vec::new();
    let mut problems = Vec::new();
    for cells in &table {
        let [product, sev, fix] = cells.clone().map(|c| footnotes(&c));
        if product.is_empty() && sev.is_empty() && fix.is_empty() {
            continue;
        }
        match rows_of(&product, &sev, &fix, overall) {
            Ok(mut r) => rows.append(&mut r),
            Err(e) => problems.push(format!("{id}: {e}")),
        }
    }
    if rows.is_empty() && problems.is_empty() {
        return Ok(None);
    }
    if rows.is_empty() {
        return Err(format!("{id}: no product row understood ({})", problems.join("; ")));
    }
    let advisory = Advisory { id: id.to_string(), vendor: "synology".into(), url, published, updated, severity: overall, cves: cves(after), rows };
    Ok(Some(Parsed { advisory, open: status != "resolved", problems }))
}

/// A cell without its footnote marks (`DSM 6.2 [1] [2]`).
fn footnotes(s: &str) -> String {
    static NOTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*\[\d{1,2}\]").expect("regex"));
    clean(&NOTE.replace_all(s, ""))
}

/// What a row's product cell names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub product: String,
    /// the system's line (`DSM 7.2.2` → `7.2.2`)
    pub line: Option<String>,
    pub model: Option<String>,
    pub host: Option<Host>,
    /// the product is a system (DSM, SRM, …), not an app on one
    pub system: bool,
}

/// Synology's systems as its advisories name them, most specific name first.
pub(crate) const SYSTEMS: &[(&str, &str)] = &[
    ("DSM UC", "synology/dsm-uc"),
    ("DSMUC", "synology/dsm-uc"),
    ("DSM Enterprise", "synology/dsm-enterprise"),
    ("DSM", "synology/dsm"),
    ("SRM", "synology/srm"),
    ("BeeStation OS", "synology/beestation-os"),
    ("BSM", "synology/beestation-os"),
    ("APM", "synology/apm"),
    ("VS Firmware", "synology/vs-firmware"),
    ("Camera Firmware", "synology/camera"),
    ("SkyNAS", "synology/skynas"),
];

fn system(name: &str) -> Option<&'static str> {
    SYSTEMS.iter().find(|(n, _)| *n == name).map(|(_, k)| *k)
}

const SYSTEM_NAMES: &str = r"DSM UC|DSMUC|DSM Enterprise|DSM|SRM|BeeStation OS|BSM|APM";
const LINE: &str = r"\d+(?:\.\d+)*(?:\.x)?";

/// The product cell read: a system and its line, a hardware model, an app bound to a system, or an app.
pub fn target(cell: &str) -> Result<Target, String> {
    static SYS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"^(DSM UC|DSMUC|DSM Enterprise|DSM|SRM|BeeStation OS|BSM|APM|VS Firmware|Camera Firmware|SkyNAS)(?: ({LINE}))?$")).expect("regex")
    });
    static FOR: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^(.+?) for ({SYSTEM_NAMES}) ({LINE})$")).expect("regex"));
    static MODEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(DS|RS|FS|HD|SA|UC|DVA|NVR|RT|MR|WRX|BC|TC|CC|VS|DP|PAS|BST)\d{2,5}[A-Za-z]*\+?$").expect("regex"));
    let cell = cell.trim();
    if cell.is_empty() {
        return Err("an empty product".into());
    }
    if let Some(c) = SYS.captures(cell) {
        let product = system(&c[1]).ok_or("system")?.to_string();
        return Ok(Target { product, line: c.get(2).map(|m| m.as_str().to_string()), model: None, host: None, system: true });
    }
    if let Some(c) = FOR.captures(cell) {
        let name = c[1].trim();
        let host = Host { product: system(&c[2]).ok_or("system")?.to_string(), versions: Versions::Line(c[3].to_string()) };
        return Ok(Target { product: app_key(name), line: None, model: None, host: Some(host), system: false });
    }
    if MODEL.is_match(cell) {
        let model = cell.to_ascii_lowercase();
        let product = match () {
            _ if ["rt", "mr", "wrx"].iter().any(|p| model.starts_with(p)) => "synology/srm",
            _ if ["bc", "tc", "cc"].iter().any(|p| model.starts_with(p)) => "synology/camera",
            _ if model.starts_with("vs") => "synology/vs-firmware",
            _ if model.starts_with("bst") => "synology/beestation-os",
            _ => "synology/dsm",
        };
        return Ok(Target { product: product.into(), line: None, model: Some(model), host: None, system: true });
    }
    // "Media Server 1.8": the app and its line; "PHP 7.4": an app whose name carries its version, as its package does
    static APP_LINE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(.+?) (\d+(?:\.\d+)*)$").expect("regex"));
    if let Some(c) = APP_LINE.captures(cell) {
        let named = ["PHP", "Python", "Python3", "Node.js", "MariaDB", "Perl", "Java", "Apache HTTP Server", "PostgreSQL"];
        if !named.contains(&c[1].trim()) {
            return Ok(Target { product: app_key(c[1].trim()), line: Some(c[2].to_string()), model: None, host: None, system: false });
        }
    }
    Ok(Target { product: app_key(cell), line: None, model: None, host: None, system: false })
}

/// An app's key: apps on the NAS under `synology/pkg/`, programs for computers and phones under `synology/client/`.
fn app_key(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    let client = ["client", "agent", "for desktop", "assistant", "mobile", "for windows", "for mac", "for ios", "for android", "utility"]
        .iter()
        .any(|w| lower.ends_with(w))
        || lower.starts_with("ds ")
        || lower.contains(" app ");
    format!("synology/{}/{}", if client { "client" } else { "pkg" }, slug(name))
}

/// One fix the cell names.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Fix {
    version: String,
    /// the system the fix holds on (`(DSM 7.2 or above)`)
    on: Option<Host>,
    /// "Upgrade DSM 6.2 to …": a system upgrade is the fix
    system: Option<&'static str>,
}

fn host_condition(cond: &str) -> Result<Option<Host>, String> {
    static ONE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"^({SYSTEM_NAMES}) ({LINE})( or above| and above| or later| and later)?$")).expect("regex"));
    static SPAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^({SYSTEM_NAMES}) ({LINE}) ?– ?(?:({SYSTEM_NAMES}) )?({LINE})$")).expect("regex"));
    let c = cond.trim().trim_end_matches('.');
    if c.to_ascii_lowercase().contains("recommended") {
        return Ok(None);
    }
    if let Some(m) = ONE.captures(c) {
        let product = system(&m[1]).ok_or("system")?.to_string();
        let versions = if m.get(3).is_some() { Versions::From(m[2].to_string()) } else { Versions::Line(m[2].to_string()) };
        return Ok(Some(Host { product, versions }));
    }
    if let Some(m) = SPAN.captures(c) {
        let product = system(&m[1]).ok_or("system")?.to_string();
        return Ok(Some(Host { product, versions: Versions::Between(m[2].to_string(), m[4].to_string()) }));
    }
    Err(format!("the condition “{c}”"))
}

fn fixes(cell: &str) -> Result<Vec<Fix>, String> {
    static UPGRADE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"(?:Upgrade(?: ({SYSTEM_NAMES})(?: {LINE})?)? to ?\|? ?(?:({SYSTEM_NAMES}) )?|(?:Please )?(?:manually )?\|? ?download \|? ?and install version )(\d[0-9A-Za-z.\-]*?(?: Update \d+)?)\.?(?: ?\|? ?or (?:above|later)\.?)?(?: ?\|? ?\(([^)]*)\)\.?)?(?: |$)"
        ))
        .expect("regex")
    });
    let mut out = Vec::new();
    let mut rest = cell.to_string();
    for c in UPGRADE.captures_iter(cell) {
        let on = match c.get(4) {
            Some(m) => host_condition(m.as_str())?,
            None => None,
        };
        let sys = c.get(1).or(c.get(2)).and_then(|m| system(m.as_str()));
        out.push(Fix { version: c[3].to_string(), on, system: sys });
        rest = rest.replacen(c[0].trim_end(), "", 1);
    }
    let rest = rest.replace('|', " ");
    let rest = rest.trim().trim_matches('.').trim();
    if !rest.is_empty() && !rest.starts_with('(') {
        return Err(format!("the fix “{}”", cell.chars().take(160).collect::<String>()));
    }
    Ok(out)
}

/// The data set's rows for one table row.
pub fn rows_of(product: &str, sev: &str, fix: &str, overall: Severity) -> Result<Vec<Row>, String> {
    let t = target(product)?;
    let row_sev = severity(sev).ok_or_else(|| format!("the severity “{sev}” of “{product}”"))?;
    let words = fix.replace('|', " ").trim().trim_end_matches('.').to_ascii_lowercase();
    let base = |versions: Versions, status: Status, fixed: Option<String>, host: Option<Host>| Row {
        product: t.product.clone(),
        scheme: Scheme::Synology,
        versions,
        status,
        fixed,
        severity: (status != Status::NotAffected && row_sev != overall && row_sev != Severity::None).then_some(row_sev),
        model: t.model.clone(),
        host,
    };
    let line = || t.line.clone().map(Versions::Line).unwrap_or(Versions::All);
    if row_sev == Severity::None || matches!(words.as_str(), "n/a" | "-" | "not affected") {
        return Ok(vec![base(line(), Status::NotAffected, None, t.host.clone())]);
    }
    let no_fix = ["will not fix", "pending", "ongoing", "not fixed", "no fix", "under investigation", "investigating"];
    if no_fix.contains(&words.as_str())
        || words.starts_with("no fix will be provided")
        || words.starts_with("will be fixed in")
        || words.contains("end of life") && !words.contains("upgrade")
    {
        return Ok(vec![base(line(), Status::NoFix, None, t.host.clone())]);
    }
    let fs = fixes(fix).map_err(|e| format!("{e} of “{product}”"))?;
    if fs.is_empty() {
        return Err(format!("the fix “{fix}” of “{product}”"));
    }
    let mut rows = Vec::new();
    for f in &fs {
        if Scheme::Synology.parse(&f.version).is_none() {
            return Err(format!("the version “{}” of “{product}”", f.version));
        }
        // an app whose fix is its system's upgrade: affected while that system is older
        if let Some(sys) = f.system {
            if !t.system {
                let host = match &t.host {
                    Some(h) if h.product == sys => h.clone(),
                    Some(h) => return Err(format!("a fix for {sys} on “{product}” for {}", h.product)),
                    None => Host { product: sys.to_string(), versions: Versions::All },
                };
                let versions = t.line.clone().map(Versions::Line).unwrap_or(Versions::All);
                rows.push(base(versions, Status::HostFixed, Some(f.version.clone()), Some(host)));
                continue;
            }
            if t.product != sys {
                return Err(format!("a fix for {sys} on “{product}”"));
            }
        }
        if t.system && f.on.is_some() {
            return Err(format!("a system's fix bound to another system on “{product}”"));
        }
    }
    if !rows.is_empty() {
        return Ok(rows);
    }
    if t.system {
        // one line's row with fixes for several of its lines (DSM 7.2: 7.2.2-72806-10, 7.2.1-69057-13): a row for
        // each of those lines, and the line's own with the lowest fix
        let line_of = |v: &str| v.split(['-', ' ']).next().unwrap_or(v).to_string();
        let parsed: Vec<_> = fs.iter().map(|f| (f, Scheme::Synology.parse(&f.version).expect("checked"))).collect();
        if parsed.len() > 1 {
            for (f, v) in &parsed {
                let l = line_of(&f.version);
                let inside = match &t.line {
                    Some(own) => l.starts_with(&format!("{own}.")) && l != *own,
                    None => true,
                };
                if inside && v.dotted.len() > 1 {
                    rows.push(base(Versions::Line(l), Status::Fixed, Some(f.version.clone()), None));
                }
            }
        }
        let lowest = parsed
            .iter()
            .min_by(|a, b| Scheme::Synology.compare(&a.1, &b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(f, _)| f.version.clone())
            .expect("one fix");
        rows.push(base(line(), Status::Fixed, Some(lowest), None));
    } else {
        for f in &fs {
            rows.push(base(line(), Status::Fixed, Some(f.version.clone()), f.on.clone().or_else(|| t.host.clone())));
        }
    }
    Ok(rows)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use Status::*;
    use Versions::*;

    fn host(p: &str, v: Versions) -> Option<Host> {
        Some(Host { product: p.into(), versions: v })
    }

    #[test]
    fn product_cells() {
        let t = target("DSM 7.2.2").unwrap();
        assert_eq!((t.product.as_str(), t.line.as_deref(), t.system), ("synology/dsm", Some("7.2.2"), true));
        assert_eq!(target("DSMUC 3.1").unwrap().product, "synology/dsm-uc");
        assert_eq!(target("DSM UC").unwrap().line, None);
        assert_eq!(target("BeeStation OS 1.4").unwrap().product, "synology/beestation-os");
        let t = target("Synology Photos for DSM 7.2").unwrap();
        assert_eq!((t.product.as_str(), t.host), ("synology/pkg/synology-photos", host("synology/dsm", Line("7.2".into()))));
        let t = target("VPN Plus Server for SRM 1.2").unwrap();
        assert_eq!(t.host.unwrap().product, "synology/srm");
        assert_eq!(target("PHP 7.4").unwrap().product, "synology/pkg/php-7-4");
        assert_eq!(target("Synology Drive Client").unwrap().product, "synology/client/synology-drive-client");
        assert_eq!(target("BeeDrive for desktop").unwrap().product, "synology/client/beedrive-for-desktop");
        let t = target("RT2600ac").unwrap();
        assert_eq!((t.product.as_str(), t.model.as_deref()), ("synology/srm", Some("rt2600ac")));
        assert_eq!(target("DS3622xs+").unwrap().model.as_deref(), Some("ds3622xs+"));
        assert_eq!(target("BC500").unwrap().product, "synology/camera");
        assert_eq!(target("VS960HD").unwrap().product, "synology/vs-firmware");
        assert!(target("").is_err());
    }

    fn one(product: &str, sev: &str, fix: &str) -> Vec<Row> {
        rows_of(product, sev, fix, Severity::Critical).unwrap()
    }

    #[test]
    fn plain_fixes_and_states() {
        let r = one("DSM 7.2.2", "Critical", "Upgrade to 7.2.2-72806-11 or above.");
        assert_eq!((r.len(), &r[0].versions, r[0].status, r[0].fixed.as_deref()), (1, &Line("7.2.2".into()), Fixed, Some("7.2.2-72806-11")));
        assert_eq!(r[0].severity, None);
        assert_eq!(one("DSM 7.2.2", "Important", "Upgrade to  7.2.2-72806-11 or above.")[0].severity, Some(Severity::Important));
        assert_eq!(one("APM 1.0", "Not affected", "N/A")[0].status, NotAffected);
        for w in ["Will not fix", "Pending", "Ongoing", "OnGoing", "No fix will be provided as this version has reached end of life."] {
            assert_eq!(one("DSM 6.2", "Moderate", w)[0].status, NoFix, "{w}");
        }
        let r = one("DSM 7.2.2", "Critical", "Upgrade to 7.2.2-72806-11 or above. | (Upgrading to 7.3.2-86009-6 or above is recommended).");
        assert_eq!((r.len(), r[0].fixed.as_deref()), (1, Some("7.2.2-72806-11")));
        assert!(rows_of("DSM 7.2.2", "Critical", "Contact support.", Severity::Critical).is_err());
        assert!(rows_of("DSM 7.2.2", "Severe", "N/A", Severity::Critical).is_err());
    }

    #[test]
    fn one_line_with_fixes_for_several() {
        let r = one("DSM 7.2", "Critical", "Upgrade to 7.2.2-72806-10 or above. | Upgrade to 7.2.1-69057-13 or above.");
        let got: Vec<(Versions, Option<&str>)> = r.iter().map(|r| (r.versions.clone(), r.fixed.as_deref())).collect();
        assert_eq!(
            got,
            vec![(Line("7.2.2".into()), Some("7.2.2-72806-10")), (Line("7.2.1".into()), Some("7.2.1-69057-13")), (Line("7.2".into()), Some("7.2.1-69057-13")),]
        );
    }

    #[test]
    fn apps_with_fixes_per_system() {
        let r = one(
            "Synology Calendar",
            "Critical",
            "Upgrade to | 3.0.4-21435 | or above. (DSM 7.2 or above) | Upgrade to | 2.4.8-10948 | or above. (DSM 7.0 – 7.1) | Upgrade to | 2.4.8-0948 | or above. (DSM 6.2)",
        );
        let got: Vec<(Option<Host>, Option<&str>)> = r.iter().map(|r| (r.host.clone(), r.fixed.as_deref())).collect();
        assert_eq!(
            got,
            vec![
                (host("synology/dsm", From("7.2".into())), Some("3.0.4-21435")),
                (host("synology/dsm", Between("7.0".into(), "7.1".into())), Some("2.4.8-10948")),
                (host("synology/dsm", Line("6.2".into())), Some("2.4.8-0948")),
            ]
        );
        let r =
            one("PHP 8.2", "Important", "Upgrade to 8.2.36-0172 or above. (DSM 7.2 or above) | Upgrade to 8.2.36-0135 or above. (DSM Enterprise 1.0 or above)");
        assert_eq!(r[1].host, host("synology/dsm-enterprise", From("1.0".into())));
        let r = one("Synology Photos for DSM 7.2", "Moderate", "Upgrade to 1.7.0-0794 or above.");
        assert_eq!((r[0].host.clone(), r[0].fixed.as_deref(), &r[0].versions), (host("synology/dsm", Line("7.2".into())), Some("1.7.0-0794"), &All));
        // the fix is the system's upgrade
        let r = one("VPN Server for DSM 6.2", "Moderate", "Upgrade DSM 6.2 to 7.1-42661 or above.");
        assert_eq!((r[0].status, r[0].host.clone(), r[0].fixed.as_deref()), (HostFixed, host("synology/dsm", Line("6.2".into())), Some("7.1-42661")));
        let r = one("Active Backup", "Moderate", "Upgrade to DSM 6.2.2-24922 or above.");
        assert_eq!((r[0].status, r[0].host.clone(), r[0].fixed.as_deref()), (HostFixed, host("synology/dsm", All), Some("6.2.2-24922")));
        let r = one("Media Server 1.8", "Moderate", "Upgrade to DSM 7.0-41890 or above.");
        assert_eq!((r[0].product.as_str(), &r[0].versions, r[0].status), ("synology/pkg/media-server", &Line("1.8".into()), HostFixed));
        let r = one("Active Directory Server", "Moderate", "Upgrade DSM 6.1 to 6.1.6-15266.");
        assert_eq!(r[0].fixed.as_deref(), Some("6.1.6-15266"));
        assert_eq!(one("DSM 6.1", "Moderate", "Will be fixed in DSM 6.2.")[0].status, NoFix);
        let r = one("SkyNAS", "Moderate", "Please manually | download | and install version 6.1.7-15284-3.");
        assert_eq!((r[0].product.as_str(), r[0].fixed.as_deref()), ("synology/skynas", Some("6.1.7-15284-3")));
        let r = one("DSM 6.1", "Moderate", "Upgrade to DSM 6.2-23739 or above.");
        assert_eq!((r[0].status, r[0].fixed.as_deref()), (Fixed, Some("6.2-23739")));
        assert!(rows_of("DSM 5.2", "Moderate", "Upgrade to DSM 6.0 or above and install PHP5.6.", Severity::Critical).is_err());
        let r = one("Mail Station", "Critical", "Upgrade to | 30000002.3.19-20333 | or above. (DSM 7.2 or above)");
        assert_eq!(r[0].fixed.as_deref(), Some("30000002.3.19-20333"));
    }

    #[test]
    fn models() {
        let r = one("RT2600ac", "Moderate", "Upgrade SRM to 1.2.5-8225 or above.");
        assert_eq!(
            (r[0].product.as_str(), r[0].model.as_deref(), r[0].fixed.as_deref(), &r[0].versions),
            ("synology/srm", Some("rt2600ac"), Some("1.2.5-8225"), &All)
        );
        assert!(rows_of("RT2600ac", "Moderate", "Upgrade DSM to 7.1-42661 or above.", Severity::Critical).is_err());
        let r = one("DSM 6.2", "Moderate", "Upgrade DSM 6.2 to 7.1-42661 or above.");
        assert_eq!((r[0].status, r[0].fixed.as_deref()), (Fixed, Some("7.1-42661")));
    }

    #[test]
    fn footnote_marks() {
        assert_eq!(footnotes("DSM 6.2 [1] [2]"), "DSM 6.2");
        assert_eq!(footnotes("Upgrade to 6.2.2-24922-5 or above. [2]"), "Upgrade to 6.2.2-24922-5 or above.");
    }

    #[test]
    fn rss_and_urls() {
        let rss = r#"<?xml version="1.0"?><rss><channel><title>x</title>
            <item><title>Synology-SA-26:22 PHP</title><link>https://www.synology.com/en-global/support/security/Synology_SA_26_22</link></item>
            <item><title>DSM 4.0-2259</title><link>https://www.synology.com/en-global/support/security/hotfix_dsm_4_0_2259</link></item>
            <item><title>Synology-SA-17:40 libsoup</title><link>https://www.synology.com/en-global/support/security/Synology_SA_17_40_libsoup</link></item>
            <item><title>Synology-SA-26:20 Evil</title><link>https://www.synology.com/en-global/support/security/Synology_SA_26_20%2F..</link></item>
            <item><title>Synology-SA-26:21 DSM, BeeStation OS</title></item></channel></rss>"#;
        let l = list(rss).unwrap();
        assert_eq!(l.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), vec!["Synology-SA-26:22", "Synology-SA-17:40"]);
        assert_eq!(l[0].url, "https://www.synology.com/en-global/security/advisory/Synology_SA_26_22");
        assert_eq!(l[1].url, "https://www.synology.com/en-global/security/advisory/Synology_SA_17_40_libsoup");
        assert!(!valid_id("Synology-SA-26:21/../x"));
        assert!(list("<rss><channel></channel></rss>").is_err());
    }

    /// A page shaped like Synology's (structure only; the words are ours).
    pub const PAGE_FIXTURE: &str = include_str!("../tests/fixtures/synology.html");

    #[test]
    fn a_page() {
        let url = "https://www.synology.com/en-global/security/advisory/Synology_SA_99_01";
        let p = parse(PAGE_FIXTURE, "Synology-SA-99:01", url).unwrap().unwrap();
        assert_eq!(p.advisory.url, url);
        let a = &p.advisory;
        assert_eq!((a.published.as_str(), a.updated.as_str(), a.severity), ("2099-01-10", "2099-01-12", Severity::Critical));
        assert_eq!(a.cves, vec!["CVE-2099-10001", "CVE-2099-10002"]);
        assert!(p.open);
        assert_eq!(a.rows.len(), 4);
        assert_eq!(p.problems.len(), 1, "{:?}", p.problems);
        assert!(ssc_device_data::verify::check_advisory(a).is_ok());
        assert!(parse(PAGE_FIXTURE, "Synology-SA-99:02", url).is_err());
        assert!(parse(PAGE_FIXTURE, "Synology-SA-99:01", "https://example.com/x").is_err());
    }
}
