//! QNAP's security advisories: the list from QNAP's advisory list (JSON: id, dates, severity, status, CVEs), then each
//! advisory's page for its products and fixed versions, as a table ("Affected product | [Status |] Fixed version") or,
//! on older pages, as a list of fixed versions ("Photo Station 6.0.20 (2022/02/15) and later"). Only facts are kept.

use crate::text::{clean, cves, lines, slug, text};
use regex::Regex;
use scraper::{Html, Selector};
use serde::Deserialize;
use ssc_device_data::model::{Advisory, Host, Row, Severity, Status, Versions};
use ssc_device_data::version::Scheme;
use std::sync::LazyLock;

pub const LIST: &str = "https://www.qnap.com/api/v1/security-advisory/get-list?no_paginate=1&locale=en";
const PAGE: &str = "https://www.qnap.com/en/security-advisory/";

/// One entry of QNAP's list.
#[derive(Debug, Clone, Deserialize)]
pub struct Item {
    pub bulletin_id: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub publication_date: String,
    #[serde(default)]
    pub last_update_date: String,
    #[serde(default)]
    pub cve_list: String,
}

#[derive(Deserialize)]
struct List {
    items: Vec<Item>,
}

/// `QSA-26-18`, `NAS-201712-08`
pub fn valid_id(id: &str) -> bool {
    (5..=20).contains(&id.len())
        && (id.starts_with("QSA-") || id.starts_with("NAS-"))
        && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
}

pub fn page_url(id: &str) -> String {
    format!("{PAGE}{}", id.to_ascii_lowercase())
}

pub fn list(json: &str) -> Result<Vec<Item>, String> {
    let l: List = serde_json::from_str(json).map_err(|e| format!("QNAP list: {e}"))?;
    let items: Vec<Item> = l.items.into_iter().filter(|i| valid_id(&i.bulletin_id)).collect();
    if items.is_empty() {
        return Err("QNAP list: no advisories".into());
    }
    Ok(items)
}

pub fn severity(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "important" | "high" => Severity::Important,
        "moderate" | "medium" => Severity::Moderate,
        "low" => Severity::Low,
        _ => Severity::None,
    }
}

#[derive(Debug)]
pub struct Parsed {
    pub advisory: Advisory,
    /// QNAP's status is not "Resolved" / "Not Affected" / "Information": read again on every run
    pub open: bool,
    pub problems: Vec<String>,
}

static SEL_H1: LazyLock<Selector> = LazyLock::new(|| Selector::parse("h1").expect("selector"));
static SEL_TABLE: LazyLock<Selector> = LazyLock::new(|| Selector::parse("table").expect("selector"));
static SEL_TR: LazyLock<Selector> = LazyLock::new(|| Selector::parse("tr").expect("selector"));
static SEL_CELL: LazyLock<Selector> = LazyLock::new(|| Selector::parse("td, th").expect("selector"));
static SEL_BLOCK: LazyLock<Selector> = LazyLock::new(|| Selector::parse("p, li, div").expect("selector"));

/// The advisory `item` with the products and fixes of its page, or `None` if the page names none in a form this reads
/// (the old prose bulletins).
pub fn parse(html: &str, item: &Item) -> Result<Option<Parsed>, String> {
    let id = item.bulletin_id.as_str();
    let doc = Html::parse_document(html);
    if doc.select(&SEL_H1).next().is_none() || !html.contains(id) {
        return Err(format!("{id}: the page is not this advisory"));
    }
    let date = |s: &str| crate::text::iso_date(s);
    let published = date(&item.publication_date).ok_or_else(|| format!("{id}: no publication date"))?;
    let updated = date(&item.last_update_date).unwrap_or_else(|| published.clone());
    let overall = severity(&item.severity);
    let mut problems = Vec::new();
    let mut rows = Vec::new();
    let mut tables = 0;
    for table in doc.select(&SEL_TABLE) {
        let mut trs = table.select(&SEL_TR);
        let Some(head) = trs.next() else { continue };
        let head: Vec<String> = head.select(&SEL_CELL).map(|c| text(c, " ").to_ascii_lowercase()).collect();
        let fixed_col = match head.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["affected product", "fixed version", ..] => 1,
            ["affected product", "status", "fixed version", ..] => 2,
            // a table of products QNAP found not affected: "Product | Severity" with "Not affected"
            ["product", "severity"] | ["affected product", "severity"] => 0,
            _ => continue,
        };
        tables += 1;
        for tr in trs {
            let cells: Vec<String> = tr.select(&SEL_CELL).map(|c| text(c, " ")).collect();
            if cells.len() <= fixed_col.max(1) || cells.iter().all(|c| c.is_empty()) {
                continue;
            }
            let (status, fix) = match fixed_col {
                0 if cells[1].eq_ignore_ascii_case("not affected") => ("not affected", ""),
                0 => {
                    problems.push(format!("{id}: the severity “{}” of “{}”", cells[1], cells[0]));
                    continue;
                }
                2 => (cells[1].as_str(), cells[2].as_str()),
                _ => ("", cells[1].as_str()),
            };
            match table_rows(&cells[0], status, fix) {
                Ok(mut r) => rows.append(&mut r),
                Err(e) => problems.push(format!("{id}: {e}")),
            }
        }
    }
    if tables == 0 {
        // the older list form: lines "<product> <version> [build …] [(date)] and later"
        let mut seen: Vec<String> = Vec::new();
        for b in doc.select(&SEL_BLOCK) {
            if b.children().any(|c| c.value().as_element().is_some_and(|e| matches!(e.name(), "p" | "li" | "div" | "ul" | "table"))) {
                continue;
            }
            for line in lines(b) {
                if seen.contains(&line) {
                    continue;
                }
                if let Some(fix) = fix_line(&line) {
                    seen.push(line);
                    rows.push(fix);
                }
            }
        }
        lines_per_product(&mut rows);
    }
    if rows.is_empty() {
        return if problems.is_empty() { Ok(None) } else { Err(format!("{id}: no product row understood ({})", problems.join("; "))) };
    }
    let mut cve_ids = cves(&item.cve_list);
    if cve_ids.is_empty() {
        cve_ids = cves(&doc.root_element().text().collect::<String>());
    }
    let status = item.status.trim().to_ascii_lowercase();
    let advisory = Advisory { id: id.to_string(), vendor: "qnap".into(), url: page_url(id), published, updated, severity: overall, cves: cve_ids, rows };
    Ok(Some(Parsed { advisory, open: !matches!(status.as_str(), "resolved" | "not affected" | "information"), problems }))
}

/// QNAP's systems, most specific name first.
pub(crate) const SYSTEMS: &[(&str, &str)] = &[
    ("QuTS hero", "qnap/quts-hero"),
    ("QuTScloud", "qnap/qutscloud"),
    ("QuTS cloud", "qnap/qutscloud"),
    ("QTS", "qnap/qts"),
    ("QES", "qnap/qes"),
    ("QuRouter", "qnap/qurouter"),
    ("QuNetSwitch", "qnap/qunetswitch"),
    ("Legacy VioStor NVR: QVR", "qnap/qvr"),
    ("QVR Firmware", "qnap/qvr"),
    ("TVR OS", "qnap/tvr-os"),
    ("QNE (ADRA)", "qnap/qne-adra"),
    ("QSS", "qnap/qss"),
];

/// QNAP's switches and routers by model name.
const MODELS: &str = r"(?:QSW|QGD|QHora|QMiro)[-A-Za-z0-9+]*";

fn product_key(name: &str) -> String {
    let n = name.trim();
    if let Some((_, k)) = SYSTEMS.iter().find(|(s, _)| s.eq_ignore_ascii_case(n)) {
        return k.to_string();
    }
    let lower = n.to_ascii_lowercase();
    let client = [
        "for mac",
        "for windows",
        "for android",
        "for ios",
        "(for mac)",
        "(for windows)",
        "mobile",
        "client",
        "qfinder pro",
        "netbak replicator",
        "authenticator",
    ]
    .iter()
    .any(|w| lower.contains(w));
    format!("qnap/{}/{}", if client { "client" } else { "qpkg" }, slug(n))
}

fn system_key(name: &str) -> Option<&'static str> {
    SYSTEMS.iter().find(|(s, _)| s.eq_ignore_ascii_case(name.trim())).map(|(_, k)| *k)
}

/// A QNAP version as the data set writes it: `h5.2.0.2823 build 20240711`, `4.4.0.16`; the build date of an app and
/// its release date in brackets are left out.
fn version(v: &str, build: Option<&str>) -> Option<String> {
    let v = v.trim();
    let v = match v.chars().next() {
        Some('H' | 'h') => format!("h{}", &v[1..]),
        Some('C' | 'c') => format!("c{}", &v[1..]),
        _ => v.to_string(),
    };
    let s = match build {
        Some(b) => format!("{v} build {b}"),
        None => v,
    };
    Scheme::Qnap.parse(&s).map(|_| s)
}

const VER: &str = r"[hHcC]?\d+(?:\.\d+)*";

/// The affected cell: product name, its lines (`5.2.x and 5.3.x` → two), whether "and earlier", hosts it is bound to.
#[derive(Debug, PartialEq, Eq)]
struct Affected {
    name: String,
    lines: Vec<String>,
    upto: bool,
    hosts: Vec<Host>,
}

fn affected(cell: &str) -> Result<Affected, String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"^(.+?) (?:version )?({VER}(?:\.x)?)(?: and ({VER}(?:\.x)?))?(?: RC)?( and earlier)?(?: \(for ([^)]*)\))?( for (?:Android|iOS|Windows|Mac|macOS))?$"
        ))
        .expect("regex")
    });
    let c = clean(cell);
    let m = RE.captures(&c).ok_or_else(|| format!("the product “{c}”"))?;
    let mut lines = vec![line(&m[2])];
    if let Some(l2) = m.get(3) {
        lines.push(line(l2.as_str()));
    }
    let hosts = match m.get(5) {
        Some(h) => hosts(h.as_str())?,
        None => Vec::new(),
    };
    let name = format!("{}{}", m[1].trim(), m.get(6).map(|p| p.as_str()).unwrap_or_default());
    Ok(Affected { name, lines, upto: m.get(4).is_some(), hosts })
}

fn line(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_suffix(".x").unwrap_or(s);
    s.trim_start_matches(['h', 'H', 'c', 'C']).to_string()
}

/// `QTS 5.2.x, QuTS hero h5.2.x` → two hosts.
fn hosts(s: &str) -> Result<Vec<Host>, String> {
    static ONE: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^(QuTS hero|QuTScloud|QTS) ({VER}(?:\.x)?)$")).expect("regex"));
    let mut out = Vec::new();
    let mut last: Option<&'static str> = None;
    for part in s.split(',').map(str::trim) {
        let (sys, l) = match ONE.captures(part) {
            Some(m) => (system_key(&m[1]).ok_or("system")?, line(&m[2])),
            // "h5.6.x, h6.0.x": the system named before
            None if last.is_some() && Regex::new(&format!(r"^{VER}(?:\.x)?$")).expect("regex").is_match(part) => (last.unwrap_or_default(), line(part)),
            None => return Err(format!("the condition “{s}”")),
        };
        last = Some(sys);
        out.push(Host { product: sys.to_string(), versions: Versions::Line(l) });
    }
    Ok(out)
}

/// The fixed cell: `None` for "not affected".
fn fixed(cell: &str) -> Result<Option<String>, String> {
    static RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"^(?:.+? )?(?:version )?({VER}(?:\.x)?)(?:_\d{{8}})?(?: [Bb]uild (\d{{8}}))?(?: \(\d{{4}}/\d{{2}}/\d{{2}}\))?(?: and later)?(?: \(?for [^)]*\)?)?$"
        ))
        .expect("regex")
    });
    let c = clean(cell);
    if c.eq_ignore_ascii_case("not affected") {
        return Ok(None);
    }
    let m = RE.captures(&c).ok_or_else(|| format!("the fix “{c}”"))?;
    let v = m[1].strip_suffix(".x").unwrap_or(&m[1]);
    version(v, m.get(2).map(|b| b.as_str())).map(Some).ok_or_else(|| format!("the fix “{c}”"))
}

fn table_rows(affected_cell: &str, status: &str, fixed_cell: &str) -> Result<Vec<Row>, String> {
    let a = affected(affected_cell)?;
    let product = product_key(&a.name);
    let st = status.trim().to_ascii_lowercase();
    let (status, fix) = if st == "not affected" {
        (Status::NotAffected, None)
    } else if matches!(st.as_str(), "fixing" | "under investigation" | "investigating" | "will not fix" | "pending") {
        (Status::NoFix, None)
    } else {
        match fixed(fixed_cell)? {
            None => (Status::NotAffected, None),
            Some(f) => (Status::Fixed, Some(f)),
        }
    };
    let mut rows = Vec::new();
    let hosts: Vec<Option<Host>> = if a.hosts.is_empty() { vec![None] } else { a.hosts.into_iter().map(Some).collect() };
    for l in &a.lines {
        for h in &hosts {
            let versions = if a.upto { Versions::Upto(l.clone()) } else { Versions::Line(l.clone()) };
            rows.push(Row {
                product: product.clone(),
                scheme: Scheme::Qnap,
                versions,
                status,
                fixed: fix.clone(),
                severity: None,
                model: None,
                host: h.clone(),
            });
        }
    }
    Ok(rows)
}

/// A line of the older list form, as a row whose line is the fix's first two parts (refined by
/// [`lines_per_product`]).
fn fix_line(s: &str) -> Option<Row> {
    // "QTS 4.3.4: Photo Station 5.7.3 and later.": an app's fix for one system line
    static ON: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^(QuTS hero|QuTScloud|QTS) ({VER}(?:\.x)?): (.+)$")).expect("regex"));
    // "QSW-M2108-2C: QSS 1.0.2 build 20210122 and later", "QSW-M2116P-2T2S 1.0.6 build 210713 and later"
    static MODEL_ON: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^({MODELS}): (.+)$")).expect("regex"));
    static MODEL: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!(r"^({MODELS}) ({VER}) build (\d{{6}}|\d{{8}}) and later\.?$")).expect("regex"));
    let firmware = |model: &str| if model.starts_with("QSW") || model.starts_with("QGD") { "qnap/qss" } else { "qnap/qurouter" };
    if let Some(m) = MODEL_ON.captures(s) {
        let mut r = fix_line(&m[2])?;
        if r.product != firmware(&m[1]) {
            return None;
        }
        r.model = Some(m[1].to_ascii_lowercase());
        r.versions = Versions::All;
        return Some(r);
    }
    if let Some(m) = MODEL.captures(s) {
        let build = if m[3].len() == 6 { format!("20{}", &m[3]) } else { m[3].to_string() };
        return Some(Row {
            product: firmware(&m[1]).into(),
            scheme: Scheme::Qnap,
            versions: Versions::All,
            status: Status::Fixed,
            fixed: Some(version(&m[2], Some(&build))?),
            severity: None,
            model: Some(m[1].to_ascii_lowercase()),
            host: None,
        });
    }
    if let Some(rest) = s.strip_prefix("All QTS versions: ").or_else(|| s.strip_prefix("All QuTS hero versions: ")) {
        return fix_line(rest);
    }
    if let Some(m) = ON.captures(s) {
        let mut r = fix_line(&m[3])?;
        if r.product.starts_with("qnap/qpkg/") {
            r.host = Some(Host { product: system_key(&m[1])?.to_string(), versions: Versions::Line(line(&m[2])) });
            return Some(r);
        }
        return None;
    }
    const TAIL: &str = r"(?:_\d{8})?(?: [Bb]uild (\d{8}))?(?: \(\d{4}/\d{2}/\d{2}\))? \(?and later\)?(?: versions?)?";
    static LINE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"^([A-Za-z][A-Za-z0-9 ()&+.-]{{0,60}}?),? (?:version )?({VER}){TAIL}\.?$")).expect("regex"));
    // "QNAP has already fixed this issue in Helpdesk 3.0.4 and later versions."
    static SENTENCE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(r"fixed (?:[A-Za-z0-9 ]{{0,40}}? )?(?:issues?|vulnerabilit(?:y|ies)|it) in ([A-Z][A-Za-z0-9 ()&+.-]{{0,60}}?),? (?:version )?({VER}){TAIL}(?:[.,;]|$)")).expect("regex")
    });
    let m = SENTENCE.captures(s).or_else(|| LINE.captures(s))?;
    let f = version(&m[2], m.get(3).map(|b| b.as_str()))?;
    let l: Vec<String> = line(&m[2]).split('.').take(2).map(str::to_string).collect();
    if l.len() < 2 {
        return None;
    }
    Some(Row {
        product: product_key(m[1].trim()),
        scheme: Scheme::Qnap,
        versions: Versions::Line(l.join(".")),
        status: Status::Fixed,
        fixed: Some(f),
        severity: None,
        model: None,
        host: None,
    })
}

/// Two fixes of one product in the same two-part line (QTS 5.0.1.2034 and 5.0.0.1986): their lines get a third part.
fn lines_per_product(rows: &mut [Row]) {
    let key = |r: &Row| (r.product.clone(), r.versions.clone());
    let dup: Vec<(String, Versions)> = rows.iter().map(key).filter(|k| rows.iter().filter(|r| key(r) == *k).count() > 1).collect();
    for r in rows.iter_mut() {
        if dup.contains(&key(r)) {
            if let Some(f) = r.fixed.as_deref() {
                let l: Vec<String> = line(f.split(' ').next().unwrap_or(f)).split('.').take(3).map(str::to_string).collect();
                r.versions = Versions::Line(l.join("."));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Status::*;
    use Versions::*;

    type Flat = (String, Versions, Status, Option<String>, Option<Host>);

    fn rows(a: &str, s: &str, f: &str) -> Vec<Flat> {
        table_rows(a, s, f).unwrap().into_iter().map(|r| (r.product, r.versions, r.status, r.fixed, r.host)).collect()
    }

    #[test]
    fn table_cells() {
        assert_eq!(
            rows("QTS 5.2.11 and earlier", "Resolved", "QTS 5.2.11.3661 build 20261023"),
            vec![("qnap/qts".into(), Upto("5.2.11".into()), Fixed, Some("5.2.11.3661 build 20261023".into()), None)]
        );
        assert_eq!(rows("QuTS hero h6.0.x", "Resolved", "QuTS hero h6.0.2.3656 build 20261023")[0].3.as_deref(), Some("h6.0.2.3656 build 20261023"));
        assert_eq!(rows("QuTS hero h6.0.x", "", "QuTS hero h6.0.2.3656 build 20261023")[0].1, Line("6.0".into()));
        assert_eq!(rows("Notes Station 3 3.9.14 and earlier", "Resolved", "Notes Station 3 3.9.15")[0].0, "qnap/qpkg/notes-station-3");
        assert_eq!(rows("Qsync Central 4.4.x", "", "Qsync Central 4.4.0.16_20240819 (2024/08/19) and later")[0].3.as_deref(), Some("4.4.0.16"));
        assert_eq!(rows("QuFirewall 2.4.x", "", "QuFirewall 2.4.1 (2024/02/01) and later")[0].3.as_deref(), Some("2.4.1"));
        assert_eq!(rows("QuTS cloud c5.2.8", "", "QuTS cloud C5.2.9")[0].3.as_deref(), Some("c5.2.9"));
        assert_eq!(rows("QTS version 5.2.7", "", "QTS version 5.2.9.3499")[0].1, Line("5.2.7".into()));
        assert_eq!(rows("QTS 5.2.0 RC", "", "QTS 5.2.0.2823 build 20240711 and later")[0].1, Line("5.2.0".into()));
        assert_eq!(rows("QTS 4.3.x", "", "QTS 5.2.x and later")[0].3.as_deref(), Some("5.2"));
        assert_eq!(rows("QTS 5.x", "", "Not affected")[0].2, NotAffected);
        assert_eq!(
            rows("QuMagie Mobile 2.2.x for Android", "", "QuMagie Mobile 2.2.0.0126 and later for Android")[0].0,
            "qnap/client/qumagie-mobile-for-android"
        );
        let two = rows("QuRouter 2.4.x and 2.5.x", "", "QuRouter 2.5.0.140 and later");
        assert_eq!((two.len(), &two[0].1, &two[1].1, two[0].0.as_str()), (2, &Line("2.4".into()), &Line("2.5".into()), "qnap/qurouter"));
        let bound = rows("Notification Center 3.0.x (for QuTS hero h5.6.x, h6.0.x)", "", "Notification Center 3.0.0.3466 and later");
        assert_eq!(
            bound.iter().map(|r| r.4.clone().unwrap()).collect::<Vec<_>>(),
            vec![
                Host { product: "qnap/quts-hero".into(), versions: Line("5.6".into()) },
                Host { product: "qnap/quts-hero".into(), versions: Line("6.0".into()) },
            ]
        );
        assert_eq!(
            rows("Download Station 5.10.x (for QTS 5.2.1)", "", "Download Station 5.10.0.305 (2025/09/16) and later")[0].4.as_ref().unwrap().product,
            "qnap/qts"
        );
        assert_eq!(
            rows("QVPN Device Client (for Mac) 2.2.x", "", "QVPN Device Client (for Mac) 2.2.8 and later")[0].0,
            "qnap/client/qvpn-device-client-for-mac"
        );
        assert_eq!(rows("QTS 6.1.0", "Fixing", "")[0].2, NoFix);
        assert!(table_rows("QVR Surveillance 3.0.3 and earlier (ARM32 models)", "Resolved", "QVR Surveillance 3.0.3.1756").is_err());
        assert!(table_rows("QNE (ADRA) 1.0.7 and earlier", "Resolved", "QNE (ADRA) 1.0.7.q327").is_err());
    }

    #[test]
    fn list_lines() {
        let r = fix_line("Photo Station 6.0.20 (2022/02/15) and later").unwrap();
        assert_eq!((r.product.as_str(), &r.versions, r.fixed.as_deref()), ("qnap/qpkg/photo-station", &Line("6.0".into()), Some("6.0.20")));
        let r = fix_line("QuTS hero h5.0.0.1986 build 20220324 and later").unwrap();
        assert_eq!((r.product.as_str(), r.fixed.as_deref()), ("qnap/quts-hero", Some("h5.0.0.1986 build 20220324")));
        assert!(fix_line("We recommend updating to the latest version and later").is_none());
        assert_eq!(fix_line("QVPN Device Client for Windows, version 2.0.0.1316 and later").unwrap().product, "qnap/client/qvpn-device-client-for-windows");
        assert_eq!(fix_line("QTS 4.5.1.1456 build 20201015 (and later)").unwrap().fixed.as_deref(), Some("4.5.1.1456 build 20201015"));
        assert_eq!(fix_line("QTS 4.3.6.1663 Build 20210504 and later").unwrap().fixed.as_deref(), Some("4.3.6.1663 build 20210504"));
        let r = fix_line("QTS 4.3.4: Photo Station 5.7.3 and later.").unwrap();
        assert_eq!((r.product.as_str(), r.host.unwrap().versions), ("qnap/qpkg/photo-station", Line("4.3.4".into())));
        let r = fix_line("QSW-M2108-2C: QSS 1.0.2 build 20210122 and later").unwrap();
        assert_eq!((r.product.as_str(), r.model.as_deref(), &r.versions), ("qnap/qss", Some("qsw-m2108-2c"), &All));
        let r = fix_line("QSW-M2116P-2T2S 1.0.6 build 210713 and later").unwrap();
        assert_eq!((r.product.as_str(), r.fixed.as_deref()), ("qnap/qss", Some("1.0.6 build 20210713")));
        assert_eq!(fix_line("All QTS versions: Helpdesk 3.0.3 and later").unwrap().product, "qnap/qpkg/helpdesk");
        assert_eq!(
            fix_line("We have already fixed these and other older FFmpeg issues in QTS 4.3.4 build 20180710 and later.").unwrap().fixed.as_deref(),
            Some("4.3.4 build 20180710")
        );
        assert!(fix_line("4.3.3.0396 build 20171205 and later").is_none());
        let r = fix_line("QNAP has already fixed this issue in Helpdesk 3.0.4 and later versions.").unwrap();
        assert_eq!((r.product.as_str(), r.fixed.as_deref()), ("qnap/qpkg/helpdesk", Some("3.0.4")));
        let mut rs = vec![
            fix_line("QTS 5.0.1.2034 build 20220515 and later").unwrap(),
            fix_line("QTS 5.0.0.1986 build 20220324 and later").unwrap(),
            fix_line("QTS 4.5.4.2012 build 20220419 and later").unwrap(),
        ];
        lines_per_product(&mut rs);
        assert_eq!(rs.iter().map(|r| r.versions.clone()).collect::<Vec<_>>(), vec![Line("5.0.1".into()), Line("5.0.0".into()), Line("4.5".into())]);
    }

    fn item(id: &str) -> Item {
        Item {
            bulletin_id: id.into(),
            status: "Resolved".into(),
            severity: "Critical".into(),
            publication_date: "2099-02-01".into(),
            last_update_date: "2099-02-03".into(),
            cve_list: "CVE-2099-20001<br>CVE-2099-20002".into(),
        }
    }

    #[test]
    fn pages() {
        let p = parse(include_str!("../tests/fixtures/qnap.html"), &item("QSA-99-01")).unwrap().unwrap();
        let a = &p.advisory;
        assert_eq!((a.published.as_str(), a.updated.as_str(), a.severity, a.cves.len()), ("2099-02-01", "2099-02-03", Severity::Critical, 2));
        assert_eq!(a.rows.len(), 3);
        assert_eq!(p.problems.len(), 1);
        assert!(!p.open);
        assert!(ssc_device_data::verify::check_advisory(a).is_ok(), "{:?}", ssc_device_data::verify::check_advisory(a));
        let p = parse(include_str!("../tests/fixtures/qnap-list.html"), &item("QSA-99-02")).unwrap().unwrap();
        assert_eq!(p.advisory.rows.iter().map(|r| r.fixed.clone().unwrap()).collect::<Vec<_>>(), vec!["6.0.20", "5.7.16"]);
        assert!(parse(include_str!("../tests/fixtures/qnap.html"), &item("QSA-99-03")).is_err());
        let json = r#"{"success":true,"items":[{"bulletin_id":"QSA-99-01","status":"Resolved"},{"bulletin_id":"../x"}]}"#;
        assert_eq!(list(json).unwrap().len(), 1);
    }
}
