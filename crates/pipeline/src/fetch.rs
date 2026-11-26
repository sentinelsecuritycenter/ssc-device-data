//! One run of the fetchers: each vendor's list, then the pages of new, changed, open and recent advisories (all of
//! them in the weekly full run), kept in `data/`. A page that cannot be fetched or read keeps its last good facts.

use crate::store::{self, Skip, Skipped, Stored};
use crate::{qnap, synology};
use std::path::Path;

/// Where pages come from: the web, or a folder of saved pages (to rebuild `data/` without asking the vendors again).
pub trait Pages {
    fn get(&mut self, url: &str) -> Result<String, String>;
}

impl Pages for crate::http::Client {
    fn get(&mut self, url: &str) -> Result<String, String> {
        crate::http::Client::get(self, url)
    }
}

/// Saved pages: `rss.xml` and `Synology_SA_26_21.html` for Synology, `list.json` and `QSA-26-18.html` for QNAP.
pub struct Saved {
    pub synology: std::path::PathBuf,
    pub qnap: std::path::PathBuf,
}

impl Pages for Saved {
    fn get(&mut self, url: &str) -> Result<String, String> {
        let last = url.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
        let p = if url == synology::RSS {
            self.synology.join("rss.xml")
        } else if url == qnap::LIST {
            self.qnap.join("list.json")
        } else if url.contains("synology.com") {
            self.synology.join("pages").join(format!("{last}.html"))
        } else {
            self.qnap.join("pages").join(format!("{}.html", last.to_ascii_uppercase()))
        };
        std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
    }
}

/// What one vendor's run did.
#[derive(Debug, Default)]
pub struct Run {
    /// the list and every page asked for were fetched
    pub ok: bool,
    pub advisories: usize,
    pub skipped: usize,
    pub fetched: usize,
    pub changed: usize,
    /// what this run could not fetch or read (printed; the report lists what data/ holds)
    pub problems: Vec<String>,
}

/// How many days lie between 1970-01-01 and `YYYY-MM-DD`.
pub fn days(date: &str) -> Option<i64> {
    let y: i64 = date.get(0..4)?.parse().ok()?;
    let m: i64 = date.get(5..7)?.parse().ok()?;
    let d: i64 = date.get(8..10)?.parse().ok()?;
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Advisories revised in this many days are read again on every run (Synology's feed does not say when a page
/// changed).
pub const RECENT_DAYS: i64 = 60;

fn recent(date: &str, now: i64) -> bool {
    days(date).is_some_and(|d| now / 86_400 - d <= RECENT_DAYS)
}

pub fn synology(pages: &mut dyn Pages, data: &Path, full: bool, now: i64) -> Result<Run, String> {
    let mut run = Run::default();
    let items = synology::list(&pages.get(synology::RSS)?)?;
    let mut stored = store::load(data, "synology")?;
    let mut skipped = store::load_skipped(data, "synology")?;
    let mut fetch_failed = false;
    for item in &items {
        let old = stored.get(&item.id);
        let due = full
            || match old {
                Some(s) => s.open || recent(&s.advisory.updated, now),
                None => !skipped.ids.contains_key(&item.id),
            };
        if !due {
            continue;
        }
        run.fetched += 1;
        let html = match pages.get(&item.url) {
            Ok(h) => h,
            Err(e) => {
                fetch_failed = true;
                run.problems.push(format!("{}: not fetched: {e}", item.id));
                continue;
            }
        };
        match synology::parse(&html, &item.id, &item.url) {
            Ok(Some(p)) => {
                let s = Stored { open: p.open, advisory: p.advisory, problems: p.problems };
                if store::save(data, &s)? {
                    run.changed += 1;
                }
                skipped.ids.remove(&item.id);
                stored.insert(item.id.clone(), s);
            }
            Ok(None) => {
                skipped.ids.insert(item.id.clone(), Skip { revised: String::new(), reason: "its table names no product".into() });
            }
            Err(e) if old.is_none() => {
                skipped.ids.insert(item.id.clone(), Skip { revised: String::new(), reason: reason(&e, &item.id) });
            }
            // a page that no longer reads keeps its last facts, and says so
            Err(e) => run.problems.push(format!("{e} (last facts kept)")),
        }
    }
    store::save_skipped(data, "synology", &skipped)?;
    run.ok = !fetch_failed;
    run.advisories = stored.len();
    run.skipped = skipped.ids.len();
    Ok(run)
}

pub fn qnap(pages: &mut dyn Pages, data: &Path, full: bool) -> Result<Run, String> {
    let mut run = Run::default();
    let items = qnap::list(&pages.get(qnap::LIST)?)?;
    let mut stored = store::load(data, "qnap")?;
    let mut skipped: Skipped = store::load_skipped(data, "qnap")?;
    let mut fetch_failed = false;
    for item in &items {
        let id = &item.bulletin_id;
        let revised = item.last_update_date.trim().to_string();
        let due = full
            || match stored.get(id) {
                Some(s) => s.open || s.advisory.updated != revised,
                None => skipped.ids.get(id).is_none_or(|s| s.revised != revised),
            };
        if !due {
            continue;
        }
        run.fetched += 1;
        let html = match pages.get(&qnap::page_url(id)) {
            Ok(h) => h,
            Err(e) => {
                fetch_failed = true;
                run.problems.push(format!("{id}: not fetched: {e}"));
                continue;
            }
        };
        match qnap::parse(&html, item) {
            Ok(Some(p)) => {
                let s = Stored { open: p.open, advisory: p.advisory, problems: p.problems };
                if store::save(data, &s)? {
                    run.changed += 1;
                }
                skipped.ids.remove(id);
                stored.insert(id.clone(), s);
            }
            Ok(None) => {
                skipped.ids.insert(id.clone(), Skip { revised, reason: "no product table or list of fixes".into() });
            }
            Err(e) if !stored.contains_key(id) => {
                skipped.ids.insert(id.clone(), Skip { revised, reason: reason(&e, id) });
            }
            Err(e) => run.problems.push(format!("{e} (last facts kept)")),
        }
    }
    store::save_skipped(data, "qnap", &skipped)?;
    run.ok = !fetch_failed;
    run.advisories = stored.len();
    run.skipped = skipped.ids.len();
    Ok(run)
}

/// A parser's error without the advisory id it starts with.
fn reason(e: &str, id: &str) -> String {
    e.strip_prefix(id).and_then(|r| r.strip_prefix(": ")).unwrap_or(e).to_string()
}

/// `reports/<vendor>.md`, from what `data/` holds (not from what one run fetched), so that it changes only when the
/// data does: the advisories kept, the rows left out, and the advisories read without a product.
pub fn report(data: &Path, vendor: &str) -> Result<String, String> {
    let stored = store::load(data, vendor)?;
    let skipped = store::load_skipped(data, vendor)?;
    let rows: Vec<&String> = stored.values().flat_map(|s| s.problems.iter()).collect();
    let mut s =
        format!("# {vendor}\n\nAdvisories kept: {}. Rows left out: {}. Advisories without a product read: {}.\n", stored.len(), rows.len(), skipped.ids.len());
    s.push_str("\n## Rows left out\n\n");
    if rows.is_empty() {
        s.push_str("None.\n");
    }
    for p in rows {
        s.push_str(&format!("- {p}\n"));
    }
    s.push_str("\n## Advisories without a product read\n\n");
    let mut by_reason: std::collections::BTreeMap<&str, Vec<&str>> = std::collections::BTreeMap::new();
    for (id, sk) in &skipped.ids {
        by_reason.entry(sk.reason.as_str()).or_default().push(id);
    }
    if by_reason.is_empty() {
        s.push_str("None.\n");
    }
    for (why, ids) in by_reason {
        s.push_str(&format!("- {why} ({}): {}\n", ids.len(), ids.join(", ")));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake(HashMap<String, String>, Vec<String>);
    impl Pages for Fake {
        fn get(&mut self, url: &str) -> Result<String, String> {
            self.1.push(url.to_string());
            self.0.get(url).cloned().ok_or_else(|| format!("{url}: HTTP 404"))
        }
    }

    #[test]
    fn day_numbers() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(days("2026-11-26"), Some(20_783));
        assert_eq!(days("2000-02-29"), Some(11_016));
        assert_eq!(days("x"), None);
    }

    const NOW: i64 = 4_073_000_000; // 2099-01-24

    fn synology_site() -> Fake {
        let rss = r#"<rss><channel>
            <item><title>Synology-SA-99:01 Test</title><link>https://www.synology.com/en-global/support/security/Synology_SA_99_01</link></item>
            <item><title>Synology-SA-99:02 Gone</title><link>https://www.synology.com/en-global/support/security/Synology_SA_99_02</link></item>
            </channel></rss>"#;
        let mut m = HashMap::new();
        m.insert(synology::RSS.to_string(), rss.to_string());
        m.insert("https://www.synology.com/en-global/security/advisory/Synology_SA_99_01".to_string(), crate::synology::tests::PAGE_FIXTURE.to_string());
        Fake(m, Vec::new())
    }

    #[test]
    fn a_synology_run_keeps_facts_and_asks_again_only_when_due() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-fetch-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let mut site = synology_site();
        let r = synology(&mut site, &d, false, NOW).unwrap();
        assert!(!r.ok, "SA-99:02 could not be fetched");
        assert_eq!((r.advisories, r.fetched, r.changed), (1, 2, 1));
        assert!(d.join("synology/Synology-SA-99-01.json").is_file());
        // the fixture's advisory is open (status Ongoing): read again; nothing changed
        site.1.clear();
        let r = synology(&mut site, &d, false, NOW).unwrap();
        assert_eq!((r.fetched, r.changed), (2, 0));
        // its page now fails to read: the last facts stay
        site.0.insert("https://www.synology.com/en-global/security/advisory/Synology_SA_99_01".into(), "<html><h1>Other</h1></html>".into());
        let r = synology(&mut site, &d, false, NOW).unwrap();
        assert_eq!(r.advisories, 1);
        assert!(r.problems.iter().any(|p| p.contains("last facts kept")));
        let rep = report(&d, "synology").unwrap();
        assert!(rep.contains("Advisories kept: 1. Rows left out: 1."), "{rep}");
        assert!(!rep.contains("not fetched"));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_qnap_run_reads_a_page_again_when_its_revision_changes() {
        let d = std::env::temp_dir().join(format!("ssc-device-data-fetch-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let list = |rev: &str| {
            format!(
                r#"{{"success":true,"items":[{{"bulletin_id":"QSA-99-01","status":"Resolved","severity":"Critical","publication_date":"2099-02-01","last_update_date":"{rev}","cve_list":"CVE-2099-20001"}}]}}"#
            )
        };
        let mut m = HashMap::new();
        m.insert(qnap::LIST.to_string(), list("2099-02-03"));
        m.insert(qnap::page_url("QSA-99-01"), include_str!("../tests/fixtures/qnap.html").to_string());
        let mut site = Fake(m, Vec::new());
        let r = qnap(&mut site, &d, false).unwrap();
        assert!(r.ok);
        assert_eq!((r.advisories, r.fetched, r.changed), (1, 1, 1));
        let r = qnap(&mut site, &d, false).unwrap();
        assert_eq!(r.fetched, 0, "resolved and unrevised: not asked again");
        site.0.insert(qnap::LIST.to_string(), list("2099-03-01"));
        let r = qnap(&mut site, &d, false).unwrap();
        assert_eq!((r.fetched, r.changed), (1, 1));
        assert_eq!(qnap(&mut site, &d, true).unwrap().fetched, 1, "the full run reads everything");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
