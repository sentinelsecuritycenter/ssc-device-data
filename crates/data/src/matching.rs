//! A device's facts against the advisories, on the reader's own computer: which advisories name the device's product,
//! which of them speak of its version, and which leave it affected.
//!
//! Vendor advisories list what is fixed, not everything that is known, so a device matched only with them is never
//! "all clear" (the app's `partial`).

use crate::model::{Advisory, Row, Severity, Shard, Status, Versions};
use crate::version::{at_least, at_most, in_line, line_parts, Scheme, Version};
use std::cmp::Ordering;

/// What is known of the thing checked: a system (DSM, QTS, SRM, a camera's firmware) or an app on one.
#[derive(Debug, Clone, Copy)]
pub struct Device<'a> {
    /// `synology/dsm`, `synology/pkg/synology-photos`, `qnap/qts`, …
    pub product: &'a str,
    pub version: &'a str,
    /// the hardware model, any case (`DS920+`)
    pub model: Option<&'a str>,
    /// for an app: the system it runs on, `(product, version)`
    pub host: Option<(&'a str, &'a str)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    /// the numbers given cannot place the device against the fix (e.g. its build number was not read)
    Unclear,
    /// affected; the row's `fixed` names the fix
    Affected,
    /// affected, and the vendor has no fix out
    NoFix,
}

#[derive(Debug, Clone)]
pub struct Finding<'a> {
    pub advisory: &'a Advisory,
    pub row: &'a Row,
    pub state: State,
}

impl Finding<'_> {
    pub fn severity(&self) -> Severity {
        self.row.severity.unwrap_or(self.advisory.severity)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Assessment<'a> {
    pub findings: Vec<Finding<'a>>,
    /// advisories naming the product at all
    pub named: usize,
    /// advisories with a row for the device's version (affected or not)
    pub covered: usize,
    /// the device's version could not be read in its vendor's scheme
    pub unreadable_version: bool,
    /// rows naming the device's product that are bound to a hardware model – any model, applied or not: where there is
    /// one, the result depends on the model, and a caller without the device's model cannot say "no known weakness"
    pub model_rows: usize,
}

/// The most candidates [`fix_for_all`] assesses.
pub const FIX_STEPS: usize = 16;

/// The one update that leaves the device with no finding of `shard`: the highest fix of its findings in the vendor's
/// own order (Unclear findings included – an update past their fix is never too early), assessed in the device's place
/// (its model and host kept). Where that version still has findings – another line's rows of the same advisories, or
/// advisories that hit the candidate itself – their highest fix is the next candidate, strictly higher, at most
/// [`FIX_STEPS`] times; a candidate counts only where every advisory could read it. None where nothing is found, where
/// the device's model is not known while rows of its product are bound to a model (a version that model still leaves
/// open could be named), where a finding has no fix out or is fixed by its system's upgrade (HostFixed: the version of
/// another product), where two fixes cannot be ordered both ways in the scheme, where a candidate does not move up, or
/// after [`FIX_STEPS`]: a caller then says "update" without a number, never a version that leaves a finding open.
pub fn fix_for_all<'a>(shard: &'a Shard, device: &Device) -> Option<&'a str> {
    let first = assess(shard, device);
    if device.model.is_none() && first.model_rows > 0 {
        return None;
    }
    let mut findings = first.findings;
    let mut last: Option<(Version, Scheme)> = None;
    for _ in 0..FIX_STEPS {
        let (fixed, v, scheme) = highest_fix(&findings)?;
        if let Some((lv, ls)) = &last {
            if *ls != scheme || scheme.compare(&v, lv)? != Ordering::Greater || scheme.compare(lv, &v)? != Ordering::Less {
                return None;
            }
        }
        let at = assess(shard, &Device { version: fixed, ..*device });
        if at.findings.is_empty() && !at.unreadable_version {
            return Some(fixed);
        }
        findings = at.findings;
        last = Some((v, scheme));
    }
    None
}

/// The highest `fixed` of `findings`' rows in their scheme, ordered both ways. None where there is none, on a NoFix
/// finding, a row not plainly Fixed, a fix missing or unreadable, mixed schemes, or a pair the scheme cannot order.
fn highest_fix<'a>(findings: &[Finding<'a>]) -> Option<(&'a str, Version, Scheme)> {
    let mut best: Option<(&'a str, Version, Scheme)> = None;
    for f in findings {
        if f.state == State::NoFix || f.row.status != Status::Fixed {
            return None;
        }
        let fixed = f.row.fixed.as_deref()?;
        let v = f.row.scheme.parse(fixed)?;
        best = Some(match best {
            None => (fixed, v, f.row.scheme),
            Some((b, bv, scheme)) => {
                if scheme != f.row.scheme {
                    return None;
                }
                let (up, down) = (scheme.compare(&v, &bv)?, scheme.compare(&bv, &v)?);
                if up != down.reverse() {
                    return None;
                }
                if up == Ordering::Greater {
                    (fixed, v, scheme)
                } else {
                    (b, bv, scheme)
                }
            }
        });
    }
    best
}

/// `device` against every advisory of `shard`.
pub fn assess<'a>(shard: &'a Shard, device: &Device) -> Assessment<'a> {
    let mut out = Assessment::default();
    for a in &shard.advisories {
        let rows: Vec<&Row> = a.rows.iter().filter(|r| r.product == device.product).collect();
        let Some(first) = rows.first() else { continue };
        out.named += 1;
        out.model_rows += rows.iter().filter(|r| r.model.is_some()).count();
        let Some(version) = first.scheme.parse(device.version) else {
            out.unreadable_version = true;
            continue;
        };
        let chosen = most_specific(&rows, &version, device);
        if chosen.is_empty() {
            continue;
        }
        out.covered += 1;
        // rows equally specific (one line named twice): the worst of them stands
        let host = device.host.and_then(|(_, v)| first.scheme.parse(v));
        if let Some((row, state)) = chosen.iter().filter_map(|r| state_of(r, &version, host.as_ref()).map(|s| (*r, s))).max_by_key(|(_, s)| *s) {
            out.findings.push(Finding { advisory: a, row, state });
        }
    }
    out
}

/// How specifically `versions` speaks of `v`, or `None` if it does not: a line (the longer, the more specific), a span,
/// an open range ("and earlier": the lower its end, the more specific), every version.
fn rank(scheme: Scheme, versions: &Versions, v: &Version) -> Option<(u8, i64)> {
    let parts = |s: &str| line_parts(scheme, s);
    match versions {
        Versions::Line(l) => parts(l).filter(|p| in_line(v, p)).map(|p| (4, p.len() as i64)),
        Versions::Between(a, b) => match (parts(a), parts(b)) {
            (Some(a), Some(b)) if at_least(v, &a) && at_most(v, &b) => Some((3, 0)),
            _ => None,
        },
        // the lowest end first: its rank is minus the end's first parts, compared as one number
        Versions::Upto(u) => parts(u).filter(|p| at_most(v, p)).map(|p| (2, -p.iter().take(4).fold(0i64, |n, x| n * 100_000 + (*x).min(99_999) as i64))),
        Versions::From(f) => parts(f).filter(|p| at_least(v, p)).map(|p| (2, p.iter().take(4).fold(0i64, |n, x| n * 100_000 + (*x).min(99_999) as i64))),
        Versions::All => Some((1, 0)),
    }
}

/// The rows that speak of the device most specifically. A row for the device's model comes before one for any
/// model; a row bound to a system holds only where the device's host is in it.
fn most_specific<'r>(rows: &[&'r Row], v: &Version, device: &Device) -> Vec<&'r Row> {
    let mut ranked: Vec<((bool, u8, i64), &Row)> = Vec::new();
    for r in rows {
        if let Some(m) = &r.model {
            if !device.model.is_some_and(|d| d.eq_ignore_ascii_case(m)) {
                continue;
            }
        }
        if let Some(h) = &r.host {
            // `All` only with HostFixed, whose fix is the host's own version
            let Some((hp, hv)) = device.host else { continue };
            let scheme = r.scheme;
            if hp != h.product || scheme.parse(hv).is_none_or(|hv| rank(scheme, &h.versions, &hv).is_none()) {
                continue;
            }
        }
        if let Some((kind, detail)) = rank(r.scheme, &r.versions, v) {
            ranked.push(((r.model.is_some(), kind, detail), r));
        }
    }
    let Some(best) = ranked.iter().map(|(k, _)| *k).max() else { return Vec::new() };
    ranked.into_iter().filter(|(k, _)| *k == best).map(|(_, r)| r).collect()
}

/// What `row` says of version `v` (on `host`): `None` when not affected.
fn state_of(row: &Row, v: &Version, host: Option<&Version>) -> Option<State> {
    let below = |v: &Version| -> Option<State> {
        let fixed = row.scheme.parse(row.fixed.as_deref()?)?;
        match row.scheme.compare(v, &fixed) {
            Some(Ordering::Less) => Some(State::Affected),
            Some(_) => None,
            None => Some(State::Unclear),
        }
    };
    match row.status {
        Status::NotAffected => None,
        Status::NoFix => Some(State::NoFix),
        // most_specific holds a row bound to a host only where the device's host is known
        Status::HostFixed => host.and_then(below),
        Status::Fixed => {
            let fixed = row.scheme.parse(row.fixed.as_deref()?)?;
            match row.scheme.compare(v, &fixed) {
                Some(Ordering::Less) => Some(State::Affected),
                Some(_) => None,
                None => Some(State::Unclear),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Host;

    fn row(product: &str, scheme: Scheme, versions: Versions, status: Status, fixed: Option<&str>) -> Row {
        Row { product: product.into(), scheme, versions, status, fixed: fixed.map(Into::into), severity: None, model: None, host: None }
    }

    fn adv(id: &str, vendor: &str, rows: Vec<Row>) -> Advisory {
        Advisory {
            id: id.into(),
            vendor: vendor.into(),
            url: "https://example.com".into(),
            published: "2026-10-20".into(),
            updated: "2026-10-20".into(),
            severity: Severity::Critical,
            cves: vec![],
            rows,
        }
    }

    fn dev<'a>(product: &'a str, version: &'a str) -> Device<'a> {
        Device { product, version, model: None, host: None }
    }

    fn synology() -> Shard {
        use Status::*;
        use Versions::*;
        let dsm = |v: Versions, s, f| row("synology/dsm", Scheme::Synology, v, s, f);
        let mut srm_model = row("synology/srm", Scheme::Synology, All, Fixed, Some("1.2.5-8225"));
        srm_model.model = Some("rt2600ac".into());
        let mut srm_nofix = row("synology/srm", Scheme::Synology, All, NoFix, None);
        srm_nofix.model = Some("rt1900ac".into());
        let photos = |h: Versions, s, f| {
            let mut r = row("synology/pkg/synology-photos", Scheme::Synology, All, s, f);
            r.host = Some(Host { product: "synology/dsm".into(), versions: h });
            r
        };
        Shard {
            schema: 1,
            advisories: vec![
                adv(
                    "Synology-SA-26:21",
                    "synology",
                    vec![
                        dsm(Line("7.3".into()), Fixed, Some("7.3.1-86003-1")),
                        dsm(Line("7.2.2".into()), Fixed, Some("7.2.2-72806-11")),
                        dsm(Line("7.2.1".into()), Fixed, Some("7.2.1-69057-9")),
                        row("synology/dsm-uc", Scheme::Synology, Line("3.1".into()), NotAffected, None),
                    ],
                ),
                adv("Synology-SA-26:22", "synology", vec![dsm(Line("7.2".into()), NoFix, None), dsm(Line("7.2.2".into()), NotAffected, None)]),
                adv(
                    "Synology-SA-26:23",
                    "synology",
                    vec![photos(Line("7.1".into()), NotAffected, None), photos(From("7.2".into()), Fixed, Some("1.7.0-0795"))],
                ),
                adv(
                    "Synology-SA-21:20",
                    "synology",
                    vec![srm_model, srm_nofix, row("synology/srm", Scheme::Synology, Line("1.2".into()), Fixed, Some("1.2.5-8225"))],
                ),
                adv(
                    "Synology-SA-26:14",
                    "synology",
                    vec![photos(From("7.2".into()), Fixed, Some("1.7.1-0800")), photos(Between("7.0".into(), "7.1".into()), Fixed, Some("1.5.9-0500"))],
                ),
            ],
        }
    }

    fn ids(a: &Assessment) -> Vec<(String, State)> {
        a.findings.iter().map(|f| (f.advisory.id.clone(), f.state)).collect()
    }

    #[test]
    fn a_dsm_device_on_an_old_update_is_affected() {
        let s = synology();
        let a = assess(&s, &dev("synology/dsm", "7.2.2-72806-3"));
        assert_eq!(ids(&a), vec![("Synology-SA-26:21".into(), State::Affected)]);
        assert_eq!((a.named, a.covered), (2, 2));
        assert_eq!(a.findings[0].row.fixed.as_deref(), Some("7.2.2-72806-11"));
    }

    #[test]
    fn the_most_specific_line_wins() {
        let s = synology();
        // 7.2.1 has its own row in SA-26:21; SA-26:22's 7.2 row (no fix) covers it, 7.2.2's "not affected" does not
        let a = assess(&s, &dev("synology/dsm", "7.2.1-69057-8"));
        assert_eq!(ids(&a), vec![("Synology-SA-26:21".into(), State::Affected), ("Synology-SA-26:22".into(), State::NoFix)]);
        assert!(assess(&s, &dev("synology/dsm", "7.2.2-72806-11")).findings.is_empty());
    }

    #[test]
    fn a_line_no_row_names_is_not_covered() {
        let s = synology();
        let a = assess(&s, &dev("synology/dsm", "6.2.4-25556-8"));
        assert!(a.findings.is_empty());
        assert_eq!((a.named, a.covered), (2, 0));
    }

    #[test]
    fn an_unread_build_is_unclear_not_clean() {
        let s = synology();
        let a = assess(&s, &dev("synology/dsm", "7.2.2"));
        assert_eq!(ids(&a), vec![("Synology-SA-26:21".into(), State::Unclear)]);
        let a = assess(&s, &dev("synology/dsm", "seven"));
        assert!(a.unreadable_version && a.findings.is_empty());
    }

    #[test]
    fn an_apps_rows_hold_on_their_host_only() {
        let s = synology();
        let on = |dsm, v| Device { product: "synology/pkg/synology-photos", version: v, model: None, host: Some(("synology/dsm", dsm)) };
        assert_eq!(
            ids(&assess(&s, &on("7.2.2-72806-3", "1.6.9-0700"))),
            vec![("Synology-SA-26:23".into(), State::Affected), ("Synology-SA-26:14".into(), State::Affected)]
        );
        assert_eq!(ids(&assess(&s, &on("7.2.2-72806-3", "1.7.0-0795"))), vec![("Synology-SA-26:14".into(), State::Affected)]);
        // on DSM 7.1 SA-26:23 says "not affected", and SA-26:14's 7.0 – 7.1 fix is the one that counts
        let a = assess(&s, &on("7.1.1-42962-8", "1.5.0-0400"));
        assert_eq!(ids(&a), vec![("Synology-SA-26:14".into(), State::Affected)]);
        assert_eq!(a.covered, 2);
        assert_eq!(a.findings[0].row.fixed.as_deref(), Some("1.5.9-0500"));
        // the host unknown: no row bound to one holds
        assert_eq!(assess(&s, &dev("synology/pkg/synology-photos", "1.0.0-0100")).covered, 0);
    }

    #[test]
    fn an_app_fixed_by_its_systems_upgrade() {
        let mut r = row("synology/pkg/active-backup", Scheme::Synology, Versions::All, Status::HostFixed, Some("6.2.2-24922"));
        r.host = Some(Host { product: "synology/dsm".into(), versions: Versions::All });
        let s = Shard { schema: 1, advisories: vec![adv("Synology-SA-18:61", "synology", vec![r])] };
        let on = |dsm| Device { product: "synology/pkg/active-backup", version: "2.2.0-1000", model: None, host: Some(("synology/dsm", dsm)) };
        assert_eq!(ids(&assess(&s, &on("6.2.1-23824-6"))), vec![("Synology-SA-18:61".into(), State::Affected)]);
        assert_eq!(fix_for_all(&s, &on("6.2.1-23824-6")), None, "fixed by the system's upgrade: no version of the app");
        assert!(assess(&s, &on("6.2.2-24922")).findings.is_empty());
        assert_eq!(assess(&s, &dev("synology/pkg/active-backup", "2.2.0-1000")).covered, 0);
    }

    #[test]
    fn a_models_row_comes_first() {
        let s = synology();
        let srm = |model, v| Device { product: "synology/srm", version: v, model, host: None };
        assert_eq!(ids(&assess(&s, &srm(Some("RT1900ac"), "1.2.5-8227"))), vec![("Synology-SA-21:20".into(), State::NoFix)]);
        assert_eq!(ids(&assess(&s, &srm(Some("RT2600ac"), "1.2.4-8081"))), vec![("Synology-SA-21:20".into(), State::Affected)]);
        assert!(assess(&s, &srm(Some("RT2600ac"), "1.2.5-8227")).findings.is_empty());
        assert_eq!(ids(&assess(&s, &srm(None, "1.2.4-8081"))), vec![("Synology-SA-21:20".into(), State::Affected)]);
        assert!(assess(&s, &srm(Some("MR2200ac"), "1.2.5-8227")).findings.is_empty());
        // the rows bound to a model are counted whether or not one applied – also with the model unknown, where they are
        // skipped: the result depends on the model; a product without such a row counts none
        for model in [None, Some("RT2600ac"), Some("MR2200ac")] {
            assert_eq!(assess(&s, &srm(model, "1.2.5-8227")).model_rows, 2, "{model:?}");
        }
        assert_eq!(assess(&s, &dev("synology/dsm", "7.2.1-69057")).model_rows, 0);
    }

    /// The one update for every finding: the highest fix in the vendor's order, an Unclear finding's too; none
    /// with a finding without a fix out, nothing found, or two fixes the scheme cannot order.
    #[test]
    fn the_one_update_that_fixes_every_finding() {
        use Status::*;
        use Versions::*;
        let dsm = |f: &str| row("synology/dsm", Scheme::Synology, Line("7.2".into()), Fixed, Some(f));
        let shard = |fixes: &[&str]| Shard {
            schema: 1,
            advisories: fixes.iter().enumerate().map(|(i, f)| adv(&format!("Synology-SA-99:{i:02}"), "synology", vec![dsm(f)])).collect(),
        };
        let all = |s: &Shard, v| fix_for_all(s, &dev("synology/dsm", v)).map(str::to_string);
        assert_eq!(all(&shard(&["7.2.1-69057", "7.2.2-72806"]), "7.2.0-64570"), Some("7.2.2-72806".into()), "the higher of two");
        assert_eq!(all(&shard(&["7.2.2-72806", "7.2.1-69057"]), "7.2.0-64570"), Some("7.2.2-72806".into()), "whatever their order");
        assert_eq!(all(&shard(&["7.2.2-72806", "7.2.2-72806-3"]), "7.2.0-64570"), Some("7.2.2-72806-3".into()), "its update counts");
        assert_eq!(all(&shard(&["7.2.1-69057"]), "7.2.1-69057"), None, "nothing found");
        // a fix without its build: the scheme cannot place a build against it one way – not ordered, no number
        assert_eq!(all(&shard(&["7.2.2", "7.2.2-72806"]), "7.2.0-64570"), None);
        // one of them with no fix out
        let mut s = shard(&["7.2.2-72806"]);
        s.advisories.push(adv("Synology-SA-99:90", "synology", vec![row("synology/dsm", Scheme::Synology, Line("7.2".into()), NoFix, None)]));
        assert_eq!(all(&s, "7.2.0-64570"), None);
        // the made-up fixture: one fix; its model's row has none out; an Unclear finding's fix counts
        let fixture: Shard = serde_json::from_str(include_str!("../fixtures/advisories.json")).unwrap();
        let on = |p, v, m| fix_for_all(&fixture, &Device { product: p, version: v, model: m, host: None }).map(str::to_string);
        // SRM has a row bound to a model: without the device's model no number (that model's row has no fix out); with
        // another model its own rows decide; with that model no fix is out
        assert_eq!(on("synology/srm", "1.3.0-9300", None), None);
        assert_eq!(on("synology/srm", "1.3.0-9300", Some("rt1111ac")), Some("1.3.1-9346".into()));
        assert_eq!(on("synology/srm", "1.3.0-9300", Some("rt0000ac")), None);
        assert_eq!(on("qnap/qts", "5.2.1", None), Some("5.2.1.2930".into()));
    }

    /// A fix on another line meets that line's rows of the same advisories (the shape of Synology-SA-18:13 and 18:33 for
    /// DSM 6.0, made up here): the first candidate leaves one open, so the next one is assessed – never the first fix.
    /// A candidate hit by an advisory with no fix out, or one that does not move up, gives no number.
    #[test]
    fn the_one_update_is_assessed_in_the_devices_place() {
        use Status::*;
        use Versions::*;
        let dsm = |line: &str, s, f: Option<&str>| row("synology/dsm", Scheme::Synology, Line(line.into()), s, f);
        let p = adv("Synology-SA-99:13", "synology", vec![dsm("6.0", Fixed, Some("6.1.6-15266"))]);
        let q = adv("Synology-SA-99:33", "synology", vec![dsm("6.0", Fixed, Some("6.0.3-8754-8")), dsm("6.1", Fixed, Some("6.1.7-15284-1"))]);
        let shard = |advisories: Vec<Advisory>| Shard { schema: 1, advisories };
        let device = dev("synology/dsm", "6.0.3-8754-7");
        let s = shard(vec![p.clone(), q.clone()]);
        assert_eq!(ids(&assess(&s, &device)).len(), 2);
        assert_eq!(
            ids(&assess(&s, &dev("synology/dsm", "6.1.6-15266"))),
            vec![("Synology-SA-99:33".into(), State::Affected)],
            "the first candidate leaves one open"
        );
        assert_eq!(fix_for_all(&s, &device), Some("6.1.7-15284-1"));
        assert!(assess(&s, &dev("synology/dsm", "6.1.7-15284-1")).findings.is_empty());
        // the candidate's own line has an advisory with no fix out: no number
        let r = adv("Synology-SA-99:40", "synology", vec![dsm("6.1", NoFix, None)]);
        assert_eq!(fix_for_all(&shard(vec![p.clone(), q.clone(), r]), &device), None);
        // an advisory that cannot read the candidate in its scheme: never counted as clean
        let mut z = adv("Synology-SA-99:60", "synology", vec![dsm("6.1", Fixed, Some("6.1.7-15284-1"))]);
        z.rows[0].scheme = Scheme::Qnap;
        assert!(assess(&shard(vec![z.clone()]), &dev("synology/dsm", "6.1.7-15284-1")).unreadable_version, "the twin's candidate, unread there");
        assert_eq!(fix_for_all(&shard(vec![p.clone(), q.clone(), z]), &device), None);
        // a candidate without its build that the next fix cannot be placed against both ways: no number, never a loop
        let x = adv("Synology-SA-99:50", "synology", vec![dsm("6.0", Fixed, Some("6.1.9"))]);
        let y = adv("Synology-SA-99:51", "synology", vec![dsm("6.1.9", Fixed, Some("6.1.9-15300"))]);
        assert_eq!(ids(&assess(&shard(vec![x.clone(), y.clone()]), &dev("synology/dsm", "6.1.9"))), vec![("Synology-SA-99:51".into(), State::Unclear)]);
        assert_eq!(fix_for_all(&shard(vec![x, y]), &device), None);
        // each line fixed only on the next one: a chain within FIX_STEPS gives its end, a longer one no number
        let chain = |n: usize| {
            shard(
                (0..n)
                    .map(|k| adv(&format!("Synology-SA-98:{k:02}"), "synology", vec![dsm(&format!("6.{k}"), Fixed, Some(&format!("6.{}.0-100", k + 1)))]))
                    .collect(),
            )
        };
        let start = dev("synology/dsm", "6.0.0-100");
        assert_eq!(fix_for_all(&chain(3), &start), Some("6.3.0-100"));
        assert_eq!(fix_for_all(&chain(FIX_STEPS), &start).map(str::to_string), Some(format!("6.{FIX_STEPS}.0-100")));
        assert_eq!(fix_for_all(&chain(FIX_STEPS + 1), &start), None);
    }

    /// The made-up fixtures (fixtures/names.json, fixtures/advisories.json) as a caller maps a device with them – its maker
    /// to a vendor, its software string to a product and version, then `assess`: every advisory keeps the publisher's
    /// rules; a model-bound row counts in `model_rows` whether or not it applied and decides only with the model; a
    /// version the fix cannot be placed against is Unclear; a maker or software string not in the data is None.
    #[test]
    fn the_made_up_fixtures_as_a_caller_maps_them() {
        let names = crate::names::tests::fixture();
        let shard: Shard = serde_json::from_str(include_str!("../fixtures/advisories.json")).unwrap();
        assert_eq!(shard.advisories.iter().map(crate::verify::check_advisory).find(Result::is_err), None);
        let device = |maker: &str, software: &str, model: Option<&str>| {
            let vendor = names.vendor(maker)?;
            let (p, version) = names.software(vendor, software)?;
            let model = model.and_then(|m| names.model(vendor, m));
            let a = assess(&shard, &Device { product: &p.product, version: &version, model: model.as_deref(), host: None });
            Some((a.findings.iter().map(|f| (f.advisory.id.clone(), f.state, f.row.model.is_some())).collect::<Vec<_>>(), a.model_rows))
        };
        let srm = "TEST-SA-00:01".to_string();
        // SRM without its model: the row for any model; the model-bound row counted all the same
        assert_eq!(device("Synology Inc.", "SRM 1.3.0-9300", None), Some((vec![(srm.clone(), State::Affected, false)], 1)));
        // with that model: its own row, no fix out
        assert_eq!(device("Synology Inc.", "SRM 1.3.0-9300", Some("Synology RT0000AC")), Some((vec![(srm, State::NoFix, true)], 1)));
        assert_eq!(device("synology", "SRM 1.3.1-9346", None), Some((vec![], 1)), "fixed – the model row still counted");
        assert_eq!(device("Synology", "DSM 7.2.1-69057", None), Some((vec![("TEST-SA-00:02".into(), State::Affected, false)], 0)));
        // QTS without its build: the fix cannot be placed against it
        assert_eq!(device("QNAP Systems, Inc.", "QTS 5.2.1", None), Some((vec![("TEST-QSA-00-01".into(), State::Unclear, false)], 0)));
        // not in the data: never "nothing found"
        assert_eq!(device("Other Maker", "SRM 1.3.0-9300", None), None);
        assert_eq!(device("Synology", "Unknown OS 1.0", None), None);
    }

    #[test]
    fn other_products_stay_apart() {
        let s = synology();
        let a = assess(&s, &dev("synology/dsm-uc", "3.1.4-23079"));
        assert!(a.findings.is_empty());
        assert_eq!(a.covered, 1);
        assert_eq!(assess(&s, &dev("qnap/qts", "5.2.11.3661")).named, 0);
    }

    #[test]
    fn qnap_rows_with_and_earlier_and_cross_line_fixes() {
        use Status::*;
        use Versions::*;
        let qts = |v, f: &str| row("qnap/qts", Scheme::Qnap, v, Fixed, Some(f));
        let hero = |v, f: &str| row("qnap/quts-hero", Scheme::Qnap, v, Fixed, Some(f));
        let s = Shard {
            schema: 1,
            advisories: vec![
                adv(
                    "QSA-26-18",
                    "qnap",
                    vec![
                        qts(Line("6.1.0".into()), "6.1.0.3656 build 20261023"),
                        qts(Upto("5.2.11".into()), "5.2.11.3661 build 20261023"),
                        hero(Line("h6.0.x".into()), "h6.0.2.3656 build 20261023"),
                        hero(Line("h5.3.x".into()), "h6.0.2.3656 build 20261023"),
                        hero(Upto("h5.2.11".into()), "h5.2.11.3661 build 20261023"),
                    ],
                ),
                adv("QSA-24-01", "qnap", vec![qts(Upto("5.1.x".into()), "5.1.8.2823 build 20240712"), qts(Upto("4.5.x".into()), "4.5.4.2790 build 20240605")]),
            ],
        };
        let st = |v| assess(&s, &dev("qnap/qts", v)).findings.iter().map(|f| (f.advisory.id.clone(), f.state)).collect::<Vec<_>>();
        assert_eq!(st("6.1.0.3600 build 20260901"), vec![("QSA-26-18".into(), State::Affected)]);
        assert!(st("6.1.0.3656 build 20261023").is_empty());
        assert_eq!(st("5.1.8.2823 build 20240712"), vec![("QSA-26-18".into(), State::Affected)]);
        // the lowest "and earlier" that holds: 4.5.x's fix, not 5.1.x's
        assert_eq!(st("4.5.4.2790 build 20240605"), vec![("QSA-26-18".into(), State::Affected)]);
        assert_eq!(st("4.5.4.2000 build 20240101"), vec![("QSA-26-18".into(), State::Affected), ("QSA-24-01".into(), State::Affected)]);
        assert!(st("5.2.11.3661 build 20261023").is_empty());
        assert_eq!(st("5.2.11"), vec![("QSA-26-18".into(), State::Unclear)]);
        let hs = |v| assess(&s, &dev("qnap/quts-hero", v)).findings.len();
        assert_eq!(hs("h5.3.1.3000 build 20260101"), 1);
        assert_eq!(hs("h6.0.2.3656 build 20261023"), 0);
        // a QTS line the advisory does not name
        let a = assess(&s, &dev("qnap/qts", "6.0.1.3000 build 20260101"));
        assert_eq!((a.named, a.covered, a.findings.len()), (2, 0, 0));
    }
}
