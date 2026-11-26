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
}

/// `device` against every advisory of `shard`.
pub fn assess<'a>(shard: &'a Shard, device: &Device) -> Assessment<'a> {
    let mut out = Assessment::default();
    for a in &shard.advisories {
        let rows: Vec<&Row> = a.rows.iter().filter(|r| r.product == device.product).collect();
        let Some(first) = rows.first() else { continue };
        out.named += 1;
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
