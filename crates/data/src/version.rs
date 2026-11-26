//! How the vendors number their firmware and apps, and how two numbers of one scheme compare.
//!
//! - [`Scheme::Synology`]: `7.2.2-72806-11`, also written `7.2.2-72806 Update 11`: the product version, the build
//!   number and the update ("smallfix") number; apps as `1.7.0-0795`. A missing build or update number is 0, as on
//!   Synology's own devices.
//! - [`Scheme::Qnap`]: `5.2.11.3661 build 20261023`, with a leading `h` (QuTS hero) or `c` (QuTScloud): the version,
//!   its build number as the last dotted part, then the build date; apps as `3.9.15` or `3.0.3.1756`.
//!
//! A comparison that the given numbers cannot settle is `None`, never a guess: a device read as `5.2.11` against a fix
//! in `5.2.11.3661` may be either side of it.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Synology,
    Qnap,
}

/// A version of one [`Scheme`], parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// the dotted parts: `7.2.2` → [7, 2, 2]; QNAP's build number is the last of them
    pub dotted: Vec<u64>,
    /// Synology's build number (`72806`)
    pub build: Option<u64>,
    /// Synology's update number (`11`)
    pub update: Option<u64>,
    /// QNAP's build date (`20261023`)
    pub date: Option<u32>,
}

/// The longest version string read.
const MAX_LEN: usize = 64;
/// The most dotted parts read.
const MAX_PARTS: usize = 8;

fn dotted(s: &str) -> Option<Vec<u64>> {
    let parts: Option<Vec<u64>> = s.split('.').map(number).collect();
    parts.filter(|p| !p.is_empty() && p.len() <= MAX_PARTS)
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 12 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

impl Scheme {
    /// `s` read as a version of this scheme, or `None` if it is not one.
    pub fn parse(self, s: &str) -> Option<Version> {
        let s = s.trim();
        if s.is_empty() || s.len() > MAX_LEN {
            return None;
        }
        match self {
            Scheme::Synology => {
                // 7.2.2-72806-11 | 7.2.2-72806 Update 11 | 7.2.2-72806 | 7.2.2 | 1.7.0-0795
                let (main, update) = match s.split_once(" Update ") {
                    Some((m, u)) => (m, Some(number(u.trim())?)),
                    None => (s, None),
                };
                let mut it = main.splitn(3, '-');
                let v = dotted(it.next()?)?;
                let build = match it.next() {
                    Some(b) => Some(number(b)?),
                    None => None,
                };
                let update = match (it.next(), update) {
                    (Some(_), Some(_)) => return None,
                    (Some(u), None) => Some(number(u)?),
                    (None, u) => u,
                };
                if build.is_none() && update.is_some() {
                    return None;
                }
                Some(Version { dotted: v, build, update, date: None })
            }
            Scheme::Qnap => {
                // h6.1.0.3656 build 20261023 | 5.2.11.3661 | 3.9.15
                let s = s.strip_prefix(['h', 'c']).unwrap_or(s);
                let (main, date) = match s.split_once(" build ") {
                    Some((m, d)) => {
                        let d = d.trim();
                        if d.len() != 8 {
                            return None;
                        }
                        (m.trim(), Some(u32::try_from(number(d)?).ok()?))
                    }
                    None => (s, None),
                };
                Some(Version { dotted: dotted(main)?, build: None, update: None, date })
            }
        }
    }

    /// How `device` compares with `bound` (both of this scheme), or `None` if the numbers given cannot tell.
    pub fn compare(self, device: &Version, bound: &Version) -> Option<Ordering> {
        match self {
            Scheme::Synology => {
                let o = padded(&device.dotted, &bound.dotted);
                if o != Ordering::Equal {
                    return Some(o);
                }
                match (device.build, bound.build) {
                    // a bound without a build: every build of that version is at or above it
                    (_, None) => Some(if device.build.unwrap_or(0) > 0 { Ordering::Greater } else { Ordering::Equal }),
                    (None, Some(_)) => None,
                    (Some(d), Some(b)) => Some(d.cmp(&b).then(device.update.unwrap_or(0).cmp(&bound.update.unwrap_or(0)))),
                }
            }
            Scheme::Qnap => {
                let n = device.dotted.len().min(bound.dotted.len());
                let o = device.dotted[..n].cmp(&bound.dotted[..n]);
                if o != Ordering::Equal {
                    return Some(o);
                }
                // the bound has parts the device does not: only zeros are no news (5.2.11 against 5.2.11.0)
                if bound.dotted[n..].iter().any(|&p| p != 0) {
                    return None;
                }
                if device.dotted[n..].iter().any(|&p| p != 0) {
                    return Some(Ordering::Greater);
                }
                Some(match (device.date, bound.date) {
                    (Some(d), Some(b)) => d.cmp(&b),
                    _ => Ordering::Equal,
                })
            }
        }
    }
}

/// The dotted parts compared with missing ones as 0 (Synology: `7.2` is 7.2.0).
fn padded(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    (0..n).map(|i| a.get(i).copied().unwrap_or(0).cmp(&b.get(i).copied().unwrap_or(0))).find(|o| o.is_ne()).unwrap_or(Ordering::Equal)
}

/// A product line, as an advisory's row names it: `7.2.2` covers 7.2.2 and all its builds, `6.0` (QNAP's `h6.0.x`)
/// covers 6.0, 6.0.1, …
pub fn line_parts(scheme: Scheme, s: &str) -> Option<Vec<u64>> {
    let s = s.trim();
    let s = match scheme {
        Scheme::Qnap => s.strip_prefix(['h', 'c']).unwrap_or(s),
        Scheme::Synology => s,
    };
    let s = s.strip_suffix(".x").unwrap_or(s);
    dotted(s)
}

/// Whether `device`'s version lies in the line `prefix`.
pub fn in_line(device: &Version, prefix: &[u64]) -> bool {
    !prefix.is_empty() && device.dotted.len() >= prefix.len() && device.dotted[..prefix.len()] == *prefix
        || (device.dotted.len() < prefix.len() && device.dotted[..] == prefix[..device.dotted.len()] && prefix[device.dotted.len()..].iter().all(|&p| p == 0))
}

/// Whether `device`'s version is at most the line `upto` (QNAP's "5.2.11 and earlier"), compared on `upto`'s parts.
pub fn at_most(device: &Version, upto: &[u64]) -> bool {
    padded(&device.dotted[..device.dotted.len().min(upto.len())], upto) != Ordering::Greater
}

/// Whether `device`'s version is at least the line `from` (Synology's "DSM 7.2 or above"), compared on `from`'s parts.
pub fn at_least(device: &Version, from: &[u64]) -> bool {
    padded(&device.dotted[..device.dotted.len().min(from.len())], from) != Ordering::Less
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::*;

    fn s(v: &str) -> Version {
        Scheme::Synology.parse(v).unwrap_or_else(|| panic!("synology {v}"))
    }
    fn q(v: &str) -> Version {
        Scheme::Qnap.parse(v).unwrap_or_else(|| panic!("qnap {v}"))
    }

    #[test]
    fn synology_reads_every_form() {
        assert_eq!(s("7.2.2-72806-11"), Version { dotted: vec![7, 2, 2], build: Some(72806), update: Some(11), date: None });
        assert_eq!(s("7.2.2-72806 Update 11"), s("7.2.2-72806-11"));
        assert_eq!(s("1.7.0-0795").build, Some(795));
        assert_eq!(s("7.2").dotted, vec![7, 2]);
        for bad in ["", "7..2", "7.2-", "7.2-x", "v7.2", "7.2.2-72806-11 Update 3", "7.2.2-72806-11-2", "7.2.2 Update 3", "1.2.3.4.5.6.7.8.9"] {
            assert!(Scheme::Synology.parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn synology_orders_by_version_build_update() {
        let c = |a: &str, b: &str| Scheme::Synology.compare(&s(a), &s(b));
        assert_eq!(c("7.2.2-72806-3", "7.2.2-72806-11"), Some(Less));
        assert_eq!(c("7.2.2-72806-11", "7.2.2-72806-11"), Some(Equal));
        assert_eq!(c("7.2.2-72806", "7.2.2-72806-1"), Some(Less));
        assert_eq!(c("7.2.2-72806 Update 12", "7.2.2-72806-11"), Some(Greater));
        assert_eq!(c("7.2.1-69057-8", "7.2.2-72806-11"), Some(Less));
        assert_eq!(c("7.3-81180", "7.2.2-72806-11"), Some(Greater));
        assert_eq!(c("7.2-64570-1", "7.2.0-64570-1"), Some(Equal));
        // a device without its build cannot be placed against a build
        assert_eq!(c("7.2.2", "7.2.2-72806-11"), None);
        assert_eq!(c("7.2.1", "7.2.2-72806-11"), Some(Less));
        // a bound without a build: any build of that version is at or above it
        assert_eq!(c("7.2.2-72806-3", "7.2.2"), Some(Greater));
        assert_eq!(c("7.2.2", "7.2.2"), Some(Equal));
        assert_eq!(c("1.6.9-0700", "1.7.0-0795"), Some(Less));
    }

    #[test]
    fn qnap_reads_every_form() {
        assert_eq!(q("5.2.11.3661 build 20261023"), Version { dotted: vec![5, 2, 11, 3661], build: None, update: None, date: Some(20261023) });
        assert_eq!(q("h6.1.0.3656 build 20261023").dotted, vec![6, 1, 0, 3656]);
        assert_eq!(q("c5.2.9.3661").dotted, vec![5, 2, 9, 3661]);
        assert_eq!(q("3.9.15").dotted, vec![3, 9, 15]);
        for bad in ["", "QTS 5.2", "5.2 build 2026", "5.2 build abcdefgh", "x5.2"] {
            assert!(Scheme::Qnap.parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn qnap_orders_and_admits_what_it_cannot_tell() {
        let c = |a: &str, b: &str| Scheme::Qnap.compare(&q(a), &q(b));
        assert_eq!(c("5.2.11.3600 build 20260901", "5.2.11.3661 build 20261023"), Some(Less));
        assert_eq!(c("5.2.11.3661 build 20261023", "5.2.11.3661 build 20261023"), Some(Equal));
        assert_eq!(c("5.1.8.2823 build 20240712", "5.2.11.3661 build 20261023"), Some(Less));
        assert_eq!(c("h6.0.2.3656 build 20261023", "h6.0.2.3656 build 20261023"), Some(Equal));
        assert_eq!(c("3.9.15.1", "3.9.15"), Some(Greater));
        assert_eq!(c("3.9.14", "3.9.15"), Some(Less));
        // the device's reading lacks the build number the fix names
        assert_eq!(c("5.2.11", "5.2.11.3661 build 20261023"), None);
        assert_eq!(c("5.2.11.0", "5.2.11"), Some(Equal));
        // same build number, the date decides; one date missing: equal
        assert_eq!(c("5.1.0.2466 build 20230721", "5.1.0.2466 build 20230801"), Some(Less));
        assert_eq!(c("5.1.0.2466", "5.1.0.2466 build 20230801"), Some(Equal));
    }

    #[test]
    fn lines_and_upper_bounds() {
        let p = |v: &str| line_parts(Scheme::Qnap, v).unwrap();
        assert!(in_line(&q("6.0.2.3656"), &p("h6.0.x")));
        assert!(in_line(&q("6.0.2.3656"), &p("6.0")));
        assert!(!in_line(&q("6.1.0.3656"), &p("h6.0.x")));
        assert!(in_line(&s("7.2-64570"), &line_parts(Scheme::Synology, "7.2.0").unwrap()));
        assert!(!in_line(&s("7.2.1-69057"), &line_parts(Scheme::Synology, "7.2.2").unwrap()));
        assert!(at_most(&q("5.2.11.3600"), &p("5.2.11")));
        assert!(at_most(&q("4.5.4.2790"), &p("5.2.11")));
        assert!(!at_most(&q("5.2.12.1"), &p("5.2.11")));
        assert!(!at_most(&q("6.1.0.3656"), &p("5.2.11")));
        assert!(at_most(&q("5.2"), &p("5.2.11")));
        let l = |v: &str| line_parts(Scheme::Synology, v).unwrap();
        assert!(at_least(&s("7.2.2-72806-3"), &l("7.2")));
        assert!(at_least(&s("7.2-64570"), &l("7.2")));
        assert!(!at_least(&s("7.1.1-42962-8"), &l("7.2")));
        assert!(at_least(&s("7.1.1-42962-8"), &l("7.0")) && at_most(&s("7.1.1-42962-8"), &l("7.1")));
        assert!(!at_most(&s("7.2-64570"), &l("7.1")));
        assert!(line_parts(Scheme::Qnap, "QTS").is_none());
    }
}
