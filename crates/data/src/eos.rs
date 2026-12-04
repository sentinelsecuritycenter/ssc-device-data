//! The `eos` shard: what a maker states about the end of a model's support, one row per statement. The app shows it
//! as the maker's statement, never as SSC's judgement; a model without a row is
//! "not known". Fail closed: one row against the rules refuses the whole shard, and the app keeps its last good data.
//!
//! What each date may say:
//! - `security_until` passed → "no more security updates from the maker, as the maker states" – from this field only;
//! - `support_until` passed, `security_until` absent → a line about support only; the security side is "not known";
//! - a row with a `condition` (it depends on a region or hardware revision) is "not known" as a whole;
//! - `security_ended` / `support_ended`: the maker states that side has ended WITHOUT a date (its "End of Life") – read
//!   on `stated_at`, and shown as that ([`Shown::EndedAsRead`]), never with a day the maker did not state; never beside
//!   the same side's date.
//!
//! A date is the maker's calendar day without a time zone, `YYYY-MM-DD`, or the month as the maker writes it, `YYYY-MM`:
//! "passed" only once that day – a month's last day – is over everywhere ([`passed`]); a month is shown as a month.

use crate::model::SCHEMA;
use serde::{Deserialize, Serialize};

/// The shard's name in the manifest.
pub const EOS: &str = "eos";
/// The most rows the shard holds, the most models one row names.
pub const EOS_ROWS_MAX: usize = 20_000;
pub const MODELS_MAX: usize = 64;
/// The longest statement address.
pub const URL_MAX: usize = 512;

/// The makers and the host endings their own pages are on: a statement's address must be on one of them.
pub const MAKERS: &[(&str, &[&str])] = &[("synology", &["synology.com"]), ("qnap", &["qnap.com"])];

/// The `eos` shard, decompressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EosShard {
    pub schema: u32,
    pub rows: Vec<EosRow>,
}

/// What a statement depends on – the closed list; a row with one reads "not known". Any other code refuses the shard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    /// the sales region
    Region,
    /// the hardware revision
    HwRevision,
}

/// One maker statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EosRow {
    /// a key of [`MAKERS`]
    pub maker: String,
    /// the exact models the statement names, as the maker writes them
    pub models: Vec<String>,
    /// the family, only where the statement itself names one – its models are listed all the same: the app never
    /// matches by pattern
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<String>,
    /// `YYYY-MM-DD` or `YYYY-MM`: the last day (or month) of security updates, as the maker states it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_until: Option<String>,
    /// `YYYY-MM-DD` or `YYYY-MM`: the last day (or month) of support (repairs, software, help), as the maker states it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_until: Option<String>,
    /// the maker states, without a date, that its security updates have ended ("End of Life"), as read on `stated_at`;
    /// never beside `security_until`. Left out of the file when false, so a set without such a row reads as before.
    #[serde(default, skip_serializing_if = "is_false")]
    pub security_ended: bool,
    /// the same for the support
    #[serde(default, skip_serializing_if = "is_false")]
    pub support_ended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
    /// the maker's own page (https, a host of the maker's): shown, never fetched
    pub source_url: String,
    /// `YYYY-MM-DD`: the statement's date, or the day the publisher read it when the page carries none
    pub stated_at: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// What a row says about one side of the support, at a moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// the maker's date has passed (everywhere)
    Ended,
    /// the maker states a date still to come
    Until,
    /// no date for this side, or the row has a condition
    NotKnown,
}

/// The days since 1970-01-01 of a calendar date `YYYY-MM-DD` (proleptic Gregorian), or None when it is none.
pub fn day_number(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' || !s.bytes().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit()) {
        return None;
    }
    let (y, m, d): (i64, i64, i64) = (s[..4].parse().ok()?, s[5..7].parse().ok()?, s[8..].parse().ok()?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days_in = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || d < 1 || d > days_in[(m - 1) as usize] {
        return None;
    }
    // days from civil (H. Hinnant)
    let (y2, m2) = if m <= 2 { (y - 1, m + 9) } else { (y, m - 3) };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * m2 + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// The day a maker's date ends on: a day `YYYY-MM-DD` itself, a month `YYYY-MM` its last day ([`day_number`]'s count).
/// None: neither.
pub fn until_day_number(s: &str) -> Option<i64> {
    if s.len() == 7 {
        let b = s.as_bytes();
        if b[4] != b'-' || !s.bytes().enumerate().all(|(i, c)| i == 4 || c.is_ascii_digit()) {
            return None;
        }
        let (y, m): (i64, i64) = (s[..4].parse().ok()?, s[5..].parse().ok()?);
        let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
        if !(1..=12).contains(&m) || !(1970..=9998).contains(&y) {
            return None;
        }
        return Some(day_number(&format!("{ny:04}-{nm:02}-01"))? - 1);
    }
    day_number(s)
}

/// How a side is shown – as the maker states it, never a day it did not state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown<'a> {
    /// the maker's day, `YYYY-MM-DD`
    Day(&'a str),
    /// the maker's month, `YYYY-MM`: shown as month and year
    Month(&'a str),
    /// ended without a date, as read on this day (`stated_at`)
    EndedAsRead(&'a str),
}

/// Whether the maker's calendar day `day` – or the last day of the month `YYYY-MM` – is over everywhere at `now` (unix
/// seconds): its end in the last time zone (UTC−12) – the next day's 00:00 UTC plus 12 hours. Never a day early. None: no
/// date.
pub fn passed(day: &str, now: i64) -> Option<bool> {
    let n = until_day_number(day)?;
    Some(now >= (n + 1) * 86_400 + 12 * 3_600)
}

impl EosRow {
    fn side(&self, date: &Option<String>, ended: bool, now: i64) -> Said {
        if self.condition.is_some() {
            return Said::NotKnown;
        }
        match date.as_deref().and_then(|d| passed(d, now)) {
            Some(true) => Said::Ended,
            Some(false) => Said::Until,
            None if date.is_none() && ended => Said::Ended,
            None => Said::NotKnown,
        }
    }

    fn shown<'a>(&'a self, date: &'a Option<String>, ended: bool) -> Option<Shown<'a>> {
        if self.condition.is_some() {
            return None;
        }
        match date.as_deref() {
            Some(d) if d.len() == 7 => Some(Shown::Month(d)),
            Some(d) => Some(Shown::Day(d)),
            None if ended => Some(Shown::EndedAsRead(&self.stated_at)),
            None => None,
        }
    }

    /// The security side: only `security_until` or `security_ended` may say "no more security updates".
    pub fn security(&self, now: i64) -> Said {
        self.side(&self.security_until, self.security_ended, now)
    }

    /// The support side (repairs, software, help): only `support_until` or `support_ended`.
    pub fn support(&self, now: i64) -> Said {
        self.side(&self.support_until, self.support_ended, now)
    }

    /// What the security side shows beside its line: the maker's day or month, or "ended, as read on"; None when the
    /// side is not known.
    pub fn security_shown(&self) -> Option<Shown<'_>> {
        self.shown(&self.security_until, self.security_ended)
    }

    /// The same for the support side.
    pub fn support_shown(&self) -> Option<Shown<'_>> {
        self.shown(&self.support_until, self.support_ended)
    }
}

impl EosShard {
    /// The row that names `model` exactly (case-blind, trimmed) for `maker`; None: "not known".
    pub fn row(&self, maker: &str, model: &str) -> Option<&EosRow> {
        let m = model.trim();
        self.rows.iter().find(|r| r.maker == maker && r.models.iter().any(|x| x.eq_ignore_ascii_case(m)))
    }
}

fn printable(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.trim() == s && !s.chars().any(char::is_control)
}

/// Whether `url` is an https address on one of `endings` (the host itself or a subdomain of it), with no user part and
/// no port, at most [`URL_MAX`] bytes.
fn url_ok(url: &str, endings: &[&str]) -> bool {
    if url.len() > URL_MAX || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return false;
    }
    let Some(rest) = url.strip_prefix("https://") else { return false };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty()
        || host.contains('@')
        || host.contains(':')
        || !host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return false;
    }
    endings.iter().any(|e| host == *e || host.strip_suffix(e).is_some_and(|p| p.ends_with('.') && p.len() > 1))
}

/// The shard's own rules, with `makers` (the crate's [`MAKERS`]; tests give made-up ones): `rows` is the count the
/// manifest names, `generated_at` its unix time – no statement may be dated after it.
pub(crate) fn check_with(shard: &EosShard, rows: u64, generated_at: i64, makers: &[(&str, &[&str])]) -> Result<(), String> {
    if shard.schema != SCHEMA || shard.rows.len() as u64 != rows || shard.rows.len() > EOS_ROWS_MAX {
        return Err("does not match its manifest".into());
    }
    let today = generated_at.div_euclid(86_400);
    let mut seen = std::collections::BTreeSet::new();
    for (i, r) in shard.rows.iter().enumerate() {
        let bad = |what: &str| Err(format!("has an invalid row {i}: {what}"));
        let Some((_, endings)) = makers.iter().find(|(k, _)| *k == r.maker) else { return bad("maker") };
        if r.models.is_empty() || r.models.len() > MODELS_MAX || !r.models.iter().all(|m| printable(m, 64)) {
            return bad("models");
        }
        if r.family.as_deref().is_some_and(|f| !printable(f, 64)) {
            return bad("family");
        }
        if r.security_until.is_none() && r.support_until.is_none() && !r.security_ended && !r.support_ended {
            return bad("no date");
        }
        if [&r.security_until, &r.support_until].into_iter().flatten().any(|d| until_day_number(d).is_none()) {
            return bad("date");
        }
        if (r.security_until.is_some() && r.security_ended) || (r.support_until.is_some() && r.support_ended) {
            return bad("a date and ended");
        }
        if day_number(&r.stated_at).is_none_or(|d| d > today) {
            return bad("statement date");
        }
        if !url_ok(&r.source_url, endings) {
            return bad("address");
        }
        for m in &r.models {
            if !seen.insert((r.maker.as_str(), m.to_ascii_lowercase())) {
                return bad("a model named twice");
            }
        }
    }
    Ok(())
}

pub(crate) fn check(shard: &EosShard, rows: u64, generated_at: i64) -> Result<(), String> {
    check_with(shard, rows, generated_at, MAKERS)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Made-up makers and models only.
    pub(crate) const MADE_UP: &[(&str, &[&str])] = &[("examplemaker", &["example.com"]), ("othermaker", &["example.org"])];
    /// 2026-11-29 12:00 UTC
    pub(crate) const NOW: i64 = 1_795_953_600;

    pub(crate) fn row(o: impl FnOnce(&mut EosRow)) -> EosRow {
        let mut r = EosRow {
            maker: "examplemaker".into(),
            models: vec!["EX-100".into(), "EX-100+".into()],
            family: None,
            security_until: Some("2026-06-30".into()),
            support_until: Some("2027-06-30".into()),
            security_ended: false,
            support_ended: false,
            condition: None,
            source_url: "https://www.example.com/support/status".into(),
            stated_at: "2026-01-15".into(),
        };
        o(&mut r);
        r
    }

    fn shard(rows: Vec<EosRow>) -> EosShard {
        EosShard { schema: SCHEMA, rows }
    }

    fn ok(rows: Vec<EosRow>) -> Result<(), String> {
        let s = shard(rows);
        check_with(&s, s.rows.len() as u64, NOW, MADE_UP)
    }

    #[test]
    fn calendar_days_and_passed_everywhere() {
        assert_eq!(day_number("1970-01-01"), Some(0));
        assert_eq!(day_number("2026-11-29"), Some(NOW / 86_400));
        assert_eq!(day_number("2024-02-29").map(|d| d + 1), day_number("2024-03-01"), "a leap day");
        for bad in ["2025-02-29", "2026-13-01", "2026-00-10", "2026-04-31", "26-01-01", "2026/01/01", "2026-1-01", "", "1969-12-31", "2026-01-01T00:00"] {
            assert_eq!(day_number(bad), None, "{bad}");
        }
        // the day 2026-11-28 ends everywhere at 2026-11-29 12:00 UTC – not a second earlier
        assert_eq!(passed("2026-11-28", NOW - 1), Some(false));
        assert_eq!(passed("2026-11-28", NOW), Some(true));
        assert_eq!(passed("2026-11-29", NOW), Some(false), "today: not passed anywhere yet");
        assert_eq!(passed("no date", NOW), None);
    }

    #[test]
    fn each_date_says_only_its_own_side() {
        let r = row(|_| {});
        assert_eq!((r.security(NOW), r.support(NOW)), (Said::Ended, Said::Until));
        // only support passed, no security date: the security side is not known – never "no more security updates"
        let only_support = row(|r| {
            r.security_until = None;
            r.support_until = Some("2026-01-31".into());
        });
        assert_eq!((only_support.security(NOW), only_support.support(NOW)), (Said::NotKnown, Said::Ended));
        // a condition (region, hardware revision): not known as a whole
        let cond = row(|r| r.condition = Some(Condition::Region));
        assert_eq!((cond.security(NOW), cond.support(NOW)), (Said::NotKnown, Said::NotKnown));
    }

    /// The month form (QNAP's "2022-10"): compared by its last day, never a day early; shown as the month.
    #[test]
    fn a_month_ends_with_its_last_day_and_is_shown_as_a_month() {
        assert_eq!(until_day_number("2022-10"), day_number("2022-10-31"));
        assert_eq!(until_day_number("2024-02"), day_number("2024-02-29"), "a leap February");
        assert_eq!(until_day_number("2025-12"), day_number("2025-12-31"));
        assert_eq!(until_day_number("2026-11-28"), day_number("2026-11-28"), "a day is itself");
        for bad in ["2022-13", "2022-00", "2022-1", "22-10", "2022/10", "2022-10-", "202a-10", "1969-12", "9999-12"] {
            assert_eq!(until_day_number(bad), None, "{bad}");
        }
        // the month 2026-10 is over everywhere at 2026-11-01 12:00 UTC – not a second earlier
        let nov1_noon = day_number("2026-11-01").unwrap() * 86_400 + 12 * 3_600;
        assert_eq!(passed("2026-10", nov1_noon - 1), Some(false));
        assert_eq!(passed("2026-10", nov1_noon), Some(true));
        let r = row(|r| {
            r.security_until = Some("2026-10".into());
            r.support_until = Some("2027-06".into());
        });
        assert_eq!((r.security(NOW), r.support(NOW)), (Said::Ended, Said::Until));
        assert_eq!((r.security_shown(), r.support_shown()), (Some(Shown::Month("2026-10")), Some(Shown::Month("2027-06"))));
        assert_eq!(row(|_| {}).security_shown(), Some(Shown::Day("2026-06-30")));
        assert_eq!(ok(vec![r]), Ok(()));
    }

    /// A maker's "End of Life" without a date: that side has ended, as read on `stated_at` – shown as that, never with a
    /// day; the other side stays not known; a condition makes it not known as a whole.
    #[test]
    fn ended_without_a_date_says_ended_as_read_and_only_its_own_side() {
        let eol = row(|r| {
            (r.security_until, r.support_until) = (None, None);
            r.security_ended = true;
        });
        assert_eq!((eol.security(NOW), eol.support(NOW)), (Said::Ended, Said::NotKnown), "the support side is not known");
        assert_eq!((eol.security_shown(), eol.support_shown()), (Some(Shown::EndedAsRead("2026-01-15")), None));
        let both = row(|r| {
            (r.security_until, r.support_until) = (None, None);
            (r.security_ended, r.support_ended) = (true, true);
        });
        assert_eq!((both.security(NOW), both.support(NOW)), (Said::Ended, Said::Ended));
        let support_only = row(|r| {
            (r.security_until, r.support_until) = (None, None);
            r.support_ended = true;
        });
        assert_eq!((support_only.security(NOW), support_only.support(NOW)), (Said::NotKnown, Said::Ended), "never more than it states");
        let cond = row(|r| {
            (r.security_until, r.support_until) = (None, None);
            r.security_ended = true;
            r.condition = Some(Condition::HwRevision);
        });
        assert_eq!((cond.security(NOW), cond.security_shown()), (Said::NotKnown, None));
        assert_eq!(
            ok(vec![eol.clone(), both.clone(), support_only.clone()]
                .into_iter()
                .enumerate()
                .map(|(i, mut r)| {
                    r.models = vec![format!("EX-{i}")];
                    r
                })
                .collect()),
            Ok(())
        );
        // in the file: false is left out, so a set without such a row is what it was before; absent reads as false
        let v = serde_json::to_value(row(|_| {})).unwrap();
        assert!(v.get("security_ended").is_none() && v.get("support_ended").is_none());
        let v = serde_json::to_value(&eol).unwrap();
        assert_eq!(v["security_ended"], serde_json::json!(true));
        assert_eq!(serde_json::from_value::<EosRow>(v).unwrap(), eol);
    }

    #[test]
    fn a_model_is_found_exactly_or_not_known() {
        let s = shard(vec![row(|_| {})]);
        assert!(s.row("examplemaker", " ex-100 ").is_some(), "case-blind, trimmed");
        assert!(s.row("examplemaker", "EX-100+").is_some());
        assert!(s.row("examplemaker", "EX-1000").is_none(), "no prefix match");
        assert!(s.row("examplemaker", "EX-10").is_none());
        assert!(s.row("othermaker", "EX-100").is_none(), "another maker's");
    }

    #[test]
    fn the_rules_refuse_the_whole_shard() {
        assert_eq!(ok(vec![row(|_| {}), row(|r| r.models = vec!["EX-200".into()])]), Ok(()));
        let s = shard(vec![row(|_| {})]);
        assert!(check_with(&s, 2, NOW, MADE_UP).unwrap_err().contains("manifest"));
        for (what, r) in [
            ("maker", row(|r| r.maker = "unknownmaker".into())),
            ("models", row(|r| r.models = vec![])),
            ("models", row(|r| r.models = vec![" EX-100".into()])),
            ("models", row(|r| r.models = vec!["EX\u{7}".into()])),
            ("no date", row(|r| (r.security_until, r.support_until) = (None, None))),
            ("date", row(|r| r.security_until = Some("2026-02-30".into()))),
            ("date", row(|r| r.security_until = Some("2026-13".into()))),
            ("date", row(|r| r.support_until = Some("2026-2".into()))),
            ("a date and ended", row(|r| r.security_ended = true)),
            ("a date and ended", row(|r| r.support_ended = true)),
            ("statement date", row(|r| r.stated_at = "2026-11-30".into())),
            ("statement date", row(|r| r.stated_at = "soon".into())),
            ("address", row(|r| r.source_url = "http://www.example.com/status".into())),
            ("address", row(|r| r.source_url = "https://user@www.example.com/status".into())),
            ("address", row(|r| r.source_url = "https://www.example.com:8443/status".into())),
            ("address", row(|r| r.source_url = "https://example.org/status".into())),
            ("address", row(|r| r.source_url = "https://notexample.com/status".into())),
            ("address", row(|r| r.source_url = "https://www.example.com.evil.net/status".into())),
            ("address", row(|r| r.source_url = format!("https://www.example.com/{}", "a".repeat(URL_MAX)))),
            ("family", row(|r| r.family = Some(String::new()))),
        ] {
            assert!(ok(vec![r]).unwrap_err().contains(what), "{what}");
        }
        assert!(ok(vec![row(|_| {}), row(|r| r.models = vec!["ex-100".into()])]).unwrap_err().contains("twice"), "one model, two rows");
        assert_eq!(
            ok(vec![row(|_| {}), row(|r| r.maker = "othermaker".into())]).map(|_| ()),
            Err("has an invalid row 1: address".into()),
            "the other maker's host"
        );
        assert_eq!(ok(vec![row(|r| r.source_url = "https://example.com/x".into())]), Ok(()), "the host itself");
        // a condition code outside the closed list, or a field the reader does not know: refused, never read
        let mut v = serde_json::to_value(shard(vec![row(|_| {})])).unwrap();
        v["rows"][0]["condition"] = serde_json::json!("country");
        assert!(serde_json::from_value::<EosShard>(v.clone()).is_err());
        v["rows"][0]["condition"] = serde_json::json!("region");
        v["rows"][0]["pattern"] = serde_json::json!("EX-*");
        assert!(serde_json::from_value::<EosShard>(v).is_err());
        // the real makers' list: a made-up maker is refused there
        assert!(check(&shard(vec![row(|_| {})]), 1, NOW).unwrap_err().contains("maker"));
    }
}
