//! The `eos` shard: what a maker states about the end of a model's support, one row per statement. The app shows it
//! as the maker's statement, never as SSC's judgement; a model without a row is
//! "not known". Fail closed: one row against the rules refuses the whole shard, and the app keeps its last good data.
//!
//! What each date may say:
//! - `security_until` passed → "no more security updates from the maker, as the maker states" – from this field only;
//! - `support_until` passed, `security_until` absent → a line about support only; the security side is "not known";
//! - a row with a `condition` (it depends on a region or hardware revision) is "not known" as a whole.
//!
//! A date is the maker's calendar day without a time zone: "passed" only once that day is over everywhere ([`passed`]).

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
    /// `YYYY-MM-DD`: the last day of security updates, as the maker states it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_until: Option<String>,
    /// `YYYY-MM-DD`: the last day of support (repairs, software, help), as the maker states it
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub support_until: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
    /// the maker's own page (https, a host of the maker's): shown, never fetched
    pub source_url: String,
    /// `YYYY-MM-DD`: the statement's date, or the day the publisher read it when the page carries none
    pub stated_at: String,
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

/// Whether the maker's calendar day `day` is over everywhere at `now` (unix seconds): its end in the last time zone
/// (UTC−12) – the next day's 00:00 UTC plus 12 hours. Never a day early. None: no date.
pub fn passed(day: &str, now: i64) -> Option<bool> {
    let n = day_number(day)?;
    Some(now >= (n + 1) * 86_400 + 12 * 3_600)
}

impl EosRow {
    fn side(&self, date: &Option<String>, now: i64) -> Said {
        if self.condition.is_some() {
            return Said::NotKnown;
        }
        match date.as_deref().and_then(|d| passed(d, now)) {
            Some(true) => Said::Ended,
            Some(false) => Said::Until,
            None => Said::NotKnown,
        }
    }

    /// The security side: only `security_until` may say "no more security updates".
    pub fn security(&self, now: i64) -> Said {
        self.side(&self.security_until, now)
    }

    /// The support side (repairs, software, help): only `support_until`.
    pub fn support(&self, now: i64) -> Said {
        self.side(&self.support_until, now)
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
        if r.security_until.is_none() && r.support_until.is_none() {
            return bad("no date");
        }
        if [&r.security_until, &r.support_until].into_iter().flatten().any(|d| day_number(d).is_none()) {
            return bad("date");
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
