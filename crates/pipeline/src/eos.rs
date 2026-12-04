//! The `eos` shard ([`ssc_device_data::eos`]) from the hand-kept tables in `data/eos/` (SECURITY's form T, 4 Dec 2026):
//! one file per maker, named after it – the maker's own status page, the column the statements are read from, the day
//! it was read – and one row per model with the date exactly as the maker writes it (a day or a month), or the state the
//! column gives instead of a date when the maker states that side has ended ("End of Life": the crate's `…_ended`, shown
//! as "ended, as read on" the day the page was read). A table changes only by a reviewed commit; nothing is fetched for
//! it. A model no table names stays "not known", never "supported" (the reader's rule),
//! and every row keeps the crate's rules – checked when the shard is built, as a reader checks it.

use serde::Deserialize;
use ssc_device_data::eos::{EosRow, EosShard};
use ssc_device_data::model::SCHEMA;
use std::path::Path;

/// The tables' folder in `data/`.
pub const DIR: &str = "eos";

/// A column a table may be read from, as the maker's page names and defines it.
struct Column {
    maker: &'static str,
    column: &'static str,
    /// the sides its dates and states speak of
    security: bool,
    support: bool,
    /// the states it writes instead of a date when those sides have ended
    ended: &'static [&'static str],
}

/// The columns tables are read from; any other refuses the table.
/// - QNAP, "Technical Support and Security Updates": "Date (YYYY-MM): End date of limited technical support and security
///   updates" – a date covers both sides; "EOL": "not supported by QNAP's future OS updates or services".
/// - Synology, "OS/Firmware Update": "End of Life: Future firmware, software, and security/vulnerability updates are
///   discontinued" – the security side only (its technical support is another column, not read).
const COLUMNS: &[Column] = &[
    Column { maker: "qnap", column: "Technical Support and Security Updates", security: true, support: true, ended: &["EOL"] },
    Column { maker: "synology", column: "OS/Firmware Update", security: true, support: false, ended: &["End of Life"] },
];

/// A table file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Table {
    schema: u32,
    maker: String,
    /// the maker's own page the rows are read from (https, a host of the maker's: the crate checks it)
    source_url: String,
    column: String,
    /// `YYYY-MM-DD`: the day the page was read
    stated_at: String,
    rows: Vec<TableRow>,
}

/// One model and its date or its state, as the maker writes them – exactly one of the two.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TableRow {
    model: String,
    /// `YYYY-MM-DD` or `YYYY-MM`
    #[serde(default)]
    until: Option<String>,
    /// one of the column's `ended` states
    #[serde(default)]
    state: Option<String>,
}

/// Whether the RELEASED app's reader – the guard's pin, tools/released-check – reads a month as a date and a side
/// ended without one (the crate's revision (b)). An older reader refuses a shard with either, and the whole set with
/// it: false leaves those rows out, counted, so that a set of the rows it reads still goes out. Set to the released
/// pin's, in the same commit as the guard's pin – never one without the other.
pub const READER_READS_MONTHS_AND_ENDED: bool = false;

/// Rows a reader older than the crate's (b) does not read, left out of the shard for it: (dated by a month, ended
/// without a date).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeftOut {
    pub months: usize,
    pub ended: usize,
}

impl LeftOut {
    /// The build's word on them, every run (SECURITY, 4 Dec 2026): "published", or what was left out.
    pub fn line(&self, published: bool) -> String {
        if published {
            "published".into()
        } else {
            format!("left out: {} ({} with a month, {} ended without a date)", self.months + self.ended, self.months, self.ended)
        }
    }
}

/// The tables in `data/eos/` as one shard for the released reader ([`READER_READS_MONTHS_AND_ENDED`]), and what it
/// leaves out for that reader; None when there is no such folder.
pub fn load(data: &Path) -> Result<Option<(EosShard, LeftOut)>, String> {
    let Some(shard) = load_all(data)? else { return Ok(None) };
    Ok(Some(for_reader(shard, READER_READS_MONTHS_AND_ENDED)))
}

/// `shard` with only the rows a reader reads: all of them, or – `months_and_ended` false – the ones dated by full days.
fn for_reader(mut shard: EosShard, months_and_ended: bool) -> (EosShard, LeftOut) {
    let mut left = LeftOut { months: 0, ended: 0 };
    if months_and_ended {
        return (shard, left);
    }
    let month = |d: &Option<String>| d.as_ref().is_some_and(|d| d.len() == 7);
    shard.rows.retain(|r| {
        if r.security_ended || r.support_ended {
            left.ended += 1;
            false
        } else if month(&r.security_until) || month(&r.support_until) {
            left.months += 1;
            false
        } else {
            true
        }
    });
    (shard, left)
}

/// The tables in `data/eos/` as one shard, file by file in name order; None when there is no such folder.
fn load_all(data: &Path) -> Result<Option<EosShard>, String> {
    let dir = data.join(DIR);
    if !dir.exists() {
        return Ok(None);
    }
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.path()).map_err(|e| format!("{}: {e}", dir.display())))
        .collect::<Result<_, _>>()?;
    files.sort();
    let mut rows = Vec::new();
    for p in files {
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let Some(maker) = name.strip_suffix(".json") else {
            return Err(format!("{}: only the makers' tables (<maker>.json) belong here", p.display()));
        };
        let bytes = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let t: Table = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", p.display()))?;
        if t.schema != SCHEMA || t.maker != maker {
            return Err(format!("{}: not a table of schema {SCHEMA} for “{maker}”", p.display()));
        }
        let Some(col) = COLUMNS.iter().find(|c| c.maker == t.maker && c.column == t.column) else {
            return Err(format!("{}: no table is read from the column “{}”", p.display(), t.column));
        };
        if t.rows.is_empty() {
            return Err(format!("{}: no rows", p.display()));
        }
        for r in t.rows {
            let (until, ended) = match (r.until, r.state) {
                (Some(u), None) => (Some(u), false),
                (None, Some(st)) if col.ended.contains(&st.as_str()) => (None, true),
                _ => return Err(format!("{}: “{}” has not exactly one date or one of the column's states", p.display(), r.model)),
            };
            rows.push(EosRow {
                maker: t.maker.clone(),
                models: vec![r.model],
                family: None,
                security_until: if col.security { until.clone() } else { None },
                support_until: if col.support { until } else { None },
                security_ended: col.security && ended,
                support_ended: col.support && ended,
                condition: None,
                source_url: t.source_url.clone(),
                stated_at: t.stated_at.clone(),
            });
        }
    }
    Ok(Some(EosShard { schema: SCHEMA, rows }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ssc_device_data::eos::{Said, EOS};
    use ssc_device_data::model::ShardInfo;
    use ssc_device_data::verify;

    /// 2026-12-04 12:00 UTC
    pub(crate) const NOW: i64 = 1_796_385_600;

    /// A made-up table in the page's shape: made-up models, made-up dates.
    pub(crate) fn table(rows: &[(&str, &str)]) -> String {
        let rows: Vec<String> = rows.iter().map(|(m, u)| format!(r#"{{ "model": "{m}", "until": "{u}" }}"#)).collect();
        format!(
            r#"{{ "schema": 1, "maker": "qnap", "source_url": "https://www.qnap.com/en/product/status",
                 "column": "Technical Support and Security Updates", "stated_at": "2026-12-04", "rows": [{}] }}"#,
            rows.join(", ")
        )
    }

    /// The shard as a reader opens it at `now`: packed as the publisher packs it, then the crate's opener and rules.
    pub(crate) fn reopened(shard: &EosShard, now: i64) -> Result<EosShard, String> {
        let raw = serde_json::to_vec(shard).unwrap();
        let z = zstd::encode_all(&raw[..], 19).unwrap();
        let info = ShardInfo {
            name: EOS.into(),
            path: format!("v1/shards/{EOS}-1.json.zst"),
            size: z.len() as u64,
            sha256: verify::sha256_hex(&z),
            raw_size: raw.len() as u64,
            advisories: shard.rows.len() as u64,
        };
        verify::open_eos_shard(&z, &info, now)
    }

    fn data_with(files: &[(&str, &str)]) -> std::path::PathBuf {
        // one folder per call: the tests run in parallel
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("ssc-device-data-eos-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(DIR)).unwrap();
        for (name, text) in files {
            std::fs::write(d.join(DIR).join(name), text).unwrap();
        }
        d
    }

    #[test]
    fn a_table_becomes_one_row_per_model_dated_on_both_sides() {
        let d = data_with(&[("qnap.json", &table(&[("TS-0001", "2023-12-31"), ("TS-0002X", "2027-12-31")]))]);
        let s = load_all(&d).unwrap().unwrap();
        let s = reopened(&s, NOW).unwrap();
        assert_eq!(s.rows.len(), 2);
        let old = s.row("qnap", " ts-0001 ").unwrap();
        assert_eq!((old.security(NOW), old.support(NOW)), (Said::Ended, Said::Ended));
        assert_eq!(old.source_url, "https://www.qnap.com/en/product/status");
        assert_eq!(old.stated_at, "2026-12-04");
        let new = s.row("qnap", "TS-0002X").unwrap();
        assert_eq!((new.security(NOW), new.support(NOW)), (Said::Until, Said::Until));
        assert!(s.row("qnap", "TS-0003").is_none(), "a model the table does not name: not known");
        assert_eq!(load_all(&std::env::temp_dir().join("ssc-device-data-eos-none")).unwrap(), None, "no folder: no shard");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Fail closed: a table off its rules refuses the build – the loader's own rules, or the crate's on the rows.
    #[test]
    fn a_table_off_its_rules_refuses_the_shard() {
        let good = table(&[("TS-0001", "2023-12-31")]);
        let refused = |files: &[(&str, &str)]| {
            let d = data_with(files);
            let r = load_all(&d).and_then(|s| reopened(&s.unwrap(), NOW).map(|_| ()));
            std::fs::remove_dir_all(&d).unwrap();
            r.unwrap_err()
        };
        assert!(refused(&[("synology.json", &good)]).contains("not a table"), "a file named after another maker");
        assert!(refused(&[("qnap.txt", &good)]).contains("only the makers' tables"));
        assert!(refused(&[("qnap.json", &good.replace("Technical Support and Security Updates", "Hardware Repair"))]).contains("column"));
        assert!(refused(&[("qnap.json", &good.replace(r#""until""#, r#""note": "x", "until""#))]).contains("unknown field"));
        assert!(refused(&[("qnap.json", &table(&[]))]).contains("no rows"));
        assert!(refused(&[("qnap.json", &table(&[("TS-0001", "2022-13")]))]).contains("date"), "no such month");
        assert!(refused(&[("qnap.json", &table(&[("TS-0001", "2023-12-31"), ("ts-0001", "2024-12-31")]))]).contains("named twice"));
        assert!(refused(&[("qnap.json", &good.replace("www.qnap.com", "www.qnap.example"))]).contains("address"));
        assert!(refused(&[("qnap.json", &good.replace("2026-12-04", "2026-12-05"))]).contains("statement date"), "read after the set");
    }

    /// A table of `maker` read from `column`, with rows as written (made up).
    fn table_of(maker: &str, column: &str, rows: &[&str]) -> String {
        let url = format!("https://www.{maker}.com/status");
        format!(
            r#"{{ "schema": 1, "maker": "{maker}", "source_url": "{url}", "column": "{column}", "stated_at": "2026-12-04", "rows": [{}] }}"#,
            rows.join(", ")
        )
    }

    /// A state instead of a date: that column's sides have ended, as read on the table's day – QNAP's "EOL" both sides,
    /// Synology's "End of Life" the security side only; a month is kept as the month.
    #[test]
    fn a_state_says_ended_on_its_columns_sides_and_a_month_stays_a_month() {
        use ssc_device_data::eos::Shown;
        let q = table_of(
            "qnap",
            "Technical Support and Security Updates",
            &[r#"{ "model": "TS-0001", "state": "EOL" }"#, r#"{ "model": "TS-0002", "until": "2022-10" }"#, r#"{ "model": "TS-0003", "until": "2030-01" }"#],
        );
        let syn = table_of("synology", "OS/Firmware Update", &[r#"{ "model": "DS-0001", "state": "End of Life" }"#]);
        let d = data_with(&[("qnap.json", &q), ("synology.json", &syn)]);
        let s = reopened(&load_all(&d).unwrap().unwrap(), NOW).unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        let eol = s.row("qnap", "TS-0001").unwrap();
        assert_eq!((eol.security(NOW), eol.support(NOW)), (Said::Ended, Said::Ended));
        assert_eq!((eol.security_shown(), eol.support_shown()), (Some(Shown::EndedAsRead("2026-12-04")), Some(Shown::EndedAsRead("2026-12-04"))));
        let month = s.row("qnap", "TS-0002").unwrap();
        assert_eq!((month.security(NOW), month.security_shown()), (Said::Ended, Some(Shown::Month("2022-10"))));
        assert_eq!(s.row("qnap", "TS-0003").unwrap().security(NOW), Said::Until);
        let ds = s.row("synology", "DS-0001").unwrap();
        assert_eq!((ds.security(NOW), ds.support(NOW)), (Said::Ended, Said::NotKnown), "Synology's column speaks of updates only");
        assert_eq!(ds.support_shown(), None);
        // not exactly one date or one of the column's own states: refused
        for (maker, column, row) in [
            ("qnap", "Technical Support and Security Updates", r#"{ "model": "TS-0001", "state": "Limited" }"#),
            ("qnap", "Technical Support and Security Updates", r#"{ "model": "TS-0001", "state": "EOL", "until": "2022-10-31" }"#),
            ("qnap", "Technical Support and Security Updates", r#"{ "model": "TS-0001" }"#),
            ("synology", "OS/Firmware Update", r#"{ "model": "DS-0001", "state": "EOL" }"#),
        ] {
            let d = data_with(&[(&format!("{maker}.json"), &table_of(maker, column, &[row]))]);
            let r = load_all(&d);
            std::fs::remove_dir_all(&d).unwrap();
            assert!(r.unwrap_err().contains("not exactly one date"), "{row}");
        }
    }

    /// For a released reader that reads no month and no side ended without a date (one older than the crate's (b)):
    /// those rows are left out and counted, the day rows stay – a set it reads still goes out.
    #[test]
    fn an_older_released_reader_gets_the_day_rows_only() {
        let q = table_of(
            "qnap",
            "Technical Support and Security Updates",
            &[r#"{ "model": "TS-0001", "state": "EOL" }"#, r#"{ "model": "TS-0002", "until": "2022-10" }"#, r#"{ "model": "TS-0003", "until": "2027-12-31" }"#],
        );
        let syn = table_of("synology", "OS/Firmware Update", &[r#"{ "model": "DS-0001", "state": "End of Life" }"#]);
        let d = data_with(&[("qnap.json", &q), ("synology.json", &syn)]);
        let all = load_all(&d).unwrap().unwrap();
        std::fs::remove_dir_all(&d).unwrap();
        let (kept, left_out) = for_reader(all.clone(), false);
        assert_eq!((kept.rows.iter().map(|r| r.models[0].as_str()).collect::<Vec<_>>(), left_out), (vec!["TS-0003"], LeftOut { months: 1, ended: 2 }));
        assert_eq!(left_out.line(false), "left out: 3 (1 with a month, 2 ended without a date)");
        assert_eq!(for_reader(all.clone(), true), (all, LeftOut { months: 0, ended: 0 }), "a reader of (b): every row");
        assert_eq!(left_out.line(true), "published");
    }

    /// The switch is what the guard's pin reads (tools/released-check/Cargo.toml, the released 1.7 app's pin): the two
    /// change in one commit, never one without the other – a revision this test does not know fails it.
    #[test]
    fn the_switch_is_what_the_guards_pin_reads() {
        let toml = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/released-check/Cargo.toml")).unwrap();
        let rev = toml.lines().find(|l| l.starts_with("released_1_7 ")).and_then(|l| l.split("rev = \"").nth(1)).and_then(|r| r.split('"').next());
        let reads = match rev {
            // the pin of 4 Dec 2026 and revision (A): no month, no side ended without a date
            Some("45174e3d71a2922125095395ad167abba2c71e20" | "212ab625e0135caa3a7207efe93c7508c0d7659c") => false,
            // revision (b)
            Some("92634dd05490c35a9d010cd8ac7b70b09db95d7f") => true,
            other => panic!("the guard pins {other:?}: say here what that revision reads"),
        };
        assert_eq!(READER_READS_MONTHS_AND_ENDED, reads);
    }

    /// The repository's own tables (data/eos/): each loads, and the whole keeps the readers' rules today.
    #[test]
    fn the_repositorys_tables_keep_the_readers_rules() {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data");
        let s = load_all(&data).unwrap().expect("data/eos/");
        assert!(s.rows.len() >= 300, "{}", s.rows.len());
        assert!(s.rows.iter().any(|r| r.maker == "synology") && s.rows.iter().any(|r| r.maker == "qnap"));
        assert_eq!(reopened(&s, NOW).map(|s| s.rows.len()), Ok(s.rows.len()));
    }
}
