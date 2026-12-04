//! The `eos` shard ([`ssc_device_data::eos`]) from the hand-kept tables in `data/eos/` (SECURITY's form T, 4 Dec 2026):
//! one file per maker, named after it – the maker's own status page, the column the statements are read from, the day
//! it was read – and one row per model with the date exactly as the maker writes it. A table changes only by a reviewed
//! commit; nothing is fetched for it. A model no table names stays "not known", never "supported" (the reader's rule),
//! and every row keeps the crate's rules – checked when the shard is built, as a reader checks it.

use serde::Deserialize;
use ssc_device_data::eos::{EosRow, EosShard};
use ssc_device_data::model::SCHEMA;
use std::path::Path;

/// The tables' folder in `data/`.
pub const DIR: &str = "eos";

/// The columns a table may be read from: (maker, the column as the maker's page names it, it dates the security
/// updates, it dates the support). Any other column refuses the table.
const COLUMNS: &[(&str, &str, bool, bool)] = &[("qnap", "Technical Support and Security Updates", true, true)];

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

/// One model and its date, as the maker writes them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TableRow {
    model: String,
    /// `YYYY-MM-DD`
    until: String,
}

/// The tables in `data/eos/` as one shard, file by file in name order; None when there is no such folder.
pub fn load(data: &Path) -> Result<Option<EosShard>, String> {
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
        let Some(&(_, _, security, support)) = COLUMNS.iter().find(|(m, c, ..)| *m == t.maker && *c == t.column) else {
            return Err(format!("{}: no table is read from the column “{}”", p.display(), t.column));
        };
        if t.rows.is_empty() {
            return Err(format!("{}: no rows", p.display()));
        }
        for r in t.rows {
            rows.push(EosRow {
                maker: t.maker.clone(),
                models: vec![r.model],
                family: None,
                security_until: security.then(|| r.until.clone()),
                support_until: support.then_some(r.until),
                security_ended: false,
                support_ended: false,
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
        let s = load(&d).unwrap().unwrap();
        let s = reopened(&s, NOW).unwrap();
        assert_eq!(s.rows.len(), 2);
        let old = s.row("qnap", " ts-0001 ").unwrap();
        assert_eq!((old.security(NOW), old.support(NOW)), (Said::Ended, Said::Ended));
        assert_eq!(old.source_url, "https://www.qnap.com/en/product/status");
        assert_eq!(old.stated_at, "2026-12-04");
        let new = s.row("qnap", "TS-0002X").unwrap();
        assert_eq!((new.security(NOW), new.support(NOW)), (Said::Until, Said::Until));
        assert!(s.row("qnap", "TS-0003").is_none(), "a model the table does not name: not known");
        assert_eq!(load(&std::env::temp_dir().join("ssc-device-data-eos-none")).unwrap(), None, "no folder: no shard");
        std::fs::remove_dir_all(&d).unwrap();
    }

    /// Fail closed: a table off its rules refuses the build – the loader's own rules, or the crate's on the rows.
    #[test]
    fn a_table_off_its_rules_refuses_the_shard() {
        let good = table(&[("TS-0001", "2023-12-31")]);
        let refused = |files: &[(&str, &str)]| {
            let d = data_with(files);
            let r = load(&d).and_then(|s| reopened(&s.unwrap(), NOW).map(|_| ()));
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

    /// The repository's own tables (data/eos/): each loads, and the whole keeps the readers' rules today.
    #[test]
    fn the_repositorys_tables_keep_the_readers_rules() {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data");
        let s = load(&data).unwrap().expect("data/eos/");
        assert!(s.rows.len() >= 100, "{}", s.rows.len());
        assert_eq!(reopened(&s, NOW).map(|s| s.rows.len()), Ok(s.rows.len()));
    }
}
