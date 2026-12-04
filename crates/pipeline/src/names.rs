//! The `names` shard ([`ssc_device_data::names`]): from the names a device's facts carry – its maker, its system and
//! version ("DSM 7.2.1-69057"), its model – to the product ids the advisory rows of the same set use. It is built from
//! the set itself: a product is named only when a row of the set carries it, and its names are the ones the advisory
//! parsers read the makers' pages with ([`synology::SYSTEMS`], [`qnap::SYSTEMS`]) – one table for both, so a name never
//! points at a product the rows spell otherwise. Apps (`…/pkg/…`, `…/qpkg/…`, `…/client/…`) get no names: a device's
//! facts name its system, not its apps. No source of its own: nothing is fetched for it.

use crate::{qnap, synology};
use ssc_device_data::model::{Advisory, SCHEMA};
use ssc_device_data::names::{normalized, ModelName, NamesShard, ProductName, VendorName, MATCH_MAX, PREFIX_MAX};
use ssc_device_data::version::Scheme;
use std::collections::BTreeSet;

/// A vendor: its id, how device facts write its maker (exact names only), the table its advisories' systems are read
/// with, and its version scheme.
struct Vendor {
    id: &'static str,
    makers: &'static [&'static str],
    systems: &'static [(&'static str, &'static str)],
    scheme: Scheme,
}

const VENDORS: &[Vendor] = &[
    Vendor {
        id: "synology",
        makers: &["Synology", "Synology Inc", "Synology Inc.", "Synology Incorporated"],
        systems: synology::SYSTEMS,
        scheme: Scheme::Synology,
    },
    Vendor { id: "qnap", makers: &["QNAP", "QNAP Systems", "QNAP Systems Inc", "QNAP Systems, Inc."], systems: qnap::SYSTEMS, scheme: Scheme::Qnap },
];

/// A version prefix is at most this long (the crate's rule): a longer system name is matched by its name only.
const PREFIX_BYTES: usize = 16;

/// The names shard for `advisories`, sorted by product id. An error when a system's names outgrow what a reader takes –
/// a change of the parsers' tables that a person must look at.
pub fn build(advisories: &[Advisory]) -> Result<NamesShard, String> {
    let in_set: BTreeSet<&str> = advisories.iter().flat_map(|a| a.rows.iter().map(|r| r.product.as_str())).collect();
    let (mut vendors, mut products, mut models) = (Vec::new(), Vec::new(), Vec::new());
    for v in VENDORS {
        vendors.push(VendorName { vendor: v.id.into(), names: dedup(v.makers.iter().map(|m| normalized(m))) });
        models.push(ModelName { vendor: v.id.into(), strip: vec![format!("{} ", v.id)] });
        let ids = dedup(v.systems.iter().map(|(_, id)| id.to_string()));
        for id in ids.into_iter().filter(|id| in_set.contains(id.as_str())) {
            let named: Vec<&str> = v.systems.iter().filter(|(_, k)| *k == id).map(|(n, _)| *n).collect();
            let names = dedup(named.iter().flat_map(|n| [normalized(n), normalized(&format!("{} {n}", v.id))]));
            let version_prefix = dedup(named.iter().map(|n| format!("{n} ")).filter(|p| p.len() <= PREFIX_BYTES));
            if names.len() > MATCH_MAX || version_prefix.len() > PREFIX_MAX {
                return Err(format!("names: “{id}” has more names than a reader takes"));
            }
            products.push(ProductName { names, vendor: v.id.into(), product: id, version_prefix, scheme: v.scheme });
        }
    }
    products.sort_by(|a, b| a.product.cmp(&b.product));
    Ok(NamesShard { schema: SCHEMA, vendors, products, models })
}

/// `items` in their order, each once.
fn dedup(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for i in items {
        if !out.contains(&i) {
            out.push(i);
        }
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ssc_device_data::model::{Row, Severity, ShardInfo, Status, Versions};
    use ssc_device_data::names::NAMES;
    use ssc_device_data::verify;

    /// An advisory of `vendor` with one fixed row for each of `products`.
    pub(crate) fn advisory(vendor: &str, products: &[&str]) -> Advisory {
        let scheme = if vendor == "qnap" { Scheme::Qnap } else { Scheme::Synology };
        Advisory {
            id: format!("TEST-{vendor}"),
            vendor: vendor.into(),
            url: format!("https://www.{vendor}.com/test"),
            published: "2099-01-01".into(),
            updated: "2099-01-01".into(),
            severity: Severity::Moderate,
            cves: vec![],
            rows: products
                .iter()
                .map(|p| Row {
                    product: p.to_string(),
                    scheme,
                    versions: Versions::All,
                    status: Status::Fixed,
                    fixed: None,
                    severity: None,
                    model: None,
                    host: None,
                })
                .collect(),
        }
    }

    /// The shard as a reader opens it: packed as the publisher packs it, then the crate's own opener and rules.
    pub(crate) fn reopened(shard: &NamesShard) -> Result<NamesShard, String> {
        let raw = serde_json::to_vec(shard).unwrap();
        let z = zstd::encode_all(&raw[..], 19).unwrap();
        let info = ShardInfo {
            name: NAMES.into(),
            path: format!("v1/shards/{NAMES}-1.json.zst"),
            size: z.len() as u64,
            sha256: verify::sha256_hex(&z),
            raw_size: raw.len() as u64,
            advisories: shard.products.len() as u64,
        };
        verify::open_names_shard(&z, &info)
    }

    fn set() -> Vec<Advisory> {
        vec![
            advisory("synology", &["synology/dsm", "synology/dsm-uc", "synology/pkg/photo-station", "synology/client/drive-client"]),
            advisory("qnap", &["qnap/qts", "qnap/quts-hero", "qnap/qutscloud", "qnap/qpkg/photo-station"]),
        ]
    }

    #[test]
    fn the_systems_of_the_set_are_named_and_nothing_else() {
        let n = build(&set()).unwrap();
        let ids: Vec<&str> = n.products.iter().map(|p| p.product.as_str()).collect();
        assert_eq!(ids, ["qnap/qts", "qnap/quts-hero", "qnap/qutscloud", "synology/dsm", "synology/dsm-uc"], "no app, no system outside the set");
        let cloud = n.products.iter().find(|p| p.product == "qnap/qutscloud").unwrap();
        assert_eq!(cloud.names, ["qutscloud", "qnap qutscloud", "quts cloud", "qnap quts cloud"], "both of the page's spellings");
        assert_eq!(cloud.version_prefix, ["QuTScloud ", "QuTS cloud "]);
        assert_eq!(reopened(&n), Ok(n.clone()), "the crate's own rules");
        assert_eq!(build(&[]).unwrap().products, vec![], "an empty set names no product");
    }

    /// What the app does with a device's facts: its maker to a vendor, its software string to one product and version,
    /// its model with the maker's name dropped – exactly, or nothing ("not known").
    #[test]
    fn device_facts_map_exactly_or_to_nothing() {
        let n = reopened(&build(&set()).unwrap()).unwrap();
        assert_eq!((n.vendor("Synology Inc."), n.vendor("QNAP Systems, Inc."), n.vendor("qnap")), (Some("synology"), Some("qnap"), Some("qnap")));
        assert_eq!(n.vendor("Synology GmbH"), None);
        let sw = |v: &str, s: &str| n.software(v, s).map(|(p, ver)| (p.product.clone(), ver));
        assert_eq!(sw("synology", "DSM 7.2.1-69057"), Some(("synology/dsm".into(), "7.2.1-69057".into())));
        assert_eq!(sw("synology", "Synology DSM 7.2.1-69057"), Some(("synology/dsm".into(), "7.2.1-69057".into())));
        assert_eq!(sw("synology", "DSM UC 3.1.4-23079"), Some(("synology/dsm-uc".into(), "3.1.4-23079".into())), "not DSM with version “UC …”");
        assert_eq!(sw("qnap", "QTS 5.2.1.2930 build 20241025"), Some(("qnap/qts".into(), "5.2.1.2930 build 20241025".into())));
        assert_eq!(sw("qnap", "QuTS hero h5.1.0.2424 build 20230609"), Some(("qnap/quts-hero".into(), "h5.1.0.2424 build 20230609".into())));
        assert_eq!(sw("synology", "SRM 1.3.1-9346"), None, "SRM is not in this set");
        assert_eq!(sw("qnap", "DSM 7.2.1-69057"), None, "another vendor's system");
        assert_eq!(sw("synology", "Photo Station 6.8.2-3461"), None, "apps are not named");
        assert_eq!(n.model("synology", "Synology DS918+").as_deref(), Some("DS918+"));
        assert_eq!(n.model("qnap", "TS-464").as_deref(), Some("TS-464"));
    }

    /// The repository's own facts (data/): every system product a row there carries is named, so a device on any of
    /// them is matched – a product id the parsers write outside their tables would be a system nobody can match.
    #[test]
    fn every_system_product_in_the_repositorys_data_is_named() {
        let data = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../data");
        let advisories = crate::publish::advisories(&data).unwrap();
        assert!(advisories.len() > 100, "the repository's data/ ({})", advisories.len());
        let app = |id: &str| ["/pkg/", "/qpkg/", "/client/"].iter().any(|a| id.contains(a));
        let systems: BTreeSet<&str> = advisories.iter().flat_map(|a| a.rows.iter().map(|r| r.product.as_str())).filter(|id| !app(id)).collect();
        let n = build(&advisories).unwrap();
        let named: BTreeSet<&str> = n.products.iter().map(|p| p.product.as_str()).collect();
        assert_eq!(named, systems);
        assert_eq!(reopened(&n).map(|s| s.products.len()), Ok(systems.len()));
    }

    /// Every system of both parsers' tables, all in one set: each named once, and the whole keeps the readers' rules – a
    /// later change of a table that breaks them fails here, not in a reader.
    #[test]
    fn every_system_of_the_tables_keeps_the_readers_rules() {
        let all = |systems: &[(&str, &str)]| systems.iter().map(|(_, id)| id.to_string()).collect::<BTreeSet<_>>();
        let (syn, qn) = (all(synology::SYSTEMS), all(qnap::SYSTEMS));
        let set = vec![
            advisory("synology", &syn.iter().map(String::as_str).collect::<Vec<_>>()),
            advisory("qnap", &qn.iter().map(String::as_str).collect::<Vec<_>>()),
        ];
        let n = build(&set).unwrap();
        assert_eq!(n.products.len(), syn.len() + qn.len());
        assert_eq!(reopened(&n).map(|s| s.products.len()), Ok(n.products.len()));
        assert!(n.products.iter().all(|p| !p.names.is_empty() && p.version_prefix.iter().all(|x| x.len() <= PREFIX_BYTES)));
    }
}
