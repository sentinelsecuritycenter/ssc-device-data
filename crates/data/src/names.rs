//! The `names` shard: from the names a device's facts carry – "Synology", "DSM 7.2-64570", "DS918+" – to
//! the product ids and versions the advisory shards of the same sequence use. It is signed with them, so an alias never
//! points at ids of another sequence. Exact matches only, no fuzzy match, no regular expression: a name that maps to
//! nothing is "not known", never "no weaknesses".

use crate::model::SCHEMA;
use crate::version::Scheme;
use serde::{Deserialize, Serialize};

/// The shard's name in the manifest.
pub const NAMES: &str = "names";
/// The most products the shard names.
pub const PRODUCTS_MAX: usize = 4000;
/// The longest text of a device the lookups read (its maker, its software string – words a neighbour on the network
/// controls): a longer one is "not known", whatever the caller cut.
pub const DEVICE_TEXT_MAX: usize = 256;
/// The most names one product is known by, and the most version prefixes or model prefixes of one row.
pub const MATCH_MAX: usize = 16;
pub const PREFIX_MAX: usize = 8;

/// The `names` shard, decompressed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamesShard {
    pub schema: u32,
    /// the makers as the facts write them ("Synology Incorporated", "QNAP Systems, Inc."), mapped to the vendor ids
    pub vendors: Vec<VendorName>,
    pub products: Vec<ProductName>,
    pub models: Vec<ModelName>,
}

/// A vendor and the names its maker is written by: `{ "vendor": "synology", "match": ["synology", "synology inc"] }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VendorName {
    /// `synology`, `qnap`
    pub vendor: String,
    /// the names, as [`normalized`] writes them
    #[serde(rename = "match")]
    pub names: Vec<String>,
}

/// A product and the names it is known by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductName {
    /// the names, as [`normalized`] writes them: `["synology dsm", "dsm"]`
    #[serde(rename = "match")]
    pub names: Vec<String>,
    /// `synology`, `qnap`
    pub vendor: String,
    /// the advisory rows' product id: `synology/dsm`
    pub product: String,
    /// what may stand before the version in a recognised version string: `["DSM "]` (matched case-blind)
    #[serde(default)]
    pub version_prefix: Vec<String>,
    pub scheme: Scheme,
}

/// How a vendor's model names are read: the prefixes dropped before the model (`["synology "]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelName {
    pub vendor: String,
    #[serde(default)]
    pub strip: Vec<String>,
}

/// A name as it is compared: lowercased, trimmed, each run of white space one space.
pub fn normalized(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

/// `s` without `prefix`, compared case-blind (ASCII); None when it does not start with it. A trimmed `s` that is the
/// prefix alone ("Synology" for "Synology ") leaves nothing.
fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.eq_ignore_ascii_case(prefix.trim_end()) {
        return Some(&s[s.len()..]);
    }
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

impl NamesShard {
    /// The vendor id a maker written as text stands for (the facts' "Synology Incorporated", an announcement's "QNAP
    /// Systems, Inc."): an exact match of its [`normalized`] form, or none – "not known".
    pub fn vendor(&self, maker: &str) -> Option<&str> {
        if maker.len() > DEVICE_TEXT_MAX {
            return None;
        }
        let n = normalized(maker);
        self.vendors.iter().find(|v| v.names.iter().any(|m| *m == n)).map(|v| v.vendor.as_str())
    }

    /// One software string of a device ("Synology DSM 7.2-64570", "DSM 7.2-64570") split into the product it names and
    /// its version, within `vendor`: for each of the vendor's products and each of its names, the string's first words,
    /// [`normalized`], must be exactly that name, and the words after it are the version ([`ProductName::version`], their
    /// case kept). Exactly one (product, version) or none – two products that both read it make it "not known".
    pub fn software(&self, vendor: &str, s: &str) -> Option<(&ProductName, String)> {
        if s.len() > DEVICE_TEXT_MAX {
            return None;
        }
        let words: Vec<&str> = s.split_whitespace().collect();
        let mut found: Vec<(&ProductName, String)> = Vec::new();
        for p in self.products.iter().filter(|p| p.vendor == vendor) {
            for m in &p.names {
                let k = m.split(' ').count();
                if words.len() <= k || words[..k].join(" ").to_lowercase() != *m {
                    continue;
                }
                if let Some(v) = p.version(&words[k..].join(" ")) {
                    if !found.iter().any(|(q, w)| std::ptr::eq(*q, p) && *w == v) {
                        found.push((p, v));
                    }
                }
            }
        }
        if found.len() == 1 {
            found.pop()
        } else {
            None
        }
    }

    /// The product the recognised `name` stands for within the recognised `vendor`: an exact match of its
    /// [`normalized`] form, or none – "not known".
    pub fn product(&self, vendor: &str, name: &str) -> Option<&ProductName> {
        let n = normalized(name);
        self.products.iter().find(|p| p.vendor == vendor && p.names.iter().any(|m| *m == n))
    }

    /// The device's model as `matching::assess` takes it: trimmed, one of the vendor's listed prefixes dropped (the
    /// first that fits, case-blind); `assess` compares it case-blind. None: an empty model.
    pub fn model(&self, vendor: &str, model: &str) -> Option<String> {
        let m = model.trim();
        let rest = self.models.iter().filter(|r| r.vendor == vendor).flat_map(|r| r.strip.iter()).find_map(|p| strip_ci(m, p)).unwrap_or(m).trim();
        (!rest.is_empty()).then(|| rest.to_string())
    }
}

impl ProductName {
    /// The version in a recognised version string, as the product's scheme reads it: one listed prefix stripped (the
    /// first that fits, case-blind; none: the string as it is), then the scheme's own parser. None: the scheme cannot
    /// read it – "not known" (`assess`'s unreadable version).
    pub fn version(&self, s: &str) -> Option<String> {
        let s = s.trim();
        let v = self.version_prefix.iter().find_map(|p| strip_ci(s, p)).unwrap_or(s).trim();
        self.scheme.parse(v).map(|_| v.to_string())
    }
}

fn printable(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && !s.chars().any(char::is_control)
}

fn vendor_scheme_ok(vendor: &str, scheme: Scheme) -> bool {
    matches!((vendor, scheme), ("synology", Scheme::Synology) | ("qnap", Scheme::Qnap))
}

fn product_id_ok(id: &str, vendor: &str) -> bool {
    id.strip_prefix(vendor).and_then(|p| p.strip_prefix('/')).is_some_and(|p| {
        (1..=80).contains(&p.len()) && p.split('/').all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    })
}

/// The shard's own rules – what the publisher writes and every reader checks; one broken rule refuses the whole shard
/// (`products`: the count the manifest names):
/// - the schema; at most [`PRODUCTS_MAX`] products, each of a known vendor with its scheme and a product id as the
///   advisory rows write it;
/// - 1–[`MATCH_MAX`] names per product, each already [`normalized`], printable, at most 64 bytes – and no name standing
///   for two products of one vendor (an exact match must have one answer);
/// - at most [`PREFIX_MAX`] version prefixes, each printable and at most 16 bytes;
/// - at most one model row per vendor, a known vendor, at most [`PREFIX_MAX`] prefixes, each normalized and at most 32
///   bytes;
/// - at most one vendor row per vendor, a known vendor, 1–[`MATCH_MAX`] names, each normalized, printable, at most 64
///   bytes – and no name standing for two vendors.
pub(crate) fn check(shard: &NamesShard, products: u64) -> Result<(), String> {
    if shard.schema != SCHEMA || shard.products.len() as u64 != products || shard.products.len() > PRODUCTS_MAX {
        return Err("does not match its manifest".into());
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in &shard.products {
        let names_ok = (1..=MATCH_MAX).contains(&p.names.len()) && p.names.iter().all(|n| printable(n, 64) && normalized(n) == *n);
        let prefixes_ok = p.version_prefix.len() <= PREFIX_MAX && p.version_prefix.iter().all(|x| printable(x, 16));
        if !vendor_scheme_ok(&p.vendor, p.scheme) || !product_id_ok(&p.product, &p.vendor) || !names_ok || !prefixes_ok {
            return Err(format!("has an invalid product “{}”", p.product.chars().take(40).collect::<String>()));
        }
        for n in &p.names {
            if !seen.insert((p.vendor.as_str(), n.as_str())) {
                return Err(format!("names “{}” for two products", n.chars().take(40).collect::<String>()));
            }
        }
    }
    let mut makers = std::collections::BTreeSet::new();
    let mut written = std::collections::BTreeSet::new();
    for v in &shard.vendors {
        let ok = matches!(v.vendor.as_str(), "synology" | "qnap")
            && makers.insert(v.vendor.as_str())
            && (1..=MATCH_MAX).contains(&v.names.len())
            && v.names.iter().all(|n| printable(n, 64) && normalized(n) == *n);
        if !ok {
            return Err("has an invalid vendor row".into());
        }
        for n in &v.names {
            if !written.insert(n.as_str()) {
                return Err(format!("names “{}” for two vendors", n.chars().take(40).collect::<String>()));
            }
        }
    }
    let mut vendors = std::collections::BTreeSet::new();
    for m in &shard.models {
        let ok = matches!(m.vendor.as_str(), "synology" | "qnap")
            && vendors.insert(m.vendor.as_str())
            && m.strip.len() <= PREFIX_MAX
            && m.strip.iter().all(|x| printable(x, 32) && normalized(x) == x.trim_end().to_lowercase() && x.to_lowercase() == *x);
        if !ok {
            return Err("has an invalid model row".into());
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The made-up fixture (fixtures/names.json): what the caller's tests take until the publisher writes the shard.
    pub(crate) fn fixture() -> NamesShard {
        serde_json::from_str(include_str!("../fixtures/names.json")).unwrap()
    }

    #[test]
    fn the_fixture_reads_and_keeps_the_rules() {
        let f = fixture();
        assert_eq!(check(&f, f.products.len() as u64), Ok(()));
    }

    #[test]
    fn a_name_maps_to_its_product_exactly_or_to_nothing() {
        let f = fixture();
        assert_eq!(f.product("synology", "Synology DSM").map(|p| p.product.as_str()), Some("synology/dsm"));
        assert_eq!(f.product("synology", "  synology\t DSM ").map(|p| p.product.as_str()), Some("synology/dsm"), "case and white space");
        assert_eq!(f.product("synology", "DSM").map(|p| p.product.as_str()), Some("synology/dsm"));
        assert_eq!(f.product("qnap", "QTS").map(|p| p.product.as_str()), Some("qnap/qts"));
        // exact only: no part, no neighbour, no other vendor's
        assert_eq!(f.product("synology", "DSM 7"), None);
        assert_eq!(f.product("synology", "Synology DSM Pro"), None);
        assert_eq!(f.product("qnap", "DSM"), None, "the name of another vendor's product");
        assert_eq!(f.product("examplemaker", "DSM"), None, "a vendor without rows");
    }

    #[test]
    fn a_maker_written_as_text_maps_to_its_vendor_exactly() {
        let f = fixture();
        assert_eq!(f.vendor("Synology"), Some("synology"));
        assert_eq!(f.vendor("  Synology   Incorporated "), Some("synology"), "case and white space");
        assert_eq!(f.vendor("QNAP Systems, Inc."), Some("qnap"));
        assert_eq!(f.vendor("QNAP Systems Inc"), Some("qnap"));
        assert_eq!(f.vendor("Synology Europe"), None, "exact only");
        assert_eq!(f.vendor("QNAP Systems, Inc"), None, "punctuation counts");
        assert_eq!(f.vendor("Example Maker"), None);
        // a device's own words past the bound: not known, whatever the caller cut
        assert_eq!(f.vendor(&format!("Synology{}", " ".repeat(DEVICE_TEXT_MAX))), None);
        assert_eq!(f.vendor(&format!("Synology{}", " ".repeat(DEVICE_TEXT_MAX - 8))), Some("synology"), "at the bound");
    }

    #[test]
    fn one_software_string_splits_into_one_product_and_its_version() {
        let f = fixture();
        let split = |v: &str, s: &str| f.software(v, s).map(|(p, ver)| (p.product.clone(), ver));
        assert_eq!(split("synology", "Synology DSM 7.2-64570"), Some(("synology/dsm".into(), "7.2-64570".into())));
        assert_eq!(split("synology", "DSM 7.2-64570"), Some(("synology/dsm".into(), "7.2-64570".into())), "the version prefix's name");
        assert_eq!(split("synology", "dsm   7.2.2-72806 Update 3"), Some(("synology/dsm".into(), "7.2.2-72806 Update 3".into())), "the version's case kept");
        assert_eq!(split("qnap", "QNAP QuTS hero h5.2.1.2930"), Some(("qnap/quts-hero".into(), "h5.2.1.2930".into())), "as written – the scheme reads its h");
        assert_eq!(split("qnap", "QTS 5.2.1.2930"), Some(("qnap/qts".into(), "5.2.1.2930".into())));
        assert_eq!(split("synology", "Synology DSM"), None, "no version");
        assert_eq!(split("synology", "Synology DSM seven"), None, "a version the scheme cannot read");
        assert_eq!(split("synology", "DSM7.2-64570"), None, "a name is whole words");
        assert_eq!(split("qnap", "Synology DSM 7.2-64570"), None, "another vendor's product");
        // two products that both read the string: not known, never a guess
        let mut two = fixture();
        two.products.push(ProductName {
            names: vec!["synology".into()],
            vendor: "synology".into(),
            product: "synology/other".into(),
            version_prefix: vec!["DSM ".into()],
            scheme: Scheme::Synology,
        });
        assert_eq!(two.software("synology", "Synology DSM 7.2-64570").map(|(p, _)| p.product.clone()), None);
        assert!(two.software("synology", "DSM 7.2-64570").is_some(), "only one of them reads this one");
        // past the bound: not known
        let long = format!("Synology DSM 7.2-64570{}", " ".repeat(DEVICE_TEXT_MAX));
        assert_eq!(f.software("synology", &long).map(|(p, _)| p.product.clone()), None);
    }

    #[test]
    fn the_model_and_the_version_as_assess_takes_them() {
        let f = fixture();
        assert_eq!(f.model("synology", " Synology DS918+ ").as_deref(), Some("DS918+"));
        assert_eq!(f.model("synology", "DS918+").as_deref(), Some("DS918+"), "no prefix: as it is");
        assert_eq!(f.model("qnap", "TS-464").as_deref(), Some("TS-464"));
        assert_eq!(f.model("synology", "Synology "), None, "nothing left");
        let dsm = f.product("synology", "dsm").unwrap();
        assert_eq!(dsm.version("DSM 7.2-64570").as_deref(), Some("7.2-64570"));
        assert_eq!(dsm.version("7.2-64570").as_deref(), Some("7.2-64570"), "no prefix: as it is");
        assert_eq!(dsm.version("DSM"), None, "nothing the scheme reads: not known");
        assert_eq!(dsm.version("DSM seven"), None);
    }

    #[test]
    fn one_broken_rule_refuses_the_shard() {
        let f = fixture();
        let n = f.products.len() as u64;
        let with = |g: &dyn Fn(&mut NamesShard)| {
            let mut s = fixture();
            g(&mut s);
            check(&s, s.products.len() as u64)
        };
        assert!(check(&f, n + 1).unwrap_err().contains("manifest"), "another count than the manifest's");
        assert!(with(&|s| s.schema = 2).is_err());
        assert!(with(&|s| s.products[0].vendor = "examplemaker".into()).is_err(), "an unknown vendor");
        assert!(with(&|s| s.products[0].scheme = Scheme::Qnap).is_err(), "another vendor's scheme");
        assert!(with(&|s| s.products[0].product = "qnap/qts".into()).is_err(), "another vendor's id");
        assert!(with(&|s| s.products[0].product = "synology/DSM".into()).is_err());
        assert!(with(&|s| s.products[0].names = vec![]).is_err(), "no name");
        assert!(with(&|s| s.products[0].names = vec!["Synology DSM".into()]).is_err(), "not normalized");
        assert!(with(&|s| s.products[0].names = vec!["dsm\u{7}".into()]).is_err(), "a control character");
        assert!(with(&|s| s.products[0].names = vec!["x".repeat(65)]).is_err());
        assert!(with(&|s| s.products[0].version_prefix = vec!["DSM ".into(); PREFIX_MAX + 1]).is_err());
        let two = with(&|s| {
            let again = s.products[0].names[0].clone();
            s.products[1].names.push(again);
            s.products[1].vendor = s.products[0].vendor.clone();
            s.products[1].scheme = s.products[0].scheme;
            s.products[1].product = "synology/other".into();
        });
        assert!(two.unwrap_err().contains("two products"), "one name, two answers");
        assert!(with(&|s| s.models.push(s.models[0].clone())).is_err(), "two model rows of one vendor");
        assert!(with(&|s| s.vendors[0].vendor = "examplemaker".into()).is_err(), "an unknown vendor's names");
        assert!(with(&|s| s.vendors.push(s.vendors[0].clone())).is_err(), "two rows of one vendor");
        assert!(with(&|s| s.vendors[1].names.push("synology".into())).unwrap_err().contains("two vendors"), "one name, two vendors");
        assert!(with(&|s| s.vendors[0].names = vec!["Synology".into()]).is_err(), "not normalized");
        assert!(with(&|s| s.vendors[0].names = vec![]).is_err(), "no name");
        assert!(with(&|s| s.models[0].strip = vec!["Synology ".into()]).is_err(), "a model prefix not normalized");
        assert!(with(&|s| s.models[0].vendor = "examplemaker".into()).is_err());
        // a field the reader does not know: refused, never ignored
        let mut v = serde_json::to_value(&f).unwrap();
        v["products"][0]["regex"] = serde_json::json!("ds9.*");
        assert!(serde_json::from_value::<NamesShard>(v).is_err());
    }
}
