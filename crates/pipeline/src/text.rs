//! Small text helpers shared by the vendors' parsers.

use scraper::ElementRef;

/// An element's text with its whitespace collapsed (non-breaking spaces as spaces), its parts joined by `sep`.
pub fn text(e: ElementRef, sep: &str) -> String {
    let parts: Vec<String> = e.text().map(clean).filter(|s| !s.is_empty()).collect();
    parts.join(sep)
}

/// An element's text as lines: a new line at each `<br>` and at each block inside it.
pub fn lines(e: ElementRef) -> Vec<String> {
    let mut out = vec![String::new()];
    for node in e.descendants() {
        if let Some(t) = node.value().as_text() {
            if let Some(last) = out.last_mut() {
                last.push_str(t);
            }
        } else if node.value().as_element().is_some_and(|el| matches!(el.name(), "br" | "p" | "li" | "div" | "tr")) {
            out.push(String::new());
        }
    }
    out.iter().map(|l| clean(l)).filter(|l| !l.is_empty()).collect()
}

/// Whitespace collapsed, dashes made one kind.
pub fn clean(s: &str) -> String {
    let s = s.replace(['\u{a0}', '\u{2009}', '\u{202f}'], " ").replace(['\u{2013}', '\u{2014}', '~'], "–");
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// A product name as a key part: `Synology Photos` → `synology-photos`, `PHP 7.4` → `php-7-4`.
pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out.chars().take(80).collect()
}

/// The CVE ids in `s`, in order, each once.
pub fn cves(s: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\bCVE-\d{4}-\d{4,10}\b").expect("regex");
    let mut out: Vec<String> = Vec::new();
    for m in re.find_iter(s) {
        if !out.iter().any(|c| c == m.as_str()) {
            out.push(m.as_str().to_string());
        }
    }
    out
}

/// The leading `YYYY-MM-DD` of `s`.
pub fn iso_date(s: &str) -> Option<String> {
    let s = s.trim();
    let d = s.get(..10)?;
    let b = d.as_bytes();
    (b[4] == b'-' && b[7] == b'-' && b.iter().enumerate().all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())).then(|| d.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(slug("Synology Photos"), "synology-photos");
        assert_eq!(slug("PHP 7.4"), "php-7-4");
        assert_eq!(slug(" HBS 3 Hybrid Backup Sync "), "hbs-3-hybrid-backup-sync");
        assert_eq!(clean("DSM\u{a0}7.0 ~ 7.1"), "DSM 7.0 – 7.1");
        assert_eq!(cves("CVE-2026-1234, CVE-2026-1234 and CVE-2025-99999"), vec!["CVE-2026-1234", "CVE-2025-99999"]);
        assert_eq!(iso_date("2026-11-19 15:47:17 UTC+8").as_deref(), Some("2026-11-19"));
        assert_eq!(iso_date("19.11.2026"), None);
        let doc = scraper::Html::parse_fragment("<p>First: <b>one</b> line<br>second line<br/> <br>third</p>");
        let p = doc.select(&scraper::Selector::parse("p").unwrap()).next().unwrap();
        assert_eq!(lines(p), vec!["First: one line", "second line", "third"]);
    }
}
