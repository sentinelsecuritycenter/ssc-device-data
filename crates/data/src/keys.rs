//! The public keys that sign the device data (minisign, base64): the current one, whose secret key is in the
//! repository's `mirror-sign` environment, and the next one, kept offline for a change of key without an app update.
//! Both are made by `scripts/make-mirror-key.sh`, run by the owner; their files are `keys/mirror-current.pub` and
//! `keys/mirror-next.pub`.
pub const KEYS: &[&str] = &[
    // current: C8E183D4DC9F8C7E
    "RWR+jJ/c1IPhyMHakEZxX9Lpmjw0vlnQsNtUmKDe6dfnXCWJ1l+ImIRU",
    // next: 85B742DEFD8A95D1
    "RWTRlYr93kK3hRD3+5IdHjPtVFnlM1j0X0J2GMWA8AI/3wRof+YvAXPM",
];

#[cfg(fuzzing)]
static FUZZ_TRUST: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The seam's mark: in a binary only when it was built with `--cfg fuzzing`; release checks refuse a binary that
/// carries it.
#[cfg(fuzzing)]
pub const FUZZ_MARKER: &str = "ssc-device-data fuzz trust";

/// Fuzzing builds only (cargo-fuzz's `--cfg fuzzing`): the fuzz target's own public key, made in its process at its
/// start, accepted beside [`KEYS`]; set once, later calls change nothing. This function does not exist in a test,
/// check or release build, and no key is ever written for it.
#[cfg(fuzzing)]
pub fn fuzz_trust(public_key: &str) {
    std::hint::black_box(FUZZ_MARKER);
    let _ = FUZZ_TRUST.set(public_key.to_string());
}

/// The keys the reader accepts: [`KEYS`] – and in a fuzzing build the fuzz target's own ([`fuzz_trust`]).
pub(crate) fn trusted() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut keys: Vec<&'static str> = KEYS.to_vec();
    // the mark with every reader of a fuzzing build: built with the flag and carrying the mark are the same thing
    #[cfg(fuzzing)]
    {
        std::hint::black_box(FUZZ_MARKER);
        if let Some(k) = FUZZ_TRUST.get() {
            keys.push(k.as_str());
        }
    }
    keys
}

#[cfg(test)]
mod tests {
    /// Every mention of the seam in the crate's sources sits under `cfg(fuzzing)`: the item right after a
    /// `#[cfg(fuzzing)]` line, or the line inside one (the `if let` in `trusted`).
    #[test]
    fn the_seam_exists_only_under_cfg_fuzzing() {
        let names = ["fuzz_trust", "FUZZ_TRUST", "FUZZ_MARKER"];
        // read at run time, not embedded: the test binary must not carry the sources' text (the next test searches it)
        for file in ["keys.rs", "reader.rs", "verify.rs", "lib.rs", "names.rs", "model.rs", "matching.rs", "version.rs"] {
            let src = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src").join(file)).unwrap();
            let code: Vec<&str> = src.split("#[cfg(test)]").next().unwrap().lines().collect();
            for (i, line) in code.iter().enumerate() {
                let t = line.trim_start();
                if t.starts_with("//") || !names.iter().any(|n| t.contains(n)) {
                    continue;
                }
                // the item's own cfg: on one of the lines above it, after doc comments
                let above =
                    code[..i].iter().rev().map(|l| l.trim()).take_while(|l| l.starts_with("///") || l.starts_with("#[")).any(|l| l == "#[cfg(fuzzing)]");
                // or inside a block opened under it (the `if let` in `trusted`)
                let inside = code[..i].iter().rev().take(3).any(|l| l.trim() == "#[cfg(fuzzing)]");
                assert!(above || inside, "{file}:{}: the seam outside cfg(fuzzing): {t}", i + 1);
            }
        }
    }

    /// A build without the flag carries no mark: this very test binary is searched for it (the needle made at run time,
    /// so the test itself does not put it there).
    #[test]
    fn a_build_without_the_flag_has_no_mark() {
        assert!(!cfg!(fuzzing));
        let needle: String = "tsurt zzuf atad-ecived-css".chars().rev().collect();
        let bin = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(!bin.windows(needle.len()).any(|w| w == needle.as_bytes()), "the mark is in a build without --cfg fuzzing");
    }
}
