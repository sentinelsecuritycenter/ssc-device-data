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
