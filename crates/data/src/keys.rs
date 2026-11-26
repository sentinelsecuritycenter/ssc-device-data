//! The public keys that sign the device data (minisign, base64): the current one, whose secret key is in the
//! repository's `mirror-sign` environment, and the next one, kept offline for a change of key without an app update.
//! Both are made by `scripts/make-mirror-key.sh`, run by the owner; their files are `keys/mirror-current.pub` and
//! `keys/mirror-next.pub`.
//!
//! Empty until that script has run: a reader then refuses every data set ("no device data key in this build").
pub const KEYS: &[&str] = &[];
