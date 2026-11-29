//! The device data set of Server Security Center: vulnerability facts for NAS systems (Synology, QNAP), taken from the
//! vendors' public security advisories, and Ubuntu's status of each CVE in each release's source packages.
//!
//! - [`model`]: the manifest, its shards and their advisories, and the status tables.
//! - [`version`]: how each vendor numbers firmware and apps.
//! - [`verify`]: the signature, the sequence and the validity of a manifest, and each shard's size, hash and rules.
//! - [`matching`]: a device's product and version against the advisories.
//! - [`reader`]: the app's one door: the fetched bytes in, checked data out, with the pinned keys.

pub mod eos;
pub mod keys;
pub mod matching;
pub mod model;
pub mod names;
pub mod reader;
pub mod verify;
pub mod version;
