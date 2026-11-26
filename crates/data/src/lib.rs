//! The device data set of Server Security Center: vulnerability facts for NAS systems (Synology, QNAP), taken from the
//! vendors' public security advisories.
//!
//! - [`model`]: the manifest, its shards and their advisories.
//! - [`version`]: how each vendor numbers firmware and apps.
//! - [`verify`]: the signature, the sequence and the validity of a manifest, and each shard's size and hash.
//! - [`matching`]: a device's product and version against the advisories.

pub mod keys;
pub mod matching;
pub mod model;
pub mod verify;
pub mod version;
