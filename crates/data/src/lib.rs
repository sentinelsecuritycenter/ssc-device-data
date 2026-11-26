//! The device data set of Server Security Center: vulnerability facts for NAS systems (Synology, QNAP), later for
//! printers and routers, taken from the vendors' public security advisories.
//!
//! The app downloads the same signed files on every installation and matches each device on its own computer. No
//! request names a device, a model or a firmware version.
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
