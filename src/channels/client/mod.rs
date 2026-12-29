//! The channels of a Sv2 Mining Client, as `channels_sv2::client` has them.

mod error;
mod extended;
mod group;
mod share_accounting;
mod standard;

use bitcoin::Target;
use std::convert::TryInto;

/// `None` unless `target` is 32 bytes, which are read as little-endian.
pub(crate) fn target_from_le_bytes(target: Vec<u8>) -> Option<Target> {
    let target: [u8; 32] = target.try_into().ok()?;
    Some(Target::from_le_bytes(target))
}
