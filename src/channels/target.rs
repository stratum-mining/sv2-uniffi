//! The conversions between a hashrate and a target of `channels_sv2::target`.

use channels_sv2::target::{
    hash_rate_from_target, hash_rate_to_target, HashRateToTargetError, InputError,
};
use std::convert::TryInto;
use std::fmt::Display;

/// The errors of the crate's `HashRateToTargetError`, under the same names.
#[derive(Debug, uniffi::Error)]
pub enum Sv2HashRateToTargetError {
    /// `share_per_min` is zero.
    DivisionByZero,
    /// The hashrate or `share_per_min` is negative.
    NegativeInput,
    /// The hashrate or `share_per_min` is NaN or infinite.
    NonFiniteInput,
    /// The crate declares its enum open to new variants, so the compiler demands an answer
    /// for one it does not list. None exists at the version the bindings are built against.
    Unknown,
}

impl Display for Sv2HashRateToTargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<HashRateToTargetError> for Sv2HashRateToTargetError {
    fn from(error: HashRateToTargetError) -> Self {
        match error {
            HashRateToTargetError::DivisionByZero => Self::DivisionByZero,
            HashRateToTargetError::NegativeInput => Self::NegativeInput,
            HashRateToTargetError::NonFiniteInput => Self::NonFiniteInput,
            // `HashRateToTargetError` is `#[non_exhaustive]`: a match on it does not compile
            // without this arm.
            _ => Self::Unknown,
        }
    }
}

/// The errors of the crate's `InputError`, under the same names, and `InvalidTarget` for
/// what `sv2_hash_rate_from_target` cannot hand to the crate.
#[derive(Debug, uniffi::Error)]
pub enum Sv2InputError {
    /// The target is not 32 bytes.
    InvalidTarget,
    NegativeInput,
    DivisionByZero,
    ArithmeticOverflow,
}

impl Display for Sv2InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<InputError> for Sv2InputError {
    fn from(error: InputError) -> Self {
        match error {
            InputError::NegativeInput => Self::NegativeInput,
            InputError::DivisionByZero => Self::DivisionByZero,
            InputError::ArithmeticOverflow => Self::ArithmeticOverflow,
        }
    }
}

/// Calculates the target (32 bytes, little-endian) for a mining device of `hashrate` (H/s)
/// to find `share_per_min` shares per minute on average.
///
/// Typically used when a channel is opened, to give it a starting target from the hashrate
/// the device reports, and again whenever the estimate of its hashrate changes.
///
/// With `h` the hashrate and `s` the seconds between shares (`60 / share_per_min`), the
/// target is `t = (2^256 - sh) / (sh + 1)`. `sh` is truncated to an integer and saturates at
/// `2^128 - 1`.
///
/// Fails with `NonFiniteInput` when either argument is NaN or infinite, `DivisionByZero`
/// when `share_per_min` is zero and `NegativeInput` when either argument is negative, checked
/// in that order.
#[uniffi::export]
pub fn sv2_hash_rate_to_target(
    hashrate: f64,
    share_per_min: f64,
) -> Result<Vec<u8>, Sv2HashRateToTargetError> {
    Ok(hash_rate_to_target(hashrate, share_per_min)?
        .to_le_bytes()
        .to_vec())
}

/// Calculates the hashrate (H/s) that finds `share_per_min` shares per minute on average at
/// `target` (32 bytes, little-endian). It is the inverse of `sv2_hash_rate_to_target`.
///
/// Typically used to estimate the hashrate of a mining device from the shares it submitted
/// at the target it was given.
///
/// With `t` the target and `s` the seconds between shares, the hashrate is
/// `h = (2^256 - t) / (s * (t + 1))`.
///
/// Fails with:
/// - `InvalidTarget` if `target` is not 32 bytes;
/// - `DivisionByZero` if `share_per_min` is zero, or if it is so high that the denominator
///   rounds down to zero: always when `share_per_min > 6000`, and for small targets already
///   when `share_per_min > 60 * (target + 1)`;
/// - `NegativeInput` if `share_per_min` is negative;
/// - `ArithmeticOverflow` if `target` is zero, or if the denominator overflows, which
///   includes `target + 1` for a `target` of `2^256 - 1`. Both are checked before the
///   denominator is, so with such a `target` this is the error returned even when the
///   denominator would round down to zero. Also returned if the resulting hashrate does not
///   fit in 128 bits.
#[uniffi::export]
pub fn sv2_hash_rate_from_target(
    target: Vec<u8>,
    share_per_min: f64,
) -> Result<f64, Sv2InputError> {
    let target: [u8; 32] = target
        .try_into()
        .map_err(|_| Sv2InputError::InvalidTarget)?;
    Ok(hash_rate_from_target(target.into(), share_per_min)?)
}
