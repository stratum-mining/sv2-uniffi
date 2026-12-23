//! The stripping of BIP141 data from a coinbase of `channels_sv2::bip141`.

use crate::channels::server::jobs::factory::Sv2CoinbaseTxPrefixAndSuffix;
use channels_sv2::bip141::{try_strip_bip141, StripBip141Error};
use std::fmt::Display;

/// The errors of the crate's `StripBip141Error`, under the same names: why the coinbase of a
/// job could not be stripped of its BIP141 fields.
#[derive(Debug, uniffi::Error)]
pub enum Sv2StripBip141Error {
    FailedToDeserializeCoinbaseVersion,
    FailedToDeserializeCoinbaseInputs,
    FailedToDeserializeCoinbaseOutputs,
    FailedToDeserializeCoinbaseLockTime,
    FailedToDeserializeCoinbaseWitness,
    /// The coinbase carries the BIP141 marker with a flag other than the only one BIP141
    /// defines (`0x01`); `flag` is the one it carries.
    UnsupportedBip141Flag {
        flag: u8,
    },
    /// The witness section does not frame exactly one item of 32 bytes.
    UnexpectedWitnessFraming,
    /// The coinbase does not declare exactly one input.
    UnexpectedInputCount,
}

impl Display for Sv2StripBip141Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<StripBip141Error> for Sv2StripBip141Error {
    fn from(error: StripBip141Error) -> Self {
        match error {
            StripBip141Error::FailedToDeserializeCoinbaseVersion => {
                Self::FailedToDeserializeCoinbaseVersion
            }
            StripBip141Error::FailedToDeserializeCoinbaseInputs => {
                Self::FailedToDeserializeCoinbaseInputs
            }
            StripBip141Error::FailedToDeserializeCoinbaseOutputs => {
                Self::FailedToDeserializeCoinbaseOutputs
            }
            StripBip141Error::FailedToDeserializeCoinbaseLockTime => {
                Self::FailedToDeserializeCoinbaseLockTime
            }
            StripBip141Error::FailedToDeserializeCoinbaseWitness => {
                Self::FailedToDeserializeCoinbaseWitness
            }
            StripBip141Error::UnsupportedBip141Flag(flag) => Self::UnsupportedBip141Flag { flag },
            StripBip141Error::UnexpectedWitnessFraming => Self::UnexpectedWitnessFraming,
            StripBip141Error::UnexpectedInputCount => Self::UnexpectedInputCount,
        }
    }
}

/// Tries to strip the BIP141 marker, flag and witness data from the `coinbase_tx_prefix` and
/// `coinbase_tx_suffix` of a `NewExtendedMiningJob`.
///
/// This helps calculate the coinbase `txid` (instead of `wtxid`) for the merkle root, and it
/// is particularly helpful for translation to Sv1.
///
/// Returns nothing when the bytes carry no BIP141 marker and flag, whether they were already
/// stripped or the coinbase never had a witness (no witness commitment output): they can be
/// used as they are. Otherwise returns the stripped `coinbase_tx_prefix` and
/// `coinbase_tx_suffix`.
///
/// Fails with:
/// - `FailedToDeserializeCoinbaseInputs` when `coinbase_tx_prefix` is too short to contain
///   the marker and flag, or, when it carries them, the input count that follows;
/// - `UnsupportedBip141Flag` when `coinbase_tx_prefix` carries the BIP141 marker with a flag
///   other than the only currently defined value (`0x01`): other nonzero flags are reserved
///   for future serialization layouts whose witness section cannot be assumed to have the
///   fixed size stripped here;
/// - `UnexpectedInputCount` when `coinbase_tx_prefix` carries the BIP141 marker and flag but
///   does not declare exactly one input, as a coinbase does;
/// - `FailedToDeserializeCoinbaseLockTime` when a transaction with a BIP141 marker and flag
///   has a suffix too short to contain the lock time (less than 4 bytes), or
///   `FailedToDeserializeCoinbaseWitness` when the suffix is too short to contain the witness
///   data and lock time (4 to 37 bytes);
/// - `UnexpectedWitnessFraming` when the witness framing does not declare exactly one item of
///   32 bytes (the reserved value a coinbase carrying the witness commitment must have).
#[uniffi::export]
pub fn sv2_try_strip_bip141(
    coinbase_tx_prefix: Vec<u8>,
    coinbase_tx_suffix: Vec<u8>,
) -> Result<Option<Sv2CoinbaseTxPrefixAndSuffix>, Sv2StripBip141Error> {
    Ok(
        try_strip_bip141(&coinbase_tx_prefix, &coinbase_tx_suffix)?.map(
            |(coinbase_tx_prefix, coinbase_tx_suffix)| Sv2CoinbaseTxPrefixAndSuffix {
                coinbase_tx_prefix,
                coinbase_tx_suffix,
            },
        ),
    )
}
