use crate::channels::server::jobs::MessageConversionError;
use crate::messages::error::Sv2MessageError;
use channels_sv2::server::jobs::error::{ExtendedJobError, JobFactoryError, StandardJobError};
use std::fmt::Display;

/// The errors of the crate's `ExtendedJobError`, and what the wrapper of an extended job fails
/// with itself: `LockError`, `FailedToConvertMessage` and `MessageConversionMismatch`.
#[derive(Debug, uniffi::Error)]
pub enum Sv2ExtendedJobError {
    LockError,
    /// A message handed over has a field that does not fit the protocol's field.
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    FailedToDeserializeCoinbase,
    FailedToDeserializeCoinbaseOutputs,
    CoinbaseInputCountMismatch,
    FailedToSerializeCoinbaseOutputs,
    FailedToSerializeCoinbasePrefix,
    FutureJobNotAllowed,
    InvalidNtimeStart,
}

impl Display for Sv2ExtendedJobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<ExtendedJobError> for Sv2ExtendedJobError {
    fn from(error: ExtendedJobError) -> Self {
        match error {
            ExtendedJobError::FailedToDeserializeCoinbase => Self::FailedToDeserializeCoinbase,
            ExtendedJobError::FailedToDeserializeCoinbaseOutputs => {
                Self::FailedToDeserializeCoinbaseOutputs
            }
            ExtendedJobError::CoinbaseInputCountMismatch => Self::CoinbaseInputCountMismatch,
            ExtendedJobError::FailedToSerializeCoinbaseOutputs => {
                Self::FailedToSerializeCoinbaseOutputs
            }
            ExtendedJobError::FailedToSerializeCoinbasePrefix => {
                Self::FailedToSerializeCoinbasePrefix
            }
            ExtendedJobError::FutureJobNotAllowed => Self::FutureJobNotAllowed,
            ExtendedJobError::InvalidNtimeStart => Self::InvalidNtimeStart,
        }
    }
}

/// The errors of the crate's `StandardJobError`, and what the wrapper of a standard job fails
/// with itself: `LockError`, `FailedToConvertMessage` and `MessageConversionMismatch`.
#[derive(Debug, uniffi::Error)]
pub enum Sv2StandardJobError {
    LockError,
    /// A message handed over has a field that does not fit the protocol's field.
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    FailedToDeserializeCoinbaseOutputs,
    /// The job comes from a `SetCustomMiningJob`: it belongs to one extended channel, never to
    /// a group.
    InvalidJobOrigin,
    /// The coinbase of the job is not a coinbase transaction once the extranonce prefix is put
    /// in it, so it has no merkle root.
    FailedToCalculateMerkleRoot,
}

impl Display for Sv2StandardJobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<StandardJobError> for Sv2StandardJobError {
    fn from(error: StandardJobError) -> Self {
        match error {
            StandardJobError::FailedToDeserializeCoinbaseOutputs => {
                Self::FailedToDeserializeCoinbaseOutputs
            }
            StandardJobError::InvalidJobOrigin => Self::InvalidJobOrigin,
            StandardJobError::FailedToCalculateMerkleRoot => Self::FailedToCalculateMerkleRoot,
        }
    }
}

/// The errors of the crate's `JobFactoryError`: why a channel, or a `Sv2JobFactory`, could not
/// build a job from a template, a custom job or a prebuilt job. A `Sv2JobFactory` also fails
/// with what its wrapper cannot hand to the crate: `LockError`, `FailedToConvertMessage`,
/// `MessageConversionMismatch`, `BadChainTip`, `BadPrebuiltJob` and `BadToken`.
#[derive(Debug, uniffi::Error)]
pub enum Sv2JobFactoryError {
    LockError,
    /// A message handed over has a field that does not fit the protocol's field.
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    /// A field of a prebuilt job does not fit the `NewExtendedMiningJob` field it stands for.
    BadPrebuiltJob,
    /// A mining job token is longer than 255 bytes.
    BadToken,
    FailedToStripBip141,
    FailedToSerializeCoinbaseOutputs,
    FailedToSerializeCoinbasePrefix,
    InvalidTemplate {
        reason: String,
    },
    DeserializeCoinbaseOutputsError,
    CoinbaseTxPrefixError,
    CoinbaseTxSuffixError,
    CoinbaseOutputsSumOverflow,
    InvalidCoinbaseOutputsSum,
    ChainTipRequired,
    /// The assembled coinbase `scriptSig` would exceed the size Bitcoin consensus allows.
    ScriptSigSizeTooLarge,
    /// The bytes of a prebuilt job around a zero-filled extranonce slot do not deserialize as
    /// a coinbase transaction, so no merkle root can be computed from them.
    InvalidPrebuiltCoinbase,
}

impl Display for Sv2JobFactoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<JobFactoryError> for Sv2JobFactoryError {
    fn from(error: JobFactoryError) -> Self {
        match error {
            JobFactoryError::FailedToStripBip141 => Self::FailedToStripBip141,
            JobFactoryError::FailedToSerializeCoinbaseOutputs => {
                Self::FailedToSerializeCoinbaseOutputs
            }
            JobFactoryError::FailedToSerializeCoinbasePrefix => {
                Self::FailedToSerializeCoinbasePrefix
            }
            JobFactoryError::InvalidTemplate(reason) => Self::InvalidTemplate { reason },
            JobFactoryError::DeserializeCoinbaseOutputsError => {
                Self::DeserializeCoinbaseOutputsError
            }
            JobFactoryError::CoinbaseTxPrefixError => Self::CoinbaseTxPrefixError,
            JobFactoryError::CoinbaseTxSuffixError => Self::CoinbaseTxSuffixError,
            JobFactoryError::CoinbaseOutputsSumOverflow => Self::CoinbaseOutputsSumOverflow,
            JobFactoryError::InvalidCoinbaseOutputsSum => Self::InvalidCoinbaseOutputsSum,
            JobFactoryError::ChainTipRequired => Self::ChainTipRequired,
            JobFactoryError::ScriptSigSizeTooLarge => Self::ScriptSigSizeTooLarge,
            JobFactoryError::InvalidPrebuiltCoinbase => Self::InvalidPrebuiltCoinbase,
        }
    }
}

macro_rules! from_message_conversion_error {
    ($error:ident) => {
        impl From<MessageConversionError> for $error {
            fn from(error: MessageConversionError) -> Self {
                match error {
                    MessageConversionError::Failed(error) => Self::FailedToConvertMessage { error },
                    MessageConversionError::Mismatch => Self::MessageConversionMismatch,
                }
            }
        }
    };
}

from_message_conversion_error!(Sv2ExtendedJobError);
from_message_conversion_error!(Sv2StandardJobError);
from_message_conversion_error!(Sv2JobFactoryError);
