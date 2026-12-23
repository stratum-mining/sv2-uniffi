use crate::channels::client::share_accounting::Sv2ClientShareValidationError;
use crate::channels::client::ConvertError;
use crate::messages::error::Sv2MessageError;
use channels_sv2::{
    bip141::StripBip141Error,
    client::error::{ExtendedChannelError, GroupChannelError, StandardChannelError},
};
use std::fmt::Display;

/// Why the coinbase of a job could not be stripped of its BIP141 fields.
#[derive(Debug, uniffi::Enum)]
pub enum Sv2StripBip141Error {
    FailedToDeserializeCoinbaseVersion,
    FailedToDeserializeCoinbaseInputs,
    FailedToDeserializeCoinbaseOutputs,
    FailedToDeserializeCoinbaseLockTime,
    FailedToDeserializeCoinbaseWitness,
    /// The coinbase carries the BIP141 marker with a flag other than `0x01`.
    UnsupportedBip141Flag,
    /// The witness section does not frame exactly one item of 32 bytes.
    UnexpectedWitnessFraming,
    /// The coinbase does not declare exactly one input.
    UnexpectedInputCount,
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
            StripBip141Error::UnsupportedBip141Flag(_) => Self::UnsupportedBip141Flag,
            StripBip141Error::UnexpectedWitnessFraming => Self::UnexpectedWitnessFraming,
            StripBip141Error::UnexpectedInputCount => Self::UnexpectedInputCount,
        }
    }
}

#[derive(Debug, uniffi::Error)]
pub enum Sv2ClientExtendedChannelError {
    LockError,
    /// The target is zero.
    InvalidTarget,
    /// The target is not 32 bytes.
    BadTarget,
    /// The extranonce prefix object was already given to a channel.
    FailedToConsumeExtranoncePrefix,
    /// The extranonce prefix and the rollable extranonce exceed 32 bytes together.
    NewExtranoncePrefixTooLarge,
    /// No future job carries the job id.
    JobIdNotFound,
    FailedToTryToStripBip141 {
        error: Sv2StripBip141Error,
    },
    /// The crate's `FailedToSerializeToB064K`: a stripped coinbase prefix or suffix does not fit
    /// the field of the job message.
    FailedToSerializeToB064k,
    FailedToDeserializeCoinbaseOutputs,
    ChannelIdMismatch,
    RequestIdMismatch,
    NoChainTip,
    ChainTipMismatch,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    ScriptSigSizeTooLarge,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// A share was refused. `error_code` is the `SubmitShares.Error` code the crate gives the
    /// refusal, unset for one that has none.
    ShareValidationFailed {
        error: Sv2ClientShareValidationError,
        error_code: Option<String>,
    },
}

#[derive(Debug, uniffi::Error)]
pub enum Sv2ClientStandardChannelError {
    LockError,
    /// The target is zero.
    InvalidTarget,
    /// The target is not 32 bytes.
    BadTarget,
    /// The extranonce prefix object was already given to a channel.
    FailedToConsumeExtranoncePrefix,
    /// The extranonce prefix exceeds 32 bytes.
    NewExtranoncePrefixTooLarge,
    /// No future job carries the job id.
    JobIdNotFound,
    /// The coinbase of a group channel job is malformed, so it has no merkle root.
    InvalidCoinbase,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// A share was refused. `error_code` is the `SubmitShares.Error` code the crate gives the
    /// refusal, unset for one that has none.
    ShareValidationFailed {
        error: Sv2ClientShareValidationError,
        error_code: Option<String>,
    },
}

#[derive(Debug, uniffi::Error)]
pub enum Sv2ClientGroupChannelError {
    LockError,
    /// No future job carries the job id.
    JobIdNotFound,
    /// The full extranonce size of a joining channel is not the group's.
    FullExtranonceSizeMismatch,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
}

macro_rules! display_and_convert {
    ($error:ident) => {
        impl Display for $error {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{:?}", self)
            }
        }

        impl From<ConvertError> for $error {
            fn from(error: ConvertError) -> Self {
                match error {
                    ConvertError::Message(error) => Self::FailedToConvertMessage { error },
                    ConvertError::Mismatch => Self::MessageConversionMismatch,
                }
            }
        }
    };
}

display_and_convert!(Sv2ClientExtendedChannelError);
display_and_convert!(Sv2ClientStandardChannelError);
display_and_convert!(Sv2ClientGroupChannelError);

impl From<ExtendedChannelError> for Sv2ClientExtendedChannelError {
    fn from(error: ExtendedChannelError) -> Self {
        match error {
            ExtendedChannelError::NewExtranoncePrefixTooLarge => Self::NewExtranoncePrefixTooLarge,
            ExtendedChannelError::InvalidTarget => Self::InvalidTarget,
            ExtendedChannelError::JobIdNotFound => Self::JobIdNotFound,
            ExtendedChannelError::FailedToTryToStripBip141(error) => {
                Self::FailedToTryToStripBip141 {
                    error: error.into(),
                }
            }
            ExtendedChannelError::FailedToSerializeToB064K => Self::FailedToSerializeToB064k,
            ExtendedChannelError::FailedToDeserializeCoinbaseOutputs => {
                Self::FailedToDeserializeCoinbaseOutputs
            }
            ExtendedChannelError::ChannelIdMismatch => Self::ChannelIdMismatch,
            ExtendedChannelError::RequestIdMismatch => Self::RequestIdMismatch,
            ExtendedChannelError::NoChainTip => Self::NoChainTip,
            ExtendedChannelError::ChainTipMismatch => Self::ChainTipMismatch,
            ExtendedChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
            ExtendedChannelError::ScriptSigSizeTooLarge => Self::ScriptSigSizeTooLarge,
        }
    }
}

impl From<StandardChannelError> for Sv2ClientStandardChannelError {
    fn from(error: StandardChannelError) -> Self {
        match error {
            StandardChannelError::JobIdNotFound => Self::JobIdNotFound,
            StandardChannelError::NewExtranoncePrefixTooLarge => Self::NewExtranoncePrefixTooLarge,
            StandardChannelError::InvalidTarget => Self::InvalidTarget,
            StandardChannelError::InvalidCoinbase => Self::InvalidCoinbase,
            StandardChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
        }
    }
}

impl From<GroupChannelError> for Sv2ClientGroupChannelError {
    fn from(error: GroupChannelError) -> Self {
        match error {
            GroupChannelError::JobIdNotFound => Self::JobIdNotFound,
            GroupChannelError::FullExtranonceSizeMismatch => Self::FullExtranonceSizeMismatch,
        }
    }
}
