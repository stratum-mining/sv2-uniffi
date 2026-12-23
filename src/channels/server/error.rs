use crate::channels::server::jobs::error::{Sv2JobFactoryError, Sv2StandardJobError};
use crate::channels::server::share_accounting::ShareValidationError;
use crate::messages::error::Sv2MessageError;
use channels_sv2::server::error::{ExtendedChannelError, GroupChannelError, StandardChannelError};
use std::fmt::Display;

/// The errors of the crate's server `ExtendedChannelError`, under the same names, and what the
/// wrapper fails with itself.
///
/// A variant with an `error_code` carries the value for the `error_code` field of the
/// protocol's error message (`OpenMiningChannel.Error`, `UpdateChannel.Error`). The crate
/// documents that its other variants should lead to a client disconnection or an application
/// shutdown.
#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerExtendedChannelError {
    LockError,
    /// A target is not 32 bytes.
    BadMaxTarget,
    /// The extranonce prefix object was already given to a channel, or was built with
    /// `from_wire`.
    FailedToConsumeExtranoncePrefix,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    /// A field of a prebuilt job does not fit the `NewExtendedMiningJob` field it stands for.
    BadPrebuiltJob,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// The channel has no active job.
    FailedToGetActiveJob,
    /// A share was refused. `error_code` is the value to send in `SubmitShares.Error`, unset
    /// for a refusal that has none.
    ShareValidationFailed {
        error: ShareValidationError,
        error_code: Option<String>,
    },
    OpenChannelInvalidNominalHashrate {
        error_code: String,
    },
    UpdateChannelInvalidNominalHashrate {
        error_code: String,
    },
    /// The requested `max_target` is zero.
    OpenChannelInvalidMaxTarget {
        error_code: String,
    },
    /// The requested `max_target` is zero; the channel is left unchanged.
    UpdateChannelInvalidMaxTarget {
        error_code: String,
    },
    /// A target handed to `set_target` is zero or above the `max_target` most recently accepted
    /// for the channel; the channel is left unchanged.
    InvalidTarget,
    RequestedMinExtranonceSizeTooLarge {
        error_code: String,
    },
    JobFactoryError {
        error: Sv2JobFactoryError,
    },
    ChainTipNotSet,
    TemplateIdNotFound,
    /// No future job carries the job id.
    JobIdNotFound,
    ExtranoncePrefixTooLarge,
    ScriptSigSizeTooLarge,
    /// The job handed to `on_group_channel_job` comes from a `SetCustomMiningJob`: it belongs
    /// to one extended channel, never to a group.
    InvalidJobOrigin,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    /// A group job advertises version rolling while the channel forbids it.
    GroupJobVersionRollingNotAllowed,
}

/// The errors of the crate's server `StandardChannelError`, under the same names, and what the
/// wrapper fails with itself.
///
/// A variant with an `error_code` carries the value for the `error_code` field of the
/// protocol's error message (`OpenMiningChannel.Error`, `UpdateChannel.Error`). The crate
/// documents that its other variants should lead to a client disconnection or an application
/// shutdown.
#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerStandardChannelError {
    LockError,
    /// A target is not 32 bytes.
    BadMaxTarget,
    /// The extranonce prefix object was already given to a channel, or was built with
    /// `from_wire`.
    FailedToConsumeExtranoncePrefix,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    /// A field of a prebuilt job does not fit the `NewExtendedMiningJob` field it stands for.
    BadPrebuiltJob,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// The channel has no active job.
    FailedToGetActiveJob,
    /// A share was refused. `error_code` is the value to send in `SubmitShares.Error`, unset
    /// for a refusal that has none.
    ShareValidationFailed {
        error: ShareValidationError,
        error_code: Option<String>,
    },
    OpenChannelInvalidNominalHashrate {
        error_code: String,
    },
    UpdateChannelInvalidNominalHashrate {
        error_code: String,
    },
    /// The requested `max_target` is zero.
    OpenChannelInvalidMaxTarget {
        error_code: String,
    },
    /// The requested `max_target` is zero; the channel is left unchanged.
    UpdateChannelInvalidMaxTarget {
        error_code: String,
    },
    /// A target handed to `set_target` is zero or above the `max_target` most recently accepted
    /// for the channel; the channel is left unchanged.
    InvalidTarget,
    TemplateIdNotFound,
    /// No future job carries the job id.
    JobIdNotFound,
    ExtranoncePrefixTooLarge,
    JobFactoryError {
        error: Sv2JobFactoryError,
    },
    ChainTipNotSet,
    /// A group job could not be turned into this channel's standard job, see
    /// `on_group_channel_job`.
    StandardJobError {
        error: Sv2StandardJobError,
    },
    ScriptSigSizeTooLarge,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
}

/// The errors of the crate's server `GroupChannelError`, under the same names, and what the
/// wrapper fails with itself.
#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerGroupChannelError {
    LockError,
    /// The `prev_hash` of a chain tip is not 32 bytes.
    BadChainTip,
    /// A field of a prebuilt job does not fit the `NewExtendedMiningJob` field it stands for.
    BadPrebuiltJob,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    /// A message conversion gave back a message of another kind than it was given.
    MessageConversionMismatch,
    /// The group channel has no active job.
    FailedToGetActiveJob,
    /// The full extranonce size of a joining channel is not the group's.
    FullExtranonceSizeMismatch,
    ChainTipNotSet,
    TemplateIdNotFound,
    /// No future job carries the job id.
    JobIdNotFound,
    JobFactoryError {
        error: Sv2JobFactoryError,
    },
    ScriptSigSizeTooLarge,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
}

macro_rules! display {
    ($error:ident) => {
        impl Display for $error {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{:?}", self)
            }
        }
    };
}

display!(Sv2ServerExtendedChannelError);
display!(Sv2ServerStandardChannelError);
display!(Sv2ServerGroupChannelError);

impl From<ExtendedChannelError> for Sv2ServerExtendedChannelError {
    fn from(error: ExtendedChannelError) -> Self {
        match error {
            ExtendedChannelError::OpenChannelInvalidNominalHashrate(error_code) => {
                Self::OpenChannelInvalidNominalHashrate {
                    error_code: error_code.to_string(),
                }
            }
            ExtendedChannelError::UpdateChannelInvalidNominalHashrate(error_code) => {
                Self::UpdateChannelInvalidNominalHashrate {
                    error_code: error_code.to_string(),
                }
            }
            ExtendedChannelError::OpenChannelInvalidMaxTarget(error_code) => {
                Self::OpenChannelInvalidMaxTarget {
                    error_code: error_code.to_string(),
                }
            }
            ExtendedChannelError::UpdateChannelInvalidMaxTarget(error_code) => {
                Self::UpdateChannelInvalidMaxTarget {
                    error_code: error_code.to_string(),
                }
            }
            ExtendedChannelError::InvalidTarget => Self::InvalidTarget,
            ExtendedChannelError::RequestedMinExtranonceSizeTooLarge(error_code) => {
                Self::RequestedMinExtranonceSizeTooLarge {
                    error_code: error_code.to_string(),
                }
            }
            ExtendedChannelError::JobFactoryError(error) => Self::JobFactoryError {
                error: error.into(),
            },
            ExtendedChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            ExtendedChannelError::TemplateIdNotFound => Self::TemplateIdNotFound,
            ExtendedChannelError::JobIdNotFound => Self::JobIdNotFound,
            ExtendedChannelError::ExtranoncePrefixTooLarge => Self::ExtranoncePrefixTooLarge,
            ExtendedChannelError::ScriptSigSizeTooLarge => Self::ScriptSigSizeTooLarge,
            ExtendedChannelError::InvalidJobOrigin => Self::InvalidJobOrigin,
            ExtendedChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
            ExtendedChannelError::GroupJobVersionRollingNotAllowed => {
                Self::GroupJobVersionRollingNotAllowed
            }
        }
    }
}

impl From<StandardChannelError> for Sv2ServerStandardChannelError {
    fn from(error: StandardChannelError) -> Self {
        match error {
            StandardChannelError::OpenChannelInvalidNominalHashrate(error_code) => {
                Self::OpenChannelInvalidNominalHashrate {
                    error_code: error_code.to_string(),
                }
            }
            StandardChannelError::UpdateChannelInvalidNominalHashrate(error_code) => {
                Self::UpdateChannelInvalidNominalHashrate {
                    error_code: error_code.to_string(),
                }
            }
            StandardChannelError::OpenChannelInvalidMaxTarget(error_code) => {
                Self::OpenChannelInvalidMaxTarget {
                    error_code: error_code.to_string(),
                }
            }
            StandardChannelError::UpdateChannelInvalidMaxTarget(error_code) => {
                Self::UpdateChannelInvalidMaxTarget {
                    error_code: error_code.to_string(),
                }
            }
            StandardChannelError::InvalidTarget => Self::InvalidTarget,
            StandardChannelError::TemplateIdNotFound => Self::TemplateIdNotFound,
            StandardChannelError::JobIdNotFound => Self::JobIdNotFound,
            StandardChannelError::ExtranoncePrefixTooLarge => Self::ExtranoncePrefixTooLarge,
            StandardChannelError::JobFactoryError(error) => Self::JobFactoryError {
                error: error.into(),
            },
            StandardChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            StandardChannelError::StandardJobError(error) => Self::StandardJobError {
                error: error.into(),
            },
            StandardChannelError::ScriptSigSizeTooLarge => Self::ScriptSigSizeTooLarge,
            StandardChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
        }
    }
}

impl From<GroupChannelError> for Sv2ServerGroupChannelError {
    fn from(error: GroupChannelError) -> Self {
        match error {
            GroupChannelError::FullExtranonceSizeMismatch => Self::FullExtranonceSizeMismatch,
            GroupChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            GroupChannelError::TemplateIdNotFound => Self::TemplateIdNotFound,
            GroupChannelError::JobIdNotFound => Self::JobIdNotFound,
            GroupChannelError::JobFactoryError(error) => Self::JobFactoryError {
                error: error.into(),
            },
            GroupChannelError::ScriptSigSizeTooLarge => Self::ScriptSigSizeTooLarge,
            GroupChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
        }
    }
}
