use crate::channels::server::share_accounting::ShareValidationError;
use crate::messages::error::Sv2MessageError;
use channels_sv2::server::{
    error::{ExtendedChannelError, GroupChannelError, StandardChannelError},
    jobs::error::{JobFactoryError, StandardJobError},
};
use std::fmt::Display;

#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerExtendedChannelError {
    LockError,
    BadMaxTarget,
    InvalidNominalHashrate,
    RequestedMinExtranonceSizeTooLarge,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    FailedToCreateExtendedChannel,
    FailedToConsumeExtranoncePrefix,
    FailedToUpdateChannel,
    FailedToProcessNewTemplate,
    FailedToProcessNewPrevHash,
    FailedToProcessSetCustomMiningJob,
    FailedToProcessGroupChannelJob,
    /// The job handed to `on_group_channel_job` comes from a `SetCustomMiningJob`: it belongs
    /// to one extended channel, never to a group.
    InvalidJobOrigin,
    /// A group job advertises version rolling while the channel forbids it.
    GroupJobVersionRollingNotAllowed,
    ExtranoncePrefixTooLarge,
    MessageIsNotNewTemplate,
    MessageIsNotSetNewPrevHash,
    MessageIsNotSetCustomMiningJob,
    MessageIsNotSubmitSharesExtended,
    MessageIsNotNewExtendedMiningJob,
    MessageIsNotGroupChannelJob,
    /// A share was refused. `error_code` is the value to send in `SubmitShares.Error`, unset
    /// for a refusal that has none.
    ShareValidationFailed {
        error: ShareValidationError,
        error_code: Option<String>,
    },
    FailedToGetActiveJob,
    ScriptSigSizeTooLarge,
    /// No future job carries the job id.
    JobIdNotFound,
    ChainTipNotSet,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    BadChainTip,
    BadPrebuiltJob,
    FailedToProcessPrebuiltJob,
}

impl Display for Sv2ServerExtendedChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerStandardChannelError {
    FailedToCreateStandardChannel,
    InvalidNominalHashrate,
    FailedToConsumeExtranoncePrefix,
    BadMaxTarget,
    LockError,
    FailedToUpdateChannel,
    ExtranoncePrefixTooLarge,
    MessageIsNotNewTemplate,
    MessageIsNotSetNewPrevHash,
    MessageIsNotSubmitSharesStandard,
    MessageIsNotNewMiningJob,
    FailedToProcessNewPrevHash,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    FailedToProcessNewTemplate,
    /// A share was refused. `error_code` is the value to send in `SubmitShares.Error`, unset
    /// for a refusal that has none.
    ShareValidationFailed {
        error: ShareValidationError,
        error_code: Option<String>,
    },
    FailedToGetActiveJob,
    FailedToProcessGroupChannelJob,
    /// The job handed to `on_group_channel_job` comes from a `SetCustomMiningJob`: it belongs
    /// to one extended channel, never to a group.
    InvalidJobOrigin,
    /// The merkle root of a group job could not be computed for this channel.
    FailedToCalculateMerkleRoot,
    ScriptSigSizeTooLarge,
    /// No future job carries the job id.
    JobIdNotFound,
    ChainTipNotSet,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    BadChainTip,
    BadPrebuiltJob,
    FailedToProcessPrebuiltJob,
}

impl Display for Sv2ServerStandardChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

#[derive(Debug, uniffi::Error)]
pub enum Sv2ServerGroupChannelError {
    LockError,
    FailedToCreateGroupChannel,
    FailedToGetActiveJob,
    MessageIsNotNewExtendedMiningJob,
    MessageIsNotNewTemplate,
    MessageIsNotSetNewPrevHash,
    FailedToProcessNewTemplate,
    FailedToConvertMessage {
        error: Sv2MessageError,
    },
    FailedToProcessNewPrevHash,
    ScriptSigSizeTooLarge,
    /// No future job carries the job id.
    JobIdNotFound,
    ChainTipNotSet,
    /// An active job carries an `ntime_start` below the chain tip's.
    JobNtimeStartBelowChainTip,
    BadChainTip,
    BadPrebuiltJob,
    FailedToProcessPrebuiltJob,
}

impl Display for Sv2ServerGroupChannelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Sv2ServerExtendedChannelError {
    /// Maps the errors a crate documents on several functions, and `fallback` for the rest.
    pub(crate) fn from_inner(error: ExtendedChannelError, fallback: Self) -> Self {
        match error {
            ExtendedChannelError::JobIdNotFound => Self::JobIdNotFound,
            ExtendedChannelError::InvalidJobOrigin => Self::InvalidJobOrigin,
            ExtendedChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            ExtendedChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
            ExtendedChannelError::ScriptSigSizeTooLarge
            | ExtendedChannelError::JobFactoryError(JobFactoryError::ScriptSigSizeTooLarge) => {
                Self::ScriptSigSizeTooLarge
            }
            ExtendedChannelError::ExtranoncePrefixTooLarge => Self::ExtranoncePrefixTooLarge,
            ExtendedChannelError::GroupJobVersionRollingNotAllowed => {
                Self::GroupJobVersionRollingNotAllowed
            }
            ExtendedChannelError::InvalidTarget
            | ExtendedChannelError::OpenChannelInvalidMaxTarget(_)
            | ExtendedChannelError::UpdateChannelInvalidMaxTarget(_) => Self::BadMaxTarget,
            ExtendedChannelError::OpenChannelInvalidNominalHashrate(_)
            | ExtendedChannelError::UpdateChannelInvalidNominalHashrate(_) => {
                Self::InvalidNominalHashrate
            }
            ExtendedChannelError::RequestedMinExtranonceSizeTooLarge(_) => {
                Self::RequestedMinExtranonceSizeTooLarge
            }
            _ => fallback,
        }
    }
}

impl Sv2ServerStandardChannelError {
    /// Maps the errors a crate documents on several functions, and `fallback` for the rest.
    pub(crate) fn from_inner(error: StandardChannelError, fallback: Self) -> Self {
        match error {
            StandardChannelError::JobIdNotFound => Self::JobIdNotFound,
            StandardChannelError::StandardJobError(StandardJobError::InvalidJobOrigin) => {
                Self::InvalidJobOrigin
            }
            StandardChannelError::StandardJobError(
                StandardJobError::FailedToCalculateMerkleRoot,
            ) => Self::FailedToCalculateMerkleRoot,
            StandardChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            StandardChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
            StandardChannelError::ScriptSigSizeTooLarge
            | StandardChannelError::JobFactoryError(JobFactoryError::ScriptSigSizeTooLarge) => {
                Self::ScriptSigSizeTooLarge
            }
            StandardChannelError::ExtranoncePrefixTooLarge => Self::ExtranoncePrefixTooLarge,
            StandardChannelError::InvalidTarget
            | StandardChannelError::OpenChannelInvalidMaxTarget(_)
            | StandardChannelError::UpdateChannelInvalidMaxTarget(_) => Self::BadMaxTarget,
            StandardChannelError::OpenChannelInvalidNominalHashrate(_)
            | StandardChannelError::UpdateChannelInvalidNominalHashrate(_) => {
                Self::InvalidNominalHashrate
            }
            _ => fallback,
        }
    }
}

impl Sv2ServerGroupChannelError {
    /// Maps the errors a crate documents on several functions, and `fallback` for the rest.
    pub(crate) fn from_inner(error: GroupChannelError, fallback: Self) -> Self {
        match error {
            GroupChannelError::JobIdNotFound => Self::JobIdNotFound,
            GroupChannelError::ChainTipNotSet => Self::ChainTipNotSet,
            GroupChannelError::JobNtimeStartBelowChainTip => Self::JobNtimeStartBelowChainTip,
            GroupChannelError::ScriptSigSizeTooLarge
            | GroupChannelError::JobFactoryError(JobFactoryError::ScriptSigSizeTooLarge) => {
                Self::ScriptSigSizeTooLarge
            }
            _ => fallback,
        }
    }
}
