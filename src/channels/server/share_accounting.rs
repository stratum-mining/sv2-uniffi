use channels_sv2::server::share_accounting::{
    ShareAccounting as InnerShareAccounting, ShareValidationError as InnerShareValidationError,
    ShareValidationResult as InnerShareValidationResult,
};
use std::fmt::Display;

#[derive(uniffi::Enum)]
pub enum ShareValidationResult {
    Valid {
        share_hash: Vec<u8>,
    },
    BlockFound {
        share_hash: Vec<u8>,
        template_id: Option<u64>,
        coinbase: Vec<u8>,
    },
}

/// Why a share was refused.
///
/// The error that carries it also carries the `error_code` to send in `SubmitShares.Error`,
/// for the variants that have one. `NoChainTip` and `SeenSharesBudgetExhausted` have none and
/// should lead to closing the channel or the connection.
#[derive(uniffi::Enum, Debug)]
pub enum ShareValidationError {
    Invalid,
    Stale,
    InvalidJobId,
    DoesNotMeetTarget,
    VersionRollingNotAllowed,
    DuplicateShare,
    NoChainTip,
    BadExtranonceSize,
    /// The channel remembers as many accepted shares as its budget allows: the application
    /// should close the channel. The budget is far above what a channel at its expected share
    /// rate accepts while its chain tips last a usual time; it can be reached where the tips the
    /// channel remembers span much longer, as on a test network or an idle chain.
    SeenSharesBudgetExhausted,
}

impl Display for ShareValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<InnerShareValidationResult> for ShareValidationResult {
    fn from(result: InnerShareValidationResult) -> Self {
        match result {
            InnerShareValidationResult::Valid(share_hash) => Self::Valid {
                share_hash: share_hash[..].to_vec(),
            },
            InnerShareValidationResult::BlockFound(share_hash, template_id, coinbase) => {
                Self::BlockFound {
                    share_hash: share_hash[..].to_vec(),
                    template_id,
                    coinbase,
                }
            }
        }
    }
}

impl ShareValidationError {
    /// The variant for a crate error, and the `SubmitShares.Error` code the crate gives it.
    pub(crate) fn from_inner(error: InnerShareValidationError) -> (Self, Option<String>) {
        let (error, error_code) = match error {
            InnerShareValidationError::Invalid(e) => (Self::Invalid, Some(e)),
            InnerShareValidationError::Stale(e) => (Self::Stale, Some(e)),
            InnerShareValidationError::InvalidJobId(e) => (Self::InvalidJobId, Some(e)),
            InnerShareValidationError::DoesNotMeetTarget(e) => (Self::DoesNotMeetTarget, Some(e)),
            InnerShareValidationError::VersionRollingNotAllowed(e) => {
                (Self::VersionRollingNotAllowed, Some(e))
            }
            InnerShareValidationError::DuplicateShare(e) => (Self::DuplicateShare, Some(e)),
            InnerShareValidationError::BadExtranonceSize(e) => (Self::BadExtranonceSize, Some(e)),
            InnerShareValidationError::NoChainTip => (Self::NoChainTip, None),
            InnerShareValidationError::SeenSharesBudgetExhausted => {
                (Self::SeenSharesBudgetExhausted, None)
            }
        };
        (error, error_code.map(str::to_string))
    }
}

#[derive(uniffi::Object, Clone, Debug)]
pub struct ShareAccounting {
    inner: InnerShareAccounting,
}

impl ShareAccounting {
    pub fn from_inner(inner: InnerShareAccounting) -> Self {
        Self { inner }
    }
}

#[uniffi::export]
impl ShareAccounting {
    pub fn get_last_share_sequence_number(&self) -> u32 {
        self.inner.get_last_share_sequence_number()
    }

    pub fn get_shares_accepted(&self) -> u32 {
        self.inner.get_shares_accepted()
    }

    pub fn get_share_work_sum(&self) -> f64 {
        self.inner.get_share_work_sum()
    }

    pub fn get_last_batch_accepted(&self) -> u32 {
        self.inner.get_last_batch_accepted()
    }

    /// Returns the sum of the work of the shares in the last batch, for `SubmitShares.Success`:
    /// a whole number, the fraction of the sum is dropped.
    pub fn get_last_batch_work_sum(&self) -> u64 {
        self.inner.get_last_batch_work_sum()
    }

    pub fn get_share_batch_size(&self) -> u64 {
        self.inner.get_share_batch_size() as u64
    }

    pub fn should_acknowledge(&self) -> bool {
        self.inner.should_acknowledge()
    }

    pub fn get_best_diff(&self) -> f64 {
        self.inner.get_best_diff()
    }

    pub fn get_blocks_found(&self) -> u32 {
        self.inner.get_blocks_found()
    }
}
