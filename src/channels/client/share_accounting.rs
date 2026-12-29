use crate::channels::server::share_accounting::RejectedShares;
use bitcoin::hashes::{sha256d::Hash, Hash as _};
use channels_sv2::client::share_accounting::{
    ShareAccounting, ShareValidationError, ShareValidationResult,
};
use std::fmt::Display;

/// A share a client channel validated, with its hash.
#[derive(uniffi::Enum)]
pub enum Sv2ClientShareValidationResult {
    Valid { share_hash: Vec<u8> },
    BlockFound { share_hash: Vec<u8> },
}

impl From<ShareValidationResult> for Sv2ClientShareValidationResult {
    fn from(result: ShareValidationResult) -> Self {
        match result {
            ShareValidationResult::Valid(share_hash) => Self::Valid {
                share_hash: share_hash[..].to_vec(),
            },
            ShareValidationResult::BlockFound(share_hash) => Self::BlockFound {
                share_hash: share_hash[..].to_vec(),
            },
        }
    }
}

/// Why a client channel refused a share.
///
/// The error that carries it also carries the `SubmitShares.Error` code the crate gives the
/// refusal. `NoChainTip` has none and should lead to closing the connection or shutting the
/// application down.
#[derive(uniffi::Enum, Debug)]
pub enum Sv2ClientShareValidationError {
    Invalid,
    Stale,
    InvalidJobId,
    DoesNotMeetTarget,
    VersionRollingNotAllowed,
    DuplicateShare,
    BadExtranonceSize,
    NoChainTip,
}

impl Display for Sv2ClientShareValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl Sv2ClientShareValidationError {
    /// The variant for a crate error, and the `SubmitShares.Error` code the crate gives it.
    pub(crate) fn from_inner(error: ShareValidationError) -> (Self, Option<String>) {
        let (error, error_code) = match error {
            ShareValidationError::Invalid(e) => (Self::Invalid, Some(e)),
            ShareValidationError::Stale(e) => (Self::Stale, Some(e)),
            ShareValidationError::InvalidJobId(e) => (Self::InvalidJobId, Some(e)),
            ShareValidationError::DoesNotMeetTarget(e) => (Self::DoesNotMeetTarget, Some(e)),
            ShareValidationError::VersionRollingNotAllowed(e) => {
                (Self::VersionRollingNotAllowed, Some(e))
            }
            ShareValidationError::DuplicateShare(e) => (Self::DuplicateShare, Some(e)),
            ShareValidationError::BadExtranonceSize(e) => (Self::BadExtranonceSize, Some(e)),
            ShareValidationError::NoChainTip => (Self::NoChainTip, None),
        };
        (error, error_code.map(str::to_string))
    }
}

/// The share accounting of a client channel, as it was when the channel was asked for it.
///
/// A share the channel validates counts as validated; it counts as acknowledged or rejected
/// only once the application reports the upstream's answer to the channel, with
/// `on_share_acknowledgement` and `on_share_rejection`.
#[derive(uniffi::Object, Clone, Debug)]
pub struct Sv2ClientShareAccounting {
    inner: ShareAccounting,
}

impl Sv2ClientShareAccounting {
    pub(crate) fn from_inner(inner: ShareAccounting) -> Self {
        Self { inner }
    }
}

#[uniffi::export]
impl Sv2ClientShareAccounting {
    /// The sequence number of the last share the channel validated.
    pub fn get_last_share_sequence_number(&self) -> u32 {
        self.inner.get_last_share_sequence_number()
    }

    /// The shares the upstream acknowledged, as reported to `on_share_acknowledgement`.
    pub fn get_acknowledged_shares(&self) -> u32 {
        self.inner.get_acknowledged_shares()
    }

    /// The shares the channel validated.
    pub fn get_validated_shares(&self) -> u32 {
        self.inner.get_validated_shares()
    }

    /// The shares rejected with one `SubmitShares.Error` code. Only the codes the crate knows
    /// are counted under their own name, the others under `unknown`.
    pub fn get_rejected_shares_error_count(&self, error_code: String) -> u32 {
        self.inner.get_rejected_shares_error_count(&error_code)
    }

    /// The total number of shares reported to `on_share_rejection`.
    pub fn get_rejected_shares_count(&self) -> u32 {
        self.inner.get_rejected_shares_count()
    }

    /// The rejected shares by `SubmitShares.Error` code: the codes the crate knows, and
    /// `unknown` for the others.
    pub fn get_rejected_shares(&self) -> Vec<RejectedShares> {
        self.inner
            .get_rejected_shares()
            .map(|(error_code, count)| RejectedShares {
                error_code: error_code.to_string(),
                count,
            })
            .collect()
    }

    /// The sum of the work the upstream acknowledged, as reported to
    /// `on_share_acknowledgement`.
    pub fn get_acknowledged_work_sum(&self) -> u64 {
        self.inner.get_acknowledged_work_sum()
    }

    /// The sum of the work of the shares the channel validated: the difficulty of its job's
    /// target for each, or the network difficulty for a block that misses the job target.
    pub fn get_validated_work_sum(&self) -> f64 {
        self.inner.get_validated_work_sum()
    }

    /// Whether a share of this hash (32 bytes, as `validate_share` returns it) is among the
    /// validated shares the channel remembers: at most 4096, oldest dropped first, under the
    /// current `prev_hash` and the 3 left before it. A hash that is not 32 bytes was never
    /// validated, so the answer for one is `false`.
    pub fn is_share_seen(&self, share_hash: Vec<u8>) -> bool {
        Hash::from_slice(&share_hash)
            .map(|share_hash| self.inner.is_share_seen(share_hash))
            .unwrap_or(false)
    }

    /// The highest difficulty among the shares the channel validated.
    pub fn get_best_diff(&self) -> f64 {
        self.inner.get_best_diff()
    }

    /// The blocks found among the shares the channel validated.
    pub fn get_blocks_found(&self) -> u32 {
        self.inner.get_blocks_found()
    }
}
