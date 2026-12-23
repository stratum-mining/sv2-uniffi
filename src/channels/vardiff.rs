//! The variable difficulty state of `channels_sv2::vardiff`.

use crate::channels::client::target_from_le_bytes;
use channels_sv2::{vardiff::error::VardiffError, Vardiff, VardiffState};
use std::fmt::Display;
use std::sync::{Mutex, MutexGuard};

/// The errors of the crate's `VardiffError`, under the same names, and what the wrapper of
/// `Sv2VardiffState` fails with itself: `LockError` and `InvalidTarget`.
#[derive(Debug, uniffi::Error)]
pub enum Sv2VardiffError {
    LockError,
    /// The target is not 32 bytes.
    InvalidTarget,
    /// Failed to convert hashrate to a target.
    HashrateToTargetError {
        reason: String,
    },
    /// Failed to convert target to a hashrate.
    TargetToHashrateError {
        reason: String,
    },
    /// The system clock reads a time before the Unix epoch.
    TimeError {
        reason: String,
    },
}

impl Display for Sv2VardiffError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<VardiffError> for Sv2VardiffError {
    fn from(error: VardiffError) -> Self {
        match error {
            VardiffError::HashrateToTargetError(reason) => Self::HashrateToTargetError { reason },
            VardiffError::TargetToHashrateError(reason) => Self::TargetToHashrateError { reason },
            VardiffError::TimeError(error) => Self::TimeError {
                reason: error.to_string(),
            },
        }
    }
}

/// The variable difficulty state of one channel, the crate's `VardiffState` with the methods
/// of its `Vardiff` trait: it counts the shares received since the last update and, from how
/// many arrived in how long, estimates the hashrate the channel's target should be set for.
#[derive(uniffi::Object)]
pub struct Sv2VardiffState {
    inner: Mutex<VardiffState>,
}

impl Sv2VardiffState {
    fn lock(&self) -> Result<MutexGuard<'_, VardiffState>, Sv2VardiffError> {
        self.inner.lock().map_err(|_| Sv2VardiffError::LockError)
    }
}

#[uniffi::export]
impl Sv2VardiffState {
    /// Creates the state with the default minimum hashrate of 1 H/s, no share counted and the
    /// current time as the time of the last update.
    #[uniffi::constructor]
    pub fn new() -> Result<Self, Sv2VardiffError> {
        Ok(Self {
            inner: Mutex::new(VardiffState::new()?),
        })
    }

    /// Creates the state with `min_allowed_hashrate` (H/s) as the lowest hashrate
    /// `try_vardiff` returns. A value that is not finite or not above zero falls back to the
    /// default of 1 H/s.
    #[uniffi::constructor]
    pub fn new_with_min(min_allowed_hashrate: f32) -> Result<Self, Sv2VardiffError> {
        Ok(Self {
            inner: Mutex::new(VardiffState::new_with_min(min_allowed_hashrate)?),
        })
    }

    /// Sets the count of shares since the last update.
    pub fn set_shares_since_last_update(
        &self,
        shares_since_last_update: u32,
    ) -> Result<(), Sv2VardiffError> {
        self.lock()?
            .set_shares_since_last_update(shares_since_last_update);
        Ok(())
    }

    /// Sets the minimum hashrate (H/s), which the crate keeps in a public field and does not
    /// check when it is set: `try_vardiff` uses the default of 1 H/s in place of a value that
    /// is not finite or not above zero, while `min_allowed_hashrate` returns the value as set.
    pub fn set_min_allowed_hashrate(
        &self,
        min_allowed_hashrate: f32,
    ) -> Result<(), Sv2VardiffError> {
        self.lock()?.min_allowed_hashrate = min_allowed_hashrate;
        Ok(())
    }

    /// The Unix timestamp, in seconds, of the last update.
    pub fn last_update_timestamp(&self) -> Result<u64, Sv2VardiffError> {
        Ok(self.lock()?.last_update_timestamp())
    }

    /// The count of shares since the last update.
    pub fn shares_since_last_update(&self) -> Result<u32, Sv2VardiffError> {
        Ok(self.lock()?.shares_since_last_update())
    }

    /// The minimum allowed hashrate (H/s).
    pub fn min_allowed_hashrate(&self) -> Result<f32, Sv2VardiffError> {
        Ok(self.lock()?.min_allowed_hashrate())
    }

    /// Sets the Unix timestamp, in seconds, of the last update.
    pub fn set_timestamp_of_last_update(&self, timestamp: u64) -> Result<(), Sv2VardiffError> {
        self.lock()?.set_timestamp_of_last_update(timestamp);
        Ok(())
    }

    /// Adds one to the count of shares since the last update.
    ///
    /// The crate adds without a check, so the count must be below 4294967295 (reachable only
    /// through `set_shares_since_last_update`): past it the count wraps to 0 in a library
    /// built without overflow checks, and the call fails with an internal error that leaves
    /// the object answering `LockError` in one built with them
    /// (stratum-mining/stratum#2584).
    pub fn increment_shares_since_last_update(&self) -> Result<(), Sv2VardiffError> {
        self.lock()?.increment_shares_since_last_update();
        Ok(())
    }

    /// Sets the count of shares to zero and the time of the last update to now.
    pub fn reset_counter(&self) -> Result<(), Sv2VardiffError> {
        Ok(self.lock()?.reset_counter()?)
    }

    /// Checks the share rate since the last update and returns the new hashrate estimate
    /// (H/s) when the channel should be updated to it, or nothing when it should not.
    ///
    /// `hashrate` is the channel's current hashrate estimate (H/s), `target` its current
    /// target (32 bytes, little-endian) and `shares_per_minute` the share rate the channel
    /// aims at. The shares counted since the last update, over the time passed since then,
    /// give the realized share rate, and that rate with `target` gives the new estimate as
    /// `sv2_hash_rate_from_target` computes it. When that computation fails, as it does with
    /// no share counted, the estimate is `hashrate` multiplied by the realized share rate and
    /// divided by `shares_per_minute`.
    ///
    /// Nothing is returned when 15 seconds or less have passed since the last update, or when
    /// the new estimate is not far enough from `hashrate` for the time passed: a deviation of
    /// 100% always is, one of 60% after 60 seconds, 50% after 120, 45% after 180, 30% after
    /// 240 and 15% after 300. When the last update lies in the future (the clock stepped
    /// backwards) the counter is reset and nothing is returned.
    ///
    /// When an estimate is returned, the counter was reset as by `reset_counter`. The
    /// estimate is never below the minimum allowed hashrate. With no share counted it is
    /// `hashrate` divided by 1.5, 2 or 3 (up to 30 seconds passed, less than 60, or more),
    /// and one more than 1000% away from `hashrate` is `hashrate` multiplied by 10, 5 or 3
    /// for the same spans. A `hashrate` below the minimum, or not finite, is taken as the
    /// minimum.
    ///
    /// Fails with `InvalidTarget` for a target that is not 32 bytes, and with `TimeError`
    /// when the system clock reads a time before the Unix epoch.
    pub fn try_vardiff(
        &self,
        hashrate: f32,
        target: Vec<u8>,
        shares_per_minute: f32,
    ) -> Result<Option<f32>, Sv2VardiffError> {
        let target = target_from_le_bytes(target).ok_or(Sv2VardiffError::InvalidTarget)?;
        Ok(self
            .lock()?
            .try_vardiff(hashrate, &target, shares_per_minute)?)
    }
}
