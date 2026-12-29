use channels_sv2::extranonce_manager::{
    bytes_needed, ExtranonceAllocator, ExtranonceAllocatorError as InnerExtranonceAllocatorError,
    ExtranoncePrefixError,
};
use std::convert::TryInto;
use std::fmt;
use std::fmt::Display;
use std::sync::{Arc, Mutex};

use crate::channels::extranonce::prefix::Sv2ExtranoncePrefix;

#[derive(uniffi::Object)]
pub struct Sv2ExtranonceAllocator {
    inner: Mutex<ExtranonceAllocator>,
}

#[uniffi::export]
impl Sv2ExtranonceAllocator {
    /// Creates an allocator whose prefixes start with `local_prefix_bytes` and have room for
    /// `max_channels` channels: the open ones and the closed ones whose prefix is still
    /// reserved (see `set_prev_hash`).
    ///
    /// Each prefix also carries `random_len` bytes (0 for none) that a client cannot predict,
    /// and neither can it predict the index: both derive from `seed`. The crate has no entropy
    /// source of its own: `seed` is 16 bytes from a cryptographically secure random number
    /// generator, drawn anew for every allocator and never stored or reused, which is also what
    /// keeps an allocator created after a restart from repeating the prefixes assigned before
    /// it in the same order. With a `random_len` of 0 the prefixes differ by their index alone,
    /// so they are the same ones whatever the seed.
    ///
    /// `ExceedsMaxLength` if `total_extranonce_len` exceeds 32, `ZeroMaxChannels` if
    /// `max_channels` is zero, `PrefixExceedsTotalLength` if the prefix, the index and the
    /// random bytes do not fit `total_extranonce_len`, and `InvalidSeed` if `seed` is not 16
    /// bytes.
    #[uniffi::constructor]
    pub fn new(
        local_prefix_bytes: Vec<u8>,
        total_extranonce_len: u32,
        max_channels: u32,
        random_len: u8,
        seed: Vec<u8>,
    ) -> Result<Self, Sv2ExtranonceAllocatorError> {
        let seed: [u8; 16] = seed
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::InvalidSeed)?;
        let total_extranonce_len = total_extranonce_len
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::ExceedsMaxLength)?;
        let inner = ExtranonceAllocator::new(
            local_prefix_bytes,
            total_extranonce_len,
            max_channels,
            random_len,
            seed,
        )?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Creates an allocator below an upstream, for a proxy that subdivides the extranonce space
    /// left by the prefix it was assigned (in `OpenExtendedMiningChannel.Success` or
    /// `SetExtranoncePrefix`): its prefixes start with `upstream_prefix_bytes`, then
    /// `local_prefix_bytes`. The other arguments are those of `new`, and so are the errors.
    #[uniffi::constructor]
    pub fn from_upstream_prefix(
        upstream_prefix_bytes: Vec<u8>,
        local_prefix_bytes: Vec<u8>,
        total_extranonce_len: u32,
        max_channels: u32,
        random_len: u8,
        seed: Vec<u8>,
    ) -> Result<Self, Sv2ExtranonceAllocatorError> {
        let seed: [u8; 16] = seed
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::InvalidSeed)?;
        let total_extranonce_len = total_extranonce_len
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::ExceedsMaxLength)?;
        let inner = ExtranonceAllocator::from_upstream_prefix(
            upstream_prefix_bytes,
            local_prefix_bytes,
            total_extranonce_len,
            max_channels,
            random_len,
            seed,
        )?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// The bytes assigned by the upstream, which every prefix starts with.
    pub fn upstream_prefix(&self) -> Result<Vec<u8>, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.upstream_prefix().to_vec())
    }

    /// Returns the length of the upstream prefix, 0 without one.
    pub fn upstream_prefix_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.upstream_prefix_len() as u32)
    }

    /// The static bytes given to the constructor, without the index that follows them.
    pub fn local_prefix(&self) -> Result<Vec<u8>, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.local_prefix().to_vec())
    }

    /// Allocates the prefix of a standard channel, which spans the whole extranonce. Fails with
    /// `CapacityExhausted` when every index is held by an open channel or still reserved by a
    /// closed one, see `set_prev_hash`.
    pub fn allocate_standard(
        &self,
    ) -> Result<Arc<Sv2ExtranoncePrefix>, Sv2ExtranonceAllocatorError> {
        let prefix = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?
            .allocate_standard()?;
        Ok(Sv2ExtranoncePrefix::from_inner(prefix))
    }

    /// Allocates the prefix of an extended channel, leaving at least `min_rollable_size` bytes to
    /// the miner. Fails with `InvalidRollableSize` when `min_rollable_size` exceeds the
    /// allocator's `rollable_extranonce_size`, and with `CapacityExhausted` when every index is
    /// held by an open channel or still reserved by a closed one, see `set_prev_hash`.
    pub fn allocate_extended(
        &self,
        min_rollable_size: u32,
    ) -> Result<Arc<Sv2ExtranoncePrefix>, Sv2ExtranonceAllocatorError> {
        let min_rollable_size = min_rollable_size
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::InvalidRollableSize)?;
        let prefix = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?
            .allocate_extended(min_rollable_size)?;
        Ok(Sv2ExtranoncePrefix::from_inner(prefix))
    }

    /// Tells the allocator the `prev_hash` (32 bytes as on the wire) its channels work on from
    /// now on. Call it with every `prev_hash` the channels are put on, the first one included,
    /// before any of them accepts a share on it; a repeated one changes nothing.
    ///
    /// The prefix of a closed channel is handed out again only once the allocator no longer
    /// tracks any `prev_hash` it was tracking when the channel was closed, and it tracks the
    /// current one and the 3 left before it. Until then the prefix counts against
    /// `max_channels`: an allocator that is never told a new `prev_hash` runs out, and
    /// allocating fails with `CapacityExhausted`.
    ///
    /// There is one window for all the channels of the allocator, whichever channel a
    /// `prev_hash` is reported for. Once a `prev_hash` is no longer tracked, the application
    /// must not let any channel accept a share on it, neither one that returns to it nor one
    /// that is put on it for the first time: a prefix dropped under it may have been allocated
    /// again.
    ///
    /// `InvalidPrevHash` if `prev_hash` is not 32 bytes.
    pub fn set_prev_hash(&self, prev_hash: Vec<u8>) -> Result<(), Sv2ExtranonceAllocatorError> {
        let prev_hash: [u8; 32] = prev_hash
            .try_into()
            .map_err(|_| Sv2ExtranonceAllocatorError::InvalidPrevHash)?;
        self.inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?
            .set_prev_hash(prev_hash.into());
        Ok(())
    }

    /// The number of closed channels whose prefix is still reserved: the ones `set_prev_hash`
    /// has not released yet. With `allocated_count`, they add up to what counts against
    /// `max_channels`.
    pub fn reserved_count(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.reserved_count())
    }

    /// The random bytes each prefix of this allocator carries, as given to the constructor.
    pub fn random_len(&self) -> Result<u8, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.random_len())
    }

    /// Sets the bytes assigned by the upstream, for handling `SetExtranoncePrefix` on a channel
    /// whose extranonce space is subdivided for downstream channels. The local layout and the
    /// rollable size are kept, so `total_extranonce_len` grows or shrinks with the upstream
    /// prefix. The allocator is left unchanged if the full extranonce would exceed 32 bytes
    /// (`ExceedsMaxLength`).
    ///
    /// Prefixes already allocated are not modified: update each live channel through its
    /// `set_upstream_extranonce_prefix`. The application coordinates the whole transition:
    /// validate the new layout for the allocator and every live channel before changing any of
    /// them, then update the allocator, the channels and the group channel size where there is
    /// one, and only then send `SetExtranoncePrefix` downstream.
    pub fn set_upstream_prefix(
        &self,
        upstream_prefix_bytes: Vec<u8>,
    ) -> Result<(), Sv2ExtranonceAllocatorError> {
        self.inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?
            .set_upstream_prefix(upstream_prefix_bytes)?;
        Ok(())
    }

    pub fn rollable_extranonce_size(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.rollable_extranonce_size() as u32)
    }

    pub fn total_extranonce_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.total_extranonce_len() as u32)
    }

    pub fn local_prefix_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.local_prefix_len() as u32)
    }

    pub fn local_index_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.local_index_len() as u32)
    }

    pub fn full_prefix_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.full_prefix_len() as u32)
    }

    pub fn allocated_count(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.allocated_count())
    }

    pub fn max_channels(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        Ok(inner.max_channels())
    }
}

/// Returns the maximum number of accepted-share hashes retained for duplicate detection, given
/// a server channel's expected share rate:
///
/// ```text
/// budget = clamp(expected_shares_per_minute × worst_case_tip_minutes × seen_shares_margin,
///                min_seen_shares_cap, max_seen_shares_cap)
/// ```
///
/// with the four constants as `sv2_channels_constants` has them.
///
/// The budget covers the hashes of the current chain tip and of the `past_prev_hashes` tips
/// left before it, taken together: once a channel remembers that many, share validation
/// fails with `SeenSharesBudgetExhausted`, signalling the application to close the channel.
/// This assumes mainnet-like block cadence: on networks where those tips together can span
/// more than about 20 hours (regtest, an idle CI chain), an honest channel can walk into the
/// budget, so such setups should raise the configured rate or treat the resulting channel
/// closure as expected.
///
/// Only server channels derive a budget; a client channel bounds what it remembers at
/// `max_seen_shares`, as `sv2_channels_constants` has it, and evicts the oldest first.
///
/// The channel constructors take the rate as a 32-bit float and widen it, so the budget of
/// a channel is this function at that widened value, which can differ from this function at
/// the 64-bit value the 32-bit one was rounded from.
#[uniffi::export]
pub fn sv2_seen_shares_budget(expected_shares_per_minute: f64) -> u64 {
    channels_sv2::seen_shares_budget(expected_shares_per_minute) as u64
}

#[uniffi::export]
pub fn sv2_extranonce_bytes_needed(n: u32) -> u32 {
    bytes_needed(n) as u32
}

/// The errors of the crate's `ExtranonceAllocatorError` and `ExtranoncePrefixError`, under the
/// same names, and what the wrappers of the allocator and of a prefix fail with themselves.
#[derive(Debug, uniffi::Error)]
pub enum Sv2ExtranonceAllocatorError {
    LockError,
    /// The prefix object was given to a channel.
    PrefixAlreadyConsumed,
    /// The prefix is one an allocator produced, not yet converted with
    /// `Sv2ExtranoncePrefix::convert_to_extranonce_prefix`.
    PrefixIsAllocated,
    /// The prefix is not one an allocator produced, or was already converted.
    PrefixNotAllocated,
    /// The seed is not 16 bytes.
    InvalidSeed,
    /// The `prev_hash` is not 32 bytes.
    InvalidPrevHash,
    /// `total_extranonce_len`, or the prefix given to `Sv2ExtranoncePrefix::from_wire`, exceeds
    /// 32 bytes.
    ExceedsMaxLength,
    /// `max_channels` is zero.
    ZeroMaxChannels,
    /// The upstream prefix, the local prefix, the index and the random bytes exceed
    /// `total_extranonce_len` together.
    PrefixExceedsTotalLength,
    /// Every index is held by a prefix or reserved by a dropped one.
    CapacityExhausted,
    /// The requested rollable extranonce size exceeds `rollable_extranonce_size`.
    InvalidRollableSize,
}

impl From<ExtranoncePrefixError> for Sv2ExtranonceAllocatorError {
    fn from(value: ExtranoncePrefixError) -> Self {
        match value {
            ExtranoncePrefixError::ExceedsMaxLength => Self::ExceedsMaxLength,
        }
    }
}

impl From<InnerExtranonceAllocatorError> for Sv2ExtranonceAllocatorError {
    fn from(value: InnerExtranonceAllocatorError) -> Self {
        match value {
            InnerExtranonceAllocatorError::ExceedsMaxLength => Self::ExceedsMaxLength,
            InnerExtranonceAllocatorError::ZeroMaxChannels => Self::ZeroMaxChannels,
            InnerExtranonceAllocatorError::PrefixExceedsTotalLength => {
                Self::PrefixExceedsTotalLength
            }
            InnerExtranonceAllocatorError::CapacityExhausted => Self::CapacityExhausted,
            InnerExtranonceAllocatorError::InvalidRollableSize => Self::InvalidRollableSize,
        }
    }
}

impl Display for Sv2ExtranonceAllocatorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self)
    }
}
