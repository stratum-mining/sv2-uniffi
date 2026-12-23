use channels_sv2::extranonce_manager::{AllocatedExtranoncePrefix, ExtranoncePrefix};
use std::sync::{Arc, Mutex};

use crate::channels::extranonce::allocator::Sv2ExtranonceAllocatorError;

/// The two prefix types the crate has: `AllocatedExtranoncePrefix`, which only an allocator
/// produces and server channels require, and the wider `ExtranoncePrefix`, which is built from
/// bytes received from an upstream or converted from an allocated one, and which only client
/// channels take.
enum Prefix {
    Allocated(AllocatedExtranoncePrefix),
    Wide(ExtranoncePrefix),
}

#[derive(uniffi::Object)]
pub struct Sv2ExtranoncePrefix {
    /// UniFFI exposes this object as a shared handle, so we cannot move the
    /// inner prefix across the FFI boundary directly. `Option` lets Rust
    /// consume the move-only prefix exactly once via `take_inner()` or
    /// `take_for_client()`, and report reuse as `PrefixAlreadyConsumed`.
    inner: Mutex<Option<Prefix>>,
}

impl Sv2ExtranoncePrefix {
    pub(crate) fn from_inner(prefix: AllocatedExtranoncePrefix) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Some(Prefix::Allocated(prefix))),
        })
    }

    /// Takes the prefix for a server channel. Fails if it was already taken, and for a prefix
    /// of the wider type (built with `from_wire` or converted with `convert_to_extranonce_prefix`),
    /// which is left in the object.
    pub(crate) fn take_inner(&self) -> Result<AllocatedExtranoncePrefix, ()> {
        let mut inner = self.inner.lock().map_err(|_| ())?;
        match inner.take() {
            Some(Prefix::Allocated(prefix)) => Ok(prefix),
            wide_or_taken => {
                *inner = wide_or_taken;
                Err(())
            }
        }
    }

    /// Takes the prefix for a client channel, which accepts both kinds.
    pub(crate) fn take_for_client(&self) -> Result<ExtranoncePrefix, Sv2ExtranonceAllocatorError> {
        match self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?
            .take()
        {
            Some(Prefix::Allocated(prefix)) => Ok(prefix.into()),
            Some(Prefix::Wide(prefix)) => Ok(prefix),
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }

    fn read<T>(
        &self,
        allocated: impl FnOnce(&AllocatedExtranoncePrefix) -> T,
        wide: impl FnOnce(&ExtranoncePrefix) -> T,
    ) -> Result<T, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        match inner.as_ref() {
            Some(Prefix::Allocated(prefix)) => Ok(allocated(prefix)),
            Some(Prefix::Wide(prefix)) => Ok(wide(prefix)),
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }
}

#[uniffi::export]
impl Sv2ExtranoncePrefix {
    /// Builds a prefix from the bytes an upstream assigned, as carried by
    /// `OpenStandardMiningChannel.Success`, `OpenExtendedMiningChannel.Success` or
    /// `SetExtranoncePrefix`. It holds no slot in any allocator, and only client channels take
    /// it: a server channel refuses it. `ExceedsMaxLength` if `prefix` is longer than 32
    /// bytes.
    #[uniffi::constructor]
    pub fn from_wire(prefix: Vec<u8>) -> Result<Arc<Self>, Sv2ExtranonceAllocatorError> {
        let prefix = ExtranoncePrefix::from_wire(prefix)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Prefix::Wide(prefix))),
        }))
    }

    pub fn as_bytes(&self) -> Result<Vec<u8>, Sv2ExtranonceAllocatorError> {
        self.read(|p| p.as_bytes().to_vec(), |p| p.as_bytes().to_vec())
    }

    pub fn len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        self.read(|p| p.len() as u32, |p| p.len() as u32)
    }

    /// The length of the bytes at the start of the prefix that an upstream assigned: all of
    /// them for a prefix built with `from_wire`.
    pub fn upstream_prefix_len(&self) -> Result<u32, Sv2ExtranonceAllocatorError> {
        self.read(
            |p| p.upstream_prefix_len() as u32,
            |p| p.upstream_prefix_len() as u32,
        )
    }

    pub fn is_empty(&self) -> Result<bool, Sv2ExtranonceAllocatorError> {
        self.read(|p| p.is_empty(), |p| p.is_empty())
    }

    /// Converts a prefix an allocator produced into the crate's wider `ExtranoncePrefix`, the
    /// type a prefix built with `from_wire` has and the one `set_upstream_prefix` and
    /// `holds_allocator_slot` work on. The prefix keeps its bytes and its slot in the
    /// allocator.
    ///
    /// The conversion is one-way: a server channel no longer takes the prefix afterwards
    /// (`FailedToConsumeExtranoncePrefix`), and a client channel still does.
    ///
    /// `PrefixNotAllocated` for a prefix that already is of the wider type, which is left as
    /// it is, and `PrefixAlreadyConsumed` for one that was given to a channel.
    pub fn convert_to_extranonce_prefix(&self) -> Result<(), Sv2ExtranonceAllocatorError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        match inner.take() {
            Some(Prefix::Allocated(prefix)) => {
                *inner = Some(Prefix::Wide(prefix.into()));
                Ok(())
            }
            Some(wide) => {
                *inner = Some(wide);
                Err(Sv2ExtranonceAllocatorError::PrefixNotAllocated)
            }
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }

    /// Replaces the upstream-assigned region of the prefix.
    ///
    /// A prefix an allocator produced records where its upstream region ends: the bytes after
    /// it (local prefix, index, random bytes and, for a standard channel, the padding) are
    /// kept, and so is its slot in the allocator. A prefix built with `from_wire` is
    /// upstream-assigned as a whole, and is replaced as a whole.
    ///
    /// Jobs keep the prefix bytes they were created with. The prefix does not track jobs: for
    /// the prefix of a channel, the channel's `set_upstream_extranonce_prefix` does this and
    /// also keeps the slot reserved for the jobs created before.
    ///
    /// `ExceedsMaxLength` if the updated prefix would exceed 32 bytes, leaving it unchanged.
    /// `PrefixIsAllocated` for a prefix an allocator produced that was not converted with
    /// `convert_to_extranonce_prefix`, and `PrefixAlreadyConsumed` for one that was given to a
    /// channel.
    pub fn set_upstream_prefix(
        &self,
        upstream_prefix: Vec<u8>,
    ) -> Result<(), Sv2ExtranonceAllocatorError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        match inner.as_mut() {
            Some(Prefix::Wide(prefix)) => Ok(prefix.set_upstream_prefix(&upstream_prefix)?),
            Some(Prefix::Allocated(_)) => Err(Sv2ExtranonceAllocatorError::PrefixIsAllocated),
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }

    /// Whether the prefix reserves a slot in an allocator that still exists.
    ///
    /// `false` for a prefix built with `from_wire` and for one whose allocator was dropped:
    /// nothing stays reserved by holding on to them.
    ///
    /// `PrefixIsAllocated` for a prefix an allocator produced that was not converted with
    /// `convert_to_extranonce_prefix`, and `PrefixAlreadyConsumed` for one that was given to a
    /// channel.
    pub fn holds_allocator_slot(&self) -> Result<bool, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        match inner.as_ref() {
            Some(Prefix::Wide(prefix)) => Ok(prefix.holds_allocator_slot()),
            Some(Prefix::Allocated(_)) => Err(Sv2ExtranonceAllocatorError::PrefixIsAllocated),
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }
}
