use channels_sv2::extranonce_manager::{AllocatedExtranoncePrefix, ExtranoncePrefix};
use std::sync::{Arc, Mutex};

use crate::channels::extranonce::allocator::Sv2ExtranonceAllocatorError;

/// The two kinds of prefix the crate has: one an allocator produced, which server channels
/// require, and one built from bytes received from an upstream, which only client channels
/// take.
enum Prefix {
    Allocated(AllocatedExtranoncePrefix),
    Wire(ExtranoncePrefix),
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
    /// built with `from_wire`, which is left in the object.
    pub(crate) fn take_inner(&self) -> Result<AllocatedExtranoncePrefix, ()> {
        let mut inner = self.inner.lock().map_err(|_| ())?;
        match inner.take() {
            Some(Prefix::Allocated(prefix)) => Ok(prefix),
            wire_or_taken => {
                *inner = wire_or_taken;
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
            Some(Prefix::Wire(prefix)) => Ok(prefix),
            None => Err(Sv2ExtranonceAllocatorError::PrefixAlreadyConsumed),
        }
    }

    fn read<T>(
        &self,
        allocated: impl FnOnce(&AllocatedExtranoncePrefix) -> T,
        wire: impl FnOnce(&ExtranoncePrefix) -> T,
    ) -> Result<T, Sv2ExtranonceAllocatorError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtranonceAllocatorError::LockError)?;
        match inner.as_ref() {
            Some(Prefix::Allocated(prefix)) => Ok(allocated(prefix)),
            Some(Prefix::Wire(prefix)) => Ok(wire(prefix)),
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
        let prefix = ExtranoncePrefix::from_wire(prefix)
            .map_err(|_| Sv2ExtranonceAllocatorError::ExceedsMaxLength)?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(Prefix::Wire(prefix))),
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
}
