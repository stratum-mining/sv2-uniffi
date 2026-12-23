use crate::codec::certificate::Sv2CertificateError;
use crate::messages::error::Sv2MessageError;
use std::{convert::TryFrom, fmt::Display};

#[derive(Debug, uniffi::Error)]
pub enum Sv2CodecError {
    LockError,
    BadKey,
    FailedToCreateInitiator,
    FailedHandshakeStep0,
    FailedHandshakeStep1,
    FailedHandshakeStep2,
    BadInitiatorFrame,
    BadResponderFrame,
    BadCertificate,
    /// The initiator refused the responder's certificate in step 2: the responder was not
    /// authenticated, and why. `certificate` is what the responder sent, in the form
    /// `sv2_certificate_verify` takes.
    InvalidCertificate {
        certificate: Vec<u8>,
        error: Sv2CertificateError,
    },
    FailedToConvertMessageToFrame,
    /// The handshake is not complete, or a step of it failed: there is no session to encode or
    /// decode with.
    NotInTransportMode,
    /// A frame was read and decrypted but is not a message: the session goes on with the next
    /// frame.
    FailedToDecodeFrame,
    /// A frame was read and decrypted, and is of an extension the crates do not know.
    /// `extension_type` is without the channel_msg bit. The session goes on with the next
    /// frame.
    UnknownExtension {
        extension_type: u16,
    },
    /// A frame failed to decrypt or to be read as a frame, now or earlier: the session cannot
    /// read any further frame.
    FailedToDecryptFrame,
    /// A frame failed to encrypt: the session must not be used any further.
    FailedToEncryptFrame,
    Sv2MessagesError {
        error: Sv2MessageError,
    },
    MissingBytes,
    InvalidDataSize {
        expected: u32,
        actual: u32,
    },
    /// The capacity given to a `with_capacity` constructor is more bytes than one allocation
    /// can be on this machine (`isize::MAX`): nothing was created.
    InvalidCapacity,
}

/// The capacity of a buffer as the crate takes it. Above `isize::MAX` no allocation exists
/// and Rust panics rather than try.
pub(crate) fn buffer_capacity(capacity: u64) -> Result<usize, Sv2CodecError> {
    isize::try_from(capacity)
        .map(|capacity| capacity.unsigned_abs())
        .map_err(|_| Sv2CodecError::InvalidCapacity)
}

impl Display for Sv2CodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}
