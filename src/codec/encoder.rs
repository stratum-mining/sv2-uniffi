use codec_sv2::{MessageFrame, NoiseEncoder as InnerNoiseEncoder};
use parsers_sv2::AnyMessageOwned as InnerAnyMessage;

use std::{
    convert::TryInto,
    sync::{Arc, Mutex},
};

use crate::{
    codec::{
        error::{buffer_capacity, Sv2CodecError},
        state::{InnerCodecState, Sv2CodecState},
    },
    messages::{sv2_message_to_inner, Sv2Message},
};

/// Encoder for the Sv2 frames of a Noise session, the crate's `NoiseEncoder`.
///
/// Which message to send, and when, is up to the application. Where to read about that:
/// <https://github.com/stratum-mining/sv2-uniffi/blob/main/BUILDING_APPS.md>
#[derive(uniffi::Object)]
pub struct Sv2Encoder {
    inner: Mutex<InnerNoiseEncoder>,
}

#[uniffi::export]
impl Sv2Encoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerNoiseEncoder::new()),
        }
    }

    /// Creates a new encoder like `new`, with its buffer holding `capacity` bytes.
    ///
    /// That memory is preallocated: a frame that does not fit spills onto the heap.
    ///
    /// The memory is allocated here, zeroed, whatever `capacity` is, and the process aborts
    /// when the system cannot give it: a `capacity` that comes from outside the program is
    /// the caller's to bound. `InvalidCapacity` is only a `capacity` no allocation can have.
    #[uniffi::constructor]
    pub fn with_capacity(capacity: u64) -> Result<Self, Sv2CodecError> {
        Ok(Self {
            inner: Mutex::new(InnerNoiseEncoder::with_capacity(buffer_capacity(capacity)?)),
        })
    }

    /// encodes a Sv2 message into a frame.
    ///
    /// codec_state must be generated from the handshake process.
    ///
    /// Returns a byte array of the encrypted frame to be sent over the wire.
    ///
    /// A message is refused when a string field holds a byte outside printable ASCII (0x20 to
    /// 0x7E) or a sequence or byte field is longer than its type allows, and with
    /// `FailedToConvertMessageToFrame` when a float field is NaN, infinite or negative (`-0.0`
    /// too). The session goes on.
    ///
    /// Before the handshake is complete the call is `NotInTransportMode`, unless the message is
    /// refused for a string, sequence or byte field, or is too long for a frame: those are
    /// looked at first, a float field is not.
    ///
    /// `FailedToEncryptFrame` is the one error the session cannot be used after: the
    /// connection has to be replaced and the handshake run again on new objects.
    pub fn encode(
        &self,
        message: Sv2Message,
        codec_state: Arc<Sv2CodecState>,
    ) -> Result<Vec<u8>, Sv2CodecError> {
        let inner_message = sv2_message_to_inner(message)
            .map_err(|error| Sv2CodecError::Sv2MessagesError { error })?;

        let message_frame: MessageFrame<InnerAnyMessage> = inner_message
            .try_into()
            .map_err(|_| Sv2CodecError::FailedToConvertMessageToFrame)?;

        let mut inner_encoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        let mut state_guard = codec_state
            .inner
            .lock()
            .map_err(|_| Sv2CodecError::LockError)?;
        let InnerCodecState::Transport { encrypt, .. } = &mut *state_guard else {
            return Err(Sv2CodecError::NotInTransportMode);
        };

        let frame = inner_encoder
            .encode_transport(message_frame, encrypt)
            .map_err(|e| match e {
                codec_sv2::Error::AeadError(_) | codec_sv2::Error::NoiseSv2Error(_) => {
                    Sv2CodecError::FailedToEncryptFrame
                }
                _ => Sv2CodecError::FailedToConvertMessageToFrame,
            })?;

        let bytes: &[u8] = frame.as_ref();
        Ok(bytes.to_vec())
    }
}
