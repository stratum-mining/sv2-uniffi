use codec_sv2::{Decrypted, NoiseDecoder as InnerNoiseDecoder};
use parsers_sv2::{AnyMessage as InnerAnyMessage, ParserError};

use std::{
    convert::{TryFrom, TryInto},
    sync::{Arc, Mutex},
};

use crate::{
    codec::{
        error::{buffer_capacity, Sv2CodecError},
        state::{InnerCodecState, Sv2CodecState},
    },
    messages::{inner_to_sv2_message, Sv2Message},
};

/// Decoder for the Sv2 frames of a Noise session, the crate's `NoiseDecoder`.
///
/// What to answer to a message, and when to hang up, is up to the application. Where to read
/// about that: <https://github.com/stratum-mining/sv2-uniffi/blob/main/BUILDING_APPS.md>
#[derive(uniffi::Object)]
pub struct Sv2Decoder {
    inner: Mutex<InnerNoiseDecoder>,
}

#[uniffi::export]
impl Sv2Decoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerNoiseDecoder::new()),
        }
    }

    /// Creates a new decoder like `new`, with each of its two buffers holding `capacity`
    /// bytes.
    ///
    /// That memory is preallocated: a frame that does not fit spills onto the heap.
    ///
    /// The memory is allocated here, zeroed, whatever `capacity` is, and the process aborts
    /// when the system cannot give it: a `capacity` that comes from outside the program is
    /// the caller's to bound. `InvalidCapacity` is only a `capacity` no allocation can have.
    #[uniffi::constructor]
    pub fn with_capacity(capacity: u64) -> Result<Self, Sv2CodecError> {
        Ok(Self {
            inner: Mutex::new(InnerNoiseDecoder::with_capacity(buffer_capacity(capacity)?)),
        })
    }

    /// Returns how many bytes to read next from the TCP stream: what is still missing of the
    /// encrypted header or encrypted chunk being received.
    ///
    /// A frame is read and decrypted a chunk at a time, so this is never more than 65535 bytes
    /// and a long frame takes several rounds of `buffer_size` and `try_decode`. After a
    /// `try_decode` that was given fewer bytes than this, it is what is still missing.
    pub fn buffer_size(&self) -> Result<u32, Sv2CodecError> {
        let inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        Ok(inner_decoder.read_len() as u32)
    }

    /// Takes `data` as received and attempts to decode the next frame.
    ///
    /// Pass what one read from the TCP stream returned, for a read of at most `buffer_size()`
    /// bytes: a read that returned fewer is taken as it is, and `buffer_size()` then reports
    /// what is still missing. Data longer than `buffer_size()` is `InvalidDataSize`, with
    /// `expected` the most that is taken and `actual` the length given, and none of it is
    /// taken.
    ///
    /// Returns:
    /// - `Ok(message)` if a complete frame was decoded
    /// - `Err(MissingBytes)` if more bytes are needed (call `buffer_size()` to see how many)
    /// - `Err(other)` for other decoding errors
    ///
    /// A frame is refused with `FailedToDecodeFrame` when its channel_msg bit is not the one its
    /// message type has, or when a string field holds a byte outside printable ASCII (0x20 to
    /// 0x7E), and with `UnknownExtension` when it is of an extension the crates do not know.
    /// The session goes on with the next frame.
    ///
    /// A frame that fails to decrypt is `FailedToDecryptFrame` and ends the session: every
    /// later call fails the same way, and the connection has to be replaced and the handshake
    /// run again on new objects.
    ///
    /// Before the handshake is complete nothing is read and the call is `NotInTransportMode`.
    ///
    /// A float field is handed over as the frame has it: the crate does not check it on
    /// decode, so that the application can see a value the protocol forbids (NaN, infinite or
    /// negative, `-0.0` too) and treat it as the protocol error it is.
    pub fn try_decode(
        &self,
        data: Vec<u8>,
        state: Arc<Sv2CodecState>,
    ) -> Result<Sv2Message, Sv2CodecError> {
        let mut inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;

        // Hold the shared Noise session lock across the whole decode round: the decrypting half
        // is moved out of the session for it, and a concurrent `try_decode` must not find it
        // missing.
        let mut state_guard = state.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        let InnerCodecState::Transport { decrypt, .. } = &mut *state_guard else {
            return Err(Sv2CodecError::NotInTransportMode);
        };
        if decrypt.is_none() {
            return Err(Sv2CodecError::FailedToDecryptFrame);
        }
        fill(&mut inner_decoder, &data)?;
        let decrypt_state = decrypt.take().ok_or(Sv2CodecError::FailedToDecryptFrame)?;

        let sv2_frame = match inner_decoder.next_transport_frame(decrypt_state) {
            Ok(Decrypted::Frame(frame, decrypt_state)) => {
                *decrypt = Some(decrypt_state);
                frame
            }
            Ok(Decrypted::Incomplete(decrypt_state)) => {
                *decrypt = Some(decrypt_state);
                return Err(Sv2CodecError::MissingBytes);
            }
            // the decoder took the decrypting half with it, whatever the error
            Err(e) => {
                eprintln!("Failed to decode frame: {:?}", e);
                return Err(Sv2CodecError::FailedToDecryptFrame);
            }
        };
        drop(state_guard);

        frame_to_message(sv2_frame)
    }
}

/// Reads the message a frame carries.
pub(crate) fn frame_to_message(
    mut frame: codec_sv2::SerializedFrame,
) -> Result<Sv2Message, Sv2CodecError> {
    let header = frame.header();
    let parsed: Result<InnerAnyMessage, ParserError> = (header, frame.payload()).try_into();
    match parsed.map(|message| inner_to_sv2_message(&message.into_owned())) {
        Ok(message) => Ok(message),
        Err(ParserError::UnknownExtension(extension_type)) => {
            Err(Sv2CodecError::UnknownExtension { extension_type })
        }
        Err(_) => Err(Sv2CodecError::FailedToDecodeFrame),
    }
}

/// Copies `data` into the start of `window`, a decoder's read window, which takes any length
/// up to its own.
pub(crate) fn copy_into_window(window: &mut [u8], data: &[u8]) -> Result<(), Sv2CodecError> {
    let size = |len: usize| u32::try_from(len).unwrap_or(u32::MAX);
    let expected = size(window.len());
    window
        .get_mut(..data.len())
        .ok_or(Sv2CodecError::InvalidDataSize {
            expected,
            actual: size(data.len()),
        })?
        .copy_from_slice(data);
    Ok(())
}

/// Hands `data` to the decoder as the bytes one read into its window returned.
fn fill(inner_decoder: &mut InnerNoiseDecoder, data: &[u8]) -> Result<(), Sv2CodecError> {
    if data.is_empty() {
        return Ok(());
    }
    copy_into_window(inner_decoder.read_buf(), data)?;
    inner_decoder
        .advance(data.len())
        .map_err(|_| Sv2CodecError::FailedToDecodeFrame)
}
