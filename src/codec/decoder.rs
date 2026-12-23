use codec_sv2::{Decrypted, NoiseDecoder as InnerNoiseDecoder};
use parsers_sv2::{AnyMessage as InnerAnyMessage, ParserError};

use std::{
    convert::TryInto,
    sync::{Arc, Mutex},
};

use crate::{
    codec::{
        error::Sv2CodecError,
        state::{InnerCodecState, Sv2CodecState},
    },
    messages::{inner_to_sv2_message, Sv2Message},
};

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

    /// Returns the size of the buffer that needs to be filled with data from TCP stream
    ///
    /// A frame is read and decrypted a chunk at a time, so this is never more than 65535 bytes
    /// and a long frame takes several rounds of `buffer_size` and `try_decode`.
    pub fn buffer_size(&self) -> Result<u32, Sv2CodecError> {
        let inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        Ok(inner_decoder.read_len() as u32)
    }

    /// Attempts to decode the next frame after data has been written to the decoder
    ///
    /// This should be called after reading exactly `buffer_size()` bytes from the TCP stream
    /// and passing that data to this method.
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

/// Copies `data`, which must be as long as the decoder's read window, into that window.
fn fill(inner_decoder: &mut InnerNoiseDecoder, data: &[u8]) -> Result<(), Sv2CodecError> {
    if data.is_empty() {
        return Ok(());
    }
    let decoder_buf = inner_decoder.read_buf();
    if decoder_buf.len() != data.len() {
        return Err(Sv2CodecError::InvalidDataSize {
            expected: decoder_buf.len() as u32,
            actual: data.len() as u32,
        });
    }
    decoder_buf.copy_from_slice(data);
    inner_decoder
        .advance(data.len())
        .map_err(|_| Sv2CodecError::FailedToDecodeFrame)
}
