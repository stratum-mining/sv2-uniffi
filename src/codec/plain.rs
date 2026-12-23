//! The encoder and decoder of `codec_sv2` for frames that are not encrypted.

use codec_sv2::{Decoded, Decoder as InnerDecoder, Encoder as InnerEncoder, MessageFrame};
use parsers_sv2::AnyMessageOwned as InnerAnyMessage;

use std::{convert::TryInto, sync::Mutex};

use crate::{
    codec::{decoder::frame_to_message, error::Sv2CodecError},
    messages::{sv2_message_to_inner, Sv2Message},
};

/// Encoder for standard Sv2 frames, the crate's `Encoder`: what `Sv2Encoder` is to a Noise
/// session, for a connection that has none.
#[derive(uniffi::Object)]
pub struct Sv2PlainEncoder {
    inner: Mutex<InnerEncoder>,
}

#[uniffi::export]
impl Sv2PlainEncoder {
    /// Creates a new encoder with a buffer of default size.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerEncoder::new()),
        }
    }

    /// Encodes a Sv2 message into a frame.
    ///
    /// Returns the bytes of the frame, not encrypted, to be sent over the wire.
    ///
    /// A message is refused when a string field holds a byte outside printable ASCII (0x20 to
    /// 0x7E) or a sequence or byte field is longer than its type allows, and with
    /// `FailedToConvertMessageToFrame` when a float field is NaN, infinite or negative (`-0.0`
    /// too) or the message is too long for a frame. The encoder goes on with the next message.
    pub fn encode(&self, message: Sv2Message) -> Result<Vec<u8>, Sv2CodecError> {
        let inner_message = sv2_message_to_inner(message)
            .map_err(|error| Sv2CodecError::Sv2MessagesError { error })?;

        let message_frame: MessageFrame<InnerAnyMessage> = inner_message
            .try_into()
            .map_err(|_| Sv2CodecError::FailedToConvertMessageToFrame)?;

        let mut inner_encoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        let frame = inner_encoder
            .encode(message_frame)
            .map_err(|_| Sv2CodecError::FailedToConvertMessageToFrame)?;

        let bytes: &[u8] = frame.as_ref();
        Ok(bytes.to_vec())
    }
}

/// Decoder for standard Sv2 frames, the crate's `Decoder`: what `Sv2Decoder` is to a Noise
/// session, for a connection that has none.
///
/// Accumulates the data into a dedicated buffer until the entire Sv2 frame is received.
#[derive(uniffi::Object)]
pub struct Sv2PlainDecoder {
    inner: Mutex<InnerDecoder>,
}

#[uniffi::export]
impl Sv2PlainDecoder {
    /// Creates a new decoder with a buffer of default size.
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(InnerDecoder::new()),
        }
    }

    /// Returns the size of the buffer that needs to be filled with data from TCP stream
    ///
    /// It is the 6 bytes of a frame header first, then what the header declares of payload,
    /// never more than 65535 bytes at a time: a long frame takes several rounds of
    /// `buffer_size` and `try_decode`.
    pub fn buffer_size(&self) -> Result<u32, Sv2CodecError> {
        let inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        Ok(inner_decoder.read_len() as u32)
    }

    /// Attempts to decode the next frame after data has been written to the decoder
    ///
    /// This should be called after reading exactly `buffer_size()` bytes from the TCP stream
    /// and passing that data to this method. Data of any other length, other than none, is
    /// `InvalidDataSize` and is not taken.
    ///
    /// Returns:
    /// - `Ok(message)` if a complete frame was decoded
    /// - `Err(MissingBytes)` if more bytes are needed (call `buffer_size()` to see how many)
    /// - `Err(other)` for other decoding errors
    ///
    /// A frame is refused with `FailedToDecodeFrame` when its message type is one no
    /// subprotocol has, when its channel_msg bit is not the one its message type has, or when
    /// a string field holds a byte outside printable ASCII (0x20 to 0x7E), and with
    /// `UnknownExtension` when it is of an extension the crates do not know. The decoder goes
    /// on with the next frame.
    ///
    /// A float field is handed over as the frame has it: the crate does not check it on
    /// decode, so that the application can see a value the protocol forbids (NaN, infinite or
    /// negative, `-0.0` too) and treat it as the protocol error it is.
    pub fn try_decode(&self, data: Vec<u8>) -> Result<Sv2Message, Sv2CodecError> {
        let mut inner_decoder = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;

        if !data.is_empty() {
            let decoder_buf = inner_decoder.read_buf();
            if decoder_buf.len() != data.len() {
                return Err(Sv2CodecError::InvalidDataSize {
                    expected: decoder_buf.len() as u32,
                    actual: data.len() as u32,
                });
            }
            decoder_buf.copy_from_slice(&data);
            inner_decoder
                .advance(data.len())
                .map_err(|_| Sv2CodecError::FailedToDecodeFrame)?;
        }

        match inner_decoder.next_frame() {
            Ok(Decoded::Frame(frame)) => frame_to_message(frame),
            Ok(Decoded::Incomplete) => Err(Sv2CodecError::MissingBytes),
            Err(_) => Err(Sv2CodecError::FailedToDecodeFrame),
        }
    }
}
