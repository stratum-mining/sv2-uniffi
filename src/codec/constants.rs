use codec_sv2::{ExpectsHandshakeMessage, InitiatorSent};
use noise_sv2::Responder;

/// The sizes of `codec_sv2` a caller of the session needs: the crate's
/// `ExpectsHandshakeMessage::EXPECTED_MESSAGE_SIZE` of each handshake role that waits on a
/// message from its counterpart, which is how many bytes to read from the connection before
/// the step that takes the message.
///
/// The record is not named `Sv2CodecConstants`: the Go generator gives a record and a function
/// the same namespace, and `sv2_codec_constants` is `Sv2CodecConstants` there.
#[derive(uniffi::Record)]
pub struct CodecConstants {
    /// Size, in bytes, of the handshake message a responder is waiting for: the initiator's
    /// first message, which `Sv2CodecState::step_0` returns and `step_1` takes.
    pub responder_expected_message_size: u64,
    /// Size, in bytes, of the handshake message an initiator that has sent its first message
    /// is waiting for: the responder's reply, which `Sv2CodecState::step_1` returns and
    /// `step_2` takes.
    pub initiator_sent_expected_message_size: u64,
}

/// Returns the sizes of the handshake messages of `codec_sv2`.
#[uniffi::export]
pub fn sv2_codec_constants() -> CodecConstants {
    CodecConstants {
        responder_expected_message_size: Responder::EXPECTED_MESSAGE_SIZE as u64,
        initiator_sent_expected_message_size: InitiatorSent::EXPECTED_MESSAGE_SIZE as u64,
    }
}
