use codec_sv2::{Handshake, InitiatorSent, TransportDecryptState, TransportEncryptState};
use noise_sv2::{
    Initiator, Responder, ELLSWIFT_ENCODING_SIZE, INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE,
};

use secp256k1::{Keypair, Secp256k1};

use std::{convert::TryInto, mem, sync::Mutex};

use crate::codec::error::Sv2CodecError;

/// The phase a Noise session is in.
///
/// `codec_sv2` consumes the state of every handshake step and of every failed decryption, so
/// the phase is moved out for the call and only put back if the call hands a state back.
pub enum InnerCodecState {
    Initiator(Handshake<Initiator>),
    InitiatorSent(Handshake<InitiatorSent>),
    Responder(Handshake<Responder>),
    Transport {
        encrypt: TransportEncryptState,
        /// `None` once a frame failed to decrypt: the session cannot read any further frame
        /// and the connection has to be replaced.
        decrypt: Option<TransportDecryptState>,
    },
    /// A handshake step failed. The handshake has to start over on a new [`Sv2CodecState`].
    Closed,
}

#[derive(uniffi::Object)]
pub struct Sv2CodecState {
    pub inner: Mutex<InnerCodecState>,
}

#[uniffi::export]
impl Sv2CodecState {
    #[uniffi::constructor]
    pub fn new_initiator(authority_pub_key: Vec<u8>) -> Result<Self, Sv2CodecError> {
        let authority_pub_key: [u8; 32] = authority_pub_key
            .try_into()
            .map_err(|_| Sv2CodecError::BadKey)?;
        let initiator = Initiator::from_raw_k(authority_pub_key)
            .map_err(|_| Sv2CodecError::FailedToCreateInitiator)?;
        Ok(Self {
            inner: Mutex::new(InnerCodecState::Initiator(Handshake::initiator(initiator))),
        })
    }

    /// Creates a responder that makes its own static key and signs its certificate here, with
    /// the authority secret key, valid from now for `cert_validity_secs`.
    ///
    /// For development and testing: a server that calls this holds the authority secret key,
    /// which is what every client pins and cannot be revoked, and its static key cannot be
    /// certified ahead of time.
    #[uniffi::constructor]
    pub fn new_responder_with_authority(
        authority_priv_key: Vec<u8>,
        cert_validity_secs: u32,
    ) -> Result<Self, Sv2CodecError> {
        let mut authority =
            Keypair::from_seckey_slice(&Secp256k1::signing_only(), &authority_priv_key)
                .map_err(|_| Sv2CodecError::BadKey)?;
        let responder = Responder::new(authority, cert_validity_secs);
        // the responder erased the copy it was given, this one is ours to erase
        authority.non_secure_erase();
        Ok(Self {
            inner: Mutex::new(InnerCodecState::Responder(Handshake::responder(responder))),
        })
    }

    /// Initiator: the first handshake message to send.
    ///
    /// A step that fails ends the handshake: it starts over on a new object. A step called in
    /// the wrong phase, or with a message of the wrong length, changes nothing.
    pub fn step_0(&self) -> Result<Vec<u8>, Sv2CodecError> {
        let mut state = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        match mem::replace(&mut *state, InnerCodecState::Closed) {
            InnerCodecState::Initiator(handshake) => {
                let (message, sent) = handshake
                    .step_0()
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep0)?;
                *state = InnerCodecState::InitiatorSent(sent);
                Ok(message.payload().to_vec())
            }
            other => {
                *state = other;
                Err(Sv2CodecError::FailedHandshakeStep0)
            }
        }
    }

    pub fn step_1(&self, initiator_frame: Vec<u8>) -> Result<Vec<u8>, Sv2CodecError> {
        let initiator_frame: [u8; ELLSWIFT_ENCODING_SIZE] = initiator_frame
            .try_into()
            .map_err(|_| Sv2CodecError::BadInitiatorFrame)?;
        let mut state = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        match mem::replace(&mut *state, InnerCodecState::Closed) {
            InnerCodecState::Responder(handshake) => {
                let (message, transport) = handshake
                    .step_1(initiator_frame)
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep1)?;
                *state = InnerCodecState::transport(transport);
                Ok(message.payload().to_vec())
            }
            other => {
                *state = other;
                Err(Sv2CodecError::FailedHandshakeStep1)
            }
        }
    }

    /// Consumes the responder's reply, whose certificate is verified with the authority key the
    /// initiator was created with, at the current system time. On success the session is in
    /// transport mode.
    pub fn step_2(&self, responder_frame: Vec<u8>) -> Result<(), Sv2CodecError> {
        let responder_frame: [u8; INITIATOR_EXPECTED_HANDSHAKE_MESSAGE_SIZE] = responder_frame
            .try_into()
            .map_err(|_| Sv2CodecError::BadResponderFrame)?;
        let mut state = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        match mem::replace(&mut *state, InnerCodecState::Closed) {
            InnerCodecState::InitiatorSent(handshake) => {
                let (transport, _certificate) = handshake
                    .step_2(responder_frame)
                    .map_err(|_| Sv2CodecError::FailedHandshakeStep2)?;
                *state = InnerCodecState::transport(transport);
                Ok(())
            }
            other => {
                *state = other;
                Err(Sv2CodecError::FailedHandshakeStep2)
            }
        }
    }

    pub fn handshake_complete(&self) -> Result<bool, Sv2CodecError> {
        let state = self.inner.lock().map_err(|_| Sv2CodecError::LockError)?;
        Ok(matches!(*state, InnerCodecState::Transport { .. }))
    }
}

impl InnerCodecState {
    fn transport(transport: codec_sv2::Transport) -> Self {
        let (encrypt, decrypt) = transport.split();
        Self::Transport {
            encrypt,
            decrypt: Some(decrypt),
        }
    }
}
