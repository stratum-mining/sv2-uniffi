use noise_sv2::{
    Certificate, CertificateError, SignatureNoiseMessage, SIGNATURE_NOISE_MESSAGE_SIZE,
};
use secp256k1::{Keypair, Secp256k1, XOnlyPublicKey};

use std::{convert::TryInto, fmt::Display};

/// The certificate an initiator verified in `Sv2CodecState::step_2`: what the responder sent,
/// and the keys it was verified with.
#[derive(uniffi::Record)]
pub struct Sv2Certificate {
    /// The certificate as the responder sent it, in the form `sv2_certificate_verify` takes.
    pub certificate: Vec<u8>,
    pub version: u16,
    /// Start of its validity (unix seconds).
    pub valid_from: u32,
    /// End of its validity (unix seconds).
    pub not_valid_after: u32,
    /// The responder's static public key (x-only), which the signature covers.
    pub server_static_pubkey: Vec<u8>,
    /// The authority public key (x-only) the signature was verified with: the one the
    /// initiator was created with.
    pub authority_pubkey: Vec<u8>,
}

impl From<Certificate> for Sv2Certificate {
    fn from(certificate: Certificate) -> Self {
        let message = certificate.signature_noise_message;
        let bytes: [u8; SIGNATURE_NOISE_MESSAGE_SIZE] = message.into();
        Self {
            certificate: bytes.to_vec(),
            version: message.version,
            valid_from: message.valid_from,
            not_valid_after: message.not_valid_after,
            server_static_pubkey: certificate.server_static_pubkey.serialize().to_vec(),
            authority_pubkey: certificate.authority_pubkey.serialize().to_vec(),
        }
    }
}

/// Why a certificate was refused, in the order the checks run, or which argument could not be
/// read.
#[derive(Debug, uniffi::Error)]
pub enum Sv2CertificateError {
    /// A key is not 32 bytes or not a valid key.
    BadKey,
    /// The certificate is not 74 bytes.
    BadCertificate,
    UnsupportedVersion {
        version: u16,
    },
    /// The signature does not verify for this static public key and this authority public key.
    /// Either key can be the cause, as can the signature bytes.
    InvalidSignature,
    /// The validity window ends before it starts.
    EmptyValidityWindow {
        valid_from: u32,
        not_valid_after: u32,
    },
    NotYetValid {
        valid_from: u32,
        now: u32,
    },
    Expired {
        not_valid_after: u32,
        now: u32,
    },
}

impl Display for Sv2CertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<CertificateError> for Sv2CertificateError {
    fn from(error: CertificateError) -> Self {
        match error {
            CertificateError::UnsupportedVersion { version } => {
                Self::UnsupportedVersion { version }
            }
            CertificateError::InvalidSignature => Self::InvalidSignature,
            CertificateError::EmptyValidityWindow {
                valid_from,
                not_valid_after,
            } => Self::EmptyValidityWindow {
                valid_from,
                not_valid_after,
            },
            CertificateError::NotYetValid { valid_from, now } => {
                Self::NotYetValid { valid_from, now }
            }
            CertificateError::Expired {
                not_valid_after,
                now,
            } => Self::Expired {
                not_valid_after,
                now,
            },
        }
    }
}

pub(crate) fn keypair(secret_key: &[u8]) -> Result<Keypair, Sv2CertificateError> {
    Keypair::from_seckey_slice(&Secp256k1::signing_only(), secret_key)
        .map_err(|_| Sv2CertificateError::BadKey)
}

fn public_key(public_key: &[u8]) -> Result<XOnlyPublicKey, Sv2CertificateError> {
    XOnlyPublicKey::from_slice(public_key).map_err(|_| Sv2CertificateError::BadKey)
}

pub(crate) fn signature_noise_message(
    certificate: Vec<u8>,
) -> Result<SignatureNoiseMessage, Sv2CertificateError> {
    let certificate: [u8; SIGNATURE_NOISE_MESSAGE_SIZE] = certificate
        .try_into()
        .map_err(|_| Sv2CertificateError::BadCertificate)?;
    Ok(certificate.into())
}

/// Derives the x-only public key of an authority secret key, or of a responder's static one.
#[uniffi::export]
pub fn sv2_x_only_public_key(secret_key: Vec<u8>) -> Result<Vec<u8>, Sv2CertificateError> {
    Ok(keypair(&secret_key)?
        .x_only_public_key()
        .0
        .serialize()
        .to_vec())
}

/// Issues the certificate of a responder: signs, with the authority secret key, that the
/// static public key `static_pub_key` (x-only) is the authority's from `valid_from` until
/// `not_valid_after` (unix seconds). Returns the 74 bytes `Sv2CodecState::new_responder` takes.
///
/// Only the holder of the authority secret key runs this; a server needs the result and its
/// static key.
#[uniffi::export]
pub fn sv2_certificate_sign(
    authority_priv_key: Vec<u8>,
    static_pub_key: Vec<u8>,
    valid_from: u32,
    not_valid_after: u32,
) -> Result<Vec<u8>, Sv2CertificateError> {
    let static_pub_key = public_key(&static_pub_key)?;
    let mut authority = keypair(&authority_priv_key)?;
    let message =
        SignatureNoiseMessage::sign(valid_from, not_valid_after, &static_pub_key, &authority);
    authority.non_secure_erase();
    let bytes: [u8; SIGNATURE_NOISE_MESSAGE_SIZE] = message.into();
    Ok(bytes.to_vec())
}

/// Checks a certificate the way an initiator does during the handshake, at the current system
/// time: it must have the supported version and be signed by `authority_pub_key` for
/// `static_pub_key`, and now must be inside its validity window, give or take the 10 seconds of
/// leeway the crate allows. The checks run in that order and the first failure is returned, so
/// a certificate issued for another static key or by another authority is `InvalidSignature`
/// whatever its timestamps.
#[uniffi::export]
pub fn sv2_certificate_verify(
    certificate: Vec<u8>,
    static_pub_key: Vec<u8>,
    authority_pub_key: Vec<u8>,
) -> Result<(), Sv2CertificateError> {
    Ok(signature_noise_message(certificate)?.verify(
        &public_key(&static_pub_key)?,
        &public_key(&authority_pub_key)?,
    )?)
}

/// Checks that `now` (unix seconds) falls inside the validity window of a certificate, give or
/// take the 10 seconds of leeway the crate allows. On its own it says nothing about who signed
/// the certificate.
#[uniffi::export]
pub fn sv2_certificate_check_validity_window(
    certificate: Vec<u8>,
    now: u32,
) -> Result<(), Sv2CertificateError> {
    Ok(signature_noise_message(certificate)?.check_validity_window(now)?)
}
