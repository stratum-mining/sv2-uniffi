use extensions_sv2::UserIdentity;
use std::fmt::Display;

#[derive(uniffi::Record)]
pub struct RequestExtensions {
    pub request_id: u16,
    pub requested_extensions: Vec<u16>,
}

#[derive(uniffi::Record)]
pub struct RequestExtensionsSuccess {
    pub request_id: u16,
    pub supported_extensions: Vec<u16>,
}

#[derive(uniffi::Record)]
pub struct RequestExtensionsError {
    pub request_id: u16,
    pub unsupported_extensions: Vec<u16>,
    pub required_extensions: Vec<u16>,
}

/// What the crate's `UserIdentity` constructors fail with: the crate gives a reason and no
/// variants.
#[derive(Debug, uniffi::Error)]
pub enum Sv2UserIdentityError {
    /// There are more than 32 bytes, or one of them is not a printable ASCII character
    /// (`0x20` to `0x7E`). `reason` is the crate's, and says which.
    InvalidUserIdentity { reason: String },
}

impl Display for Sv2UserIdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// The UserIdentity of the Worker-Specific Hashrate Tracking extension (0x0002), which can be
/// appended to `SubmitSharesExtended` messages as a TLV field when the extension is
/// negotiated.
///
/// The UserIdentity is the value of the TLV (at most 32 bytes, which the TLV carries without
/// a length prefix). Like a `STR0_255`, every byte is a printable ASCII character (`0x20` to
/// `0x7E`).
///
/// The encoders and decoders here do not carry TLV fields, so this value is built and read by
/// the application (carrying them is tracked in stratum-mining/sv2-uniffi#5).
#[derive(uniffi::Object)]
pub struct Sv2UserIdentity {
    inner: UserIdentity,
}

fn user_identity(
    inner: Result<UserIdentity, &'static str>,
) -> Result<Sv2UserIdentity, Sv2UserIdentityError> {
    match inner {
        Ok(inner) => Ok(Sv2UserIdentity { inner }),
        Err(reason) => Err(Sv2UserIdentityError::InvalidUserIdentity {
            reason: reason.to_string(),
        }),
    }
}

#[uniffi::export]
impl Sv2UserIdentity {
    /// Creates a UserIdentity from a string.
    ///
    /// Fails under the same conditions as `from_bytes`.
    #[uniffi::constructor]
    pub fn new(user_identity: String) -> Result<Self, Sv2UserIdentityError> {
        self::user_identity(UserIdentity::new(&user_identity))
    }

    /// Creates a UserIdentity directly from raw bytes.
    ///
    /// `InvalidUserIdentity` if there are more than 32 bytes, or if any of them is not a
    /// printable ASCII character (`0x20` to `0x7E`).
    #[uniffi::constructor]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, Sv2UserIdentityError> {
        self::user_identity(UserIdentity::from_bytes(&bytes))
    }

    /// Returns the UserIdentity as a string.
    pub fn as_str(&self) -> String {
        self.inner.as_str().to_string()
    }

    /// Returns the raw bytes of the UserIdentity.
    pub fn as_bytes(&self) -> Vec<u8> {
        self.inner.as_bytes().to_vec()
    }

    /// Returns the length of the UserIdentity in bytes.
    pub fn len(&self) -> u64 {
        self.inner.len() as u64
    }

    /// Returns true if the UserIdentity is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}
