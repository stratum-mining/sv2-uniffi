use common_messages_sv2::{
    Protocol as InnerProtocol, SetupConnectionOwned as InnerSetupConnection,
};

use crate::messages::{
    error::Sv2MessageError, setup_connection_from_inner, setup_connection_to_inner,
};

#[derive(uniffi::Record)]
pub struct SetupConnection {
    pub protocol: u8,
    pub min_version: u16,
    pub max_version: u16,
    pub flags: u32,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub vendor: String,
    pub hardware_version: String,
    pub firmware: String,
    pub device_id: String,
}

#[derive(uniffi::Record)]
pub struct SetupConnectionSuccess {
    pub used_version: u16,
    pub flags: u32,
}

#[derive(uniffi::Record)]
pub struct SetupConnectionError {
    pub flags: u32,
    pub error_code: String,
}

#[derive(uniffi::Record)]
pub struct ChannelEndpointChanged {
    pub channel_id: u32,
}

#[derive(uniffi::Record)]
pub struct Reconnect {
    pub new_host: String,
    pub new_port: u16,
}

/// Helper function to check if `REQUIRES_STANDARD_JOBS` bit flag present: bit 0 of `flags`.
#[uniffi::export]
pub fn sv2_has_requires_std_job(flags: u32) -> bool {
    common_messages_sv2::has_requires_std_job(flags)
}

/// Helper function to check if `REQUIRES_VERSION_ROLLING` bit flag present: bit 2 of `flags`.
#[uniffi::export]
pub fn sv2_has_version_rolling(flags: u32) -> bool {
    common_messages_sv2::has_version_rolling(flags)
}

/// Helper function to check if `REQUIRES_WORK_SELECTION` bit flag present: bit 1 of `flags`.
#[uniffi::export]
pub fn sv2_has_work_selection(flags: u32) -> bool {
    common_messages_sv2::has_work_selection(flags)
}

/// Helper function to check if `DECLARE_TX_DATA` bit flag present: bit 0 of `flags`.
#[uniffi::export]
pub fn sv2_has_declare_tx_data(flags: u32) -> bool {
    common_messages_sv2::has_declare_tx_data(flags)
}

/// Check if passed flags support self flag: the crate's `SetupConnection::check_flags`, which
/// takes no message.
///
/// `protocol` is the `protocol` field of a `SetupConnection`. For the Mining Protocol (0) the
/// result is `false` when `available_flags` has the work selection bit or the version rolling
/// bit and `required_flags` does not have the same bit; no other bit is looked at. For the Job
/// Declaration Protocol (1) it is `false` when `available_flags` has its lowest bit and
/// `required_flags` does not. Always `false` for a protocol that defines no flags (Template
/// Distribution, 2), and for a protocol the crate has no name for.
#[uniffi::export]
pub fn sv2_setup_connection_check_flags(
    protocol: u8,
    available_flags: u32,
    required_flags: u32,
) -> bool {
    InnerSetupConnection::check_flags(
        InnerProtocol::from(protocol),
        available_flags,
        required_flags,
    )
}

/// Check whether received versions are supported.
///
/// If the range `min_version` to `max_version` and the one of `message` do not overlap,
/// return `None`, otherwise return the biggest version available to both. The crate takes
/// `min_version` to be at most `max_version`: the answer for bounds the other way round can be
/// a version outside them.
///
/// A message with a string field no message can carry is `FailedToSerializeString`, as it is
/// when encoded.
#[uniffi::export]
pub fn sv2_setup_connection_get_version(
    message: SetupConnection,
    min_version: u16,
    max_version: u16,
) -> Result<Option<u16>, Sv2MessageError> {
    Ok(setup_connection_to_inner(message)?.get_version(min_version, max_version))
}

/// Checks whether the flags of `message` indicate that the downstream requires standard job.
///
/// A message with a string field no message can carry is `FailedToSerializeString`, as it is
/// when encoded.
#[uniffi::export]
pub fn sv2_setup_connection_requires_standard_job(
    message: SetupConnection,
) -> Result<bool, Sv2MessageError> {
    Ok(setup_connection_to_inner(message)?.requires_standard_job())
}

/// Set the flag to indicate that the downstream requires a standard job.
///
/// Returns `message` with the flag set in its `flags`.
///
/// A message with a string field no message can carry is `FailedToSerializeString`, as it is
/// when encoded.
#[uniffi::export]
pub fn sv2_setup_connection_set_requires_standard_job(
    message: SetupConnection,
) -> Result<SetupConnection, Sv2MessageError> {
    let mut inner = setup_connection_to_inner(message)?;
    inner.set_requires_standard_job();
    Ok(setup_connection_from_inner(&inner))
}

/// Set a flag to indicate that the JDC allows Full Template mode.
///
/// Returns `message` with the flag set in its `flags`.
///
/// A message with a string field no message can carry is `FailedToSerializeString`, as it is
/// when encoded.
#[uniffi::export]
pub fn sv2_setup_connection_allow_full_template_mode(
    message: SetupConnection,
) -> Result<SetupConnection, Sv2MessageError> {
    let mut inner = setup_connection_to_inner(message)?;
    inner.allow_full_template_mode();
    Ok(setup_connection_from_inner(&inner))
}
