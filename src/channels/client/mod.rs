//! The channels of a Sv2 Mining Client, as `channels_sv2::client` has them.

mod error;
mod extended;
mod group;
mod share_accounting;
mod standard;

use crate::messages::{
    error::Sv2MessageError,
    inner_to_sv2_message,
    mining::{NewExtendedMiningJob, NewMiningJob},
    sv2_message_to_inner, Sv2Message,
};
use bitcoin::Target;
use mining_sv2::{NewExtendedMiningJobOwned, NewMiningJobOwned};
use parsers_sv2::{AnyMessageOwned, MiningOwned};
use std::convert::TryInto;

/// Why a message record did not become the crate's message.
pub(crate) enum ConvertError {
    Message(Sv2MessageError),
    /// The conversion gave back a message of another kind than it was given.
    Mismatch,
}

pub(crate) fn mining_to_inner(message: Sv2Message) -> Result<MiningOwned, ConvertError> {
    match sv2_message_to_inner(message).map_err(ConvertError::Message)? {
        AnyMessageOwned::Mining(message) => Ok(message),
        _ => Err(ConvertError::Mismatch),
    }
}

pub(crate) fn new_extended_mining_job_to_inner(
    message: NewExtendedMiningJob,
) -> Result<NewExtendedMiningJobOwned, ConvertError> {
    match mining_to_inner(Sv2Message::NewExtendedMiningJob { message })? {
        MiningOwned::NewExtendedMiningJob(message) => Ok(message),
        _ => Err(ConvertError::Mismatch),
    }
}

pub(crate) fn new_extended_mining_job_from_inner(
    message: &NewExtendedMiningJobOwned,
) -> Result<NewExtendedMiningJob, ConvertError> {
    match inner_to_sv2_message(&AnyMessageOwned::Mining(MiningOwned::NewExtendedMiningJob(
        message.clone(),
    ))) {
        Sv2Message::NewExtendedMiningJob { message } => Ok(message),
        _ => Err(ConvertError::Mismatch),
    }
}

pub(crate) fn new_mining_job_from_inner(
    message: &NewMiningJobOwned,
) -> Result<NewMiningJob, ConvertError> {
    match inner_to_sv2_message(&AnyMessageOwned::Mining(MiningOwned::NewMiningJob(
        message.clone(),
    ))) {
        Sv2Message::NewMiningJob { message } => Ok(message),
        _ => Err(ConvertError::Mismatch),
    }
}

/// `None` unless `target` is 32 bytes, which are read as little-endian.
pub(crate) fn target_from_le_bytes(target: Vec<u8>) -> Option<Target> {
    let target: [u8; 32] = target.try_into().ok()?;
    Some(Target::from_le_bytes(target))
}
