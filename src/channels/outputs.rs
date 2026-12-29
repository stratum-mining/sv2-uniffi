//! The deserialization of transaction outputs of `channels_sv2::outputs`.

use crate::channels::txout::TxOutput;
use channels_sv2::outputs::{
    deserialize_outputs, deserialize_template_outputs, OutputsDeserializationError,
};
use std::fmt::Display;

/// The crate's `OutputsDeserializationError`, which has no variants of its own.
#[derive(Debug, uniffi::Error)]
pub enum Sv2OutputsDeserializationError {
    /// The bytes are not the serialized outputs the function expects.
    FailedToDeserializeOutputs,
}

impl Display for Sv2OutputsDeserializationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

impl From<OutputsDeserializationError> for Sv2OutputsDeserializationError {
    fn from(error: OutputsDeserializationError) -> Self {
        match error {
            OutputsDeserializationError => Self::FailedToDeserializeOutputs,
        }
    }
}

fn to_records(outputs: Vec<bitcoin::TxOut>) -> Vec<TxOutput> {
    outputs.into_iter().map(TxOutput::from_txout).collect()
}

/// Deserializes the `coinbase_tx_outputs` of a `NewTemplate` message, which are
/// `coinbase_tx_outputs_count` serialized outputs one after the other.
///
/// Only for the outputs of a `NewTemplate`: not suitable for those of a `SetCustomMiningJob`
/// or of an `AllocateMiningJobToken.Success`.
///
/// Fails when the bytes hold fewer outputs than `coinbase_tx_outputs_count`. Bytes after
/// that many outputs are not read.
#[uniffi::export]
pub fn sv2_deserialize_template_outputs(
    serialized_outputs: Vec<u8>,
    coinbase_tx_outputs_count: u32,
) -> Result<Vec<TxOutput>, Sv2OutputsDeserializationError> {
    Ok(to_records(deserialize_template_outputs(
        serialized_outputs,
        coinbase_tx_outputs_count,
    )?))
}

/// Deserializes outputs serialized as a list: the count of outputs as a Bitcoin compact
/// size, then the outputs. The count is the one the bytes carry, and nothing is expected of
/// it.
///
/// Fails when the bytes are not such a list, to their end.
#[uniffi::export]
pub fn sv2_deserialize_outputs(
    serialized_outputs: Vec<u8>,
) -> Result<Vec<TxOutput>, Sv2OutputsDeserializationError> {
    Ok(to_records(deserialize_outputs(serialized_outputs)?))
}
