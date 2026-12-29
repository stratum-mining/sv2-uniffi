//! The merkle root computations of `channels_sv2::merkle_root`.

use channels_sv2::merkle_root::{merkle_root_from_path, merkle_root_from_path_};
use std::convert::TryInto;
use std::fmt::Display;

/// Why `sv2_merkle_root_from_coinbase_id` could not hand its arguments to the crate.
#[derive(Debug, uniffi::Error)]
pub enum Sv2MerkleRootError {
    /// The coinbase transaction hash is not 32 bytes.
    InvalidCoinbaseId,
}

impl Display for Sv2MerkleRootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self)
    }
}

/// Computes the merkle root (32 bytes) from the parts of a coinbase transaction and a path of
/// transaction hashes, the crate's `merkle_root_from_path`.
///
/// `coinbase_tx_prefix`, `extranonce` and `coinbase_tx_suffix`, in that order, must be the
/// serialization of a coinbase transaction: one that deserializes as a transaction and has
/// exactly one input, which spends the null outpoint. `extranonce` is the whole extranonce,
/// the bytes between the prefix and the suffix. The root is the transaction's id (its hash
/// without witness data), hashed with each element of `path` in turn as
/// `sv2_merkle_root_from_coinbase_id` does.
///
/// Returns nothing when the bytes are not such a transaction.
#[uniffi::export]
pub fn sv2_merkle_root_from_path(
    coinbase_tx_prefix: Vec<u8>,
    coinbase_tx_suffix: Vec<u8>,
    extranonce: Vec<u8>,
    path: Vec<Vec<u8>>,
) -> Option<Vec<u8>> {
    merkle_root_from_path(&coinbase_tx_prefix, &coinbase_tx_suffix, &extranonce, &path)
        .map(|root| root.to_vec())
}

/// Computes the merkle root (32 bytes) from the hash of a coinbase transaction and a path of
/// transaction hashes, the crate's `merkle_root_from_path_`. It is named after its first
/// argument because the names the generators derive drop the trailing underscore.
///
/// The root starts as `coinbase_id` and, for each element of `path` in turn, becomes the
/// double SHA-256 of the root followed by the element. With an empty `path` it is
/// `coinbase_id`. The crate hashes the elements as they are, whatever their length.
///
/// Fails with `InvalidCoinbaseId` when `coinbase_id` is not 32 bytes.
#[uniffi::export]
pub fn sv2_merkle_root_from_coinbase_id(
    coinbase_id: Vec<u8>,
    path: Vec<Vec<u8>>,
) -> Result<Vec<u8>, Sv2MerkleRootError> {
    let coinbase_id: [u8; 32] = coinbase_id
        .try_into()
        .map_err(|_| Sv2MerkleRootError::InvalidCoinbaseId)?;
    Ok(merkle_root_from_path_(coinbase_id, &path).to_vec())
}
