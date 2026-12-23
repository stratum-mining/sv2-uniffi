pub mod error;
pub mod extended;
pub mod standard;

use crate::messages::{
    inner_to_sv2_message, mining::SetCustomMiningJob, template_distribution::NewTemplate,
    Sv2Message,
};
use binary_sv2::U256Owned;
use channels_sv2::server::jobs::{JobOrigin, PrebuiltJob};
use parsers_sv2::{AnyMessageOwned, MiningOwned, TemplateDistributionOwned};
use std::convert::TryInto;

/// The message a server job was built from.
#[derive(uniffi::Enum)]
pub enum Sv2JobOrigin {
    NewTemplate {
        new_template: NewTemplate,
    },
    SetCustomMiningJob {
        set_custom_mining_job: SetCustomMiningJob,
    },
    /// A prebuilt job, whose bytes the job's message carries as given.
    Prebuilt,
}

impl Sv2JobOrigin {
    /// `None` if the message conversion does not give back the message it was given.
    pub(crate) fn from_inner(origin: &JobOrigin) -> Option<Self> {
        match origin {
            JobOrigin::NewTemplate(template) => {
                match inner_to_sv2_message(&AnyMessageOwned::TemplateDistribution(
                    TemplateDistributionOwned::NewTemplate(template.clone()),
                )) {
                    Sv2Message::NewTemplate { message } => Some(Self::NewTemplate {
                        new_template: message,
                    }),
                    _ => None,
                }
            }
            JobOrigin::SetCustomMiningJob(job) => {
                match inner_to_sv2_message(&AnyMessageOwned::Mining(
                    MiningOwned::SetCustomMiningJob(job.clone()),
                )) {
                    Sv2Message::SetCustomMiningJob { message } => Some(Self::SetCustomMiningJob {
                        set_custom_mining_job: message,
                    }),
                    _ => None,
                }
            }
            JobOrigin::Prebuilt => Some(Self::Prebuilt),
        }
    }
}

/// A job whose coinbase and merkle path the channel does not assemble: the application hands
/// them over as the fields a `NewExtendedMiningJob` carries, and the channel serves them as
/// given. The channel only adds the job id and its version-rolling policy; no pool or miner
/// tag is added and no coinbase output is parsed out.
///
/// The extranonce slot the bytes leave between prefix and suffix is taken to be the channel's
/// full extranonce size, and the bytes around a zero-filled slot of that size must deserialize
/// as a coinbase transaction. The coinbase of a found block is reported as
/// `coinbase_tx_prefix || extranonce || coinbase_tx_suffix`, so for a SegWit coinbase the
/// application restores the BIP141 fields it stripped.
#[derive(uniffi::Record)]
pub struct Sv2PrebuiltJob {
    /// Unset for a future job, which the channel's `activate_future_job` activates. Set, the
    /// job is active under the channel's current chain tip and must not be below the tip's
    /// `ntime_start`.
    pub ntime_start: Option<u32>,
    pub version: u32,
    /// Coinbase bytes before the extranonce, stripped of BIP141 fields.
    pub coinbase_tx_prefix: Vec<u8>,
    /// Coinbase bytes after the extranonce, stripped likewise.
    pub coinbase_tx_suffix: Vec<u8>,
    /// Merkle path hashes ordered from deepest.
    pub merkle_path: Vec<Vec<u8>>,
}

impl Sv2PrebuiltJob {
    /// `None` if a field does not fit the `NewExtendedMiningJob` field it stands for.
    pub(crate) fn into_inner(self) -> Option<PrebuiltJob> {
        let merkle_path = self
            .merkle_path
            .into_iter()
            .map(|hash| hash.try_into().ok())
            .collect::<Option<Vec<U256Owned>>>()?;
        Some(PrebuiltJob {
            ntime_start: self.ntime_start,
            version: self.version,
            coinbase_tx_prefix: self.coinbase_tx_prefix.try_into().ok()?,
            coinbase_tx_suffix: self.coinbase_tx_suffix.try_into().ok()?,
            merkle_path: merkle_path.try_into().ok()?,
        })
    }
}
