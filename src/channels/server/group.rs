use crate::channels::server::chain_tip::Sv2ChainTip;
use bitcoin::transaction::TxOut;
use channels_sv2::server::group::GroupChannel;
use std::convert::TryFrom;
use std::sync::{Arc, Mutex};

use crate::channels::server::error::Sv2ServerGroupChannelError;
use crate::channels::server::jobs::{extended::Sv2ExtendedJob, Sv2PrebuiltJob};
use crate::channels::txout::TxOutput;
use crate::messages::{
    sv2_message_to_inner,
    template_distribution::{NewTemplate, SetNewPrevHashTemplateDistribution},
    Sv2Message,
};

#[derive(uniffi::Object)]
pub struct Sv2GroupChannelServer {
    pub inner: Mutex<GroupChannel>,
}

#[uniffi::export]
impl Sv2GroupChannelServer {
    /// `version_rolling_allowed` is the version-rolling policy the group's jobs advertise. It
    /// must be the policy of the extended channels of the group, which refuse a job with a
    /// looser one. Standard channels in the group always allow rolling within the
    /// general-purpose version mask.
    ///
    /// `pool_tag_string` is added to the coinbase scriptSig as `Sv2/pool_tag_string//`.
    /// `ScriptSigSizeTooLarge` if the tag, the extranonce and a worst-case coinbase prefix do not
    /// fit the coinbase `scriptSig` budget.
    ///
    /// The crate's check does not hold for a size within a few tens of the largest `u64`: on a
    /// 64-bit target built without overflow checks it is accepted, and a template the group
    /// channel is then given is refused or panics, depending on the length of its
    /// `coinbase_prefix`, and a prebuilt job panics; after such a panic every call on the
    /// object is `LockError`. With overflow checks the check itself panics
    /// (stratum-mining/stratum#2578).
    ///
    /// The tag pushed, `Sv2/<pool tag>/<miner tag>/`, is at most 75 bytes: a longer one passes
    /// here when the budget allows it, and every job the channel then builds from a template
    /// is refused.
    #[uniffi::constructor]
    pub fn new(
        group_channel_id: u32,
        full_extranonce_size: u64,
        version_rolling_allowed: bool,
        pool_tag_string: String,
    ) -> Result<Self, Sv2ServerGroupChannelError> {
        let inner = GroupChannel::new_for_pool(
            group_channel_id,
            usize::try_from(full_extranonce_size)
                .map_err(|_| Sv2ServerGroupChannelError::ScriptSigSizeTooLarge)?,
            version_rolling_allowed,
            pool_tag_string,
        )
        .map_err(|e| {
            Sv2ServerGroupChannelError::from_inner(
                e,
                Sv2ServerGroupChannelError::FailedToCreateGroupChannel,
            )
        })?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Creates the group channel of a Sv2 Job Declaration Client, as `new` does for a pool.
    /// The tags are added to the coinbase scriptSig as `Sv2/pool_tag_string/miner_tag_string/`.
    ///
    /// The crate's check does not hold for a size within a few tens of the largest `u64`: on a
    /// 64-bit target built without overflow checks it is accepted, and a template the group
    /// channel is then given is refused or panics, depending on the length of its
    /// `coinbase_prefix`, and a prebuilt job panics; after such a panic every call on the
    /// object is `LockError`. With overflow checks the check itself panics
    /// (stratum-mining/stratum#2578).
    #[uniffi::constructor]
    pub fn new_for_job_declaration_client(
        group_channel_id: u32,
        full_extranonce_size: u64,
        version_rolling_allowed: bool,
        pool_tag_string: Option<String>,
        miner_tag_string: String,
    ) -> Result<Self, Sv2ServerGroupChannelError> {
        let inner = GroupChannel::new_for_job_declaration_client(
            group_channel_id,
            usize::try_from(full_extranonce_size)
                .map_err(|_| Sv2ServerGroupChannelError::ScriptSigSizeTooLarge)?,
            version_rolling_allowed,
            pool_tag_string,
            miner_tag_string,
        )
        .map_err(|e| {
            Sv2ServerGroupChannelError::from_inner(
                e,
                Sv2ServerGroupChannelError::FailedToCreateGroupChannel,
            )
        })?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    /// Adds a channel to the group. Fails if `full_extranonce_size` is not the group's, and the
    /// channel is then not in the group.
    pub fn add_channel_id(
        &self,
        channel_id: u32,
        full_extranonce_size: u64,
    ) -> Result<(), Sv2ServerGroupChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        channel
            .add_channel_id(
                channel_id,
                usize::try_from(full_extranonce_size)
                    .map_err(|_| Sv2ServerGroupChannelError::FailedToCreateGroupChannel)?,
            )
            .map_err(|_| Sv2ServerGroupChannelError::FailedToCreateGroupChannel)?;
        Ok(())
    }

    pub fn remove_channel_id(&self, channel_id: u32) -> Result<(), Sv2ServerGroupChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        channel.remove_channel_id(channel_id);
        Ok(())
    }

    /// Updates the group channel with a new template.
    ///
    /// At most 16 future jobs are kept: storing one more evicts the oldest, and a future
    /// template with the `template_id` of a kept future job replaces that job. A template that is not
    /// a future one requires the chain tip and replaces the active job; without a chain tip it is
    /// `ChainTipNotSet`. `ScriptSigSizeTooLarge` if the template's `coinbase_prefix` pushes the
    /// coinbase `scriptSig` past its budget of 100 bytes.
    pub fn on_new_template(
        &self,
        new_template: NewTemplate,
        coinbase_reward_outputs: Vec<TxOutput>,
    ) -> Result<(), Sv2ServerGroupChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let coinbase_reward_outputs: Vec<TxOut> = coinbase_reward_outputs
            .into_iter()
            .map(|output| output.to_txout())
            .collect();

        let any_message = sv2_message_to_inner(Sv2Message::NewTemplate {
            message: new_template,
        })
        .map_err(|error| Sv2ServerGroupChannelError::FailedToConvertMessage { error })?;

        let inner_template = match any_message {
            parsers_sv2::AnyMessageOwned::TemplateDistribution(
                parsers_sv2::TemplateDistributionOwned::NewTemplate(template),
            ) => template,
            _ => return Err(Sv2ServerGroupChannelError::MessageIsNotNewTemplate),
        };

        channel
            .on_new_template(inner_template, coinbase_reward_outputs)
            .map_err(|e| {
                Sv2ServerGroupChannelError::from_inner(
                    e,
                    Sv2ServerGroupChannelError::FailedToProcessNewTemplate,
                )
            })?;
        Ok(())
    }

    /// Activates the future job of the template the message names and updates the chain tip.
    ///
    /// With no future job kept the message is still applied: the chain tip is updated and the active
    /// job, which commits to the previous one, is dropped. Fails if future jobs are kept but none is
    /// of that template, leaving the chain tip untouched.
    pub fn on_set_new_prev_hash(
        &self,
        set_new_prev_hash: SetNewPrevHashTemplateDistribution,
    ) -> Result<(), Sv2ServerGroupChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let any_message = sv2_message_to_inner(Sv2Message::SetNewPrevHashTemplateDistribution {
            message: set_new_prev_hash,
        })
        .map_err(|error| Sv2ServerGroupChannelError::FailedToConvertMessage { error })?;

        let inner_set_new_prev_hash = match any_message {
            parsers_sv2::AnyMessageOwned::TemplateDistribution(
                parsers_sv2::TemplateDistributionOwned::SetNewPrevHash(set_new_prev_hash),
            ) => set_new_prev_hash,
            _ => return Err(Sv2ServerGroupChannelError::MessageIsNotSetNewPrevHash),
        };

        channel
            .on_set_new_prev_hash(inner_set_new_prev_hash)
            .map_err(|_| Sv2ServerGroupChannelError::FailedToProcessNewPrevHash)?;
        Ok(())
    }

    pub fn get_group_channel_id(&self) -> Result<u32, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.get_group_channel_id())
    }

    pub fn get_channel_ids(&self) -> Result<Vec<u32>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.get_channel_ids().copied().collect())
    }

    /// The active job of the group, for its member channels to import through their
    /// `on_group_channel_job`.
    pub fn get_active_job(&self) -> Result<Arc<Sv2ExtendedJob>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let inner_job = channel
            .get_active_job()
            .ok_or(Sv2ServerGroupChannelError::FailedToGetActiveJob)?;
        Ok(Arc::new(Sv2ExtendedJob::from_inner(inner_job.clone())))
    }

    /// The future job `job_id` of the group, if it keeps one.
    pub fn get_future_job(
        &self,
        job_id: u32,
    ) -> Result<Option<Arc<Sv2ExtendedJob>>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel
            .get_future_job(job_id)
            .map(|job| Arc::new(Sv2ExtendedJob::from_inner(job.clone()))))
    }

    pub fn get_future_job_id_from_template_id(
        &self,
        template_id: u64,
    ) -> Result<Option<u32>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let job_id = channel.get_future_job_id_from_template_id(template_id);
        Ok(job_id)
    }

    pub fn get_full_extranonce_size(&self) -> Result<u64, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.get_full_extranonce_size() as u64)
    }

    /// Sets the full extranonce size of the group, and clears its channel ids if the size
    /// changes. `ScriptSigSizeTooLarge` if the new size does not fit the coinbase `scriptSig`
    /// budget, leaving the group channel unchanged.
    ///
    /// The crate's check does not hold for a size within a few tens of the largest `u64`: on a
    /// 64-bit target built without overflow checks it is accepted, and a template the group
    /// channel is then given is refused or panics, depending on the length of its
    /// `coinbase_prefix`, and a prebuilt job panics; after such a panic every call on the
    /// object is `LockError`. With overflow checks the check itself panics
    /// (stratum-mining/stratum#2578).
    pub fn set_full_extranonce_size(
        &self,
        full_extranonce_size: u64,
    ) -> Result<(), Sv2ServerGroupChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        channel
            .set_full_extranonce_size(
                usize::try_from(full_extranonce_size)
                    .map_err(|_| Sv2ServerGroupChannelError::ScriptSigSizeTooLarge)?,
            )
            .map_err(|_| Sv2ServerGroupChannelError::ScriptSigSizeTooLarge)
    }

    pub fn get_chain_tip(&self) -> Result<Option<Sv2ChainTip>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.get_chain_tip().map(Sv2ChainTip::from))
    }

    /// Stores a prebuilt job, broadcast to the group as the `NewExtendedMiningJob` carrying the
    /// given bytes, with the group's version-rolling policy and no extranonce prefix.
    /// Without an `ntime_start` the job is kept for `activate_future_job`; with one it requires
    /// the chain tip, is active under it and replaces the active job.
    ///
    /// Returns the job id. `ChainTipNotSet` for a job with an `ntime_start` on a group channel
    /// without a chain tip, and `JobNtimeStartBelowChainTip` for one below the tip's. The group
    /// channel is left unchanged on every error.
    pub fn on_prebuilt_job(&self, job: Sv2PrebuiltJob) -> Result<u32, Sv2ServerGroupChannelError> {
        let job = job
            .into_inner()
            .ok_or(Sv2ServerGroupChannelError::BadPrebuiltJob)?;
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        channel.on_prebuilt_job(job).map_err(|e| {
            Sv2ServerGroupChannelError::from_inner(
                e,
                Sv2ServerGroupChannelError::FailedToProcessPrebuiltJob,
            )
        })
    }

    /// Activates the future job `job_id` under `chain_tip`, the way `on_set_new_prev_hash`
    /// activates the job of a template. For a prebuilt job this is the only way to activate
    /// it. The previously active job and the other future jobs are dropped, and the chain tip
    /// is updated. `JobIdNotFound` if no future job carries `job_id`, leaving the group channel
    /// unchanged.
    pub fn activate_future_job(
        &self,
        job_id: u32,
        chain_tip: Sv2ChainTip,
    ) -> Result<(), Sv2ServerGroupChannelError> {
        let chain_tip = chain_tip
            .into_inner()
            .ok_or(Sv2ServerGroupChannelError::BadChainTip)?;
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        channel.activate_future_job(job_id, chain_tip).map_err(|e| {
            Sv2ServerGroupChannelError::from_inner(
                e,
                Sv2ServerGroupChannelError::FailedToProcessNewPrevHash,
            )
        })
    }

    /// Returns the number of channel IDs associated with this group channel.
    pub fn get_channel_ids_count(&self) -> Result<u64, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.get_channel_ids_count() as u64)
    }

    /// Returns `true` if this group channel contains `channel_id`.
    pub fn has_channel_id(&self, channel_id: u32) -> Result<bool, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.has_channel_id(channel_id))
    }

    /// Whether the group channel has no channel ids.
    pub fn is_empty(&self) -> Result<bool, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        Ok(channel.is_empty())
    }
}
