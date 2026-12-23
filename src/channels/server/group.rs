use crate::channels::server::chain_tip::Sv2ChainTip;
use bitcoin::transaction::TxOut;
use channels_sv2::server::group::GroupChannel;
use parsers_sv2::{AnyMessageOwned as AnyMessage, MiningOwned as Mining};
use std::convert::TryFrom;
use std::sync::Mutex;

use crate::channels::server::error::Sv2ServerGroupChannelError;
use crate::channels::txout::TxOutput;
use crate::messages::{
    inner_to_sv2_message,
    mining::NewExtendedMiningJob,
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
    /// `coinbase_prefix`; with overflow checks the check itself panics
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

    pub fn get_active_job(&self) -> Result<NewExtendedMiningJob, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let inner_job = channel
            .get_active_job()
            .ok_or(Sv2ServerGroupChannelError::FailedToGetActiveJob)?;
        let inner_job_message = inner_job.get_job_message();
        let job_message = inner_to_sv2_message(&AnyMessage::Mining(Mining::NewExtendedMiningJob(
            inner_job_message.clone(),
        )));
        let job_message = match job_message {
            Sv2Message::NewExtendedMiningJob { message: job } => job,
            _ => return Err(Sv2ServerGroupChannelError::MessageIsNotNewExtendedMiningJob),
        };
        Ok(job_message)
    }

    pub fn get_future_job(
        &self,
        job_id: u32,
    ) -> Result<Option<NewExtendedMiningJob>, Sv2ServerGroupChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerGroupChannelError::LockError)?;
        let inner_job = channel.get_future_job(job_id);
        let job = inner_job
            .map(|job| {
                let job_message = job.get_job_message();
                let job_message = inner_to_sv2_message(&AnyMessage::Mining(
                    Mining::NewExtendedMiningJob(job_message.clone()),
                ));
                let job_message = match job_message {
                    Sv2Message::NewExtendedMiningJob { message: job } => job,
                    _ => return Err(Sv2ServerGroupChannelError::MessageIsNotNewExtendedMiningJob),
                };
                Ok(job_message)
            })
            .transpose()?;
        Ok(job)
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
    /// `coinbase_prefix`; with overflow checks the check itself panics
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
}
