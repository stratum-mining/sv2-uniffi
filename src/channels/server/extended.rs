use crate::channels::server::chain_tip::Sv2ChainTip;
use bitcoin::transaction::TxOut;
use bitcoin::Target;
use channels_sv2::server::extended::ExtendedChannel;
use std::{
    convert::TryInto,
    sync::{Arc, Mutex},
};

use crate::channels::extranonce::prefix::Sv2ExtranoncePrefix;
use crate::channels::server::error::Sv2ServerExtendedChannelError;
use crate::channels::server::jobs::extended::Sv2ExtendedJob;
use crate::channels::server::jobs::Sv2PrebuiltJob;
use crate::channels::server::share_accounting::{
    ShareAccounting, ShareValidationError, ShareValidationResult,
};
use crate::channels::txout::TxOutput;
use crate::messages::{
    mining::{SetCustomMiningJob, SubmitSharesExtended},
    sv2_message_to_inner,
    template_distribution::{NewTemplate, SetNewPrevHashTemplateDistribution},
    Sv2Message,
};

#[derive(uniffi::Object)]
pub struct Sv2ExtendedChannelServer {
    pub inner: Mutex<ExtendedChannel>,
}

#[uniffi::export]
impl Sv2ExtendedChannelServer {
    /// Creates the channel of a Sv2 Pool Server.
    ///
    /// A zero `max_target` is refused with `BadMaxTarget`, and with `InvalidNominalHashrate`
    /// a nominal hashrate that is NaN, infinite or negative (`-0.0` included), or an
    /// `expected_share_per_minute` that is NaN, infinite, zero or negative.
    ///
    /// `pool_tag_string` is added to the coinbase scriptSig as `Sv2/pool_tag_string//`, and the
    /// channel is refused if the tag, the full extranonce and a worst-case coinbase prefix do
    /// not fit the coinbase `scriptSig` budget
    /// (`ScriptSigSizeTooLarge`).
    ///
    /// A channel the crate refuses has consumed its extranonce prefix all the same, which stays
    /// reserved in its allocator like the one of a closed channel, see
    /// `Sv2ExtranonceAllocator::set_prev_hash`. A `max_target` that is not 32 bytes is refused
    /// before that.
    ///
    /// The crate checks the prefix alone here, at most 32 bytes: unlike the setters, it accepts
    /// a prefix that passes 32 bytes together with `rollable_extranonce_size`.
    ///
    /// `max_past_jobs` caps the past jobs kept under the current chain tip; unset and 0 both
    /// select the crate default.
    ///
    /// The tag pushed, `Sv2/<pool tag>/<miner tag>/`, is at most 75 bytes: a longer one passes
    /// here when the budget allows it, and every job the channel then builds from a template
    /// is refused.
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        channel_id: u32,
        user_identity: String,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
        max_target: Vec<u8>,
        nominal_hashrate: f32,
        version_rolling_allowed: bool,
        rollable_extranonce_size: u16,
        share_batch_size: u32,
        expected_share_per_minute: f32,
        pool_tag_string: String,
        max_past_jobs: Option<u32>,
    ) -> Result<Self, Sv2ServerExtendedChannelError> {
        let max_target: [u8; 32] = max_target
            .try_into()
            .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)?;
        let max_target = Target::from_le_bytes(max_target);
        let extranonce_prefix = extranonce_prefix
            .take_inner()
            .map_err(|_| Sv2ServerExtendedChannelError::FailedToConsumeExtranoncePrefix)?;

        let channel = ExtendedChannel::new_for_pool(
            channel_id,
            user_identity,
            extranonce_prefix,
            max_target,
            nominal_hashrate,
            version_rolling_allowed,
            rollable_extranonce_size,
            share_batch_size as usize,
            expected_share_per_minute,
            pool_tag_string,
            max_past_jobs.map(|jobs| jobs as usize),
        )
        .map_err(|e| {
            Sv2ServerExtendedChannelError::from_inner(
                e,
                Sv2ServerExtendedChannelError::FailedToCreateExtendedChannel,
            )
        })?;

        Ok(Self {
            inner: Mutex::new(channel),
        })
    }

    /// Creates the channel of a Sv2 Job Declaration Client, as `new` does for a pool. The tags
    /// are added to the coinbase scriptSig as `Sv2/pool_tag_string/miner_tag_string/`.
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new_for_job_declaration_client(
        channel_id: u32,
        user_identity: String,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
        max_target: Vec<u8>,
        nominal_hashrate: f32,
        version_rolling_allowed: bool,
        rollable_extranonce_size: u16,
        share_batch_size: u32,
        expected_share_per_minute: f32,
        pool_tag_string: Option<String>,
        miner_tag_string: String,
        max_past_jobs: Option<u32>,
    ) -> Result<Self, Sv2ServerExtendedChannelError> {
        let max_target: [u8; 32] = max_target
            .try_into()
            .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)?;
        let max_target = Target::from_le_bytes(max_target);
        let extranonce_prefix = extranonce_prefix
            .take_inner()
            .map_err(|_| Sv2ServerExtendedChannelError::FailedToConsumeExtranoncePrefix)?;

        let channel = ExtendedChannel::new_for_job_declaration_client(
            channel_id,
            user_identity,
            extranonce_prefix,
            max_target,
            nominal_hashrate,
            version_rolling_allowed,
            rollable_extranonce_size,
            share_batch_size as usize,
            expected_share_per_minute,
            pool_tag_string,
            miner_tag_string,
            max_past_jobs.map(|jobs| jobs as usize),
        )
        .map_err(|e| {
            Sv2ServerExtendedChannelError::from_inner(
                e,
                Sv2ServerExtendedChannelError::FailedToCreateExtendedChannel,
            )
        })?;

        Ok(Self {
            inner: Mutex::new(channel),
        })
    }

    /// Recomputes the channel's target from a new nominal hashrate, clamped to the requested max
    /// target, and then applies the upstream target if `set_upstream_target` set one.
    ///
    /// `InvalidNominalHashrate` when the hashrate is NaN, infinite or negative (`-0.0` included)
    /// and `BadMaxTarget` when `requested_max_target` is zero, leaving the channel unchanged.
    pub fn update_channel(
        &self,
        nominal_hashrate: f32,
        requested_max_target: Option<Vec<u8>>,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let requested_max_target: Option<Target> = match requested_max_target {
            Some(target) => {
                let target_array: [u8; 32] = target
                    .try_into()
                    .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)?;
                Some(Target::from_le_bytes(target_array))
            }
            None => None,
        };
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel
            .update_channel(nominal_hashrate, requested_max_target)
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::FailedToUpdateChannel,
                )
            })?;
        Ok(())
    }

    /// Updates the channel with a new template.
    ///
    /// At most 16 future jobs are kept: storing one more evicts the oldest, and a future
    /// template with the `template_id` of a kept future job replaces that job. A template that is not
    /// a future one requires the chain tip, and moves the active job to the past jobs, of which at
    /// most `max_past_jobs` are kept; without a chain tip it is `ChainTipNotSet`.
    /// `ScriptSigSizeTooLarge` if the template's `coinbase_prefix` pushes the coinbase `scriptSig`
    /// past its budget of 100 bytes.
    pub fn on_new_template(
        &self,
        new_template: NewTemplate,
        coinbase_reward_outputs: Vec<TxOutput>,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let coinbase_reward_outputs: Vec<TxOut> = coinbase_reward_outputs
            .into_iter()
            .map(|output| output.to_txout())
            .collect();

        let any_message = sv2_message_to_inner(Sv2Message::NewTemplate {
            message: new_template,
        })
        .map_err(|error| Sv2ServerExtendedChannelError::FailedToConvertMessage { error })?;

        let inner_template = match any_message {
            parsers_sv2::AnyMessageOwned::TemplateDistribution(
                parsers_sv2::TemplateDistributionOwned::NewTemplate(template),
            ) => template,
            _ => return Err(Sv2ServerExtendedChannelError::MessageIsNotNewTemplate),
        };

        channel
            .on_new_template(inner_template, coinbase_reward_outputs)
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::FailedToProcessNewTemplate,
                )
            })?;
        Ok(())
    }

    /// Activates the future job of the template the message names, see `activate_future_job`, and
    /// updates the chain tip. Fails if future jobs are kept but none is of that template, leaving
    /// the channel as it was: the chain tip, the active job and the targets of its jobs.
    ///
    /// With no future job kept the message is still applied: the chain tip is updated, and the
    /// active job, which commits to the previous one, goes stale and leaves no active job.
    ///
    /// The accepted shares the channel remembers are kept across the change, for the current
    /// `prev_hash` and the 3 left before it.
    pub fn on_set_new_prev_hash(
        &self,
        set_new_prev_hash: SetNewPrevHashTemplateDistribution,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let any_message = sv2_message_to_inner(Sv2Message::SetNewPrevHashTemplateDistribution {
            message: set_new_prev_hash,
        })
        .map_err(|error| Sv2ServerExtendedChannelError::FailedToConvertMessage { error })?;

        let inner_set_new_prev_hash = match any_message {
            parsers_sv2::AnyMessageOwned::TemplateDistribution(
                parsers_sv2::TemplateDistributionOwned::SetNewPrevHash(set_new_prev_hash),
            ) => set_new_prev_hash,
            _ => return Err(Sv2ServerExtendedChannelError::MessageIsNotSetNewPrevHash),
        };

        channel
            .on_set_new_prev_hash(inner_set_new_prev_hash)
            .map_err(|_| Sv2ServerExtendedChannelError::FailedToProcessNewPrevHash)?;
        Ok(())
    }

    /// Updates the channel with a custom mining job, which becomes the active job, and moves the
    /// channel to the chain tip the job names. Returns the job id, for the
    /// `SetCustomMiningJob.Success` that answers it.
    ///
    /// A job with the `prev_hash`, `nbits` and `ntime_start` of the chain tip makes the job that
    /// was active a past job, which still takes shares. One that changes any of the three makes
    /// that job and the past jobs stale.
    ///
    /// `ScriptSigSizeTooLarge` if the job's `coinbase_prefix` and the full extranonce do not fit
    /// the coinbase `scriptSig` budget of 100 bytes.
    ///
    /// `prev_hash`, `nbits` and `ntime_start` are assumed to have been validated by the application.
    /// That includes not accepting a custom job that would return the channel to a `prev_hash` older
    /// than the 3 left before the current one, for which accepted shares are no longer remembered.
    pub fn on_set_custom_mining_job(
        &self,
        set_custom_mining_job: SetCustomMiningJob,
    ) -> Result<u32, Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;

        let any_message = sv2_message_to_inner(Sv2Message::SetCustomMiningJob {
            message: set_custom_mining_job,
        })
        .map_err(|error| Sv2ServerExtendedChannelError::FailedToConvertMessage { error })?;

        let inner_set_custom_mining_job = match any_message {
            parsers_sv2::AnyMessageOwned::Mining(parsers_sv2::MiningOwned::SetCustomMiningJob(
                set_custom_mining_job,
            )) => set_custom_mining_job,
            _ => return Err(Sv2ServerExtendedChannelError::MessageIsNotSetCustomMiningJob),
        };

        channel
            .on_set_custom_mining_job(inner_set_custom_mining_job)
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::FailedToProcessSetCustomMiningJob,
                )
            })
    }

    /// Validates a share and updates the channel's share accounting with the result.
    ///
    /// A share is refused when its `ntime` is outside `[ntime_start, ntime_start + 2 hours]`, where
    /// `ntime_start` is the referenced job's: the chain tip's for a job built from a template or
    /// activated under it, the given one for a prebuilt job, and the group job's own for a job
    /// installed through `on_group_channel_job`. Version rolling is
    /// enforced per the job's own `version_rolling_allowed`, and the bits BIP323 does not leave to
    /// the miner must match the job's version.
    ///
    /// A share already accepted is refused as a duplicate for as long as the channel remembers it:
    /// under the current `prev_hash` and the 3 left before it. The application must not put the
    /// channel back on a `prev_hash` older than those.
    ///
    /// The coinbase of a found block carries the extranonce prefix of its job, and a witness
    /// only when the job's coinbase outputs hold a witness commitment.
    ///
    /// A block is reported when the share hash meets the network target the chain tip's `nbits`
    /// encodes: the `target` of a `SetNewPrevHash`, which may be stricter, is not consulted.
    /// Such a block may still miss the job target; the work credited is then the network
    /// difficulty, otherwise the job difficulty.
    pub fn validate_share(
        &self,
        share: SubmitSharesExtended,
    ) -> Result<ShareValidationResult, Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;

        let any_message = sv2_message_to_inner(Sv2Message::SubmitSharesExtended { message: share })
            .map_err(|error| Sv2ServerExtendedChannelError::FailedToConvertMessage { error })?;

        let inner_share = match any_message {
            parsers_sv2::AnyMessageOwned::Mining(
                parsers_sv2::MiningOwned::SubmitSharesExtended(share),
            ) => share,
            _ => return Err(Sv2ServerExtendedChannelError::MessageIsNotSubmitSharesExtended),
        };

        channel
            .validate_share(inner_share)
            .map(Into::into)
            .map_err(|error| {
                let (error, error_code) = ShareValidationError::from_inner(error);
                Sv2ServerExtendedChannelError::ShareValidationFailed { error, error_code }
            })
    }

    pub fn get_extranonce_prefix(&self) -> Result<Vec<u8>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_extranonce_prefix().to_vec())
    }

    pub fn get_rollable_extranonce_size(&self) -> Result<u16, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_rollable_extranonce_size())
    }

    pub fn get_channel_id(&self) -> Result<u32, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_channel_id())
    }

    pub fn get_past_job(
        &self,
        job_id: u32,
    ) -> Result<Option<Arc<Sv2ExtendedJob>>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let inner_jobs = channel.get_past_job(job_id);
        let job = inner_jobs.map(|job| Arc::new(Sv2ExtendedJob::from_inner(job.clone())));
        Ok(job)
    }

    pub fn get_active_job(&self) -> Result<Sv2ExtendedJob, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let inner_job = channel
            .get_active_job()
            .ok_or(Sv2ServerExtendedChannelError::FailedToGetActiveJob)?;
        Ok(Sv2ExtendedJob::from_inner(inner_job.clone()))
    }

    pub fn get_future_job(
        &self,
        job_id: u32,
    ) -> Result<Option<Arc<Sv2ExtendedJob>>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let inner_jobs = channel.get_future_job(job_id);
        let job = inner_jobs.map(|job| Arc::new(Sv2ExtendedJob::from_inner(job.clone())));
        Ok(job)
    }

    pub fn get_future_job_id_from_template_id(
        &self,
        template_id: u64,
    ) -> Result<Option<u32>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_future_job_id_from_template_id(template_id))
    }

    pub fn get_target(&self) -> Result<Vec<u8>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_target().to_le_bytes().to_vec())
    }

    pub fn get_user_identity(&self) -> Result<String, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_user_identity().to_string())
    }

    pub fn get_nominal_hashrate(&self) -> Result<f32, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_nominal_hashrate())
    }

    pub fn get_shares_per_minute(&self) -> Result<f32, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_shares_per_minute())
    }

    /// A copy of the channel's share accounting as it is now.
    ///
    /// The copy includes the accepted shares the channel remembers, for the current `prev_hash`
    /// and the 3 left before it, so its cost grows with them: up to the channel's budget of
    /// remembered shares, which is between 4096 and 2^20.
    pub fn get_share_accounting(&self) -> Result<ShareAccounting, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(ShareAccounting::from_inner(
            channel.get_share_accounting().clone(),
        ))
    }

    pub fn get_requested_max_target(&self) -> Result<Vec<u8>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_requested_max_target().to_le_bytes().to_vec())
    }

    pub fn get_full_extranonce_size(&self) -> Result<u64, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_full_extranonce_size() as u64)
    }

    /// Updates the channel's target, which jobs created or activated from now on take.
    ///
    /// `BadMaxTarget` if `target` is zero or above the max target most recently accepted for
    /// the channel (at open, or by the last accepted `update_channel`), which a `SetTarget`
    /// must not exceed. The channel is left unchanged.
    pub fn set_target(&self, target: Vec<u8>) -> Result<(), Sv2ServerExtendedChannelError> {
        let target: [u8; 32] = target
            .try_into()
            .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)?;
        let target = Target::from_le_bytes(target);
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel
            .set_target(target)
            .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)
    }

    pub fn set_nominal_hashrate(
        &self,
        nominal_hashrate: f32,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel.set_nominal_hashrate(nominal_hashrate);
        Ok(())
    }

    /// Replaces the channel's extranonce prefix. Jobs created from now on use the new one; the
    /// jobs created before keep theirs, which stays allocated in its allocator while one of them
    /// is a future, active or past job. Once the last is stale or dropped it is released, and
    /// then reserved like the one of a closed channel, see `Sv2ExtranonceAllocator::set_prev_hash`.
    ///
    /// A prefix the channel refuses is consumed all the same, and stays reserved in its
    /// allocator like the one of a closed channel.
    ///
    /// Fails, leaving the channel unchanged, if the new prefix and the rollable extranonce exceed
    /// 32 bytes or do not fit the coinbase `scriptSig` budget.
    pub fn set_extranonce_prefix(
        &self,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let extranonce_prefix = extranonce_prefix
            .take_inner()
            .map_err(|_| Sv2ServerExtendedChannelError::FailedToConsumeExtranoncePrefix)?;
        channel
            .set_extranonce_prefix(extranonce_prefix)
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::ExtranoncePrefixTooLarge,
                )
            })
    }

    pub fn get_chain_tip(&self) -> Result<Option<Sv2ChainTip>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_chain_tip().map(Sv2ChainTip::from))
    }

    /// Imports a job of the group channel, so the channel can validate its shares. The job
    /// keeps the id the group gave it: a stale or past job the channel holds under that id is
    /// dropped once the imported job is the active one, at once for a job that is not a future
    /// one and at its activation for one that is, and a share that names the id is then
    /// validated against the imported job.
    ///
    ///
    /// A job that is not a future one and carries an `ntime_start` below this channel's chain tip
    /// is refused with `JobNtimeStartBelowChainTip`, and one that advertises version rolling while
    /// this channel forbids it with `GroupJobVersionRollingNotAllowed`. The channel is left
    /// unchanged in both cases.
    pub fn on_group_channel_job(
        &self,
        extended_job: Arc<Sv2ExtendedJob>,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        let extended_job_inner = extended_job
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel
            .on_group_channel_job(extended_job_inner.clone())
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::FailedToProcessGroupChannelJob,
                )
            })
    }

    /// Stores a prebuilt job, served as the `NewExtendedMiningJob` carrying the given bytes with this
    /// channel's extranonce prefix and version-rolling policy. Without an `ntime_start` the job is kept for
    /// `activate_future_job`; with one it requires the chain tip, is active under it and moves
    /// the previously active job to the past jobs, and `validate_share` bounds its shares by
    /// that `ntime_start`.
    ///
    /// Returns the job id, which identifies the job to the miner and to `activate_future_job`.
    /// `ChainTipNotSet` for a job with an `ntime_start` on a channel without a chain tip, and
    /// `JobNtimeStartBelowChainTip` for one below the tip's, and `FailedToProcessPrebuiltJob` if
    /// the bytes around the extranonce prefix are not a coinbase transaction. The channel is
    /// left unchanged on every error.
    pub fn on_prebuilt_job(
        &self,
        job: Sv2PrebuiltJob,
    ) -> Result<u32, Sv2ServerExtendedChannelError> {
        let job = job
            .into_inner()
            .ok_or(Sv2ServerExtendedChannelError::BadPrebuiltJob)?;
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel.on_prebuilt_job(job).map_err(|e| {
            Sv2ServerExtendedChannelError::from_inner(
                e,
                Sv2ServerExtendedChannelError::FailedToProcessPrebuiltJob,
            )
        })
    }

    /// Activates the future job `job_id` under `chain_tip`, the way `on_set_new_prev_hash`
    /// activates the job of a template. For a prebuilt job this is the only way to activate
    /// it, as no Template Distribution message refers to it.
    ///
    /// The previously active job and all past jobs go stale, the other future jobs are
    /// dropped, and the chain tip is updated. `JobIdNotFound` if no future job carries
    /// `job_id`, leaving the channel unchanged.
    pub fn activate_future_job(
        &self,
        job_id: u32,
        chain_tip: Sv2ChainTip,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let chain_tip = chain_tip
            .into_inner()
            .ok_or(Sv2ServerExtendedChannelError::BadChainTip)?;
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel.activate_future_job(job_id, chain_tip).map_err(|e| {
            Sv2ServerExtendedChannelError::from_inner(
                e,
                Sv2ServerExtendedChannelError::FailedToProcessNewPrevHash,
            )
        })
    }

    /// Closes the current batch of accepted shares before it is full.
    ///
    /// Returns `true` if the batch holds accepted shares no `SubmitShares.Success` has reported
    /// yet: the caller must then send one, taking its fields from `get_share_accounting`. A
    /// full batch is not acknowledged through this method but as soon as `should_acknowledge`
    /// is `true`.
    ///
    /// The next accepted share starts a new batch and replaces those fields, so no share may be
    /// validated on this channel between this call and the read of `get_share_accounting`: a
    /// program that shares the channel between threads has to keep the two together itself.
    ///
    /// A share that finds a block closes the batch it lands in the same way, full or not: the
    /// `SubmitShares.Success` for that batch is sent when `validate_share` returns `BlockFound`,
    /// under the same condition, and this method then returns `false` for it.
    pub fn close_partial_share_batch(&self) -> Result<bool, Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.close_partial_share_batch())
    }

    /// The target `validate_share` checks shares on the job `job_id` against: set exactly for
    /// the active job and the retained past jobs.
    ///
    /// A job keeps the channel target it was created or activated with, so after `set_target`
    /// the active job and the past jobs may be worth different targets. This is the target an
    /// accepted share is credited at, except a share that finds a block without meeting it,
    /// which is credited the network difficulty; `get_target` applies to jobs created or
    /// activated from now on.
    pub fn get_job_target(
        &self,
        job_id: u32,
    ) -> Result<Option<Vec<u8>>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel
            .get_job_target(job_id)
            .map(|target| target.to_le_bytes().to_vec()))
    }

    /// The target for the channel's nominal hashrate at its expected share rate, clamped to
    /// the requested max target, as computed when the channel was opened or by the last
    /// accepted `update_channel`. It is the channel's target unless `set_upstream_target` or
    /// `set_target` put the channel at another one.
    pub fn get_hashrate_target(&self) -> Result<Vec<u8>, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_hashrate_target().to_le_bytes().to_vec())
    }

    /// Sets the target of the upstream channel this channel's shares are forwarded to, as a
    /// proxy has, or clears it.
    ///
    /// While it is set, the channel's target is the easier of its hashrate target and the
    /// upstream target, still clamped to the requested max target, and `update_channel` keeps
    /// applying it. A later `set_target` overrides it, until the next `update_channel` or
    /// `set_upstream_target`.
    ///
    /// Returns whether the channel's target changed.
    pub fn set_upstream_target(
        &self,
        upstream_target: Option<Vec<u8>>,
    ) -> Result<bool, Sv2ServerExtendedChannelError> {
        let upstream_target = match upstream_target {
            Some(target) => {
                let target: [u8; 32] = target
                    .try_into()
                    .map_err(|_| Sv2ServerExtendedChannelError::BadMaxTarget)?;
                Some(Target::from_le_bytes(target))
            }
            None => None,
        };
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.set_upstream_target(upstream_target))
    }

    /// Replaces the upstream-assigned region of this channel's extranonce prefix, keeping the
    /// locally allocated part. Existing jobs keep the prefix they were created with; new jobs
    /// use the updated one. The channel is left unchanged if the full extranonce would exceed
    /// 32 bytes or the coinbase `scriptSig` budget.
    ///
    /// If this channel belongs to a group channel and the update changes its full extranonce
    /// size, the application must update the group with `set_full_extranonce_size` and add
    /// the channel ids again.
    pub fn set_upstream_extranonce_prefix(
        &self,
        upstream_prefix: Vec<u8>,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel
            .set_upstream_extranonce_prefix(&upstream_prefix)
            .map_err(|e| {
                Sv2ServerExtendedChannelError::from_inner(
                    e,
                    Sv2ServerExtendedChannelError::ExtranoncePrefixTooLarge,
                )
            })
    }

    /// Whether this channel's nominal hashrate is treated as stable.
    pub fn get_stable_hashrate(&self) -> Result<bool, Sv2ServerExtendedChannelError> {
        let channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        Ok(channel.get_stable_hashrate())
    }

    /// Sets whether this channel's nominal hashrate should be treated as stable.
    pub fn set_stable_hashrate(
        &self,
        stable_hashrate: bool,
    ) -> Result<(), Sv2ServerExtendedChannelError> {
        let mut channel = self
            .inner
            .lock()
            .map_err(|_| Sv2ServerExtendedChannelError::LockError)?;
        channel.set_stable_hashrate(stable_hashrate);
        Ok(())
    }
}
