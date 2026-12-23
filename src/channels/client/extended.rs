use crate::channels::client::error::Sv2ClientExtendedChannelError as Error;
use crate::channels::client::share_accounting::{
    Sv2ClientShareAccounting, Sv2ClientShareValidationError, Sv2ClientShareValidationResult,
};
use crate::channels::client::{
    mining_to_inner, new_extended_mining_job_from_inner, new_extended_mining_job_to_inner,
    target_from_le_bytes, ConvertError,
};
use crate::channels::extranonce::prefix::Sv2ExtranoncePrefix;
use crate::channels::server::chain_tip::Sv2ChainTip;
use crate::messages::{
    mining::{
        NewExtendedMiningJob, SetCustomMiningJob, SetCustomMiningJobSuccess, SetNewPrevHashMining,
        SubmitSharesExtended,
    },
    Sv2Message,
};
use channels_sv2::client::extended::{ExtendedChannel, ExtendedJob};
use parsers_sv2::MiningOwned;
use std::sync::{Arc, Mutex};

/// An extended job as a client channel keeps it.
#[derive(uniffi::Record)]
pub struct Sv2ClientExtendedJob {
    /// The message the job came from, stripped of BIP141 fields, with `ntime_start` set once
    /// the job is activated.
    pub job_message: NewExtendedMiningJob,
    /// The channel's extranonce prefix when the job was received.
    pub extranonce_prefix: Vec<u8>,
    /// The target the job's shares are validated against, 32 bytes, little-endian.
    pub target: Vec<u8>,
}

impl Sv2ClientExtendedJob {
    fn from_inner(job: &ExtendedJob) -> Result<Self, Error> {
        Ok(Self {
            job_message: new_extended_mining_job_from_inner(&job.job_message)?,
            extranonce_prefix: job.extranonce_prefix.clone(),
            target: job.target.to_le_bytes().to_vec(),
        })
    }
}

/// The state of an extended channel as a Sv2 Mining Client sees it: the jobs the upstream
/// sent, the chain tip, and the accounting of the shares validated before they are sent
/// upstream.
#[derive(uniffi::Object)]
pub struct Sv2ExtendedChannelClient {
    inner: Mutex<ExtendedChannel>,
}

impl Sv2ExtendedChannelClient {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ExtendedChannel>, Error> {
        self.inner.lock().map_err(|_| Error::LockError)
    }
}

#[uniffi::export]
impl Sv2ExtendedChannelClient {
    /// Creates the channel, from what `OpenExtendedMiningChannel.Success` carries.
    ///
    /// `target` is 32 bytes, little-endian; a zero one is refused with `InvalidTarget`, and
    /// one of another length with `BadTarget`. `NewExtranoncePrefixTooLarge` if the prefix and
    /// `rollable_extranonce_size` exceed 32 bytes together. The prefix object is consumed
    /// either way, unless the target is not 32 bytes.
    ///
    /// `version_rolling` is what the channel was opened with, the `REQUIRES_VERSION_ROLLING`
    /// flag of the connection. It does not restrict the jobs received: `validate_share` follows
    /// each job's own `version_rolling_allowed`. The jobs declared through
    /// `on_set_custom_mining_job_success` advertise it.
    ///
    /// `max_past_jobs` caps the past jobs kept under the current chain tip; unset and 0 both
    /// select the crate default of 16.
    #[uniffi::constructor]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        channel_id: u32,
        user_identity: String,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
        target: Vec<u8>,
        nominal_hashrate: f32,
        version_rolling: bool,
        rollable_extranonce_size: u16,
        max_past_jobs: Option<u32>,
    ) -> Result<Self, Error> {
        let target = target_from_le_bytes(target).ok_or(Error::BadTarget)?;
        let extranonce_prefix = extranonce_prefix
            .take_for_client()
            .map_err(|_| Error::FailedToConsumeExtranoncePrefix)?;
        let channel = ExtendedChannel::new(
            channel_id,
            user_identity,
            extranonce_prefix,
            target,
            nominal_hashrate,
            version_rolling,
            rollable_extranonce_size,
            max_past_jobs.map(|jobs| jobs as usize),
        )?;
        Ok(Self {
            inner: Mutex::new(channel),
        })
    }

    pub fn get_channel_id(&self) -> Result<u32, Error> {
        Ok(self.lock()?.get_channel_id())
    }

    pub fn get_user_identity(&self) -> Result<String, Error> {
        Ok(self.lock()?.get_user_identity().to_string())
    }

    pub fn get_extranonce_prefix(&self) -> Result<Vec<u8>, Error> {
        Ok(self.lock()?.get_extranonce_prefix().to_vec())
    }

    /// The length of the bytes at the start of the channel's extranonce prefix that an
    /// upstream assigned: all of them for a prefix built with `Sv2ExtranoncePrefix::from_wire`.
    pub fn upstream_prefix_len(&self) -> Result<u32, Error> {
        Ok(self.lock()?.upstream_prefix_len() as u32)
    }

    /// The `version_rolling` the channel was created with.
    pub fn is_version_rolling(&self) -> Result<bool, Error> {
        Ok(self.lock()?.is_version_rolling())
    }

    pub fn get_chain_tip(&self) -> Result<Option<Sv2ChainTip>, Error> {
        Ok(self.lock()?.get_chain_tip().map(Sv2ChainTip::from))
    }

    /// Sets the chain tip. A first tip only initializes the channel, and the current tip set
    /// again changes nothing. A different tip moves the channel as `on_chain_tip_update` does.
    /// `BadChainTip` if `prev_hash` is not 32 bytes.
    pub fn set_chain_tip(&self, chain_tip: Sv2ChainTip) -> Result<(), Error> {
        let chain_tip = chain_tip.into_inner().ok_or(Error::BadChainTip)?;
        self.lock()?.set_chain_tip(chain_tip);
        Ok(())
    }

    /// Replaces the channel's extranonce prefix, as on a `SetExtranoncePrefix`. Jobs received
    /// from now on use the new one; the jobs received before keep theirs, and their shares are
    /// validated with it.
    ///
    /// A replaced prefix that an allocator produced stays allocated while a future, active or
    /// past job received under it remains.
    ///
    /// `NewExtranoncePrefixTooLarge` if the new prefix and the rollable extranonce exceed 32
    /// bytes together, leaving the channel unchanged; the prefix object is consumed all the
    /// same.
    pub fn set_extranonce_prefix(
        &self,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
    ) -> Result<(), Error> {
        let mut channel = self.lock()?;
        let extranonce_prefix = extranonce_prefix
            .take_for_client()
            .map_err(|_| Error::FailedToConsumeExtranoncePrefix)?;
        Ok(channel.set_extranonce_prefix(extranonce_prefix)?)
    }

    /// Replaces the upstream-assigned bytes at the start of the channel's extranonce prefix.
    /// For a prefix an allocator produced, the locally allocated bytes after them are kept;
    /// for one built with `Sv2ExtranoncePrefix::from_wire`, the whole prefix is replaced. Jobs
    /// received before keep the prefix they were received under.
    ///
    /// `NewExtranoncePrefixTooLarge` if the full extranonce would exceed 32 bytes, leaving the
    /// channel unchanged.
    pub fn set_upstream_extranonce_prefix(&self, upstream_prefix: Vec<u8>) -> Result<(), Error> {
        Ok(self
            .lock()?
            .set_upstream_extranonce_prefix(&upstream_prefix)?)
    }

    pub fn get_full_extranonce_size(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_full_extranonce_size() as u64)
    }

    pub fn get_rollable_extranonce_size(&self) -> Result<u16, Error> {
        Ok(self.lock()?.get_rollable_extranonce_size())
    }

    /// The channel's target, 32 bytes, little-endian.
    pub fn get_target(&self) -> Result<Vec<u8>, Error> {
        Ok(self.lock()?.get_target().to_le_bytes().to_vec())
    }

    /// Sets the channel's target, as on a `SetTarget`. The future jobs take it too; the active,
    /// past and stale jobs keep the target they have.
    ///
    /// `InvalidTarget` if `target` is zero and `BadTarget` if it is not 32 bytes, leaving the
    /// channel unchanged.
    pub fn set_target(&self, target: Vec<u8>) -> Result<(), Error> {
        let target = target_from_le_bytes(target).ok_or(Error::BadTarget)?;
        Ok(self.lock()?.set_target(target)?)
    }

    pub fn get_nominal_hashrate(&self) -> Result<f32, Error> {
        Ok(self.lock()?.get_nominal_hashrate())
    }

    pub fn set_nominal_hashrate(&self, nominal_hashrate: f32) -> Result<(), Error> {
        self.lock()?.set_nominal_hashrate(nominal_hashrate);
        Ok(())
    }

    pub fn get_active_job(&self) -> Result<Option<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_active_job()
            .map(Sv2ClientExtendedJob::from_inner)
            .transpose()
    }

    /// The future jobs, of which at most 16 are kept, in no particular order.
    pub fn get_future_jobs(&self) -> Result<Vec<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_future_jobs()
            .map(|(_, job)| Sv2ClientExtendedJob::from_inner(job))
            .collect()
    }

    pub fn get_future_job(&self, job_id: u32) -> Result<Option<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_future_job(job_id)
            .map(Sv2ClientExtendedJob::from_inner)
            .transpose()
    }

    pub fn get_future_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_future_jobs_count() as u64)
    }

    /// The past jobs: the ones that were active under the current chain tip, of which at most
    /// `max_past_jobs` are kept, in no particular order.
    pub fn get_past_jobs(&self) -> Result<Vec<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_past_jobs()
            .map(|(_, job)| Sv2ClientExtendedJob::from_inner(job))
            .collect()
    }

    pub fn get_past_job(&self, job_id: u32) -> Result<Option<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_past_job(job_id)
            .map(Sv2ClientExtendedJob::from_inner)
            .transpose()
    }

    pub fn get_past_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_past_jobs_count() as u64)
    }

    /// The stale jobs: the active and past jobs of the previous chain tip, in no particular
    /// order.
    pub fn get_stale_jobs(&self) -> Result<Vec<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_stale_jobs()
            .map(|(_, job)| Sv2ClientExtendedJob::from_inner(job))
            .collect()
    }

    pub fn get_stale_job(&self, job_id: u32) -> Result<Option<Sv2ClientExtendedJob>, Error> {
        self.lock()?
            .get_stale_job(job_id)
            .map(Sv2ClientExtendedJob::from_inner)
            .transpose()
    }

    pub fn get_stale_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_stale_jobs_count() as u64)
    }

    /// A copy of the channel's share accounting as it is now. The copy includes the validated
    /// shares the channel remembers, at most 4096.
    pub fn get_share_accounting(&self) -> Result<Sv2ClientShareAccounting, Error> {
        Ok(Sv2ClientShareAccounting::from_inner(
            self.lock()?.get_share_accounting().clone(),
        ))
    }

    /// Reports a `SubmitShares.Success` from the upstream to the share accounting, with its
    /// `new_submits_accepted_count` and `new_shares_sum`. Validating a share does not count it
    /// as acknowledged.
    pub fn on_share_acknowledgement(
        &self,
        new_submits_accepted_count: u32,
        new_shares_sum: u64,
    ) -> Result<(), Error> {
        self.lock()?
            .on_share_acknowledgement(new_submits_accepted_count, new_shares_sum);
        Ok(())
    }

    /// Reports a `SubmitShares.Error` from the upstream to the share accounting: one call for
    /// one rejected share. An `error_code` the crate does not know is counted under `unknown`.
    pub fn on_share_rejection(&self, error_code: String) -> Result<(), Error> {
        self.lock()?.on_share_rejection(&error_code);
        Ok(())
    }

    /// Updates the channel with a `NewExtendedMiningJob`, sent to this channel or to a group
    /// channel it belongs to. The job is kept stripped of BIP141 fields, with the channel's
    /// extranonce prefix and target as they are now, and its `version_rolling_allowed` as
    /// advertised, whatever the channel was opened with.
    ///
    /// Without an `ntime_start` it is a future job, of which at most 16 are kept: storing one
    /// more drops the oldest, and one with the id of a kept future job replaces it. With one it
    /// becomes the active job and the job that was active a past job, of which at most
    /// `max_past_jobs` are kept. A stale job with the same id is dropped, and a share that
    /// names the id is then validated against this job.
    ///
    /// `JobNtimeStartBelowChainTip` for an `ntime_start` below the chain tip's, and
    /// `FailedToTryToStripBip141` for a coinbase prefix too short to hold the BIP141 marker, or
    /// one that carries it and cannot be stripped. The channel is left unchanged in both cases.
    pub fn on_new_extended_mining_job(
        &self,
        new_extended_mining_job: NewExtendedMiningJob,
    ) -> Result<(), Error> {
        let job = new_extended_mining_job_to_inner(new_extended_mining_job)?;
        Ok(self.lock()?.on_new_extended_mining_job(job)?)
    }

    /// Updates the channel with a `SetCustomMiningJob.Success` and the `SetCustomMiningJob` it
    /// answers, for a Sv2 Job Declaration Client. The job becomes the active job, under the id
    /// the upstream gave it, and the job that was active a past job.
    ///
    /// `ChannelIdMismatch` unless both messages name this channel, `RequestIdMismatch` unless
    /// they carry the same `request_id`, `NoChainTip` on a channel without a chain tip,
    /// `ChainTipMismatch` unless the job's `prev_hash`, `nbits` and `ntime_start` are the chain
    /// tip's, `ScriptSigSizeTooLarge` if the job's `coinbase_prefix` and the full extranonce
    /// exceed 100 bytes together, and `FailedToDeserializeCoinbaseOutputs` if its
    /// `coinbase_tx_outputs` are not a list of outputs. The channel is left unchanged on every
    /// error.
    pub fn on_set_custom_mining_job_success(
        &self,
        set_custom_mining_job: SetCustomMiningJob,
        set_custom_mining_job_success: SetCustomMiningJobSuccess,
    ) -> Result<(), Error> {
        let job = match mining_to_inner(Sv2Message::SetCustomMiningJob {
            message: set_custom_mining_job,
        })? {
            MiningOwned::SetCustomMiningJob(job) => job,
            _ => return Err(ConvertError::Mismatch.into()),
        };
        let success = match mining_to_inner(Sv2Message::SetCustomMiningJobSuccess {
            message: set_custom_mining_job_success,
        })? {
            MiningOwned::SetCustomMiningJobSuccess(success) => success,
            _ => return Err(ConvertError::Mismatch.into()),
        };
        Ok(self
            .lock()?
            .on_set_custom_mining_job_success(job, success)?)
    }

    /// Moves the channel to a new chain tip, for a Sv2 Job Declaration Client, which learns it
    /// from the Template Distribution Protocol. The future jobs are dropped, and the active
    /// job and the past jobs go stale, which leaves no active job until the next one arrives.
    /// The validated shares the channel remembers are kept, for the current `prev_hash` and
    /// the 3 left before it. `BadChainTip` if `prev_hash` is not 32 bytes.
    pub fn on_chain_tip_update(&self, chain_tip: Sv2ChainTip) -> Result<(), Error> {
        let chain_tip = chain_tip.into_inner().ok_or(Error::BadChainTip)?;
        Ok(self.lock()?.on_chain_tip_update(chain_tip)?)
    }

    /// Updates the channel with a `SetNewPrevHash`, sent to this channel or to a group channel
    /// it belongs to. The future job the message names becomes the active job, with the
    /// message's `ntime_start`; the other future jobs are dropped, the job that was active and
    /// the past jobs go stale, and the chain tip is updated. The validated shares the channel
    /// remembers are kept, for the current `prev_hash` and the 3 left before it.
    ///
    /// `JobIdNotFound` if no future job carries the `job_id`, leaving the channel unchanged.
    pub fn on_set_new_prev_hash(
        &self,
        set_new_prev_hash: SetNewPrevHashMining,
    ) -> Result<(), Error> {
        let set_new_prev_hash = match mining_to_inner(Sv2Message::SetNewPrevHashMining {
            message: set_new_prev_hash,
        })? {
            MiningOwned::SetNewPrevHash(set_new_prev_hash) => set_new_prev_hash,
            _ => return Err(ConvertError::Mismatch.into()),
        };
        Ok(self.lock()?.on_set_new_prev_hash(set_new_prev_hash)?)
    }

    /// Validates a share before it is sent upstream, and counts it as validated.
    ///
    /// A share is refused when it names a stale job (`Stale`) or a job that is neither active
    /// nor past (`InvalidJobId`), when its extranonce is not `rollable_extranonce_size` bytes
    /// (`BadExtranonceSize`), when its `ntime` is outside `[ntime_start, ntime_start + 2 hours]`
    /// of its job (`Invalid`), when its version differs from the job's outside the bits BIP323
    /// leaves to the miner (`Invalid`), or at all if the job does not allow version rolling
    /// (`VersionRollingNotAllowed`), and when its hash does not meet the job's target
    /// (`DoesNotMeetTarget`). `NoChainTip` on a channel without a chain tip.
    /// A share on a job whose coinbase is not a coinbase transaction around the full extranonce
    /// is `Invalid` too. An extranonce longer than the 32 bytes the message holds is `FailedToConvertMessage`,
    /// before the channel sees the share.
    ///
    /// A share already validated is refused as `DuplicateShare` for as long as the channel
    /// remembers it: the last 4096 validated shares, under the current `prev_hash` and the 3
    /// left before it. Past either limit it is validated again; the channel does not fail at
    /// the limit the way a server channel does.
    ///
    /// A block is reported when the hash meets the network target the chain tip's `nbits`
    /// encodes. Such a block may still miss the job target; the work credited is then the
    /// network difficulty, otherwise the job difficulty.
    pub fn validate_share(
        &self,
        share: SubmitSharesExtended,
    ) -> Result<Sv2ClientShareValidationResult, Error> {
        let share = match mining_to_inner(Sv2Message::SubmitSharesExtended { message: share })? {
            MiningOwned::SubmitSharesExtended(share) => share,
            _ => return Err(ConvertError::Mismatch.into()),
        };
        self.lock()?
            .validate_share(share)
            .map(Into::into)
            .map_err(|error| {
                let (error, error_code) = Sv2ClientShareValidationError::from_inner(error);
                Error::ShareValidationFailed { error, error_code }
            })
    }
}
