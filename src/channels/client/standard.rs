use crate::channels::client::error::Sv2ClientStandardChannelError as Error;
use crate::channels::client::share_accounting::{
    Sv2ClientShareAccounting, Sv2ClientShareValidationError, Sv2ClientShareValidationResult,
};
use crate::channels::client::{
    mining_to_inner, new_extended_mining_job_to_inner, new_mining_job_from_inner,
    target_from_le_bytes, ConvertError,
};
use crate::channels::extranonce::prefix::Sv2ExtranoncePrefix;
use crate::channels::server::chain_tip::Sv2ChainTip;
use crate::messages::{
    mining::{NewExtendedMiningJob, NewMiningJob, SetNewPrevHashMining, SubmitSharesStandard},
    Sv2Message,
};
use channels_sv2::client::standard::{StandardChannel, StandardJob};
use parsers_sv2::MiningOwned;
use std::sync::{Arc, Mutex};

/// A standard job as a client channel keeps it.
#[derive(uniffi::Record)]
pub struct Sv2ClientStandardJob {
    /// The message the job came from, with `ntime_start` set once the job is activated.
    pub job_message: NewMiningJob,
    /// The channel's extranonce prefix when the job was received.
    pub extranonce_prefix: Vec<u8>,
    /// The target the job's shares are validated against, 32 bytes, little-endian.
    pub target: Vec<u8>,
}

impl Sv2ClientStandardJob {
    fn from_inner(job: &StandardJob) -> Result<Self, Error> {
        Ok(Self {
            job_message: new_mining_job_from_inner(&job.job_message)?,
            extranonce_prefix: job.extranonce_prefix.clone(),
            target: job.target.to_le_bytes().to_vec(),
        })
    }
}

/// The state of a standard channel as a Sv2 Mining Client sees it: the jobs the upstream
/// sent, the chain tip, and the accounting of the shares validated before they are sent
/// upstream.
#[derive(uniffi::Object)]
pub struct Sv2StandardChannelClient {
    inner: Mutex<StandardChannel>,
}

impl Sv2StandardChannelClient {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, StandardChannel>, Error> {
        self.inner.lock().map_err(|_| Error::LockError)
    }
}

#[uniffi::export]
impl Sv2StandardChannelClient {
    /// Creates the channel, from what `OpenStandardMiningChannel.Success` carries.
    ///
    /// `target` is 32 bytes, little-endian; a zero one is refused with `InvalidTarget`, and
    /// one of another length with `BadTarget`. The prefix object is consumed either way, unless the target is
    /// not 32 bytes.
    ///
    /// `max_past_jobs` caps the past jobs kept under the current chain tip; unset and 0 both
    /// select the crate default of 16.
    #[uniffi::constructor]
    pub fn new(
        channel_id: u32,
        user_identity: String,
        extranonce_prefix: Arc<Sv2ExtranoncePrefix>,
        target: Vec<u8>,
        nominal_hashrate: f32,
        max_past_jobs: Option<u32>,
    ) -> Result<Self, Error> {
        let target = target_from_le_bytes(target).ok_or(Error::BadTarget)?;
        let extranonce_prefix = extranonce_prefix
            .take_for_client()
            .map_err(|_| Error::FailedToConsumeExtranoncePrefix)?;
        let channel = StandardChannel::new(
            channel_id,
            user_identity,
            extranonce_prefix,
            target,
            nominal_hashrate,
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

    pub fn get_chain_tip(&self) -> Result<Option<Sv2ChainTip>, Error> {
        Ok(self.lock()?.get_chain_tip().map(Sv2ChainTip::from))
    }

    /// Sets the chain tip. A first tip only initializes the channel, and the current tip set
    /// again changes nothing. A different tip drops the future jobs and makes the active job
    /// and the past jobs stale; the validated shares the channel remembers are kept, for the
    /// current `prev_hash` and the 3 left before it. `BadChainTip` if `prev_hash` is not 32
    /// bytes.
    pub fn set_chain_tip(&self, chain_tip: Sv2ChainTip) -> Result<(), Error> {
        let chain_tip = chain_tip.into_inner().ok_or(Error::BadChainTip)?;
        self.lock()?.set_chain_tip(chain_tip);
        Ok(())
    }

    /// Replaces the channel's extranonce prefix, as on a `SetExtranoncePrefix`. Jobs received
    /// from now on use the new one; the jobs received before keep theirs.
    ///
    /// A replaced prefix that an allocator produced stays allocated while a future, active or
    /// past job received under it remains.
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
    /// `NewExtranoncePrefixTooLarge` if the prefix would exceed 32 bytes, leaving the channel
    /// unchanged.
    pub fn set_upstream_extranonce_prefix(&self, upstream_prefix: Vec<u8>) -> Result<(), Error> {
        Ok(self
            .lock()?
            .set_upstream_extranonce_prefix(&upstream_prefix)?)
    }

    pub fn get_extranonce_prefix(&self) -> Result<Vec<u8>, Error> {
        Ok(self.lock()?.get_extranonce_prefix().to_vec())
    }

    /// The length of the bytes at the start of the channel's extranonce prefix that an
    /// upstream assigned: all of them for a prefix built with `Sv2ExtranoncePrefix::from_wire`.
    pub fn upstream_prefix_len(&self) -> Result<u32, Error> {
        Ok(self.lock()?.upstream_prefix_len() as u32)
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

    /// The future jobs, of which at most 16 are kept, in no particular order.
    pub fn get_future_jobs(&self) -> Result<Vec<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_future_jobs()
            .map(|(_, job)| Sv2ClientStandardJob::from_inner(job))
            .collect()
    }

    pub fn get_future_job(&self, job_id: u32) -> Result<Option<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_future_job(job_id)
            .map(Sv2ClientStandardJob::from_inner)
            .transpose()
    }

    pub fn get_future_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_future_jobs_count() as u64)
    }

    pub fn get_active_job(&self) -> Result<Option<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_active_job()
            .map(Sv2ClientStandardJob::from_inner)
            .transpose()
    }

    /// The past jobs: the ones that were active under the current chain tip, of which at most
    /// `max_past_jobs` are kept, in no particular order.
    pub fn get_past_jobs(&self) -> Result<Vec<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_past_jobs()
            .map(|(_, job)| Sv2ClientStandardJob::from_inner(job))
            .collect()
    }

    pub fn get_past_job(&self, job_id: u32) -> Result<Option<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_past_job(job_id)
            .map(Sv2ClientStandardJob::from_inner)
            .transpose()
    }

    pub fn get_past_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_past_jobs_count() as u64)
    }

    /// The stale jobs: the active and past jobs of the previous chain tip, in no particular
    /// order.
    pub fn get_stale_jobs(&self) -> Result<Vec<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_stale_jobs()
            .map(|(_, job)| Sv2ClientStandardJob::from_inner(job))
            .collect()
    }

    pub fn get_stale_job(&self, job_id: u32) -> Result<Option<Sv2ClientStandardJob>, Error> {
        self.lock()?
            .get_stale_job(job_id)
            .map(Sv2ClientStandardJob::from_inner)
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

    /// Updates the channel with a `NewExtendedMiningJob` sent to a group channel it belongs
    /// to: the job is turned into a standard job, with the merkle root of this channel's
    /// extranonce prefix, and handled as `on_new_mining_job` handles one. Its
    /// `version_rolling_allowed` is dropped: a standard job always allows rolling the bits
    /// BIP323 leaves to the miner.
    ///
    /// `InvalidCoinbase` if the job's coinbase around this channel's extranonce prefix is
    /// malformed, and `JobNtimeStartBelowChainTip` for an `ntime_start` below the chain tip's.
    /// The channel is left unchanged in both cases.
    pub fn on_new_group_channel_job(
        &self,
        new_extended_mining_job: NewExtendedMiningJob,
    ) -> Result<(), Error> {
        let job = new_extended_mining_job_to_inner(new_extended_mining_job)?;
        Ok(self.lock()?.on_new_group_channel_job(job)?)
    }

    /// Updates the channel with a `NewMiningJob`, kept with the channel's extranonce prefix
    /// and target as they are now.
    ///
    /// Without an `ntime_start` it is a future job, of which at most 16 are kept: storing one
    /// more drops the oldest, and one with the id of a kept future job replaces it. With one it
    /// becomes the active job and the job that was active a past job, of which at most
    /// `max_past_jobs` are kept. A stale job with the same id is dropped, and a share that
    /// names the id is then validated against this job.
    ///
    /// `JobNtimeStartBelowChainTip` for an `ntime_start` below the chain tip's, leaving the
    /// channel unchanged.
    pub fn on_new_mining_job(&self, new_mining_job: NewMiningJob) -> Result<(), Error> {
        let job = match mining_to_inner(Sv2Message::NewMiningJob {
            message: new_mining_job,
        })? {
            MiningOwned::NewMiningJob(job) => job,
            _ => return Err(ConvertError::Mismatch.into()),
        };
        Ok(self.lock()?.on_new_mining_job(job)?)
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
    /// nor past (`InvalidJobId`), when its `ntime` is outside
    /// `[ntime_start, ntime_start + 2 hours]` of its job (`Invalid`), when its version differs
    /// from the job's outside the bits BIP323 leaves to the miner (`Invalid`), and when its
    /// hash does not meet the job's target (`DoesNotMeetTarget`). `NoChainTip` on a channel
    /// without a chain tip.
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
        share: SubmitSharesStandard,
    ) -> Result<Sv2ClientShareValidationResult, Error> {
        let share = match mining_to_inner(Sv2Message::SubmitSharesStandard { message: share })? {
            MiningOwned::SubmitSharesStandard(share) => share,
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
