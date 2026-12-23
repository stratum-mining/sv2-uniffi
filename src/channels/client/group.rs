use crate::channels::client::error::Sv2ClientGroupChannelError as Error;
use crate::channels::client::{
    mining_to_inner, new_extended_mining_job_from_inner, new_extended_mining_job_to_inner,
    ConvertError,
};
use crate::messages::{
    mining::{NewExtendedMiningJob, SetNewPrevHashMining},
    Sv2Message,
};
use channels_sv2::client::group::GroupChannel;
use parsers_sv2::MiningOwned;
use std::convert::TryFrom;
use std::sync::Mutex;

/// The state of a group channel as a Sv2 Mining Client sees it: the channels in the group,
/// its future jobs and its active job. It keeps no past or stale job and validates no share,
/// which the channels of the group do.
#[derive(uniffi::Object)]
pub struct Sv2GroupChannelClient {
    inner: Mutex<GroupChannel>,
}

impl Sv2GroupChannelClient {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, GroupChannel>, Error> {
        self.inner.lock().map_err(|_| Error::LockError)
    }
}

#[uniffi::export]
impl Sv2GroupChannelClient {
    #[uniffi::constructor]
    pub fn new(group_channel_id: u32) -> Self {
        Self {
            inner: Mutex::new(GroupChannel::new(group_channel_id)),
        }
    }

    /// Adds a channel to the group, with its full extranonce size: the size of the prefix of a
    /// standard channel, and of the prefix and the rollable extranonce of an extended one. The
    /// first channel added sets the group's size; `FullExtranonceSizeMismatch` for a channel
    /// of another size, which is then not in the group.
    pub fn add_channel_id(&self, channel_id: u32, full_extranonce_size: u64) -> Result<(), Error> {
        let full_extranonce_size =
            usize::try_from(full_extranonce_size).map_err(|_| Error::FullExtranonceSizeMismatch)?;
        Ok(self
            .lock()?
            .add_channel_id(channel_id, full_extranonce_size)?)
    }

    pub fn remove_channel_id(&self, channel_id: u32) -> Result<(), Error> {
        self.lock()?.remove_channel_id(channel_id);
        Ok(())
    }

    pub fn get_group_channel_id(&self) -> Result<u32, Error> {
        Ok(self.lock()?.get_group_channel_id())
    }

    /// The ids of the channels in the group, in no particular order.
    pub fn get_channel_ids(&self) -> Result<Vec<u32>, Error> {
        Ok(self.lock()?.get_channel_ids().copied().collect())
    }

    pub fn get_channel_ids_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_channel_ids_count() as u64)
    }

    pub fn is_empty(&self) -> Result<bool, Error> {
        Ok(self.lock()?.is_empty())
    }

    pub fn has_channel_id(&self, channel_id: u32) -> Result<bool, Error> {
        Ok(self.lock()?.has_channel_id(channel_id))
    }

    pub fn get_active_job(&self) -> Result<Option<NewExtendedMiningJob>, Error> {
        Ok(self
            .lock()?
            .get_active_job()
            .map(new_extended_mining_job_from_inner)
            .transpose()?)
    }

    /// The future jobs, of which at most 16 are kept, in no particular order.
    pub fn get_future_jobs(&self) -> Result<Vec<NewExtendedMiningJob>, Error> {
        Ok(self
            .lock()?
            .get_future_jobs()
            .map(|(_, job)| new_extended_mining_job_from_inner(job))
            .collect::<Result<_, _>>()?)
    }

    pub fn get_future_job(&self, job_id: u32) -> Result<Option<NewExtendedMiningJob>, Error> {
        Ok(self
            .lock()?
            .get_future_job(job_id)
            .map(new_extended_mining_job_from_inner)
            .transpose()?)
    }

    pub fn get_future_jobs_count(&self) -> Result<u64, Error> {
        Ok(self.lock()?.get_future_jobs_count() as u64)
    }

    /// The full extranonce size of the group's channels, unset until a channel is added or
    /// `set_full_extranonce_size` is called.
    pub fn get_full_extranonce_size(&self) -> Result<Option<u64>, Error> {
        Ok(self
            .lock()?
            .get_full_extranonce_size()
            .map(|size| size as u64))
    }

    /// Sets the full extranonce size of the group, for when the upstream changes it by sending
    /// the group's channels a `SetExtranoncePrefix` with a prefix of another length. It is the
    /// size `add_channel_id` checks a joining channel against from now on.
    ///
    /// The channel ids and the jobs are kept. The jobs already received were sent for the
    /// previous size, and the group keeps no size per job, so `get_full_extranonce_size`
    /// describes only the jobs received after this call.
    ///
    /// A size too large for the platform to hold is `FullExtranonceSizeMismatch`, as no channel
    /// has it.
    pub fn set_full_extranonce_size(&self, full_extranonce_size: u64) -> Result<(), Error> {
        let full_extranonce_size =
            usize::try_from(full_extranonce_size).map_err(|_| Error::FullExtranonceSizeMismatch)?;
        self.lock()?.set_full_extranonce_size(full_extranonce_size);
        Ok(())
    }

    /// Updates the group with a `NewExtendedMiningJob`, which is kept as received. With an
    /// `ntime_start` it becomes the active job. Without one it is a future job, of which at
    /// most 16 are kept: storing one more drops the oldest, and one with the id of a kept
    /// future job replaces it.
    pub fn on_new_extended_mining_job(
        &self,
        new_extended_mining_job: NewExtendedMiningJob,
    ) -> Result<(), Error> {
        let job = new_extended_mining_job_to_inner(new_extended_mining_job)?;
        self.lock()?.on_new_extended_mining_job(job);
        Ok(())
    }

    /// Updates the group with a `SetNewPrevHash`. The future job the message names becomes the
    /// active job, with the message's `ntime_start`, and the other future jobs are dropped.
    ///
    /// `JobIdNotFound` if no future job carries the `job_id`, leaving the group unchanged.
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
}
