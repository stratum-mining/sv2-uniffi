use crate::channels::server::jobs::error::Sv2ExtendedJobError;
use crate::channels::server::jobs::Sv2JobOrigin;
use crate::channels::txout::TxOutput;
use crate::messages::{inner_to_sv2_message, mining::NewExtendedMiningJob, Sv2Message};
use channels_sv2::server::jobs::extended::ExtendedJob;
use parsers_sv2::{AnyMessageOwned as AnyMessage, MiningOwned as Mining};
use std::sync::Mutex;

#[derive(uniffi::Object)]
pub struct Sv2ExtendedJob {
    pub inner: Mutex<ExtendedJob>,
}

impl Sv2ExtendedJob {
    pub fn from_inner(inner: ExtendedJob) -> Self {
        Self {
            inner: Mutex::new(inner),
        }
    }
}

#[uniffi::export]
impl Sv2ExtendedJob {
    pub fn get_job_id(&self) -> Result<u32, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_job_id())
    }

    /// The message that announces the job. The coinbase of the job has a witness only when the
    /// job's coinbase outputs hold a witness commitment.
    pub fn get_job_message(&self) -> Result<NewExtendedMiningJob, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;

        let job_message = inner.get_job_message();
        let job_message = inner_to_sv2_message(&AnyMessage::Mining(Mining::NewExtendedMiningJob(
            job_message.clone(),
        )));
        let job_message = match job_message {
            Sv2Message::NewExtendedMiningJob { message: job } => job,
            _ => return Err(Sv2ExtendedJobError::MessageIsNotNewExtendedMiningJob),
        };
        Ok(job_message)
    }

    pub fn get_job_origin(&self) -> Result<Sv2JobOrigin, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Sv2JobOrigin::from_inner(inner.get_origin())
            .ok_or(Sv2ExtendedJobError::MessageIsNotNewTemplate)
    }

    /// The `ntime_start` of the job, unset while it is a future job.
    pub fn get_ntime_start(&self) -> Result<Option<u32>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_ntime_start())
    }

    /// The block version of the job.
    pub fn get_version(&self) -> Result<u32, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_version())
    }

    /// Whether the job allows version rolling.
    pub fn version_rolling_allowed(&self) -> Result<bool, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.version_rolling_allowed())
    }

    /// The merkle path of the job.
    pub fn get_merkle_path(&self) -> Result<Vec<Vec<u8>>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner
            .get_merkle_path()
            .iter()
            .map(|hash| hash.as_bytes().to_vec())
            .collect())
    }

    /// The coinbase bytes before the extranonce, without BIP141 data.
    pub fn get_coinbase_tx_prefix_without_bip141(&self) -> Result<Vec<u8>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_coinbase_tx_prefix_without_bip141())
    }

    /// The coinbase bytes after the extranonce, without BIP141 data.
    pub fn get_coinbase_tx_suffix_without_bip141(&self) -> Result<Vec<u8>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_coinbase_tx_suffix_without_bip141())
    }

    /// The coinbase bytes before the extranonce from which the coinbase of a found block is
    /// assembled: with BIP141 data for a job the crate built, the prebuilt bytes as given
    /// otherwise.
    pub fn get_coinbase_tx_prefix_with_bip141(&self) -> Result<Vec<u8>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_coinbase_tx_prefix_with_bip141())
    }

    /// The coinbase bytes after the extranonce, see `get_coinbase_tx_prefix_with_bip141`.
    pub fn get_coinbase_tx_suffix_with_bip141(&self) -> Result<Vec<u8>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_coinbase_tx_suffix_with_bip141())
    }

    pub fn get_extranonce_prefix(&self) -> Result<Vec<u8>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.get_extranonce_prefix().to_vec())
    }

    pub fn get_coinbase_outputs(&self) -> Result<Vec<TxOutput>, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        let inner_outputs = inner.get_coinbase_outputs();
        let outputs = inner_outputs
            .iter()
            .map(|output| TxOutput::from_txout(output.clone()))
            .collect();
        Ok(outputs)
    }

    pub fn is_future(&self) -> Result<bool, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Ok(inner.is_future())
    }
}
