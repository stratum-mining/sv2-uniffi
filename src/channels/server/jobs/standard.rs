use crate::channels::server::jobs::error::Sv2StandardJobError;
use crate::channels::server::jobs::Sv2JobOrigin;
use crate::channels::txout::TxOutput;
use crate::messages::{mining::NewMiningJob, new_mining_job_from_inner};
use std::sync::Mutex;

use channels_sv2::server::jobs::standard::StandardJob;

#[derive(uniffi::Object)]
pub struct Sv2StandardJob {
    pub inner: Mutex<StandardJob>,
}

impl Sv2StandardJob {
    pub fn from_inner(inner: StandardJob) -> Self {
        Self {
            inner: Mutex::new(inner),
        }
    }
}

#[uniffi::export]
impl Sv2StandardJob {
    pub fn get_job_id(&self) -> Result<u32, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_job_id())
    }

    /// The message that announces the job. The coinbase of the job has a witness only when the
    /// job's coinbase outputs hold a witness commitment.
    pub fn get_job_message(&self) -> Result<NewMiningJob, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(new_mining_job_from_inner(inner.get_job_message()))
    }

    pub fn get_job_origin(&self) -> Result<Sv2JobOrigin, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(Sv2JobOrigin::from_inner(inner.get_origin()))
    }

    /// The `ntime_start` of the job, unset while it is a future job.
    pub fn get_ntime_start(&self) -> Result<Option<u32>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_ntime_start())
    }

    /// Returns the block version of the job.
    pub fn get_version(&self) -> Result<u32, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_version())
    }

    /// The coinbase bytes before the extranonce prefix.
    pub fn get_coinbase_tx_prefix(&self) -> Result<Vec<u8>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_coinbase_tx_prefix().to_vec())
    }

    /// The coinbase bytes after the extranonce prefix.
    pub fn get_coinbase_tx_suffix(&self) -> Result<Vec<u8>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_coinbase_tx_suffix().to_vec())
    }

    /// The merkle root of the job.
    pub fn get_merkle_root(&self) -> Result<Vec<u8>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_merkle_root().as_bytes().to_vec())
    }

    pub fn get_extranonce_prefix(&self) -> Result<Vec<u8>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.get_extranonce_prefix().to_vec())
    }

    pub fn get_coinbase_outputs(&self) -> Result<Vec<TxOutput>, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        let inner_outputs = inner.get_coinbase_outputs();
        let outputs = inner_outputs
            .iter()
            .map(|output| TxOutput::from_txout(output.clone()))
            .collect();
        Ok(outputs)
    }

    pub fn is_future(&self) -> Result<bool, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Ok(inner.is_future())
    }
}
