use crate::channels::server::jobs::error::Sv2StandardJobError;
use crate::channels::server::jobs::{new_mining_job_to_inner, new_template_to_inner, Sv2JobOrigin};
use crate::channels::txout::TxOutput;
use crate::messages::{
    inner_to_sv2_message, mining::NewMiningJob, template_distribution::NewTemplate, Sv2Message,
};
use parsers_sv2::{AnyMessageOwned as AnyMessage, MiningOwned as Mining};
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
    /// Creates a job from a template, out of parts the caller assembled: a `Sv2JobFactory`
    /// builds the same job from the template alone, see `Sv2JobFactory::new_standard_job`.
    ///
    /// The job's coinbase outputs are `additional_coinbase_outputs` followed by the
    /// template's. `coinbase_tx_prefix` and `coinbase_tx_suffix` are the serialized coinbase,
    /// split at the extranonce prefix. None of the parts is checked against another.
    ///
    /// `FailedToDeserializeCoinbaseOutputs` if the template's `coinbase_tx_outputs` are not
    /// `coinbase_tx_outputs_count` transaction outputs, and `FailedToConvertMessage` if a field
    /// of `new_template` or `job_message` does not fit the protocol's field.
    #[uniffi::constructor]
    pub fn from_template(
        new_template: NewTemplate,
        extranonce_prefix: Vec<u8>,
        additional_coinbase_outputs: Vec<TxOutput>,
        coinbase_tx_prefix: Vec<u8>,
        coinbase_tx_suffix: Vec<u8>,
        job_message: NewMiningJob,
    ) -> Result<Self, Sv2StandardJobError> {
        let job = StandardJob::from_template(
            new_template_to_inner(new_template)?,
            extranonce_prefix,
            additional_coinbase_outputs
                .iter()
                .map(TxOutput::to_txout)
                .collect(),
            coinbase_tx_prefix,
            coinbase_tx_suffix,
            new_mining_job_to_inner(job_message)?,
        )?;
        Ok(Self::from_inner(job))
    }

    /// Activates the job, setting the `ntime_start` of its `NewMiningJob` message. A channel
    /// does this to its future jobs when its chain tip is updated.
    ///
    /// This changes this object only: a job a channel returned is a copy, and the channel's
    /// own is not affected.
    pub fn activate(&self, ntime_start: u32) -> Result<(), Sv2StandardJobError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        inner.activate(ntime_start);
        Ok(())
    }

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

        let job_message = inner.get_job_message();
        let job_message = inner_to_sv2_message(&AnyMessage::Mining(Mining::NewMiningJob(
            job_message.clone(),
        )));
        let job_message = match job_message {
            Sv2Message::NewMiningJob { message: job } => job,
            _ => return Err(Sv2StandardJobError::MessageConversionMismatch),
        };
        Ok(job_message)
    }

    pub fn get_job_origin(&self) -> Result<Sv2JobOrigin, Sv2StandardJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2StandardJobError::LockError)?;
        Sv2JobOrigin::from_inner(inner.get_origin())
            .ok_or(Sv2StandardJobError::MessageConversionMismatch)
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
