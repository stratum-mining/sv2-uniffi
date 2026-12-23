use crate::channels::server::jobs::error::Sv2ExtendedJobError;
use crate::channels::server::jobs::{
    new_extended_mining_job_to_inner, new_template_to_inner, set_custom_mining_job_to_inner,
    Sv2JobOrigin,
};
use crate::channels::txout::TxOutput;
use crate::messages::{
    inner_to_sv2_message,
    mining::{NewExtendedMiningJob, SetCustomMiningJob},
    template_distribution::NewTemplate,
    Sv2Message,
};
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
    /// Creates a job from a template, out of parts the caller assembled: a `Sv2JobFactory`
    /// builds the same job from the template alone, see `Sv2JobFactory::new_extended_job`.
    ///
    /// The job's coinbase outputs are `additional_coinbase_outputs` followed by the
    /// template's. `coinbase_tx_prefix` and `coinbase_tx_suffix` are the coinbase bytes before
    /// and after the extranonce from which the coinbase of a found block is assembled, with
    /// BIP141 data if the coinbase has a witness; `job_message` carries them without. None of
    /// the parts is checked against another.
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
        job_message: NewExtendedMiningJob,
    ) -> Result<Self, Sv2ExtendedJobError> {
        let job = ExtendedJob::from_template(
            new_template_to_inner(new_template)?,
            extranonce_prefix,
            additional_coinbase_outputs
                .iter()
                .map(TxOutput::to_txout)
                .collect(),
            coinbase_tx_prefix,
            coinbase_tx_suffix,
            new_extended_mining_job_to_inner(job_message)?,
        )?;
        Ok(Self::from_inner(job))
    }

    /// Creates a job from a `SetCustomMiningJob`, out of parts the caller assembled, see
    /// `Sv2JobFactory::new_extended_job_from_custom_job`. `coinbase_outputs` are the job's
    /// coinbase outputs as given, and the other parts are those of `from_template`. None of
    /// the parts is checked against another.
    ///
    /// `FailedToConvertMessage` if a field of `custom_job` or `job_message` does not fit the
    /// protocol's field.
    #[uniffi::constructor]
    pub fn from_custom_job(
        custom_job: SetCustomMiningJob,
        extranonce_prefix: Vec<u8>,
        coinbase_outputs: Vec<TxOutput>,
        coinbase_tx_prefix: Vec<u8>,
        coinbase_tx_suffix: Vec<u8>,
        job_message: NewExtendedMiningJob,
    ) -> Result<Self, Sv2ExtendedJobError> {
        Ok(Self::from_inner(ExtendedJob::from_custom_job(
            set_custom_mining_job_to_inner(custom_job)?,
            extranonce_prefix,
            coinbase_outputs.iter().map(TxOutput::to_txout).collect(),
            coinbase_tx_prefix,
            coinbase_tx_suffix,
            new_extended_mining_job_to_inner(job_message)?,
        )))
    }

    /// Creates a job from prebuilt bytes, see `Sv2PrebuiltJob` and
    /// `Sv2JobFactory::new_extended_job_from_prebuilt_job`.
    ///
    /// `job_message` carries the prebuilt bytes as given. They are also what the coinbase of a
    /// found block is assembled from, so `get_coinbase_tx_prefix_with_bip141` and
    /// `get_coinbase_tx_suffix_with_bip141` return them unchanged: no BIP141 data is added to
    /// bytes the crate did not build. The coinbase outputs are left empty, as the bytes are
    /// not parsed.
    ///
    /// `FailedToConvertMessage` if a field of `job_message` does not fit the protocol's field.
    #[uniffi::constructor]
    pub fn from_prebuilt_job(
        extranonce_prefix: Vec<u8>,
        job_message: NewExtendedMiningJob,
    ) -> Result<Self, Sv2ExtendedJobError> {
        Ok(Self::from_inner(ExtendedJob::from_prebuilt_job(
            extranonce_prefix,
            new_extended_mining_job_to_inner(job_message)?,
        )))
    }

    /// Activates the job, setting the `ntime_start` of its `NewExtendedMiningJob` message. A
    /// channel does this to its future jobs when its chain tip is updated.
    ///
    /// This changes this object only: a job a channel returned is a copy, and the channel's
    /// own is not affected.
    pub fn activate(&self, ntime_start: u32) -> Result<(), Sv2ExtendedJobError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        inner.activate(ntime_start);
        Ok(())
    }

    /// Sets the extranonce prefix of the job. Meant for a job that was created for a group
    /// channel and is then assigned to one extended channel.
    ///
    /// This changes this object only, see `activate`.
    pub fn set_extranonce_prefix(
        &self,
        extranonce_prefix: Vec<u8>,
    ) -> Result<(), Sv2ExtendedJobError> {
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        inner.set_extranonce_prefix(extranonce_prefix);
        Ok(())
    }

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
            _ => return Err(Sv2ExtendedJobError::MessageConversionMismatch),
        };
        Ok(job_message)
    }

    pub fn get_job_origin(&self) -> Result<Sv2JobOrigin, Sv2ExtendedJobError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2ExtendedJobError::LockError)?;
        Sv2JobOrigin::from_inner(inner.get_origin())
            .ok_or(Sv2ExtendedJobError::MessageConversionMismatch)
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
