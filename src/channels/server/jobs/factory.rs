use crate::channels::server::chain_tip::Sv2ChainTip;
use crate::channels::server::jobs::error::Sv2JobFactoryError;
use crate::channels::server::jobs::extended::Sv2ExtendedJob;
use crate::channels::server::jobs::standard::Sv2StandardJob;
use crate::channels::server::jobs::Sv2PrebuiltJob;
use crate::channels::txout::TxOutput;
use crate::messages::{
    mining::SetCustomMiningJob, new_template_to_inner, set_custom_mining_job_from_inner,
    set_custom_mining_job_to_inner, template_distribution::NewTemplate,
};
use bitcoin::transaction::TxOut;
use channels_sv2::server::jobs::factory::JobFactory;
use std::convert::TryInto;
use std::sync::Mutex;

/// The coinbase bytes before and after the extranonce, as
/// `Sv2JobFactory::new_coinbase_tx_prefix_and_suffix` and `sv2_try_strip_bip141` return them.
#[derive(uniffi::Record)]
pub struct Sv2CoinbaseTxPrefixAndSuffix {
    pub coinbase_tx_prefix: Vec<u8>,
    pub coinbase_tx_suffix: Vec<u8>,
}

/// A factory of extended and standard jobs, which gives each job it creates the next job id:
/// ids are sequential, start at 1 and wrap to 0 after the largest `u32`.
///
/// A server channel has a factory of its own for the jobs it builds. This object is for what
/// an application builds itself: jobs as objects, and the coinbase bytes and
/// `SetCustomMiningJob` of a Sv2 Job Declaration Client.
#[derive(uniffi::Object)]
pub struct Sv2JobFactory {
    inner: Mutex<JobFactory>,
}

fn outputs(outputs: Vec<TxOutput>) -> Vec<TxOut> {
    outputs.iter().map(TxOutput::to_txout).collect()
}

/// A size as the crate takes it. The conversion only fails on a target whose `usize` is
/// narrower than 64 bits, for a size that target cannot represent.
fn size(size: u64) -> Result<usize, Sv2JobFactoryError> {
    size.try_into()
        .map_err(|_| Sv2JobFactoryError::ScriptSigSizeTooLarge)
}

/// The size of a buffer the crate allocates. Rust panics on an allocation of more than
/// `isize::MAX` bytes, so such a size is refused here, with the error the crate has for a
/// full extranonce that is too large.
fn allocated_size(size: u64) -> Result<usize, Sv2JobFactoryError> {
    let size: isize = size
        .try_into()
        .map_err(|_| Sv2JobFactoryError::ScriptSigSizeTooLarge)?;
    Ok(size.unsigned_abs())
}

fn chain_tip(
    chain_tip: Option<Sv2ChainTip>,
) -> Result<Option<channels_sv2::chain_tip::ChainTip>, Sv2JobFactoryError> {
    chain_tip
        .map(|tip| tip.into_inner().ok_or(Sv2JobFactoryError::BadChainTip))
        .transpose()
}

#[uniffi::export]
impl Sv2JobFactory {
    /// Creates a job factory.
    ///
    /// `pool_tag_string` and `miner_tag_string` are optional and are added to the coinbase
    /// scriptSig, as `Sv2/<pool tag>/<miner tag>/`.
    ///
    /// Version rolling is always allowed for standard jobs, so `version_rolling_allowed` only
    /// applies to the extended jobs the factory creates.
    #[uniffi::constructor]
    pub fn new(
        version_rolling_allowed: bool,
        pool_tag_string: Option<String>,
        miner_tag_string: Option<String>,
    ) -> Self {
        Self {
            inner: Mutex::new(JobFactory::new(
                version_rolling_allowed,
                pool_tag_string,
                miner_tag_string,
            )),
        }
    }

    /// The bytes the factory adds to a coinbase scriptSig for its tags: the `OP_PUSHBYTES`
    /// opcode, then `Sv2/<pool tag>/<miner tag>/`. The delimiters are kept for a tag that was
    /// not given (`Sv2///` when both are missing).
    ///
    /// `CoinbaseTxPrefixError` if the tag is longer than the 75 bytes one such opcode pushes.
    pub fn op_pushbytes_pool_miner_tag(&self) -> Result<Vec<u8>, Sv2JobFactoryError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        inner.op_pushbytes_pool_miner_tag().map_err(Into::into)
    }

    /// The number of bytes the tag assembled by `op_pushbytes_pool_miner_tag` adds to the
    /// coinbase scriptSig, the `OP_PUSHBYTES` opcode included.
    pub fn pool_miner_tag_size(&self) -> Result<u64, Sv2JobFactoryError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        Ok(inner.pool_miner_tag_size() as u64)
    }

    /// The number of bytes of the coinbase scriptSig the factory assembles, for a template
    /// `coinbase_prefix` of `coinbase_prefix_size` bytes and a full extranonce of
    /// `full_extranonce_size` bytes. The layout is
    /// `coinbase_prefix || OP_PUSHBYTES_N || Sv2/pool_tag/miner_tag/ || OP_PUSHBYTES_M || extranonce`.
    ///
    /// A caller without a template at hand passes 8, the longest `coinbase_prefix` the
    /// Template Distribution Protocol allows, to get the worst case.
    ///
    /// The sizes are taken as given, up to the largest `u64`, and the result is their plain
    /// sum with the tag and one opcode. The crate adds them up without a check
    /// (stratum-mining/stratum#2578): a sum past the largest `u64` wraps in a build without
    /// overflow checks, and panics in one with them.
    ///
    /// `ScriptSigSizeTooLarge` only on a target whose `usize` is narrower than 64 bits, for a
    /// size it cannot represent.
    pub fn script_sig_size(
        &self,
        coinbase_prefix_size: u64,
        full_extranonce_size: u64,
    ) -> Result<u64, Sv2JobFactoryError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        Ok(inner.script_sig_size(size(coinbase_prefix_size)?, size(full_extranonce_size)?) as u64)
    }

    /// Whether the coinbase scriptSig the factory assembles fits the 100 bytes Bitcoin
    /// consensus allows, for a full extranonce of `full_extranonce_size` bytes and the longest
    /// template `coinbase_prefix` the protocol allows (8 bytes).
    ///
    /// Meant for a caller without a template at hand. As it assumes the longest prefix, `true`
    /// means no template within the protocol can pass the budget; the exact size is checked
    /// again when a job is created from a template.
    ///
    /// The size is taken as given, up to the largest `u64`, and any that does not fit is
    /// `false`, with one exception: the crate's sum is the unchecked one of `script_sig_size`
    /// (stratum-mining/stratum#2578), so a size so close to the largest `u64` that 9 bytes
    /// and the tag pass it wraps and is reported to fit in a build without overflow checks,
    /// and panics in one with them.
    ///
    /// `ScriptSigSizeTooLarge` only on a target whose `usize` is narrower than 64 bits, for a
    /// size it cannot represent.
    pub fn fits_script_sig_budget(
        &self,
        full_extranonce_size: u64,
    ) -> Result<bool, Sv2JobFactoryError> {
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        Ok(inner.fits_script_sig_budget(size(full_extranonce_size)?))
    }

    /// Creates a standard job from a template, with the factory's next job id.
    ///
    /// The job, and the shares on it, commit to the template, to
    /// `additional_coinbase_outputs`, which are added before the template's own outputs, and
    /// to `extranonce_prefix`, which is the whole extranonce of the job. The job message
    /// carries the merkle root computed with it.
    ///
    /// A future template gives a future job. Any other requires `chain_tip`, whose
    /// `ntime_start` the job takes: `ChainTipRequired` without it. `BadChainTip` if its
    /// `prev_hash` is not 32 bytes.
    ///
    /// It is up to the caller to ensure the values of `additional_coinbase_outputs` add up to
    /// the template's `coinbase_tx_value_remaining`: `InvalidCoinbaseOutputsSum` otherwise.
    /// The crate adds them up without a check: values that pass 64 bits together wrap in a
    /// build without overflow checks and panic in one with them
    /// (stratum-mining/stratum#2582). Values that wrap to the template's value pass this check
    /// and are refused further on as `CoinbaseOutputsSumOverflow`.
    ///
    /// `ScriptSigSizeTooLarge` if the template's `coinbase_prefix`, the tags and the
    /// extranonce do not fit the coinbase scriptSig budget of 100 bytes,
    /// `CoinbaseTxPrefixError` if the tags are longer than one push takes (see
    /// `op_pushbytes_pool_miner_tag`), `DeserializeCoinbaseOutputsError` if the template's
    /// `coinbase_tx_outputs` are not `coinbase_tx_outputs_count` transaction outputs, and
    /// `FailedToConvertMessage` if a field of `new_template` does not fit the protocol's field.
    /// A template the factory refuses after it added the outputs up has consumed a job id all
    /// the same.
    pub fn new_standard_job(
        &self,
        channel_id: u32,
        chain_tip: Option<Sv2ChainTip>,
        extranonce_prefix: Vec<u8>,
        new_template: NewTemplate,
        additional_coinbase_outputs: Vec<TxOutput>,
    ) -> Result<Sv2StandardJob, Sv2JobFactoryError> {
        let chain_tip = self::chain_tip(chain_tip)?;
        let new_template = new_template_to_inner(new_template)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let job = inner.new_standard_job(
            channel_id,
            chain_tip,
            extranonce_prefix,
            new_template,
            outputs(additional_coinbase_outputs),
        )?;
        Ok(Sv2StandardJob::from_inner(job))
    }

    /// Creates an extended job from a template, as `new_standard_job` creates a standard one,
    /// with the same obligations and errors. The coinbase leaves room for a full extranonce of
    /// `full_extranonce_size` bytes, of which `extranonce_prefix` is the part the channel
    /// holds, and the job says of version rolling what the factory was created with.
    ///
    /// `CoinbaseTxPrefixError` and `CoinbaseTxSuffixError` also when the coinbase bytes on that
    /// side of the extranonce are too long for the job's `NewExtendedMiningJob`.
    ///
    /// The crate allocates `full_extranonce_size` bytes once the size has passed its budget
    /// check, and that check adds without checking: a size that wraps the sum passes it and
    /// the allocation panics; after such a panic every call on the object is `LockError`.
    /// With overflow checks the check itself panics (stratum-mining/stratum#2578).
    pub fn new_extended_job(
        &self,
        channel_id: u32,
        chain_tip: Option<Sv2ChainTip>,
        extranonce_prefix: Vec<u8>,
        new_template: NewTemplate,
        additional_coinbase_outputs: Vec<TxOutput>,
        full_extranonce_size: u64,
    ) -> Result<Sv2ExtendedJob, Sv2JobFactoryError> {
        let chain_tip = self::chain_tip(chain_tip)?;
        let new_template = new_template_to_inner(new_template)?;
        let full_extranonce_size = size(full_extranonce_size)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let job = inner.new_extended_job(
            channel_id,
            chain_tip,
            extranonce_prefix,
            new_template,
            outputs(additional_coinbase_outputs),
            full_extranonce_size,
        )?;
        Ok(Sv2ExtendedJob::from_inner(job))
    }

    /// Creates the coinbase bytes before and after the extranonce from a template, for the
    /// `DeclareMiningJob` of a Sv2 Job Declaration Client. They carry BIP141 data if the
    /// outputs hold a witness commitment.
    ///
    /// The obligation on `additional_coinbase_outputs` and the errors are those of
    /// `new_standard_job`, without a chain tip.
    ///
    /// The crate allocates `full_extranonce_size` bytes once the size has passed its budget
    /// check, and that check adds without checking: a size that wraps the sum passes it and
    /// the allocation panics; after such a panic every call on the object is `LockError`.
    /// With overflow checks the check itself panics (stratum-mining/stratum#2578).
    pub fn new_coinbase_tx_prefix_and_suffix(
        &self,
        new_template: NewTemplate,
        additional_coinbase_outputs: Vec<TxOutput>,
        full_extranonce_size: u64,
    ) -> Result<Sv2CoinbaseTxPrefixAndSuffix, Sv2JobFactoryError> {
        let new_template = new_template_to_inner(new_template)?;
        let full_extranonce_size = size(full_extranonce_size)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let (coinbase_tx_prefix, coinbase_tx_suffix) = inner.new_coinbase_tx_prefix_and_suffix(
            new_template,
            outputs(additional_coinbase_outputs),
            full_extranonce_size,
        )?;
        Ok(Sv2CoinbaseTxPrefixAndSuffix {
            coinbase_tx_prefix,
            coinbase_tx_suffix,
        })
    }

    /// Creates a `SetCustomMiningJob` from a template under `chain_tip`, for a Sv2 Job
    /// Declaration Client. Its `coinbase_prefix` is the template's, then the factory's tag
    /// push, then the opcode that pushes `full_extranonce_size` bytes, and its outputs are
    /// `additional_coinbase_outputs` followed by the template's.
    ///
    /// It is up to the caller to ensure the values of `additional_coinbase_outputs` add up to
    /// the template's `coinbase_tx_value_remaining`, as for `new_standard_job`.
    ///
    /// `ScriptSigSizeTooLarge` if the template's `coinbase_prefix`, the tags and the full
    /// extranonce do not fit the coinbase scriptSig budget of 100 bytes,
    /// `InvalidCoinbaseOutputsSum` for outputs that do not add up,
    /// `DeserializeCoinbaseOutputsError` for template outputs the crate cannot read,
    /// `CoinbaseTxPrefixError` for tags longer than one push takes, `BadToken` for a `token`
    /// longer than 255 bytes and `BadChainTip` for a `prev_hash` that is not 32 bytes.
    ///
    /// `full_extranonce_size` is taken as given, up to the largest `u64`, and the budget check
    /// is the crate's, on the unchecked sum of `script_sig_size`
    /// (stratum-mining/stratum#2578). A size so close to the largest `u64` that the template's
    /// `coinbase_prefix`, the tag and one byte pass it wraps in a build without overflow
    /// checks: it passes the check, and the message's `coinbase_prefix` ends with the lowest
    /// 8 bits of the size where the opcode belongs. A build with overflow checks panics
    /// there. On a target whose `usize` is narrower than 64 bits, a size it cannot represent
    /// is `ScriptSigSizeTooLarge`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_custom_job(
        &self,
        channel_id: u32,
        request_id: u32,
        token: Vec<u8>,
        chain_tip: Sv2ChainTip,
        new_template: NewTemplate,
        additional_coinbase_outputs: Vec<TxOutput>,
        full_extranonce_size: u64,
    ) -> Result<SetCustomMiningJob, Sv2JobFactoryError> {
        let token = token.try_into().map_err(|_| Sv2JobFactoryError::BadToken)?;
        let chain_tip = chain_tip
            .into_inner()
            .ok_or(Sv2JobFactoryError::BadChainTip)?;
        let new_template = new_template_to_inner(new_template)?;
        let full_extranonce_size = size(full_extranonce_size)?;
        let inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let job = inner.new_custom_job(
            channel_id,
            request_id,
            token,
            chain_tip,
            new_template,
            outputs(additional_coinbase_outputs),
            full_extranonce_size,
        )?;
        Ok(set_custom_mining_job_from_inner(&job))
    }

    /// Creates an extended job from a `SetCustomMiningJob`, as the extended channel of a Sv2
    /// Pool Server does: an active job with the message's `ntime_start` and channel id, and
    /// the factory's next job id.
    ///
    /// The message is assumed to have been validated, except for the length of its
    /// `coinbase_prefix`: `ScriptSigSizeTooLarge` if it and the full extranonce do not fit the
    /// coinbase scriptSig budget of 100 bytes. The `coinbase_prefix` of a custom job already
    /// holds the tags, so none is added to it.
    ///
    /// `DeserializeCoinbaseOutputsError` if the message's `coinbase_tx_outputs` are not
    /// transaction outputs, and `FailedToConvertMessage` if one of its fields does not fit the
    /// protocol's field. A message the factory refuses for its
    /// `coinbase_prefix` has consumed a job id all the same.
    ///
    /// The crate allocates `full_extranonce_size` bytes once the size has passed its budget
    /// check, and that check adds without checking: a size that wraps the sum passes it and
    /// the allocation panics; after such a panic every call on the object is `LockError`.
    /// With overflow checks the check itself panics (stratum-mining/stratum#2578).
    pub fn new_extended_job_from_custom_job(
        &self,
        set_custom_mining_job: SetCustomMiningJob,
        extranonce_prefix: Vec<u8>,
        full_extranonce_size: u64,
    ) -> Result<Sv2ExtendedJob, Sv2JobFactoryError> {
        let set_custom_mining_job = set_custom_mining_job_to_inner(set_custom_mining_job)?;
        let full_extranonce_size = size(full_extranonce_size)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let job = inner.new_extended_job_from_custom_job(
            set_custom_mining_job,
            extranonce_prefix,
            full_extranonce_size,
        )?;
        Ok(Sv2ExtendedJob::from_inner(job))
    }

    /// Creates an extended job from a prebuilt job, see `Sv2PrebuiltJob`.
    ///
    /// The bytes and fields of `job` go into the `NewExtendedMiningJob` as given, `ntime_start`
    /// included, with the factory's next job id and what it says of version rolling. Without
    /// an `ntime_start` the job is a future job; with one it is active, and the channel that
    /// is given it checks the value against its chain tip.
    ///
    /// `InvalidPrebuiltCoinbase` if the bytes around `full_extranonce_size` zero bytes do not
    /// deserialize as a coinbase transaction, and `BadPrebuiltJob` if a field of `job` does not
    /// fit the `NewExtendedMiningJob` field it stands for.
    ///
    /// The crate allocates `full_extranonce_size` bytes to find that out, before it checks
    /// anything: it is up to the caller to keep out a size no extranonce has (above 32). A
    /// size the system cannot give aborts the process; one no allocation can have at all
    /// (above `isize::MAX`) is `ScriptSigSizeTooLarge`, before the crate is called
    /// (stratum-mining/stratum#2583).
    pub fn new_extended_job_from_prebuilt_job(
        &self,
        channel_id: u32,
        extranonce_prefix: Vec<u8>,
        job: Sv2PrebuiltJob,
        full_extranonce_size: u64,
    ) -> Result<Sv2ExtendedJob, Sv2JobFactoryError> {
        let job = job.into_inner().ok_or(Sv2JobFactoryError::BadPrebuiltJob)?;
        let full_extranonce_size = allocated_size(full_extranonce_size)?;
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| Sv2JobFactoryError::LockError)?;
        let job = inner.new_extended_job_from_prebuilt_job(
            channel_id,
            extranonce_prefix,
            job,
            full_extranonce_size,
        )?;
        Ok(Sv2ExtendedJob::from_inner(job))
    }
}
