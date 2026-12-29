/// The public constants of `channels_sv2`, under the names the crate gives them, in lower case.
///
/// The record is not named `Sv2ChannelsConstants`: the Go generator gives a record and a
/// function the same namespace, and `sv2_channels_constants` is `Sv2ChannelsConstants`
/// there.
#[derive(uniffi::Record)]
pub struct ChannelsConstants {
    /// Version rolling mask as per BIP323: only these bits may differ between a job's advertised
    /// version and a share's version.
    pub version_rolling_mask: u32,
    /// Seconds past the `ntime_start` of its job that share validation lets the `ntime` of a share
    /// be, after the `MAX_FUTURE_BLOCK_TIME` of Bitcoin Core.
    pub max_future_block_time: u32,
    /// Maximum size, in bytes, of a coinbase transaction `scriptSig`, as mandated by Bitcoin
    /// consensus rules.
    pub max_script_sig_size: u64,
    /// Worst-case chain-tip lifetime, in minutes, assumed when bounding the accepted-share
    /// hashes a channel keeps for duplicate detection.
    pub worst_case_tip_minutes: u64,
    /// Number of chain tips a channel has left whose accepted-share hashes it still retains for
    /// duplicate detection, on top of the current one. Server and client channels follow it
    /// alike.
    pub past_prev_hashes: u64,
    /// Safety margin applied on top of the expected share rate when bounding the accepted-share
    /// hashes a server channel keeps.
    pub seen_shares_margin: u64,
    /// Lower clamp applied to the number of accepted-share hashes a server channel keeps.
    pub min_seen_shares_cap: u64,
    /// Upper clamp on the number of accepted-share hashes a server channel keeps.
    pub max_seen_shares_cap: u64,
    /// Maximum extranonce length in bytes.
    pub max_extranonce_len: u8,
    /// Of the crate's `client` module: maximum number of future jobs a client channel retains
    /// while waiting for a `SetNewPrevHash`. On overflow, the oldest future job is evicted.
    pub max_future_jobs: u64,
    /// Of the crate's `client` module: maximum number of past jobs a client channel retains under
    /// the current chain tip, unless its constructor is given another.
    pub max_past_jobs: u64,
    /// Of the crate's `client` module: maximum number of accepted-share hashes a client channel
    /// retains for duplicate detection.
    pub max_seen_shares: u64,
    /// Of the crate's `client::share_accounting` module: the `error_code` a client channel counts
    /// a rejected share under when its `SubmitSharesError` has one the crate does not know.
    pub unknown_error_code: String,
    /// Of the crate's `server::jobs::factory` module: maximum number of bytes the
    /// `coinbase_prefix` of a `NewTemplate` is allowed to contribute to the coinbase `scriptSig`.
    pub max_coinbase_prefix_size: u64,
}

/// Returns the public constants of `channels_sv2`.
#[uniffi::export]
pub fn sv2_channels_constants() -> ChannelsConstants {
    ChannelsConstants {
        version_rolling_mask: channels_sv2::VERSION_ROLLING_MASK,
        max_future_block_time: channels_sv2::MAX_FUTURE_BLOCK_TIME,
        max_script_sig_size: channels_sv2::MAX_SCRIPT_SIG_SIZE as u64,
        worst_case_tip_minutes: channels_sv2::WORST_CASE_TIP_MINUTES,
        past_prev_hashes: channels_sv2::PAST_PREV_HASHES as u64,
        seen_shares_margin: channels_sv2::SEEN_SHARES_MARGIN,
        min_seen_shares_cap: channels_sv2::MIN_SEEN_SHARES_CAP as u64,
        max_seen_shares_cap: channels_sv2::MAX_SEEN_SHARES_CAP as u64,
        max_extranonce_len: channels_sv2::MAX_EXTRANONCE_LEN,
        max_future_jobs: channels_sv2::client::MAX_FUTURE_JOBS as u64,
        max_past_jobs: channels_sv2::client::MAX_PAST_JOBS as u64,
        max_seen_shares: channels_sv2::client::MAX_SEEN_SHARES as u64,
        unknown_error_code: channels_sv2::client::share_accounting::UNKNOWN_ERROR_CODE.to_string(),
        max_coinbase_prefix_size: channels_sv2::server::jobs::factory::MAX_COINBASE_PREFIX_SIZE
            as u64,
    }
}
