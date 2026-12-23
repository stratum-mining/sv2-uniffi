/// The public constants of `common_messages_sv2`, under the names the crate gives them, in
/// lower case.
///
/// The `CHANNEL_BIT_*` constants are left out: the channel_msg bit of a message type is set
/// and checked by the encoders and decoders.
///
/// The record is not named `Sv2CommonMessagesConstants`: the Go generator gives a record
/// and a function the same namespace, and `sv2_common_messages_constants` is
/// `Sv2CommonMessagesConstants` there.
#[derive(uniffi::Record)]
pub struct CommonMessagesConstants {
    /// The value of the `protocol` field of `SetupConnection`.
    pub sv2_mining_protocol_discriminant: u8,
    /// The value of the `protocol` field of `SetupConnection`.
    pub sv2_job_declaration_protocol_discriminant: u8,
    /// The value of the `protocol` field of `SetupConnection`.
    pub sv2_template_distribution_protocol_discriminant: u8,
    /// The message type of a frame header.
    pub message_type_setup_connection: u8,
    /// The message type of a frame header.
    pub message_type_setup_connection_success: u8,
    /// The message type of a frame header.
    pub message_type_setup_connection_error: u8,
    /// The message type of a frame header.
    pub message_type_channel_endpoint_changed: u8,
    /// The message type of a frame header.
    pub message_type_reconnect: u8,
    /// An `error_code` value.
    pub error_code_setup_connection_unsupported_feature_flags: String,
    /// An `error_code` value.
    pub error_code_setup_connection_unsupported_protocol: String,
    /// An `error_code` value.
    pub error_code_setup_connection_missing_declare_tx_data_flag: String,
    /// An `error_code` value.
    pub error_code_setup_connection_protocol_version_mismatch: String,
}

/// Returns the public constants of `common_messages_sv2`.
#[uniffi::export]
pub fn sv2_common_messages_constants() -> CommonMessagesConstants {
    CommonMessagesConstants {
        sv2_mining_protocol_discriminant: common_messages_sv2::SV2_MINING_PROTOCOL_DISCRIMINANT,
        sv2_job_declaration_protocol_discriminant:
            common_messages_sv2::SV2_JOB_DECLARATION_PROTOCOL_DISCRIMINANT,
        sv2_template_distribution_protocol_discriminant:
            common_messages_sv2::SV2_TEMPLATE_DISTRIBUTION_PROTOCOL_DISCRIMINANT,
        message_type_setup_connection: common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION,
        message_type_setup_connection_success:
            common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
        message_type_setup_connection_error:
            common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR,
        message_type_channel_endpoint_changed:
            common_messages_sv2::MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED,
        message_type_reconnect: common_messages_sv2::MESSAGE_TYPE_RECONNECT,
        error_code_setup_connection_unsupported_feature_flags:
            common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS.to_string(),
        error_code_setup_connection_unsupported_protocol:
            common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL.to_string(),
        error_code_setup_connection_missing_declare_tx_data_flag:
            common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG
                .to_string(),
        error_code_setup_connection_protocol_version_mismatch:
            common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH.to_string(),
    }
}

/// The public constants of `mining_sv2`, under the names the crate gives them, in lower case.
///
/// The `CHANNEL_BIT_*` constants are left out: the channel_msg bit of a message type is set
/// and checked by the encoders and decoders.
///
/// The record is not named `Sv2MiningConstants`: the Go generator gives a record and a
/// function the same namespace, and `sv2_mining_constants` is `Sv2MiningConstants` there.
#[derive(uniffi::Record)]
pub struct MiningConstants {
    /// The message type of a frame header.
    pub message_type_open_standard_mining_channel: u8,
    /// The message type of a frame header.
    pub message_type_open_standard_mining_channel_success: u8,
    /// The message type of a frame header.
    pub message_type_open_mining_channel_error: u8,
    /// The message type of a frame header.
    pub message_type_open_extended_mining_channel: u8,
    /// The message type of a frame header.
    pub message_type_open_extended_mining_channel_success: u8,
    /// The message type of a frame header.
    pub message_type_new_mining_job: u8,
    /// The message type of a frame header.
    pub message_type_update_channel: u8,
    /// The message type of a frame header.
    pub message_type_update_channel_error: u8,
    /// The message type of a frame header.
    pub message_type_close_channel: u8,
    /// The message type of a frame header.
    pub message_type_set_extranonce_prefix: u8,
    /// The message type of a frame header.
    pub message_type_submit_shares_standard: u8,
    /// The message type of a frame header.
    pub message_type_submit_shares_extended: u8,
    /// The message type of a frame header.
    pub message_type_submit_shares_success: u8,
    /// The message type of a frame header.
    pub message_type_submit_shares_error: u8,
    /// The message type of a frame header.
    pub message_type_new_extended_mining_job: u8,
    /// The message type of a frame header.
    pub message_type_mining_set_new_prev_hash: u8,
    /// The message type of a frame header.
    pub message_type_set_target: u8,
    /// The message type of a frame header.
    pub message_type_set_custom_mining_job: u8,
    /// The message type of a frame header.
    pub message_type_set_custom_mining_job_success: u8,
    /// The message type of a frame header.
    pub message_type_set_custom_mining_job_error: u8,
    /// The message type of a frame header.
    pub message_type_set_group_channel: u8,
    /// An `error_code` value.
    pub error_code_open_mining_channel_standard_channels_not_supported_for_custom_work: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_channel_capacity_exhausted: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_invalid_user_identity: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_invalid_nominal_hashrate: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_min_extranonce_size_too_large: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_max_target_out_of_range: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_unsupported_min_extranonce_size: String,
    /// An `error_code` value.
    pub error_code_open_mining_channel_unknown_user: String,
    /// An `error_code` value.
    pub error_code_update_channel_invalid_nominal_hashrate: String,
    /// An `error_code` value.
    pub error_code_update_channel_max_target_out_of_range: String,
    /// An `error_code` value.
    pub error_code_update_channel_invalid_channel_id: String,
    /// An `error_code` value.
    pub error_code_submit_shares_invalid_channel_id: String,
    /// An `error_code` value.
    pub error_code_submit_shares_invalid_share: String,
    /// An `error_code` value.
    pub error_code_submit_shares_stale_share: String,
    /// An `error_code` value.
    pub error_code_submit_shares_invalid_job_id: String,
    /// An `error_code` value.
    pub error_code_submit_shares_difficulty_too_low: String,
    /// An `error_code` value.
    pub error_code_submit_shares_duplicate_share: String,
    /// An `error_code` value.
    pub error_code_submit_shares_bad_extranonce_size: String,
    /// An `error_code` value.
    pub error_code_version_rolling_not_allowed: String,
    /// An `error_code` value.
    pub error_code_submit_shares_invalid_non_rollable_version_bit: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_jd_not_supported: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_channel_id: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_mining_job_token: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_job_not_yet_validated: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_stale_chain_tip: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_ntime_start: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_nbits: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_version: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_tx: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_tx_version: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_prefix: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_tx_input_n_sequence: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_tx_outputs: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_coinbase_tx_locktime: String,
    /// An `error_code` value.
    pub error_code_set_custom_mining_job_invalid_merkle_path: String,
}

/// Returns the public constants of `mining_sv2`.
#[uniffi::export]
pub fn sv2_mining_constants() -> MiningConstants {
    MiningConstants {
        message_type_open_standard_mining_channel: mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL,
        message_type_open_standard_mining_channel_success: mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS,
        message_type_open_mining_channel_error: mining_sv2::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR,
        message_type_open_extended_mining_channel: mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL,
        message_type_open_extended_mining_channel_success: mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS,
        message_type_new_mining_job: mining_sv2::MESSAGE_TYPE_NEW_MINING_JOB,
        message_type_update_channel: mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL,
        message_type_update_channel_error: mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL_ERROR,
        message_type_close_channel: mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL,
        message_type_set_extranonce_prefix: mining_sv2::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX,
        message_type_submit_shares_standard: mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD,
        message_type_submit_shares_extended: mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED,
        message_type_submit_shares_success: mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS,
        message_type_submit_shares_error: mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_ERROR,
        message_type_new_extended_mining_job: mining_sv2::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB,
        message_type_mining_set_new_prev_hash: mining_sv2::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH,
        message_type_set_target: mining_sv2::MESSAGE_TYPE_SET_TARGET,
        message_type_set_custom_mining_job: mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB,
        message_type_set_custom_mining_job_success: mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_SUCCESS,
        message_type_set_custom_mining_job_error: mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_ERROR,
        message_type_set_group_channel: mining_sv2::MESSAGE_TYPE_SET_GROUP_CHANNEL,
        error_code_open_mining_channel_standard_channels_not_supported_for_custom_work: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK.to_string(),
        error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS.to_string(),
        error_code_open_mining_channel_channel_capacity_exhausted: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED.to_string(),
        error_code_open_mining_channel_invalid_user_identity: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY.to_string(),
        error_code_open_mining_channel_invalid_nominal_hashrate: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE.to_string(),
        error_code_open_mining_channel_min_extranonce_size_too_large: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE.to_string(),
        error_code_open_mining_channel_max_target_out_of_range: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE.to_string(),
        error_code_open_mining_channel_unsupported_min_extranonce_size: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE.to_string(),
        error_code_open_mining_channel_unknown_user: mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER.to_string(),
        error_code_update_channel_invalid_nominal_hashrate: mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE.to_string(),
        error_code_update_channel_max_target_out_of_range: mining_sv2::ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE.to_string(),
        error_code_update_channel_invalid_channel_id: mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID.to_string(),
        error_code_submit_shares_invalid_channel_id: mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID.to_string(),
        error_code_submit_shares_invalid_share: mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE.to_string(),
        error_code_submit_shares_stale_share: mining_sv2::ERROR_CODE_SUBMIT_SHARES_STALE_SHARE.to_string(),
        error_code_submit_shares_invalid_job_id: mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID.to_string(),
        error_code_submit_shares_difficulty_too_low: mining_sv2::ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW.to_string(),
        error_code_submit_shares_duplicate_share: mining_sv2::ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE.to_string(),
        error_code_submit_shares_bad_extranonce_size: mining_sv2::ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE.to_string(),
        error_code_version_rolling_not_allowed: mining_sv2::ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED.to_string(),
        error_code_submit_shares_invalid_non_rollable_version_bit: mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT.to_string(),
        error_code_set_custom_mining_job_jd_not_supported: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED.to_string(),
        error_code_set_custom_mining_job_invalid_channel_id: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID.to_string(),
        error_code_set_custom_mining_job_invalid_mining_job_token: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN.to_string(),
        error_code_set_custom_mining_job_job_not_yet_validated: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED.to_string(),
        error_code_set_custom_mining_job_stale_chain_tip: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP.to_string(),
        error_code_set_custom_mining_job_invalid_ntime_start: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START.to_string(),
        error_code_set_custom_mining_job_invalid_nbits: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS.to_string(),
        error_code_set_custom_mining_job_invalid_version: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_tx: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_tx_version: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_prefix: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_tx_input_n_sequence: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_tx_outputs: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS.to_string(),
        error_code_set_custom_mining_job_invalid_coinbase_tx_locktime: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME.to_string(),
        error_code_set_custom_mining_job_invalid_merkle_path: mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH.to_string(),
    }
}

/// The public constants of `template_distribution_sv2`, under the names the crate gives
/// them, in lower case.
///
/// The `CHANNEL_BIT_*` constants are left out: the channel_msg bit of a message type is set
/// and checked by the encoders and decoders.
///
/// The record is not named `Sv2TemplateDistributionConstants`: the Go generator gives a
/// record and a function the same namespace, and `sv2_template_distribution_constants` is
/// `Sv2TemplateDistributionConstants` there.
#[derive(uniffi::Record)]
pub struct TemplateDistributionConstants {
    /// The message type of a frame header.
    pub message_type_coinbase_output_constraints: u8,
    /// The message type of a frame header.
    pub message_type_new_template: u8,
    /// The message type of a frame header.
    pub message_type_set_new_prev_hash: u8,
    /// The message type of a frame header.
    pub message_type_request_transaction_data: u8,
    /// The message type of a frame header.
    pub message_type_request_transaction_data_success: u8,
    /// The message type of a frame header.
    pub message_type_request_transaction_data_error: u8,
    /// The message type of a frame header.
    pub message_type_submit_solution: u8,
    /// An `error_code` value.
    pub error_code_request_transaction_data_stale_template_id: String,
    /// An `error_code` value.
    pub error_code_request_transaction_data_template_id_not_found: String,
}

/// Returns the public constants of `template_distribution_sv2`.
#[uniffi::export]
pub fn sv2_template_distribution_constants() -> TemplateDistributionConstants {
    TemplateDistributionConstants {
        message_type_coinbase_output_constraints:
            template_distribution_sv2::MESSAGE_TYPE_COINBASE_OUTPUT_CONSTRAINTS,
        message_type_new_template: template_distribution_sv2::MESSAGE_TYPE_NEW_TEMPLATE,
        message_type_set_new_prev_hash: template_distribution_sv2::MESSAGE_TYPE_SET_NEW_PREV_HASH,
        message_type_request_transaction_data:
            template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA,
        message_type_request_transaction_data_success:
            template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_SUCCESS,
        message_type_request_transaction_data_error:
            template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_ERROR,
        message_type_submit_solution: template_distribution_sv2::MESSAGE_TYPE_SUBMIT_SOLUTION,
        error_code_request_transaction_data_stale_template_id:
            template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID
                .to_string(),
        error_code_request_transaction_data_template_id_not_found:
            template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND
                .to_string(),
    }
}

/// The public constants of `job_declaration_sv2`, under the names the crate gives them, in
/// lower case.
///
/// The `CHANNEL_BIT_*` constants are left out: the channel_msg bit of a message type is set
/// and checked by the encoders and decoders.
///
/// The record is not named `Sv2JobDeclarationConstants`: the Go generator gives a record
/// and a function the same namespace, and `sv2_job_declaration_constants` is
/// `Sv2JobDeclarationConstants` there.
#[derive(uniffi::Record)]
pub struct JobDeclarationConstants {
    /// The message type of a frame header.
    pub message_type_allocate_mining_job_token: u8,
    /// The message type of a frame header.
    pub message_type_allocate_mining_job_token_success: u8,
    /// The message type of a frame header.
    pub message_type_provide_missing_transactions: u8,
    /// The message type of a frame header.
    pub message_type_provide_missing_transactions_success: u8,
    /// The message type of a frame header.
    pub message_type_declare_mining_job: u8,
    /// The message type of a frame header.
    pub message_type_declare_mining_job_success: u8,
    /// The message type of a frame header.
    pub message_type_declare_mining_job_error: u8,
    /// The message type of a frame header.
    pub message_type_push_solution: u8,
    /// An `error_code` value.
    pub error_code_declare_mining_job_invalid_mining_job_token: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_missing_txs: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_invalid_coinbase_tx: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_invalid_coinbase_tx_input: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_internal_error: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_stale_chain_tip: String,
    /// An `error_code` value.
    pub error_code_declare_mining_job_invalid_job: String,
}

/// Returns the public constants of `job_declaration_sv2`.
#[uniffi::export]
pub fn sv2_job_declaration_constants() -> JobDeclarationConstants {
    JobDeclarationConstants {
        message_type_allocate_mining_job_token:
            job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN,
        message_type_allocate_mining_job_token_success:
            job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN_SUCCESS,
        message_type_provide_missing_transactions:
            job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS,
        message_type_provide_missing_transactions_success:
            job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS_SUCCESS,
        message_type_declare_mining_job: job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB,
        message_type_declare_mining_job_success:
            job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_SUCCESS,
        message_type_declare_mining_job_error:
            job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_ERROR,
        message_type_push_solution: job_declaration_sv2::MESSAGE_TYPE_PUSH_SOLUTION,
        error_code_declare_mining_job_invalid_mining_job_token:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN.to_string(),
        error_code_declare_mining_job_missing_txs:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS.to_string(),
        error_code_declare_mining_job_invalid_coinbase_tx:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX.to_string(),
        error_code_declare_mining_job_invalid_coinbase_tx_input:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT.to_string(),
        error_code_declare_mining_job_internal_error:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR.to_string(),
        error_code_declare_mining_job_stale_chain_tip:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP.to_string(),
        error_code_declare_mining_job_invalid_job:
            job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB.to_string(),
    }
}

/// The public constants of `extensions_sv2`, under the names the crate gives them, in lower
/// case.
///
/// The `CHANNEL_BIT_*` constants are left out: the channel_msg bit of a message type is set
/// and checked by the encoders and decoders.
///
/// The record is not named `Sv2ExtensionsConstants`: the Go generator gives a record and a
/// function the same namespace, and `sv2_extensions_constants` is `Sv2ExtensionsConstants`
/// there.
#[derive(uniffi::Record)]
pub struct ExtensionsConstants {
    /// The extension type of Extensions Negotiation: of the frame header of the
    /// `RequestExtensions` messages.
    pub extension_type_extensions_negotiation: u16,
    /// The extension type of Worker-Specific Hashrate Tracking, as the lists of the
    /// `RequestExtensions` messages name it.
    pub extension_type_worker_hashrate_tracking: u16,
    /// The message type of a frame header.
    pub message_type_request_extensions: u8,
    /// The message type of a frame header.
    pub message_type_request_extensions_success: u8,
    /// The message type of a frame header.
    pub message_type_request_extensions_error: u8,
    /// The TLV field type of the user identity within Worker-Specific Hashrate Tracking.
    pub tlv_field_type_user_identity: u8,
    /// The maximum length of a user identity in bytes, see `Sv2UserIdentity`.
    pub max_user_identity_length: u64,
}

/// Returns the public constants of `extensions_sv2`.
#[uniffi::export]
pub fn sv2_extensions_constants() -> ExtensionsConstants {
    ExtensionsConstants {
        extension_type_extensions_negotiation:
            extensions_sv2::EXTENSION_TYPE_EXTENSIONS_NEGOTIATION,
        extension_type_worker_hashrate_tracking:
            extensions_sv2::EXTENSION_TYPE_WORKER_HASHRATE_TRACKING,
        message_type_request_extensions: extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS,
        message_type_request_extensions_success:
            extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_SUCCESS,
        message_type_request_extensions_error:
            extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_ERROR,
        tlv_field_type_user_identity: extensions_sv2::TLV_FIELD_TYPE_USER_IDENTITY,
        max_user_identity_length: extensions_sv2::MAX_USER_IDENTITY_LENGTH as u64,
    }
}
