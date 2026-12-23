pub mod common;
pub mod constants;
pub mod error;
pub mod extension;
pub mod job_declaration;
pub mod mining;
pub mod template_distribution;

use crate::messages::{
    common::*,
    error::Sv2MessageError,
    extension::{RequestExtensions, RequestExtensionsError, RequestExtensionsSuccess},
    job_declaration::*,
    mining::*,
    template_distribution::*,
};
use binary_sv2::Sv2OptionOwned;
use common_messages_sv2::{
    ChannelEndpointChangedOwned as InnerChannelEndpointChanged, Protocol as InnerProtocol,
    ReconnectOwned as InnerReconnect, SetupConnectionErrorOwned as InnerSetupConnectionError,
    SetupConnectionOwned as InnerSetupConnection,
    SetupConnectionSuccessOwned as InnerSetupConnectionSuccess,
};
use job_declaration_sv2::{
    AllocateMiningJobTokenOwned as InnerAllocateMiningJobToken,
    AllocateMiningJobTokenSuccessOwned as InnerAllocateMiningJobTokenSuccess,
    DeclareMiningJobErrorOwned as InnerDeclareMiningJobError,
    DeclareMiningJobOwned as InnerDeclareMiningJob,
    DeclareMiningJobSuccessOwned as InnerDeclareMiningJobSuccess,
    ProvideMissingTransactionsOwned as InnerProvideMissingTransactions,
    ProvideMissingTransactionsSuccessOwned as InnerProvideMissingTransactionsSuccess,
    PushSolutionOwned as InnerPushSolution,
};
use mining_sv2::{
    CloseChannelOwned as InnerCloseChannel, NewExtendedMiningJobOwned as InnerNewExtendedMiningJob,
    NewMiningJobOwned as InnerNewMiningJob,
    OpenExtendedMiningChannelOwned as InnerOpenExtendedMiningChannel,
    OpenExtendedMiningChannelSuccessOwned as InnerOpenExtendedMiningChannelSuccess,
    OpenMiningChannelErrorOwned as InnerOpenMiningChannelError,
    OpenStandardMiningChannelOwned as InnerOpenStandardMiningChannel,
    OpenStandardMiningChannelSuccessOwned as InnerOpenStandardMiningChannelSuccess,
    SetCustomMiningJobErrorOwned as InnerSetCustomMiningJobError,
    SetCustomMiningJobOwned as InnerSetCustomMiningJob,
    SetCustomMiningJobSuccessOwned as InnerSetCustomMiningJobSuccess,
    SetExtranoncePrefixOwned as InnerSetExtranoncePrefix,
    SetGroupChannelOwned as InnerSetGroupChannel, SetNewPrevHashOwned as InnerSetNewPrevHashMp,
    SetTargetOwned as InnerSetTarget, SubmitSharesErrorOwned as InnerSubmitSharesError,
    SubmitSharesExtendedOwned as InnerSubmitSharesExtended,
    SubmitSharesStandardOwned as InnerSubmitSharesStandard,
    SubmitSharesSuccessOwned as InnerSubmitSharesSuccess,
    UpdateChannelErrorOwned as InnerUpdateChannelError, UpdateChannelOwned as InnerUpdateChannel,
};
use parsers_sv2::{
    AnyMessageOwned as InnerAnyMessage, CommonMessagesOwned as InnerCommonMessages,
    ExtensionsNegotiationOwned as InnerExtensionsNegotiation, ExtensionsOwned as InnerExtensions,
    JobDeclarationOwned as InnerJobDeclarationMessages, MiningOwned as InnerMiningMessages,
    TemplateDistributionOwned as InnerTemplateDistributionMessages,
};

use template_distribution_sv2::{
    CoinbaseOutputConstraintsOwned as InnerCoinbaseOutputConstraints,
    NewTemplateOwned as InnerNewTemplate,
    RequestTransactionDataErrorOwned as InnerRequestTransactionDataError,
    RequestTransactionDataOwned as InnerRequestTransactionData,
    RequestTransactionDataSuccessOwned as InnerRequestTransactionDataSuccess,
    SetNewPrevHashOwned as InnerSetNewPrevHashTemplateDistribution,
    SubmitSolutionOwned as InnerSubmitSolution,
};

use extensions_sv2::{
    RequestExtensionsErrorOwned as InnerRequestExtensionsError,
    RequestExtensionsOwned as InnerRequestExtensions,
    RequestExtensionsSuccessOwned as InnerRequestExtensionSuccess,
};

use std::convert::TryInto;

/// Provides UniFFI interfaces for every possible Sv2 message type.
///
/// This is used for encoding and decoding messages over the encrypted connection.
#[derive(uniffi::Enum)]
pub enum Sv2Message {
    // common messages
    SetupConnection {
        message: SetupConnection,
    },
    SetupConnectionSuccess {
        message: SetupConnectionSuccess,
    },
    SetupConnectionError {
        message: SetupConnectionError,
    },
    ChannelEndpointChanged {
        message: ChannelEndpointChanged,
    },
    Reconnect {
        message: Reconnect,
    },
    // mining subprotocol messages
    OpenStandardMiningChannel {
        message: OpenStandardMiningChannel,
    },
    OpenStandardMiningChannelSuccess {
        message: OpenStandardMiningChannelSuccess,
    },
    OpenExtendedMiningChannel {
        message: OpenExtendedMiningChannel,
    },
    OpenExtendedMiningChannelSuccess {
        message: OpenExtendedMiningChannelSuccess,
    },
    OpenMiningChannelError {
        message: OpenMiningChannelError,
    },
    UpdateChannel {
        message: UpdateChannel,
    },
    UpdateChannelError {
        message: UpdateChannelError,
    },
    CloseChannel {
        message: CloseChannel,
    },
    SetExtranoncePrefix {
        message: SetExtranoncePrefix,
    },
    SubmitSharesStandard {
        message: SubmitSharesStandard,
    },
    SubmitSharesExtended {
        message: SubmitSharesExtended,
    },
    SubmitSharesSuccess {
        message: SubmitSharesSuccess,
    },
    SubmitSharesError {
        message: SubmitSharesError,
    },
    NewMiningJob {
        message: NewMiningJob,
    },
    NewExtendedMiningJob {
        message: NewExtendedMiningJob,
    },
    SetNewPrevHashMining {
        message: SetNewPrevHashMining,
    },
    SetCustomMiningJob {
        message: SetCustomMiningJob,
    },
    SetCustomMiningJobSuccess {
        message: SetCustomMiningJobSuccess,
    },
    SetCustomMiningJobError {
        message: SetCustomMiningJobError,
    },
    SetTarget {
        message: SetTarget,
    },
    SetGroupChannel {
        message: SetGroupChannel,
    },
    // job declaration subprotocol messages
    AllocateMiningJobToken {
        message: AllocateMiningJobToken,
    },
    AllocateMiningJobTokenSuccess {
        message: AllocateMiningJobTokenSuccess,
    },
    DeclareMiningJob {
        message: DeclareMiningJob,
    },
    DeclareMiningJobSuccess {
        message: DeclareMiningJobSuccess,
    },
    DeclareMiningJobError {
        message: DeclareMiningJobError,
    },
    ProvideMissingTransactions {
        message: ProvideMissingTransactions,
    },
    ProvideMissingTransactionsSuccess {
        message: ProvideMissingTransactionsSuccess,
    },
    PushSolution {
        message: PushSolution,
    },
    // template distribution subprotocol messages
    CoinbaseOutputConstraints {
        message: CoinbaseOutputConstraints,
    },
    NewTemplate {
        message: NewTemplate,
    },
    SetNewPrevHashTemplateDistribution {
        message: SetNewPrevHashTemplateDistribution,
    },
    RequestTransactionData {
        message: RequestTransactionData,
    },
    RequestTransactionDataSuccess {
        message: RequestTransactionDataSuccess,
    },
    RequestTransactionDataError {
        message: RequestTransactionDataError,
    },
    SubmitSolution {
        message: SubmitSolution,
    },
    // Extension Messages
    RequestExtensions {
        message: RequestExtensions,
    },
    RequestExtensionsSuccess {
        message: RequestExtensionsSuccess,
    },
    RequestExtensionsError {
        message: RequestExtensionsError,
    },
}

/// Convert a `SetupConnection` record to the crate's message.
pub(crate) fn setup_connection_to_inner(
    setup_connection: SetupConnection,
) -> Result<InnerSetupConnection, Sv2MessageError> {
    let protocol = InnerProtocol::from(setup_connection.protocol);
    Ok(InnerSetupConnection {
        protocol,
        min_version: setup_connection.min_version,
        max_version: setup_connection.max_version,
        flags: setup_connection.flags,
        endpoint_host: setup_connection
            .endpoint_host
            .try_into()
            .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
        endpoint_port: setup_connection.endpoint_port,
        vendor: setup_connection
            .vendor
            .try_into()
            .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
        hardware_version: setup_connection
            .hardware_version
            .try_into()
            .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
        firmware: setup_connection
            .firmware
            .try_into()
            .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
        device_id: setup_connection
            .device_id
            .try_into()
            .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
    })
}

/// Convert the crate's `SetupConnection` to the record.
pub(crate) fn setup_connection_from_inner(
    inner_setup_connection: &InnerSetupConnection,
) -> SetupConnection {
    SetupConnection {
        protocol: inner_setup_connection.protocol.into(),
        min_version: inner_setup_connection.min_version,
        max_version: inner_setup_connection.max_version,
        flags: inner_setup_connection.flags,
        endpoint_host: String::from_utf8_lossy(inner_setup_connection.endpoint_host.as_bytes())
            .to_string(),
        endpoint_port: inner_setup_connection.endpoint_port,
        vendor: String::from_utf8_lossy(inner_setup_connection.vendor.as_bytes()).to_string(),
        hardware_version: String::from_utf8_lossy(
            inner_setup_connection.hardware_version.as_bytes(),
        )
        .to_string(),
        firmware: String::from_utf8_lossy(inner_setup_connection.firmware.as_bytes()).to_string(),
        device_id: String::from_utf8_lossy(inner_setup_connection.device_id.as_bytes()).to_string(),
    }
}

/// Convert the crate's `OpenMiningChannelError` to the record.
pub(crate) fn open_mining_channel_error_from_inner(
    inner_open_mining_channel_error: &InnerOpenMiningChannelError,
) -> OpenMiningChannelError {
    OpenMiningChannelError {
        request_id: inner_open_mining_channel_error.request_id,
        error_code: String::from_utf8_lossy(inner_open_mining_channel_error.error_code.as_bytes())
            .to_string(),
    }
}

/// Convert from UniFFI Sv2Message to internal InnerAnyMessage
pub fn sv2_message_to_inner(sv2_message: Sv2Message) -> Result<InnerAnyMessage, Sv2MessageError> {
    match sv2_message {
        Sv2Message::SetupConnection {
            message: setup_connection,
        } => {
            let inner_setup_connection = setup_connection_to_inner(setup_connection)?;
            let inner_message = InnerAnyMessage::Common(InnerCommonMessages::SetupConnection(
                inner_setup_connection,
            ));
            Ok(inner_message)
        }
        Sv2Message::SetupConnectionSuccess {
            message: setup_connection_success,
        } => {
            let inner_setup_connection_success = InnerSetupConnectionSuccess {
                used_version: setup_connection_success.used_version,
                flags: setup_connection_success.flags,
            };
            let inner_message = InnerAnyMessage::Common(
                InnerCommonMessages::SetupConnectionSuccess(inner_setup_connection_success),
            );
            Ok(inner_message)
        }
        Sv2Message::SetupConnectionError {
            message: setup_connection_error,
        } => {
            let inner_setup_connection_error = InnerSetupConnectionError {
                flags: setup_connection_error.flags,
                error_code: setup_connection_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::Common(InnerCommonMessages::SetupConnectionError(
                inner_setup_connection_error,
            ));
            Ok(inner_message)
        }
        Sv2Message::ChannelEndpointChanged {
            message: channel_endpoint_changed,
        } => {
            let inner_channel_endpoint_changed = InnerChannelEndpointChanged {
                channel_id: channel_endpoint_changed.channel_id,
            };
            let inner_message = InnerAnyMessage::Common(
                InnerCommonMessages::ChannelEndpointChanged(inner_channel_endpoint_changed),
            );
            Ok(inner_message)
        }
        Sv2Message::Reconnect { message: reconnect } => {
            let inner_reconnect = InnerReconnect {
                new_host: reconnect
                    .new_host
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
                new_port: reconnect.new_port,
            };
            let inner_message =
                InnerAnyMessage::Common(InnerCommonMessages::Reconnect(inner_reconnect));
            Ok(inner_message)
        }
        Sv2Message::OpenStandardMiningChannel {
            message: open_standard_mining_channel,
        } => {
            let max_target: [u8; 32] = open_standard_mining_channel
                .max_target
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_open_standard_mining_channel = InnerOpenStandardMiningChannel {
                request_id: open_standard_mining_channel.request_id,
                user_identity: open_standard_mining_channel
                    .user_identity
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
                nominal_hash_rate: open_standard_mining_channel.nominal_hash_rate,
                max_target: max_target.into(),
            };
            let inner_message = InnerAnyMessage::Mining(
                InnerMiningMessages::OpenStandardMiningChannel(inner_open_standard_mining_channel),
            );
            Ok(inner_message)
        }
        Sv2Message::OpenStandardMiningChannelSuccess {
            message: open_standard_mining_channel_success,
        } => {
            let target: [u8; 32] = open_standard_mining_channel_success
                .target
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_open_standard_mining_channel_success =
                InnerOpenStandardMiningChannelSuccess {
                    request_id: open_standard_mining_channel_success.request_id,
                    channel_id: open_standard_mining_channel_success.channel_id,
                    target: target.into(),
                    extranonce_prefix: open_standard_mining_channel_success
                        .extranonce_prefix
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                    group_channel_id: open_standard_mining_channel_success.group_channel_id,
                };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::OpenStandardMiningChannelSuccess(
                    inner_open_standard_mining_channel_success,
                ));
            Ok(inner_message)
        }
        Sv2Message::OpenExtendedMiningChannel {
            message: open_extended_mining_channel,
        } => {
            let max_target: [u8; 32] = open_extended_mining_channel
                .max_target
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_open_extended_mining_channel = InnerOpenExtendedMiningChannel {
                request_id: open_extended_mining_channel.request_id,
                user_identity: open_extended_mining_channel
                    .user_identity
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
                nominal_hash_rate: open_extended_mining_channel.nominal_hash_rate,
                max_target: max_target.into(),
                min_extranonce_size: open_extended_mining_channel.min_extranonce_size,
            };
            let inner_message = InnerAnyMessage::Mining(
                InnerMiningMessages::OpenExtendedMiningChannel(inner_open_extended_mining_channel),
            );
            Ok(inner_message)
        }
        Sv2Message::OpenExtendedMiningChannelSuccess {
            message: open_extended_mining_channel_success,
        } => {
            let target: [u8; 32] = open_extended_mining_channel_success
                .target
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_open_extended_mining_channel_success =
                InnerOpenExtendedMiningChannelSuccess {
                    request_id: open_extended_mining_channel_success.request_id,
                    channel_id: open_extended_mining_channel_success.channel_id,
                    group_channel_id: open_extended_mining_channel_success.group_channel_id,
                    target: target.into(),
                    extranonce_prefix: open_extended_mining_channel_success
                        .extranonce_prefix
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                    extranonce_size: open_extended_mining_channel_success.extranonce_size,
                };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::OpenExtendedMiningChannelSuccess(
                    inner_open_extended_mining_channel_success,
                ));
            Ok(inner_message)
        }
        Sv2Message::OpenMiningChannelError {
            message: open_mining_channel_error,
        } => {
            let inner_open_mining_channel_error = InnerOpenMiningChannelError {
                request_id: open_mining_channel_error.request_id,
                error_code: open_mining_channel_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::Mining(
                InnerMiningMessages::OpenMiningChannelError(inner_open_mining_channel_error),
            );
            Ok(inner_message)
        }
        Sv2Message::UpdateChannel {
            message: update_channel,
        } => {
            let max_target: [u8; 32] = update_channel
                .max_target
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_update_channel = InnerUpdateChannel {
                channel_id: update_channel.channel_id,
                nominal_hash_rate: update_channel.nominal_hash_rate,
                max_target: max_target.into(),
            };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::UpdateChannel(inner_update_channel));
            Ok(inner_message)
        }
        Sv2Message::UpdateChannelError {
            message: update_channel_error,
        } => {
            let inner_update_channel_error = InnerUpdateChannelError {
                channel_id: update_channel_error.channel_id,
                error_code: update_channel_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::UpdateChannelError(
                inner_update_channel_error,
            ));
            Ok(inner_message)
        }
        Sv2Message::CloseChannel {
            message: close_channel,
        } => {
            let inner_close_channel = InnerCloseChannel {
                channel_id: close_channel.channel_id,
                reason_code: close_channel
                    .reason_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::CloseChannel(inner_close_channel));
            Ok(inner_message)
        }
        Sv2Message::SetExtranoncePrefix {
            message: set_extranonce_prefix,
        } => {
            let inner_set_extranonce_prefix = InnerSetExtranoncePrefix {
                channel_id: set_extranonce_prefix.channel_id,
                extranonce_prefix: set_extranonce_prefix
                    .extranonce_prefix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SetExtranoncePrefix(
                inner_set_extranonce_prefix,
            ));
            Ok(inner_message)
        }
        Sv2Message::SubmitSharesStandard {
            message: submit_shares_standard,
        } => {
            let inner_submit_shares_standard = InnerSubmitSharesStandard {
                channel_id: submit_shares_standard.channel_id,
                sequence_number: submit_shares_standard.sequence_number,
                job_id: submit_shares_standard.job_id,
                nonce: submit_shares_standard.nonce,
                ntime: submit_shares_standard.ntime,
                version: submit_shares_standard.version,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesStandard(
                inner_submit_shares_standard,
            ));
            Ok(inner_message)
        }
        Sv2Message::SubmitSharesExtended {
            message: submit_shares_extended,
        } => {
            let inner_submit_shares_extended = InnerSubmitSharesExtended {
                channel_id: submit_shares_extended.channel_id,
                sequence_number: submit_shares_extended.sequence_number,
                job_id: submit_shares_extended.job_id,
                nonce: submit_shares_extended.nonce,
                ntime: submit_shares_extended.ntime,
                version: submit_shares_extended.version,
                extranonce: submit_shares_extended
                    .extranonce
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesExtended(
                inner_submit_shares_extended,
            ));
            Ok(inner_message)
        }
        Sv2Message::SubmitSharesSuccess {
            message: submit_shares_success,
        } => {
            let inner_submit_shares_success = InnerSubmitSharesSuccess {
                channel_id: submit_shares_success.channel_id,
                last_sequence_number: submit_shares_success.last_sequence_number,
                new_submits_accepted_count: submit_shares_success.new_submits_accepted_count,
                new_shares_sum: submit_shares_success.new_shares_sum,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesSuccess(
                inner_submit_shares_success,
            ));
            Ok(inner_message)
        }
        Sv2Message::SubmitSharesError {
            message: submit_shares_error,
        } => {
            let inner_submit_shares_error = InnerSubmitSharesError {
                channel_id: submit_shares_error.channel_id,
                sequence_number: submit_shares_error.sequence_number,
                error_code: submit_shares_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesError(
                inner_submit_shares_error,
            ));
            Ok(inner_message)
        }
        Sv2Message::NewMiningJob {
            message: new_mining_job,
        } => {
            let ntime_start = Sv2OptionOwned::new(new_mining_job.ntime_start);
            let inner_new_mining_job = InnerNewMiningJob {
                channel_id: new_mining_job.channel_id,
                job_id: new_mining_job.job_id,
                ntime_start,
                version: new_mining_job.version,
                merkle_root: new_mining_job
                    .merkle_root
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::NewMiningJob(inner_new_mining_job));
            Ok(inner_message)
        }
        Sv2Message::NewExtendedMiningJob {
            message: new_extended_mining_job,
        } => {
            let merkle_path: Vec<_> = new_extended_mining_job
                .merkle_path
                .into_iter()
                .map(|path| {
                    path.try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let merkle_path = merkle_path
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;

            let inner_new_extended_mining_job = InnerNewExtendedMiningJob {
                channel_id: new_extended_mining_job.channel_id,
                job_id: new_extended_mining_job.job_id,
                ntime_start: Sv2OptionOwned::new(new_extended_mining_job.ntime_start),
                version: new_extended_mining_job.version,
                version_rolling_allowed: new_extended_mining_job.version_rolling_allowed,
                merkle_path,
                coinbase_tx_prefix: new_extended_mining_job
                    .coinbase_tx_prefix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_suffix: new_extended_mining_job
                    .coinbase_tx_suffix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::NewExtendedMiningJob(
                inner_new_extended_mining_job,
            ));
            Ok(inner_message)
        }
        Sv2Message::SetNewPrevHashMining {
            message: set_new_prev_hash,
        } => {
            let inner_set_new_prev_hash = InnerSetNewPrevHashMp {
                channel_id: set_new_prev_hash.channel_id,
                job_id: set_new_prev_hash.job_id,
                prev_hash: set_new_prev_hash
                    .prev_hash
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                ntime_start: set_new_prev_hash.ntime_start,
                nbits: set_new_prev_hash.nbits,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SetNewPrevHash(
                inner_set_new_prev_hash,
            ));
            Ok(inner_message)
        }
        Sv2Message::SetCustomMiningJob {
            message: set_custom_mining_job,
        } => {
            let merkle_path: Vec<_> = set_custom_mining_job
                .merkle_path
                .into_iter()
                .map(|path| {
                    path.try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let merkle_path = merkle_path
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_set_custom_mining_job = InnerSetCustomMiningJob {
                channel_id: set_custom_mining_job.channel_id,
                request_id: set_custom_mining_job.request_id,
                token: set_custom_mining_job
                    .mining_job_token
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                version: set_custom_mining_job.version,
                prev_hash: set_custom_mining_job
                    .prev_hash
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                ntime_start: set_custom_mining_job.ntime_start,
                nbits: set_custom_mining_job.nbits,
                coinbase_tx_version: set_custom_mining_job.coinbase_tx_version,
                coinbase_prefix: set_custom_mining_job
                    .coinbase_prefix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_input_n_sequence: set_custom_mining_job.coinbase_tx_input_nsequence,
                coinbase_tx_outputs: set_custom_mining_job
                    .coinbase_tx_outputs
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_locktime: set_custom_mining_job.coinbase_tx_locktime,
                merkle_path,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SetCustomMiningJob(
                inner_set_custom_mining_job,
            ));
            Ok(inner_message)
        }
        Sv2Message::SetCustomMiningJobSuccess {
            message: set_custom_mining_job_success,
        } => {
            let inner_set_custom_mining_job_success = InnerSetCustomMiningJobSuccess {
                channel_id: set_custom_mining_job_success.channel_id,
                request_id: set_custom_mining_job_success.request_id,
                job_id: set_custom_mining_job_success.job_id,
            };
            let inner_message = InnerAnyMessage::Mining(
                InnerMiningMessages::SetCustomMiningJobSuccess(inner_set_custom_mining_job_success),
            );
            Ok(inner_message)
        }
        Sv2Message::SetCustomMiningJobError {
            message: set_custom_mining_job_error,
        } => {
            let inner_set_custom_mining_job_error = InnerSetCustomMiningJobError {
                channel_id: set_custom_mining_job_error.channel_id,
                request_id: set_custom_mining_job_error.request_id,
                error_code: set_custom_mining_job_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::Mining(
                InnerMiningMessages::SetCustomMiningJobError(inner_set_custom_mining_job_error),
            );
            Ok(inner_message)
        }
        Sv2Message::SetTarget {
            message: set_target,
        } => {
            let inner_set_target = InnerSetTarget {
                channel_id: set_target.channel_id,
                target: set_target
                    .target
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message =
                InnerAnyMessage::Mining(InnerMiningMessages::SetTarget(inner_set_target));
            Ok(inner_message)
        }
        Sv2Message::SetGroupChannel {
            message: set_group_channel,
        } => {
            let inner_set_group_channel = InnerSetGroupChannel {
                group_channel_id: set_group_channel.group_channel_id,
                channel_ids: set_group_channel
                    .channel_ids
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::Mining(InnerMiningMessages::SetGroupChannel(
                inner_set_group_channel,
            ));
            Ok(inner_message)
        }
        Sv2Message::CoinbaseOutputConstraints {
            message: coinbase_output_constraints,
        } => {
            let inner_coinbase_output_constraints = InnerCoinbaseOutputConstraints {
                coinbase_output_max_additional_size: coinbase_output_constraints
                    .coinbase_output_max_additional_size,
                coinbase_output_max_additional_sigops: coinbase_output_constraints
                    .coinbase_output_max_additional_sigops,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::CoinbaseOutputConstraints(
                    inner_coinbase_output_constraints,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::NewTemplate {
            message: new_template,
        } => {
            let merkle_path: Vec<_> = new_template
                .merkle_path
                .into_iter()
                .map(|path| {
                    path.try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let merkle_path = merkle_path
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_new_template = InnerNewTemplate {
                template_id: new_template.template_id,
                future_template: new_template.future_template,
                version: new_template.version,
                coinbase_tx_version: new_template.coinbase_tx_version,
                coinbase_prefix: new_template
                    .coinbase_prefix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_input_sequence: new_template.coinbase_tx_input_sequence,
                coinbase_tx_value_remaining: new_template.coinbase_tx_value_remaining,
                coinbase_tx_outputs_count: new_template.coinbase_tx_outputs_count,
                coinbase_tx_outputs: new_template
                    .coinbase_tx_outputs
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_locktime: new_template.coinbase_tx_locktime,
                merkle_path,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::NewTemplate(inner_new_template),
            );
            Ok(inner_message)
        }
        Sv2Message::SetNewPrevHashTemplateDistribution {
            message: set_new_prev_hash_template_distribution,
        } => {
            let inner_set_new_prev_hash_template_distribution =
                InnerSetNewPrevHashTemplateDistribution {
                    template_id: set_new_prev_hash_template_distribution.template_id,
                    prev_hash: set_new_prev_hash_template_distribution
                        .prev_hash
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                    ntime_start: set_new_prev_hash_template_distribution.ntime_start,
                    n_bits: set_new_prev_hash_template_distribution.nbits,
                    target: set_new_prev_hash_template_distribution
                        .target
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::SetNewPrevHash(
                    inner_set_new_prev_hash_template_distribution,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestTransactionData {
            message: request_transaction_data,
        } => {
            let inner_request_transaction_data = InnerRequestTransactionData {
                template_id: request_transaction_data.template_id,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::RequestTransactionData(
                    inner_request_transaction_data,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestTransactionDataSuccess {
            message: request_transaction_data_success,
        } => {
            let transaction_list: Vec<_> = request_transaction_data_success
                .transaction_list
                .into_iter()
                .map(|tx| {
                    tx.try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let transaction_list = transaction_list
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_request_transaction_data_success = InnerRequestTransactionDataSuccess {
                template_id: request_transaction_data_success.template_id,
                excess_data: request_transaction_data_success
                    .excess_data
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                transaction_list,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::RequestTransactionDataSuccess(
                    inner_request_transaction_data_success,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestTransactionDataError {
            message: request_transaction_data_error,
        } => {
            let inner_request_transaction_data_error = InnerRequestTransactionDataError {
                template_id: request_transaction_data_error.template_id,
                error_code: request_transaction_data_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::RequestTransactionDataError(
                    inner_request_transaction_data_error,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::SubmitSolution {
            message: submit_solution,
        } => {
            let inner_submit_solution = InnerSubmitSolution {
                template_id: submit_solution.template_id,
                version: submit_solution.version,
                ntime: submit_solution.ntime,
                nonce: submit_solution.nonce,
                coinbase_tx: submit_solution
                    .coinbase_tx
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::TemplateDistribution(
                InnerTemplateDistributionMessages::SubmitSolution(inner_submit_solution),
            );
            Ok(inner_message)
        }
        Sv2Message::AllocateMiningJobToken {
            message: allocate_mining_job_token,
        } => {
            let inner_allocate_mining_job_token = InnerAllocateMiningJobToken {
                user_identifier: allocate_mining_job_token
                    .user_identifier
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
                request_id: allocate_mining_job_token.request_id,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::AllocateMiningJobToken(
                    inner_allocate_mining_job_token,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::AllocateMiningJobTokenSuccess {
            message: allocate_mining_job_token_success,
        } => {
            let inner_allocate_mining_job_token_success = InnerAllocateMiningJobTokenSuccess {
                request_id: allocate_mining_job_token_success.request_id,
                mining_job_token: allocate_mining_job_token_success
                    .mining_job_token
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_outputs: allocate_mining_job_token_success
                    .coinbase_tx_outputs
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::AllocateMiningJobTokenSuccess(
                    inner_allocate_mining_job_token_success,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::DeclareMiningJob {
            message: declare_mining_job,
        } => {
            let tx_ids_list: Vec<_> = declare_mining_job
                .wtxid_list
                .into_iter()
                .map(|tx_id| {
                    tx_id
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let tx_ids_list = tx_ids_list
                .try_into()
                .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?;
            let inner_declare_mining_job = InnerDeclareMiningJob {
                request_id: declare_mining_job.request_id,
                mining_job_token: declare_mining_job
                    .mining_job_token
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                version: declare_mining_job.version,
                coinbase_tx_prefix: declare_mining_job
                    .coinbase_tx_prefix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                coinbase_tx_suffix: declare_mining_job
                    .coinbase_tx_suffix
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                wtxid_list: tx_ids_list,
                excess_data: declare_mining_job
                    .excess_data
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::DeclareMiningJob(inner_declare_mining_job),
            );
            Ok(inner_message)
        }
        Sv2Message::DeclareMiningJobSuccess {
            message: declare_mining_job_success,
        } => {
            let inner_declare_mining_job_success = InnerDeclareMiningJobSuccess {
                request_id: declare_mining_job_success.request_id,
                new_mining_job_token: declare_mining_job_success
                    .new_mining_job_token
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::DeclareMiningJobSuccess(
                    inner_declare_mining_job_success,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::DeclareMiningJobError {
            message: declare_mining_job_error,
        } => {
            let inner_declare_mining_job_error = InnerDeclareMiningJobError {
                request_id: declare_mining_job_error.request_id,
                error_code: declare_mining_job_error
                    .error_code
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeString)?,
                error_details: declare_mining_job_error
                    .error_details
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::DeclareMiningJobError(inner_declare_mining_job_error),
            );
            Ok(inner_message)
        }
        Sv2Message::ProvideMissingTransactions {
            message: provide_missing_transactions,
        } => {
            let inner_provide_missing_transactions = InnerProvideMissingTransactions {
                request_id: provide_missing_transactions.request_id,
                unknown_tx_position_list: provide_missing_transactions
                    .unknown_tx_position_list
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::ProvideMissingTransactions(
                    inner_provide_missing_transactions,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::ProvideMissingTransactionsSuccess {
            message: provide_missing_transactions_success,
        } => {
            let transaction_list: Vec<_> = provide_missing_transactions_success
                .transaction_list
                .into_iter()
                .map(|tx| {
                    tx.try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let inner_provide_missing_transactions_success =
                InnerProvideMissingTransactionsSuccess {
                    request_id: provide_missing_transactions_success.request_id,
                    transaction_list: transaction_list
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::ProvideMissingTransactionsSuccess(
                    inner_provide_missing_transactions_success,
                ),
            );
            Ok(inner_message)
        }
        Sv2Message::PushSolution {
            message: push_solution,
        } => {
            let inner_push_solution = InnerPushSolution {
                extranonce: push_solution
                    .extranonce
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                prev_hash: push_solution
                    .prev_hash
                    .try_into()
                    .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                nonce: push_solution.nonce,
                ntime: push_solution.ntime,
                nbits: push_solution.nbits,
                version: push_solution.version,
            };
            let inner_message = InnerAnyMessage::JobDeclaration(
                InnerJobDeclarationMessages::PushSolution(inner_push_solution),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestExtensions {
            message: request_extension,
        } => {
            let inner_request_extension =
                InnerExtensionsNegotiation::RequestExtensions(InnerRequestExtensions {
                    request_id: request_extension.request_id,
                    requested_extensions: request_extension
                        .requested_extensions
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                });
            let inner_message = InnerAnyMessage::Extensions(
                InnerExtensions::ExtensionsNegotiation(inner_request_extension),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestExtensionsSuccess {
            message: request_extension_success,
        } => {
            let inner_request_extension = InnerExtensionsNegotiation::RequestExtensionsSuccess(
                InnerRequestExtensionSuccess {
                    request_id: request_extension_success.request_id,
                    supported_extensions: request_extension_success
                        .supported_extensions
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                },
            );
            let inner_message = InnerAnyMessage::Extensions(
                InnerExtensions::ExtensionsNegotiation(inner_request_extension),
            );
            Ok(inner_message)
        }
        Sv2Message::RequestExtensionsError {
            message: request_extension_error,
        } => {
            let inner_request_extension =
                InnerExtensionsNegotiation::RequestExtensionsError(InnerRequestExtensionsError {
                    request_id: request_extension_error.request_id,
                    unsupported_extensions: request_extension_error
                        .unsupported_extensions
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                    required_extensions: request_extension_error
                        .required_extensions
                        .try_into()
                        .map_err(|_| Sv2MessageError::FailedToSerializeByteArray)?,
                });
            let inner_message = InnerAnyMessage::Extensions(
                InnerExtensions::ExtensionsNegotiation(inner_request_extension),
            );
            Ok(inner_message)
        }
    }
}

/// Convert from internal InnerAnyMessage to UniFFI Sv2Messages
pub fn inner_to_sv2_message(inner: &InnerAnyMessage) -> Sv2Message {
    match inner {
        InnerAnyMessage::Common(InnerCommonMessages::SetupConnection(inner_setup_connection)) => {
            Sv2Message::SetupConnection {
                message: setup_connection_from_inner(inner_setup_connection),
            }
        }
        InnerAnyMessage::Common(InnerCommonMessages::SetupConnectionSuccess(
            inner_setup_connection_success,
        )) => Sv2Message::SetupConnectionSuccess {
            message: SetupConnectionSuccess {
                used_version: inner_setup_connection_success.used_version,
                flags: inner_setup_connection_success.flags,
            },
        },
        InnerAnyMessage::Common(InnerCommonMessages::SetupConnectionError(
            inner_setup_connection_error,
        )) => Sv2Message::SetupConnectionError {
            message: SetupConnectionError {
                flags: inner_setup_connection_error.flags,
                error_code: String::from_utf8_lossy(
                    inner_setup_connection_error.error_code.as_bytes(),
                )
                .to_string(),
            },
        },
        InnerAnyMessage::Common(InnerCommonMessages::ChannelEndpointChanged(
            inner_channel_endpoint_changed,
        )) => Sv2Message::ChannelEndpointChanged {
            message: ChannelEndpointChanged {
                channel_id: inner_channel_endpoint_changed.channel_id,
            },
        },
        InnerAnyMessage::Common(InnerCommonMessages::Reconnect(inner_reconnect)) => {
            Sv2Message::Reconnect {
                message: Reconnect {
                    new_host: String::from_utf8_lossy(inner_reconnect.new_host.as_bytes())
                        .to_string(),
                    new_port: inner_reconnect.new_port,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::OpenStandardMiningChannel(
            inner_open_standard_mining_channel,
        )) => {
            // Convert max_target from Inner<32 bytes> to Vec<u8>
            let max_target = inner_open_standard_mining_channel
                .max_target
                .as_bytes()
                .to_vec();

            Sv2Message::OpenStandardMiningChannel {
                message: OpenStandardMiningChannel {
                    request_id: inner_open_standard_mining_channel.request_id,
                    user_identity: String::from_utf8_lossy(
                        inner_open_standard_mining_channel.user_identity.as_bytes(),
                    )
                    .to_string(),
                    nominal_hash_rate: inner_open_standard_mining_channel.nominal_hash_rate,
                    max_target,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::OpenStandardMiningChannelSuccess(
            inner_open_standard_mining_channel_success,
        )) => {
            let target = inner_open_standard_mining_channel_success
                .target
                .as_bytes()
                .to_vec();
            let extranonce_prefix = inner_open_standard_mining_channel_success
                .extranonce_prefix
                .as_bytes()
                .to_vec();
            Sv2Message::OpenStandardMiningChannelSuccess {
                message: OpenStandardMiningChannelSuccess {
                    request_id: inner_open_standard_mining_channel_success.request_id,
                    channel_id: inner_open_standard_mining_channel_success.channel_id,
                    target,
                    extranonce_prefix,
                    group_channel_id: inner_open_standard_mining_channel_success.group_channel_id,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::OpenExtendedMiningChannel(
            inner_open_extended_mining_channel,
        )) => {
            let max_target = inner_open_extended_mining_channel
                .max_target
                .as_bytes()
                .to_vec();
            Sv2Message::OpenExtendedMiningChannel {
                message: OpenExtendedMiningChannel {
                    request_id: inner_open_extended_mining_channel.request_id,
                    user_identity: String::from_utf8_lossy(
                        inner_open_extended_mining_channel.user_identity.as_bytes(),
                    )
                    .to_string(),
                    nominal_hash_rate: inner_open_extended_mining_channel.nominal_hash_rate,
                    max_target,
                    min_extranonce_size: inner_open_extended_mining_channel.min_extranonce_size,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::OpenExtendedMiningChannelSuccess(
            inner_open_extended_mining_channel_success,
        )) => {
            let target = inner_open_extended_mining_channel_success
                .target
                .as_bytes()
                .to_vec();
            let extranonce_prefix = inner_open_extended_mining_channel_success
                .extranonce_prefix
                .as_bytes()
                .to_vec();
            Sv2Message::OpenExtendedMiningChannelSuccess {
                message: OpenExtendedMiningChannelSuccess {
                    request_id: inner_open_extended_mining_channel_success.request_id,
                    channel_id: inner_open_extended_mining_channel_success.channel_id,
                    group_channel_id: inner_open_extended_mining_channel_success.group_channel_id,
                    target,
                    extranonce_prefix,
                    extranonce_size: inner_open_extended_mining_channel_success.extranonce_size,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::OpenMiningChannelError(
            inner_open_mining_channel_error,
        )) => Sv2Message::OpenMiningChannelError {
            message: open_mining_channel_error_from_inner(inner_open_mining_channel_error),
        },
        InnerAnyMessage::Mining(InnerMiningMessages::UpdateChannel(inner_update_channel)) => {
            let max_target = inner_update_channel.max_target.as_bytes().to_vec();
            Sv2Message::UpdateChannel {
                message: UpdateChannel {
                    channel_id: inner_update_channel.channel_id,
                    nominal_hash_rate: inner_update_channel.nominal_hash_rate,
                    max_target,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::UpdateChannelError(
            inner_update_channel_error,
        )) => Sv2Message::UpdateChannelError {
            message: UpdateChannelError {
                channel_id: inner_update_channel_error.channel_id,
                error_code: String::from_utf8_lossy(
                    inner_update_channel_error.error_code.as_bytes(),
                )
                .to_string(),
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::CloseChannel(inner_close_channel)) => {
            Sv2Message::CloseChannel {
                message: CloseChannel {
                    channel_id: inner_close_channel.channel_id,
                    reason_code: String::from_utf8_lossy(
                        inner_close_channel.reason_code.as_bytes(),
                    )
                    .to_string(),
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::SetExtranoncePrefix(
            inner_set_extranonce_prefix,
        )) => Sv2Message::SetExtranoncePrefix {
            message: SetExtranoncePrefix {
                channel_id: inner_set_extranonce_prefix.channel_id,
                extranonce_prefix: inner_set_extranonce_prefix
                    .extranonce_prefix
                    .as_bytes()
                    .to_vec(),
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesStandard(
            inner_submit_shares_standard,
        )) => Sv2Message::SubmitSharesStandard {
            message: SubmitSharesStandard {
                channel_id: inner_submit_shares_standard.channel_id,
                sequence_number: inner_submit_shares_standard.sequence_number,
                job_id: inner_submit_shares_standard.job_id,
                nonce: inner_submit_shares_standard.nonce,
                ntime: inner_submit_shares_standard.ntime,
                version: inner_submit_shares_standard.version,
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesExtended(
            inner_submit_shares_extended,
        )) => Sv2Message::SubmitSharesExtended {
            message: SubmitSharesExtended {
                channel_id: inner_submit_shares_extended.channel_id,
                sequence_number: inner_submit_shares_extended.sequence_number,
                job_id: inner_submit_shares_extended.job_id,
                nonce: inner_submit_shares_extended.nonce,
                ntime: inner_submit_shares_extended.ntime,
                version: inner_submit_shares_extended.version,
                extranonce: inner_submit_shares_extended.extranonce.as_bytes().to_vec(),
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesSuccess(
            inner_submit_shares_success,
        )) => Sv2Message::SubmitSharesSuccess {
            message: SubmitSharesSuccess {
                channel_id: inner_submit_shares_success.channel_id,
                last_sequence_number: inner_submit_shares_success.last_sequence_number,
                new_submits_accepted_count: inner_submit_shares_success.new_submits_accepted_count,
                new_shares_sum: inner_submit_shares_success.new_shares_sum,
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SubmitSharesError(
            inner_submit_shares_error,
        )) => Sv2Message::SubmitSharesError {
            message: SubmitSharesError {
                channel_id: inner_submit_shares_error.channel_id,
                sequence_number: inner_submit_shares_error.sequence_number,
                error_code: String::from_utf8_lossy(
                    inner_submit_shares_error.error_code.as_bytes(),
                )
                .to_string(),
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::NewMiningJob(inner_new_mining_job)) => {
            let merkle_root = inner_new_mining_job.merkle_root.as_bytes().to_vec();
            let ntime_start = inner_new_mining_job.ntime_start.clone().into_inner();
            Sv2Message::NewMiningJob {
                message: NewMiningJob {
                    channel_id: inner_new_mining_job.channel_id,
                    job_id: inner_new_mining_job.job_id,
                    ntime_start,
                    version: inner_new_mining_job.version,
                    merkle_root,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::NewExtendedMiningJob(
            inner_new_extended_mining_job,
        )) => {
            let merkle_path = inner_new_extended_mining_job
                .merkle_path
                .clone()
                .into_inner()
                .iter()
                .map(|path| path.as_bytes().to_vec())
                .collect();
            let ntime_start = inner_new_extended_mining_job
                .ntime_start
                .clone()
                .into_inner();

            Sv2Message::NewExtendedMiningJob {
                message: NewExtendedMiningJob {
                    channel_id: inner_new_extended_mining_job.channel_id,
                    job_id: inner_new_extended_mining_job.job_id,
                    ntime_start,
                    version: inner_new_extended_mining_job.version,
                    version_rolling_allowed: inner_new_extended_mining_job.version_rolling_allowed,
                    merkle_path,
                    coinbase_tx_prefix: inner_new_extended_mining_job
                        .coinbase_tx_prefix
                        .as_bytes()
                        .to_vec(),
                    coinbase_tx_suffix: inner_new_extended_mining_job
                        .coinbase_tx_suffix
                        .as_bytes()
                        .to_vec(),
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::SetNewPrevHash(inner_set_new_prev_hash)) => {
            Sv2Message::SetNewPrevHashMining {
                message: SetNewPrevHashMining {
                    channel_id: inner_set_new_prev_hash.channel_id,
                    job_id: inner_set_new_prev_hash.job_id,
                    prev_hash: inner_set_new_prev_hash.prev_hash.as_bytes().to_vec(),
                    ntime_start: inner_set_new_prev_hash.ntime_start,
                    nbits: inner_set_new_prev_hash.nbits,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::SetCustomMiningJob(
            inner_set_custom_mining_job,
        )) => {
            let merkle_path = inner_set_custom_mining_job
                .merkle_path
                .clone()
                .into_inner()
                .iter()
                .map(|path| path.as_bytes().to_vec())
                .collect();
            Sv2Message::SetCustomMiningJob {
                message: SetCustomMiningJob {
                    channel_id: inner_set_custom_mining_job.channel_id,
                    request_id: inner_set_custom_mining_job.request_id,
                    mining_job_token: inner_set_custom_mining_job.token.as_bytes().to_vec(),
                    version: inner_set_custom_mining_job.version,
                    prev_hash: inner_set_custom_mining_job.prev_hash.as_bytes().to_vec(),
                    ntime_start: inner_set_custom_mining_job.ntime_start,
                    nbits: inner_set_custom_mining_job.nbits,
                    coinbase_tx_version: inner_set_custom_mining_job.coinbase_tx_version,
                    coinbase_prefix: inner_set_custom_mining_job
                        .coinbase_prefix
                        .as_bytes()
                        .to_vec(),
                    coinbase_tx_input_nsequence: inner_set_custom_mining_job
                        .coinbase_tx_input_n_sequence,
                    coinbase_tx_outputs: inner_set_custom_mining_job
                        .coinbase_tx_outputs
                        .as_bytes()
                        .to_vec(),
                    coinbase_tx_locktime: inner_set_custom_mining_job.coinbase_tx_locktime,
                    merkle_path,
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::SetCustomMiningJobSuccess(
            inner_set_custom_mining_job_success,
        )) => Sv2Message::SetCustomMiningJobSuccess {
            message: SetCustomMiningJobSuccess {
                channel_id: inner_set_custom_mining_job_success.channel_id,
                request_id: inner_set_custom_mining_job_success.request_id,
                job_id: inner_set_custom_mining_job_success.job_id,
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SetCustomMiningJobError(
            inner_set_custom_mining_job_error,
        )) => Sv2Message::SetCustomMiningJobError {
            message: SetCustomMiningJobError {
                channel_id: inner_set_custom_mining_job_error.channel_id,
                request_id: inner_set_custom_mining_job_error.request_id,
                error_code: String::from_utf8_lossy(
                    inner_set_custom_mining_job_error.error_code.as_bytes(),
                )
                .to_string(),
            },
        },
        InnerAnyMessage::Mining(InnerMiningMessages::SetTarget(inner_set_target)) => {
            Sv2Message::SetTarget {
                message: SetTarget {
                    channel_id: inner_set_target.channel_id,
                    target: inner_set_target.target.as_bytes().to_vec(),
                },
            }
        }
        InnerAnyMessage::Mining(InnerMiningMessages::SetGroupChannel(inner_set_group_channel)) => {
            let channel_ids = inner_set_group_channel
                .channel_ids
                .clone()
                .into_inner()
                .to_vec();
            Sv2Message::SetGroupChannel {
                message: SetGroupChannel {
                    group_channel_id: inner_set_group_channel.group_channel_id,
                    channel_ids,
                },
            }
        }
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::CoinbaseOutputConstraints(
                inner_coinbase_output_constraints,
            ),
        ) => Sv2Message::CoinbaseOutputConstraints {
            message: CoinbaseOutputConstraints {
                coinbase_output_max_additional_size: inner_coinbase_output_constraints
                    .coinbase_output_max_additional_size,
                coinbase_output_max_additional_sigops: inner_coinbase_output_constraints
                    .coinbase_output_max_additional_sigops,
            },
        },
        InnerAnyMessage::TemplateDistribution(InnerTemplateDistributionMessages::NewTemplate(
            inner_new_template,
        )) => {
            let merkle_path = inner_new_template
                .merkle_path
                .clone()
                .into_inner()
                .iter()
                .map(|path| path.as_bytes().to_vec())
                .collect();
            Sv2Message::NewTemplate {
                message: NewTemplate {
                    template_id: inner_new_template.template_id,
                    future_template: inner_new_template.future_template,
                    version: inner_new_template.version,
                    coinbase_tx_version: inner_new_template.coinbase_tx_version,
                    coinbase_prefix: inner_new_template.coinbase_prefix.as_bytes().to_vec(),
                    coinbase_tx_input_sequence: inner_new_template.coinbase_tx_input_sequence,
                    coinbase_tx_value_remaining: inner_new_template.coinbase_tx_value_remaining,
                    coinbase_tx_outputs_count: inner_new_template.coinbase_tx_outputs_count,
                    coinbase_tx_outputs: inner_new_template.coinbase_tx_outputs.as_bytes().to_vec(),
                    coinbase_tx_locktime: inner_new_template.coinbase_tx_locktime,
                    merkle_path,
                },
            }
        }
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::SetNewPrevHash(
                inner_set_new_prev_hash_template_distribution,
            ),
        ) => Sv2Message::SetNewPrevHashTemplateDistribution {
            message: SetNewPrevHashTemplateDistribution {
                template_id: inner_set_new_prev_hash_template_distribution.template_id,
                prev_hash: inner_set_new_prev_hash_template_distribution
                    .prev_hash
                    .as_bytes()
                    .to_vec(),
                ntime_start: inner_set_new_prev_hash_template_distribution.ntime_start,
                nbits: inner_set_new_prev_hash_template_distribution.n_bits,
                target: inner_set_new_prev_hash_template_distribution
                    .target
                    .as_bytes()
                    .to_vec(),
            },
        },
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::RequestTransactionData(
                inner_request_transaction_data,
            ),
        ) => Sv2Message::RequestTransactionData {
            message: RequestTransactionData {
                template_id: inner_request_transaction_data.template_id,
            },
        },
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::RequestTransactionDataSuccess(
                inner_request_transaction_data_success,
            ),
        ) => {
            let transaction_list: Vec<_> = inner_request_transaction_data_success
                .transaction_list
                .iter()
                .map(|tx| tx.as_bytes().to_vec())
                .collect();
            Sv2Message::RequestTransactionDataSuccess {
                message: RequestTransactionDataSuccess {
                    template_id: inner_request_transaction_data_success.template_id,
                    excess_data: inner_request_transaction_data_success
                        .excess_data
                        .as_bytes()
                        .to_vec(),
                    transaction_list,
                },
            }
        }
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::RequestTransactionDataError(
                inner_request_transaction_data_error,
            ),
        ) => Sv2Message::RequestTransactionDataError {
            message: RequestTransactionDataError {
                template_id: inner_request_transaction_data_error.template_id,
                error_code: String::from_utf8_lossy(
                    inner_request_transaction_data_error.error_code.as_bytes(),
                )
                .to_string(),
            },
        },
        InnerAnyMessage::TemplateDistribution(
            InnerTemplateDistributionMessages::SubmitSolution(inner_submit_solution),
        ) => Sv2Message::SubmitSolution {
            message: SubmitSolution {
                template_id: inner_submit_solution.template_id,
                version: inner_submit_solution.version,
                ntime: inner_submit_solution.ntime,
                nonce: inner_submit_solution.nonce,
                coinbase_tx: inner_submit_solution.coinbase_tx.as_bytes().to_vec(),
            },
        },
        InnerAnyMessage::JobDeclaration(InnerJobDeclarationMessages::AllocateMiningJobToken(
            inner_allocate_mining_job_token,
        )) => Sv2Message::AllocateMiningJobToken {
            message: AllocateMiningJobToken {
                user_identifier: String::from_utf8_lossy(
                    inner_allocate_mining_job_token.user_identifier.as_bytes(),
                )
                .to_string(),
                request_id: inner_allocate_mining_job_token.request_id,
            },
        },
        InnerAnyMessage::JobDeclaration(
            InnerJobDeclarationMessages::AllocateMiningJobTokenSuccess(
                inner_allocate_mining_job_token_success,
            ),
        ) => Sv2Message::AllocateMiningJobTokenSuccess {
            message: AllocateMiningJobTokenSuccess {
                request_id: inner_allocate_mining_job_token_success.request_id,
                mining_job_token: inner_allocate_mining_job_token_success
                    .mining_job_token
                    .as_bytes()
                    .to_vec(),
                coinbase_tx_outputs: inner_allocate_mining_job_token_success
                    .coinbase_outputs
                    .as_bytes()
                    .to_vec(),
            },
        },
        InnerAnyMessage::JobDeclaration(InnerJobDeclarationMessages::DeclareMiningJob(
            inner_declare_mining_job,
        )) => {
            let tx_ids_list: Vec<_> = inner_declare_mining_job
                .wtxid_list
                .iter()
                .map(|tx_id| tx_id.as_bytes().to_vec())
                .collect();
            Sv2Message::DeclareMiningJob {
                message: DeclareMiningJob {
                    request_id: inner_declare_mining_job.request_id,
                    mining_job_token: inner_declare_mining_job
                        .mining_job_token
                        .as_bytes()
                        .to_vec(),
                    version: inner_declare_mining_job.version,
                    coinbase_tx_prefix: inner_declare_mining_job
                        .coinbase_tx_prefix
                        .as_bytes()
                        .to_vec(),
                    coinbase_tx_suffix: inner_declare_mining_job
                        .coinbase_tx_suffix
                        .as_bytes()
                        .to_vec(),
                    wtxid_list: tx_ids_list,
                    excess_data: inner_declare_mining_job.excess_data.as_bytes().to_vec(),
                },
            }
        }
        InnerAnyMessage::JobDeclaration(InnerJobDeclarationMessages::DeclareMiningJobSuccess(
            inner_declare_mining_job_success,
        )) => Sv2Message::DeclareMiningJobSuccess {
            message: DeclareMiningJobSuccess {
                request_id: inner_declare_mining_job_success.request_id,
                new_mining_job_token: inner_declare_mining_job_success
                    .new_mining_job_token
                    .as_bytes()
                    .to_vec(),
            },
        },
        InnerAnyMessage::JobDeclaration(InnerJobDeclarationMessages::DeclareMiningJobError(
            inner_declare_mining_job_error,
        )) => Sv2Message::DeclareMiningJobError {
            message: DeclareMiningJobError {
                request_id: inner_declare_mining_job_error.request_id,
                error_code: String::from_utf8_lossy(
                    inner_declare_mining_job_error.error_code.as_bytes(),
                )
                .to_string(),
                error_details: inner_declare_mining_job_error
                    .error_details
                    .as_bytes()
                    .to_vec(),
            },
        },
        InnerAnyMessage::JobDeclaration(
            InnerJobDeclarationMessages::ProvideMissingTransactions(
                inner_provide_missing_transactions,
            ),
        ) => {
            let unknown_tx_position_list: Vec<u16> = inner_provide_missing_transactions
                .unknown_tx_position_list
                .clone()
                .into_inner();
            Sv2Message::ProvideMissingTransactions {
                message: ProvideMissingTransactions {
                    request_id: inner_provide_missing_transactions.request_id,
                    unknown_tx_position_list,
                },
            }
        }
        InnerAnyMessage::JobDeclaration(
            InnerJobDeclarationMessages::ProvideMissingTransactionsSuccess(
                inner_provide_missing_transactions_success,
            ),
        ) => {
            let transaction_list: Vec<_> = inner_provide_missing_transactions_success
                .transaction_list
                .iter()
                .map(|tx| tx.as_bytes().to_vec())
                .collect();
            Sv2Message::ProvideMissingTransactionsSuccess {
                message: ProvideMissingTransactionsSuccess {
                    request_id: inner_provide_missing_transactions_success.request_id,
                    transaction_list,
                },
            }
        }
        InnerAnyMessage::JobDeclaration(InnerJobDeclarationMessages::PushSolution(
            inner_push_solution,
        )) => Sv2Message::PushSolution {
            message: PushSolution {
                extranonce: inner_push_solution.extranonce.as_bytes().to_vec(),
                prev_hash: inner_push_solution.prev_hash.as_bytes().to_vec(),
                nonce: inner_push_solution.nonce,
                ntime: inner_push_solution.ntime,
                nbits: inner_push_solution.nbits,
                version: inner_push_solution.version,
            },
        },
        InnerAnyMessage::Extensions(InnerExtensions::ExtensionsNegotiation(
            InnerExtensionsNegotiation::RequestExtensions(request_extension),
        )) => Sv2Message::RequestExtensions {
            message: RequestExtensions {
                request_id: request_extension.request_id,
                requested_extensions: request_extension.requested_extensions.clone().into_inner(),
            },
        },
        InnerAnyMessage::Extensions(InnerExtensions::ExtensionsNegotiation(
            InnerExtensionsNegotiation::RequestExtensionsSuccess(request_extension_success),
        )) => Sv2Message::RequestExtensionsSuccess {
            message: RequestExtensionsSuccess {
                request_id: request_extension_success.request_id,
                supported_extensions: request_extension_success
                    .supported_extensions
                    .clone()
                    .into_inner(),
            },
        },
        InnerAnyMessage::Extensions(InnerExtensions::ExtensionsNegotiation(
            InnerExtensionsNegotiation::RequestExtensionsError(request_extension_error),
        )) => Sv2Message::RequestExtensionsError {
            message: RequestExtensionsError {
                request_id: request_extension_error.request_id,
                unsupported_extensions: request_extension_error
                    .unsupported_extensions
                    .clone()
                    .into_inner(),
                required_extensions: request_extension_error
                    .required_extensions
                    .clone()
                    .into_inner(),
            },
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_sequence_is_an_error() {
        let message = Sv2Message::NewExtendedMiningJob {
            message: NewExtendedMiningJob {
                channel_id: 0,
                job_id: 0,
                ntime_start: None,
                version: 0,
                version_rolling_allowed: true,
                merkle_path: vec![vec![0; 32]; 256],
                coinbase_tx_prefix: vec![],
                coinbase_tx_suffix: vec![],
            },
        };
        assert!(matches!(
            sv2_message_to_inner(message),
            Err(Sv2MessageError::FailedToSerializeByteArray)
        ));
    }
}
