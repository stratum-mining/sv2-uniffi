/*
 * Stratum V2 mining server example
 *
 * Miners and proxies can connect to this server and mine. It opens standard and extended
 * channels, keeps them in work, checks every share, and answers the other requests of a client.
 *
 *     ./build/sv2cpp_example_server_example [IPv4 address [port]]
 *
 * It listens on 127.0.0.1:34254 unless told otherwise. Clients need the public key of its
 * authority, which is the one of the SRI examples:
 *
 *     9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72
 *
 * Where it stops:
 *
 * - No Bitcoin node is behind it. It makes up a block template every 20 seconds and a block every
 *   60, so a block that a miner finds goes nowhere. template_distribution_example.cpp gets real
 *   templates. Those for the next block come ahead of it, and each says what its coinbase can pay.
 * - It sets the target of a channel by the hashrate its client names, and leaves it there. Pools
 *   adjust it to the shares that arrive: see Sv2VardiffState. Here, thousands of shares on one
 *   channel within a few blocks end the connection.
 * - It logs shares and forgets them, and takes any user identity. A pool pays for shares, so it
 *   stores them, and it knows its users.
 * - It has no Job Declaration, so it refuses clients that want to choose their own transactions.
 * - It supports no extension of the protocol, except for the negotiation of extensions itself.
 * - Every channel gets jobs of its own. On a connection with many channels, one job for the whole
 *   group saves bandwidth: see Sv2GroupChannelServer.
 * - It does not limit how many connections or channels one client opens, nor how fast it sends.
 *   That fills the log, and even a channel that is refused can use up an extranonce prefix. All
 *   clients share one thread, so new work for thousands of channels, or a message of many
 *   megabytes, keeps everybody else waiting.
 * - It signs its certificates with the secret key of its authority, which is in example_utils.hpp.
 *   Outside of development that key is kept elsewhere: see Sv2CodecState::new_responder.
 *
 * The error codes it sends are those of sv2_common_messages_constants, sv2_mining_constants and
 * the channels of the bindings. A pool has to document what its error codes mean.
 */

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <exception>
#include <iomanip>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <optional>
#include <poll.h>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <variant>
#include <vector>

#include "example_utils.hpp"
#include "sv2.hpp"
#include "tcp_utils.hpp"

namespace {

using namespace std::chrono_literals;
using namespace sv2cpp::example::tcp;
using sv2cpp::example::error_text;
using sv2cpp::example::random_bytes;
using Bytes = std::vector<std::uint8_t>;
using Clock = std::chrono::steady_clock;
using Message = sv2::Sv2Message;

constexpr std::uint32_t CERTIFICATE_SECONDS = 24 * 60 * 60;

// The protocol version this server speaks.
constexpr std::uint16_t SUPPORTED_VERSION = 2;

constexpr auto TEMPLATE_INTERVAL = 20s;
constexpr std::uint64_t TEMPLATES_PER_BLOCK = 3;
// About as hard as mining on the Bitcoin network, so hardly any share is a block.
constexpr std::uint32_t NBITS = 0x1701f0cc;
// The only output of every coinbase, with a made-up script.
const sv2::TxOutput REWARD{
    .value = 312'500'000,
    .script_pubkey = sv2cpp::example::bytes_from_hex("0014" + std::string(40, '0')),
};
const std::string POOL_TAG = "example";

constexpr float SHARES_PER_MINUTE = 6.0;
// Every accepted share is acknowledged at once. A bigger batch also needs a timer that calls
// close_partial_share_batch, because no share may wait for more than 60 seconds.
constexpr std::uint32_t SHARE_BATCH_SIZE = 1;

// An extranonce is made of the ID of the server, the index of the channel, random bytes that keep
// a client from guessing which prefix comes next, and the bytes an extended channel leaves to its
// client. Servers whose shares are accounted together need different IDs.
const Bytes SERVER_ID = {0x01};
constexpr std::uint32_t MAX_CHANNELS = 1 << 24;
constexpr std::uint8_t RANDOM_BYTES = 4;
constexpr std::uint16_t CLIENT_BYTES = 16;

// All the channels of a connection are in this group. Groups and channels share their IDs, so the
// IDs of the channels start after it.
constexpr std::uint32_t GROUP_ID = 1;

// How long a client may go without an open channel, connecting included.
constexpr auto NO_CHANNEL_TIMEOUT = 60s;
// How long a client may take to read what it is sent at once, which can be new jobs for all of its
// channels.
constexpr auto WRITE_TIMEOUT = 10s;

template <typename... Parts>
void log_line(const Parts &...parts) {
    const auto now = std::time(nullptr);
    std::cout << std::put_time(std::localtime(&now), "%F %T ");
    (std::cout << ... << parts) << std::endl;
}

// A block template and the block it builds on, both made up. A Template Provider sends the first
// as NewTemplate and the second as SetNewPrevHash.
struct Work {
    std::uint64_t template_id = 0;
    Bytes prev_hash;
    std::uint32_t ntime_start = 0;
    std::vector<Bytes> merkle_path;

    void next() {
        ++template_id;
        if (template_id % TEMPLATES_PER_BLOCK == 1) {
            prev_hash = random_bytes(32);
            ntime_start = static_cast<std::uint32_t>(std::time(nullptr));
        }
        // The other transactions of the block, made up anew as if more had arrived. A node picks
        // them by their fees: choosing them to extend the search space is forbidden.
        merkle_path = {random_bytes(32)};
    }

    sv2::NewTemplate new_template(bool future) const {
        return {
            .template_id = template_id,
            .future_template = future,
            .version = 0x20000000,
            .coinbase_tx_version = 2,
            .coinbase_prefix = {0x03, 0xa0, 0xbb, 0x0d}, // BIP34: the height, here 900,000
            .coinbase_tx_input_sequence = 0xffffffff,
            .coinbase_tx_value_remaining = REWARD.value,
            .coinbase_tx_outputs_count = 0,
            .coinbase_tx_outputs = {},
            .coinbase_tx_locktime = 0,
            .merkle_path = merkle_path,
        };
    }

    sv2::SetNewPrevHashTemplateDistribution set_new_prev_hash() const {
        return {
            .template_id = template_id,
            .prev_hash = prev_hash,
            .ntime_start = ntime_start,
            .nbits = NBITS,
            .target = Bytes(32), // not looked at: a channel takes the network target from nbits
        };
    }
};

// The encrypted connection to a client. Nothing here waits, because one thread serves them all.
class Connection {
public:
    Connection(TcpSocket socket, std::string name)
        : socket_(std::move(socket)), name_(std::move(name)) {}

    // The channels refer to it, so it stays where it is.
    Connection(Connection &&) = delete;

    template <typename... Parts>
    void log(const Parts &...parts) const {
        log_line(name_, " ", parts...);
    }

    int fd() const {
        return socket_.fd();
    }

    bool has_unsent() const {
        return !unsent_.empty();
    }

    // Whether the client takes too long to read what it is sent.
    bool is_stuck() const {
        return has_unsent() && Clock::now() - unsent_since_ > WRITE_TIMEOUT;
    }

    // Reads what has arrived, and returns the message that completes. One of an extension the
    // server does not know is skipped.
    std::optional<Message> receive() {
        const auto handshake_size = sv2::sv2_codec_constants().responder_expected_message_size;
        if (handshake_.size() < handshake_size) {
            const auto data = recv_some(fd(), handshake_size - handshake_.size());
            handshake_.insert(handshake_.end(), data.begin(), data.end());
            if (handshake_.size() == handshake_size) {
                write(codec_->step_1(handshake_));
            }
            return std::nullopt;
        }

        const auto data = recv_some(fd(), decoder_->buffer_size());
        try {
            return decoder_->try_decode(data, codec_);
        } catch (const sv2::sv2_codec_error::MissingBytes &) {
        } catch (const sv2::sv2_codec_error::UnknownExtension &error) {
            log("ignored a message of extension 0x", std::hex, error.extension_type, std::dec);
        }
        return std::nullopt;
    }

    void send(const Message &message) {
        write(encoder_->encode(message, codec_));
    }

    // Sends as much as the client has room for.
    void flush() {
        const auto sent = send_some(fd(), unsent_);
        unsent_.erase(unsent_.begin(), unsent_.begin() + static_cast<std::ptrdiff_t>(sent));
    }

private:
    void write(const Bytes &data) {
        if (unsent_.empty()) {
            unsent_since_ = Clock::now();
        }
        unsent_.insert(unsent_.end(), data.begin(), data.end());
        flush();
    }

    TcpSocket socket_;
    std::string name_;
    std::shared_ptr<sv2::Sv2CodecState> codec_ = sv2::Sv2CodecState::new_responder_with_authority(
        sv2cpp::example::authority_private_key(),
        CERTIFICATE_SECONDS
    );
    std::shared_ptr<sv2::Sv2Encoder> encoder_ = sv2::Sv2Encoder::init();
    std::shared_ptr<sv2::Sv2Decoder> decoder_ = sv2::Sv2Decoder::init();
    Bytes handshake_;
    Bytes unsent_;
    Clock::time_point unsent_since_;
};

// An open channel, standard or extended, and what the server keeps next to it.
template <typename Inner>
struct Channel {
    Connection &connection;
    std::shared_ptr<Inner> inner;
    Bytes prev_hash = {};

    // Puts the channel on new work, and tells the client.
    void set_work(const Work &work) {
        const bool new_block = prev_hash != work.prev_hash;
        prev_hash = work.prev_hash;
        inner->on_new_template(work.new_template(new_block), {REWARD});
        if (!new_block) {
            send_job(inner->get_active_job()->get_job_message());
            return;
        }
        // Work on another block, the first of a channel included, takes two messages: a job
        // without a start time, and SetNewPrevHash, which starts it.
        const auto job_id = inner->get_future_job_id_from_template_id(work.template_id).value();
        send_job(inner->get_future_job(job_id)->get_job_message());
        inner->on_set_new_prev_hash(work.set_new_prev_hash());
        connection.send(Message::kSetNewPrevHashMining{{
            .channel_id = inner->get_channel_id(),
            .job_id = job_id,
            .prev_hash = work.prev_hash,
            .ntime_start = work.ntime_start,
            .nbits = NBITS,
        }});
    }

    void send_job(const sv2::NewMiningJob &job) {
        connection.send(Message::kNewMiningJob{job});
    }

    void send_job(const sv2::NewExtendedMiningJob &job) {
        connection.send(Message::kNewExtendedMiningJob{job});
    }
};

using StandardChannel = Channel<sv2::Sv2StandardChannelServer>;
using ExtendedChannel = Channel<sv2::Sv2ExtendedChannelServer>;

// The error code of the error, if it is one of these.
template <typename... Errors>
std::optional<std::string> error_code_in(const std::exception &error) {
    std::optional<std::string> error_code;
    const auto look = [&](const auto *match) {
        if (match != nullptr) {
            error_code = match->error_code;
        }
    };
    (look(dynamic_cast<const Errors *>(&error)), ...);
    return error_code;
}

// The error code to answer with, for an error that was just caught. One that has none is thrown
// again, and ends the connection.
std::string error_code_of(const std::exception &error) {
    namespace allocator = sv2::sv2_extranonce_allocator_error;
    namespace standard = sv2::sv2_server_standard_channel_error;
    namespace extended = sv2::sv2_server_extended_channel_error;
    const auto constants = sv2::sv2_mining_constants();
    if (dynamic_cast<const allocator::InvalidRollableSize *>(&error) != nullptr) {
        return constants.error_code_open_mining_channel_min_extranonce_size_too_large;
    }
    if (dynamic_cast<const allocator::CapacityExhausted *>(&error) != nullptr) {
        return constants.error_code_open_mining_channel_channel_capacity_exhausted;
    }
    const auto error_code = error_code_in<
        standard::OpenChannelInvalidNominalHashrate,
        standard::OpenChannelInvalidMaxTarget,
        standard::UpdateChannelInvalidNominalHashrate,
        standard::UpdateChannelInvalidMaxTarget,
        standard::ShareValidationFailed,
        extended::OpenChannelInvalidNominalHashrate,
        extended::OpenChannelInvalidMaxTarget,
        extended::UpdateChannelInvalidNominalHashrate,
        extended::UpdateChannelInvalidMaxTarget,
        extended::ShareValidationFailed>(error);
    if (!error_code) {
        throw;
    }
    return *error_code;
}

// One function out of several, for std::visit to pick from.
template <typename... Functions>
struct Overloaded : Functions... {
    using Functions::operator()...;
};
template <typename... Functions>
Overloaded(Functions...) -> Overloaded<Functions...>;

// One connection and its channels.
class Client {
public:
    Client(
        TcpSocket socket,
        const std::string &name,
        std::shared_ptr<sv2::Sv2ExtranonceAllocator> allocator,
        const Work &work
    )
        : connection(std::move(socket), name), allocator_(std::move(allocator)), work_(work) {}

    Connection connection;

    // What poll has to wait for. While the client does not read its answers, nothing more is read
    // from it.
    short events() const {
        if (connection.has_unsent()) {
            return POLLOUT;
        }
        return state_ == State::refused ? 0 : POLLIN;
    }

    // Does what poll found to do. An exception ends the connection.
    void serve(short events) {
        if (events & POLLIN) {
            const auto message = connection.receive();
            if (message && state_ == State::connecting) {
                set_up(*message);
            } else if (message) {
                answer(*message);
            }
        } else if (events & (POLLERR | POLLHUP)) {
            throw std::runtime_error("the connection is gone");
        }
        if (events & POLLOUT) {
            connection.flush();
        }
        if (connection.is_stuck()) {
            throw std::runtime_error("the client does not read what it is sent");
        }
        if (channels_.empty() && Clock::now() >= deadline_) {
            throw std::runtime_error(
                state_ == State::refused ? "refused" : "no open channel for too long"
            );
        }
    }

    // Puts every channel on the current work.
    void set_work() {
        for (auto &entry : channels_) {
            std::visit([&](auto &channel) { channel.set_work(work_); }, entry.second);
        }
    }

private:
    enum class State { connecting, connected, refused };

    // Accepts or refuses the SetupConnection of the client.
    void set_up(const Message &message) {
        const auto *first = std::get_if<Message::kSetupConnection>(&message.get_variant());
        if (first == nullptr) {
            throw std::runtime_error("SetupConnection has to come first");
        }
        const auto &setup = first->message;
        const auto constants = sv2::sv2_common_messages_constants();
        const auto used_version = sv2::sv2_setup_connection_get_version(
            setup,
            SUPPORTED_VERSION,
            SUPPORTED_VERSION
        );
        std::uint32_t flags = 0;
        std::string error_code;
        if (setup.protocol != constants.sv2_mining_protocol_discriminant) {
            error_code = constants.error_code_setup_connection_unsupported_protocol;
        } else if (sv2::sv2_has_work_selection(setup.flags)) {
            // The error names every flag the server does not support, and here that is only
            // REQUIRES_WORK_SELECTION, bit 1. The bindings have no constants for the flag bits:
            // https://github.com/stratum-mining/stratum/issues/2075
            flags = 0b010;
            error_code = constants.error_code_setup_connection_unsupported_feature_flags;
        } else if (!used_version) {
            error_code = constants.error_code_setup_connection_protocol_version_mismatch;
        } else {
            state_ = State::connected;
            requires_standard_jobs_ = sv2::sv2_has_requires_std_job(setup.flags);
            connection.log(
                "connected: ", setup.vendor, " ", setup.hardware_version, " ", setup.firmware
            );
            // The flags of this answer are what the server requires of the client: nothing.
            connection.send(Message::kSetupConnectionSuccess{{
                .used_version = *used_version,
                .flags = 0,
            }});
            return;
        }
        connection.log("refused: ", error_code);
        connection.send(Message::kSetupConnectionError{{
            .flags = flags,
            .error_code = error_code,
        }});
        // Closing with bytes of the client left unread resets the connection, so the refusal gets
        // a second to arrive first. One that takes longer can still be lost.
        state_ = State::refused;
        deadline_ = Clock::now() + 1s;
    }

    void answer(const Message &message) {
        std::visit(
            Overloaded{
                [&](const Message::kSubmitSharesStandard &received) {
                    check_share<StandardChannel>(received.message);
                },
                [&](const Message::kSubmitSharesExtended &received) {
                    check_share<ExtendedChannel>(received.message);
                },
                [&](const Message::kOpenStandardMiningChannel &received) {
                    open_channel(received.message);
                },
                [&](const Message::kOpenExtendedMiningChannel &received) {
                    open_channel(received.message);
                },
                [&](const Message::kUpdateChannel &received) {
                    update_channel(received.message);
                },
                [&](const Message::kCloseChannel &received) {
                    close_channel(received.message);
                },
                [&](const Message::kSetCustomMiningJob &received) {
                    connection.send(Message::kSetCustomMiningJobError{{
                        .channel_id = received.message.channel_id,
                        .request_id = received.message.request_id,
                        .error_code = sv2::sv2_mining_constants()
                                          .error_code_set_custom_mining_job_jd_not_supported,
                    }});
                },
                [&](const Message::kRequestExtensions &received) {
                    negotiate_extensions(received.message);
                },
                [&](const auto &) {
                    // Nothing else is for a mining server, and a message it has no use for does no
                    // harm.
                    connection.log("ignored ", sv2cpp::example::message_type_name(message));
                },
            },
            message.get_variant()
        );
    }

    void open_channel(const sv2::OpenStandardMiningChannel &request) {
        std::shared_ptr<sv2::Sv2StandardChannelServer> inner;
        try {
            inner = sv2::Sv2StandardChannelServer::init(
                next_channel_id_++,
                request.user_identity,
                allocator_->allocate_standard(),
                request.max_target,
                request.nominal_hash_rate,
                SHARE_BATCH_SIZE,
                SHARES_PER_MINUTE,
                POOL_TAG,
                std::nullopt // max_past_jobs
            );
        } catch (const std::exception &error) {
            refuse_channel(request.request_id, error_code_of(error));
            return;
        }
        connection.send(Message::kOpenStandardMiningChannelSuccess{{
            .request_id = request.request_id,
            .channel_id = inner->get_channel_id(),
            .target = inner->get_target(),
            .extranonce_prefix = inner->get_extranonce_prefix(),
            .group_channel_id = GROUP_ID,
        }});
        add_channel(StandardChannel{connection, inner}, request.user_identity);
    }

    void open_channel(const sv2::OpenExtendedMiningChannel &request) {
        if (requires_standard_jobs_) {
            refuse_channel(
                request.request_id,
                sv2::sv2_mining_constants()
                    .error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs
            );
            return;
        }
        std::shared_ptr<sv2::Sv2ExtendedChannelServer> inner;
        try {
            inner = sv2::Sv2ExtendedChannelServer::init(
                next_channel_id_++,
                request.user_identity,
                allocator_->allocate_extended(request.min_extranonce_size),
                request.max_target,
                request.nominal_hash_rate,
                true, // version_rolling_allowed
                CLIENT_BYTES,
                SHARE_BATCH_SIZE,
                SHARES_PER_MINUTE,
                POOL_TAG,
                std::nullopt // max_past_jobs
            );
        } catch (const std::exception &error) {
            refuse_channel(request.request_id, error_code_of(error));
            return;
        }
        connection.send(Message::kOpenExtendedMiningChannelSuccess{{
            .request_id = request.request_id,
            .channel_id = inner->get_channel_id(),
            .group_channel_id = GROUP_ID,
            .target = inner->get_target(),
            .extranonce_size = inner->get_rollable_extranonce_size(),
            .extranonce_prefix = inner->get_extranonce_prefix(),
        }});
        add_channel(ExtendedChannel{connection, inner}, request.user_identity);
    }

    template <typename AnyChannel>
    void add_channel(AnyChannel channel, const std::string &user_identity) {
        const auto id = channel.inner->get_channel_id();
        connection.log("opened channel ", id, " for ", std::quoted(user_identity));
        channel.set_work(work_);
        channels_.emplace(id, std::move(channel));
    }

    void refuse_channel(std::uint32_t request_id, const std::string &error_code) {
        connection.log("was refused a channel: ", error_code);
        connection.send(Message::kOpenMiningChannelError{{
            .request_id = request_id,
            .error_code = error_code,
        }});
    }

    void update_channel(const sv2::UpdateChannel &request) {
        std::string error_code;
        const auto found = channels_.find(request.channel_id);
        if (found == channels_.end()) {
            error_code = sv2::sv2_mining_constants().error_code_update_channel_invalid_channel_id;
        } else {
            try {
                std::visit(
                    [&](auto &channel) {
                        auto &inner = *channel.inner;
                        inner.update_channel(request.nominal_hash_rate, request.max_target);
                        // There is no answer that accepts an UpdateChannel, only the target that
                        // follows from it. It holds for the jobs to come.
                        connection.send(Message::kSetTarget{{
                            .channel_id = request.channel_id,
                            .target = inner.get_target(),
                        }});
                    },
                    found->second
                );
                return;
            } catch (const std::exception &error) {
                error_code = error_code_of(error);
            }
        }
        connection.send(Message::kUpdateChannelError{{
            .channel_id = request.channel_id,
            .error_code = error_code,
        }});
    }

    void close_channel(const sv2::CloseChannel &request) {
        connection.log("closes channel ", request.channel_id, ": ", request.reason_code);
        const bool had_channels = !channels_.empty();
        if (request.channel_id == GROUP_ID) {
            // Closing the group closes every channel in it.
            channels_.clear();
        } else {
            channels_.erase(request.channel_id);
        }
        if (had_channels && channels_.empty()) {
            deadline_ = Clock::now() + NO_CHANNEL_TIMEOUT;
        }
    }

    // Only a channel of the kind of the share takes it.
    template <typename AnyChannel, typename Share>
    void check_share(const Share &share) {
        const auto found = channels_.find(share.channel_id);
        const auto *channel =
            found == channels_.end() ? nullptr : std::get_if<AnyChannel>(&found->second);
        if (channel == nullptr) {
            refuse_share(
                share,
                sv2::sv2_mining_constants().error_code_submit_shares_invalid_channel_id
            );
            return;
        }
        std::optional<sv2::ShareValidationResult> result;
        try {
            result = channel->inner->validate_share(share);
        } catch (const std::exception &error) {
            refuse_share(share, error_code_of(error));
            return;
        }

        connection.log("share accepted on channel ", share.channel_id);
        using BlockFound = sv2::ShareValidationResult::kBlockFound;
        const bool found_block = std::holds_alternative<BlockFound>(result->get_variant());
        if (found_block) {
            // With a Template Provider, this is where SubmitSolution is sent, if the hash meets
            // the target of its SetNewPrevHash too.
            connection.log("found a block");
        }
        const auto accounting = channel->inner->get_share_accounting();
        // A block closes its batch, full or not.
        if (found_block || accounting->should_acknowledge()) {
            connection.send(Message::kSubmitSharesSuccess{{
                .channel_id = share.channel_id,
                .last_sequence_number = accounting->get_last_share_sequence_number(),
                .new_submits_accepted_count = accounting->get_last_batch_accepted(),
                .new_shares_sum = accounting->get_last_batch_work_sum(),
            }});
        }
    }

    template <typename Share>
    void refuse_share(const Share &share, const std::string &error_code) {
        connection.log("share refused on channel ", share.channel_id, ": ", error_code);
        connection.send(Message::kSubmitSharesError{{
            .channel_id = share.channel_id,
            .sequence_number = share.sequence_number,
            .error_code = error_code,
        }});
    }

    // The only extension the server supports is 0x0001, which defines this request.
    void negotiate_extensions(const sv2::RequestExtensions &request) {
        const auto supported =
            sv2::sv2_extensions_constants().extension_type_extensions_negotiation;
        const auto &requested = request.requested_extensions;
        if (std::find(requested.begin(), requested.end(), supported) != requested.end()) {
            connection.send(Message::kRequestExtensionsSuccess{{
                .request_id = request.request_id,
                .supported_extensions = {supported},
            }});
            return;
        }
        connection.send(Message::kRequestExtensionsError{{
            .request_id = request.request_id,
            .unsupported_extensions = requested,
            .required_extensions = {},
        }});
    }

    std::shared_ptr<sv2::Sv2ExtranonceAllocator> allocator_;
    const Work &work_;
    State state_ = State::connecting;
    bool requires_standard_jobs_ = false;
    std::map<std::uint32_t, std::variant<StandardChannel, ExtendedChannel>> channels_;
    std::uint32_t next_channel_id_ = GROUP_ID + 1;
    Clock::time_point deadline_ = Clock::now() + NO_CHANNEL_TIMEOUT;
};

// What the connections share. All of it runs in one thread, so nothing here is locked.
class Server {
public:
    Server(const std::string &host, std::uint16_t port) : listener_(listen_tcp(host, port)) {
        new_work();
        log_line("listening on ", host, ":", port);
    }

    void run() {
        while (true) {
            // The listener comes first, then the clients in their order. A negative one is skipped.
            const auto listener = Clock::now() < next_accept_ ? -1 : listener_.fd();
            std::vector<pollfd> polled{{listener, POLLIN, 0}};
            for (const auto &client : clients_) {
                polled.push_back({client.connection.fd(), client.events(), 0});
            }
            // Once a second is often enough to look at the clock.
            const auto size = static_cast<nfds_t>(polled.size());
            if (::poll(polled.data(), size, 1000) < 0 && errno != EINTR) {
                throw std::runtime_error(socket_error_message("Failed to poll"));
            }

            const bool outdated = Clock::now() >= next_work_;
            if (outdated) {
                new_work();
            }
            std::size_t position = 0;
            for (auto client = clients_.begin(); client != clients_.end();) {
                const auto events = polled[++position].revents;
                try {
                    if (outdated) {
                        client->set_work();
                    }
                    client->serve(events);
                    ++client;
                } catch (const std::exception &error) {
                    client->connection.log("disconnected: ", error_text(error));
                    client = clients_.erase(client);
                }
            }
            if (polled.front().revents != 0) {
                try {
                    accept_client();
                } catch (const std::exception &error) {
                    // Too many open files, for example, which passes.
                    log_line("accept: ", error_text(error));
                    next_accept_ = Clock::now() + 1s;
                }
            }
        }
    }

private:
    void new_work() {
        work_.next();
        next_work_ = Clock::now() + TEMPLATE_INTERVAL;
        const auto prev_hash = sv2cpp::example::hex(work_.prev_hash);
        log_line("template ", work_.template_id, " on block ", prev_hash);
        // The allocator hands out the prefix of a closed channel again some blocks later. It has
        // to know each block before a channel works on it.
        allocator_->set_prev_hash(work_.prev_hash);
    }

    void accept_client() {
        sockaddr_in address{};
        socklen_t size = sizeof(address);
        TcpSocket socket(::accept(listener_.fd(), reinterpret_cast<sockaddr *>(&address), &size));
        if (!socket.valid()) {
            throw std::runtime_error(std::strerror(errno));
        }
        const int on = 1;
        ::setsockopt(socket.fd(), IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
        const auto port = port_to_string(ntohs(address.sin_port));
        const auto name = std::string(::inet_ntoa(address.sin_addr)) + ":" + port;
        clients_.emplace_back(std::move(socket), name, allocator_, work_);
    }

    TcpSocket listener_;
    std::shared_ptr<sv2::Sv2ExtranonceAllocator> allocator_ = sv2::Sv2ExtranonceAllocator::init(
        SERVER_ID,
        static_cast<std::uint32_t>(SERVER_ID.size())
            + sv2::sv2_extranonce_bytes_needed(MAX_CHANNELS) + RANDOM_BYTES + CLIENT_BYTES,
        MAX_CHANNELS,
        RANDOM_BYTES,
        sv2cpp::example::random_seed()
    );
    Work work_;
    std::list<Client> clients_;
    Clock::time_point next_work_;
    Clock::time_point next_accept_;
};

} // namespace

int main(int argc, char **argv) {
    try {
        const std::string host = argc > 1 ? argv[1] : "127.0.0.1";
        const auto port = argc > 2 ? std::stoul(argv[2]) : 34254;
        if (port > 65535) {
            throw std::runtime_error("There is no port " + std::to_string(port));
        }
        Server(host, static_cast<std::uint16_t>(port)).run();
    } catch (const std::exception &error) {
        std::cerr << error_text(error) << std::endl;
        return 1;
    }
}
