#include <algorithm>
#include <cmath>
#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "test_utils.hpp"

// The jobs come from server channels, so what a client channel validates is checked against
// what the server channel that sent the job accepts.

namespace {

constexpr uint64_t SATS_AVAILABLE_IN_TEMPLATE = 5'000'000'000ULL;
constexpr uint32_t NTIME = 1746839905;
constexpr uint32_t NBITS = 503543726;
constexpr uint32_t VERSION = 536870912;
// The regtest proof of work limit, which half of all hashes meet.
constexpr uint32_t EASY_NBITS = 0x207fffff;
constexpr uint32_t TWO_HOURS = 2 * 60 * 60;

using Bytes = std::vector<uint8_t>;
using ExtendedClient = std::shared_ptr<sv2::Sv2ExtendedChannelClient>;
using StandardClient = std::shared_ptr<sv2::Sv2StandardChannelClient>;
using Refused = sv2::Sv2ClientShareValidationError;

Bytes prev_hash_bytes() {
    return {
        200, 53, 253, 129, 214, 31, 43, 84,
        179, 58, 58, 76, 128, 213, 24, 53,
        38, 144, 205, 88, 172, 20, 251, 22,
        217, 141, 21, 221, 21, 0, 0, 0,
    };
}

Bytes other_prev_hash_bytes() {
    auto bytes = prev_hash_bytes();
    std::reverse(bytes.begin(), bytes.end());
    return bytes;
}

// Half of all hashes meet it.
Bytes easy_target() {
    auto target = sv2cpp::test::repeated_byte(0xff, 32);
    target[31] = 0x7f;
    return target;
}

// No hash meets it.
Bytes hard_target() {
    auto target = sv2cpp::test::repeated_byte(0x00, 32);
    target[0] = 0x01;
    return target;
}

Bytes concat(Bytes front, const Bytes &back) {
    front.insert(front.end(), back.begin(), back.end());
    return front;
}

sv2::NewTemplate make_template(bool future_template) {
    return sv2::NewTemplate{
        .template_id = 1,
        .future_template = future_template,
        .version = VERSION,
        .coinbase_tx_version = 2,
        .coinbase_prefix = sv2cpp::test::repeated_byte(0x00, 32),
        .coinbase_tx_input_sequence = 4294967295,
        .coinbase_tx_value_remaining = SATS_AVAILABLE_IN_TEMPLATE,
        .coinbase_tx_outputs_count = 1,
        .coinbase_tx_outputs = {
            0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
            33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
            253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
            105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
            54, 151, 78, 140, 249,
        },
        .coinbase_tx_locktime = 0,
        .merkle_path = {},
    };
}

std::vector<sv2::TxOutput> make_outputs() {
    return {sv2::TxOutput{
        .value = SATS_AVAILABLE_IN_TEMPLATE,
        .script_pubkey = {
            0, 20, 235, 225, 183, 220, 194, 147,
            204, 170, 14, 231, 67, 168, 111, 137,
            223, 130, 88, 194, 8, 252,
        },
    }};
}

sv2::SetNewPrevHashTemplateDistribution make_set_new_prev_hash() {
    auto target = sv2cpp::test::repeated_byte(0x00, 32);
    target[27] = 174;
    target[28] = 119;
    target[29] = 3;
    return sv2::SetNewPrevHashTemplateDistribution{
        .template_id = 1,
        .prev_hash = prev_hash_bytes(),
        .ntime_start = NTIME,
        .nbits = NBITS,
        .target = target,
    };
}

template <typename Error, typename Call>
void expect_error(Call call, const std::string &what) {
    try {
        call();
    } catch (const Error &) {
        return;
    }
    throw std::runtime_error(what + ": expected error was not raised");
}

ExtendedClient extended_client(
    const Bytes &prefix, const Bytes &target = easy_target(), bool version_rolling = true,
    uint16_t rollable = 20, std::optional<uint32_t> max_past_jobs = std::nullopt
) {
    return sv2::Sv2ExtendedChannelClient::init(
        1, "miner", sv2::Sv2ExtranoncePrefix::from_wire(prefix), target, 1.0F, version_rolling,
        rollable, max_past_jobs
    );
}

StandardClient standard_client(
    const Bytes &prefix, const Bytes &target = easy_target(),
    std::optional<uint32_t> max_past_jobs = std::nullopt
) {
    return sv2::Sv2StandardChannelClient::init(
        2, "miner", sv2::Sv2ExtranoncePrefix::from_wire(prefix), target, 1.0F, max_past_jobs
    );
}

sv2::SetNewPrevHashMining prev_hash_mining(
    uint32_t channel_id, uint32_t job_id, const Bytes &prev_hash = prev_hash_bytes(),
    uint32_t nbits = NBITS, uint32_t ntime_start = NTIME
) {
    return sv2::SetNewPrevHashMining{
        .channel_id = channel_id,
        .job_id = job_id,
        .prev_hash = prev_hash,
        .ntime_start = ntime_start,
        .nbits = nbits,
    };
}

sv2::Sv2ChainTip tip(const Bytes &prev_hash = prev_hash_bytes()) {
    return sv2::Sv2ChainTip{.prev_hash = prev_hash, .nbits = NBITS, .ntime_start = NTIME};
}

// A job of another id with the coinbase of `like`.
sv2::NewExtendedMiningJob extended_job(
    uint32_t job_id, std::optional<uint32_t> ntime_start, const sv2::NewExtendedMiningJob &like
) {
    return sv2::NewExtendedMiningJob{
        .channel_id = like.channel_id,
        .job_id = job_id,
        .ntime_start = ntime_start,
        .version = like.version,
        .version_rolling_allowed = like.version_rolling_allowed,
        .merkle_path = like.merkle_path,
        .coinbase_tx_prefix = like.coinbase_tx_prefix,
        .coinbase_tx_suffix = like.coinbase_tx_suffix,
    };
}

sv2::NewMiningJob standard_job(
    uint32_t job_id, std::optional<uint32_t> ntime_start, const sv2::NewMiningJob &like
) {
    return sv2::NewMiningJob{
        .channel_id = like.channel_id,
        .job_id = job_id,
        .ntime_start = ntime_start,
        .version = like.version,
        .merkle_root = like.merkle_root,
    };
}

sv2::SubmitSharesExtended extended_share(
    uint32_t job_id, uint32_t nonce, uint32_t ntime = NTIME, uint32_t version = VERSION,
    const Bytes &extranonce = sv2cpp::test::repeated_byte(0x00, 20)
) {
    return sv2::SubmitSharesExtended{
        .channel_id = 1,
        .sequence_number = nonce,
        .job_id = job_id,
        .nonce = nonce,
        .ntime = ntime,
        .version = version,
        .extranonce = extranonce,
    };
}

sv2::SubmitSharesStandard standard_share(
    uint32_t job_id, uint32_t nonce, uint32_t ntime = NTIME, uint32_t version = VERSION
) {
    return sv2::SubmitSharesStandard{
        .channel_id = 2,
        .sequence_number = nonce,
        .job_id = job_id,
        .nonce = nonce,
        .ntime = ntime,
        .version = version,
    };
}

// The hash of a validated share, of a client or of a server channel.
template <typename Result>
Bytes share_hash(const Result &result) {
    return std::visit([](const auto &variant) { return variant.share_hash; }, result.get_variant());
}

// The result of a validated share, or the reason of a refused one.
struct Outcome {
    std::optional<sv2::Sv2ClientShareValidationResult> accepted;
    std::optional<Refused> refused;

    bool validated() const { return accepted.has_value(); }
    bool is(Refused reason) const { return refused == reason; }
    bool is_valid() const {
        return validated() &&
            std::holds_alternative<sv2::Sv2ClientShareValidationResult::kValid>(accepted->get_variant());
    }
    bool is_block() const {
        return validated() &&
            std::holds_alternative<sv2::Sv2ClientShareValidationResult::kBlockFound>(accepted->get_variant());
    }
};

template <typename Channel, typename Share>
Outcome submit(const std::shared_ptr<Channel> &channel, const Share &share) {
    try {
        return Outcome{channel->validate_share(share), std::nullopt};
    } catch (const sv2::sv2_client_extended_channel_error::ShareValidationFailed &e) {
        return Outcome{std::nullopt, e.error};
    } catch (const sv2::sv2_client_standard_channel_error::ShareValidationFailed &e) {
        return Outcome{std::nullopt, e.error};
    }
}

template <typename Channel, typename Share>
std::optional<std::string> refusal_code(const std::shared_ptr<Channel> &channel, const Share &share) {
    try {
        (void)channel->validate_share(share);
    } catch (const sv2::sv2_client_extended_channel_error::ShareValidationFailed &e) {
        return e.error_code;
    } catch (const sv2::sv2_client_standard_channel_error::ShareValidationFailed &e) {
        return e.error_code;
    }
    throw sv2cpp::test::TestFailure("the share was not refused");
}

// Whether one of the nonces below 200 does, trying no further than the first that does.
template <typename Try>
bool any_of_200(Try attempt) {
    for (uint32_t n = 0; n < 200; ++n) {
        if (attempt(n)) {
            return true;
        }
    }
    return false;
}

// The ids of the jobs a client channel keeps, in the order it returns them.
template <typename Job>
std::vector<uint32_t> job_ids(const std::vector<Job> &jobs) {
    std::vector<uint32_t> ids;
    for (const auto &job : jobs) {
        ids.push_back(job.job_message.job_id);
    }
    return ids;
}

template <typename T>
std::vector<T> sorted(std::vector<T> values) {
    std::sort(values.begin(), values.end());
    return values;
}

sv2::NewExtendedMiningJob with_coinbase(
    const Bytes &coinbase_tx_prefix, const Bytes &coinbase_tx_suffix = sv2cpp::test::repeated_byte(0x00, 4)
) {
    return sv2::NewExtendedMiningJob{
        .channel_id = 1,
        .job_id = 9,
        .ntime_start = NTIME,
        .version = VERSION,
        .version_rolling_allowed = true,
        .merkle_path = {},
        .coinbase_tx_prefix = coinbase_tx_prefix,
        .coinbase_tx_suffix = coinbase_tx_suffix,
    };
}

sv2::SetCustomMiningJob custom_job(
    const Bytes &coinbase_prefix = sv2cpp::test::repeated_byte(0x00, 2), uint32_t channel_id = 1,
    uint32_t request_id = 1, const Bytes &prev_hash = prev_hash_bytes()
) {
    return sv2::SetCustomMiningJob{
        .channel_id = channel_id,
        .request_id = request_id,
        .mining_job_token = {},
        .version = VERSION,
        .prev_hash = prev_hash,
        .ntime_start = NTIME,
        .nbits = NBITS,
        .coinbase_tx_version = 2,
        .coinbase_prefix = coinbase_prefix,
        .coinbase_tx_input_nsequence = 4294967295,
        .coinbase_tx_outputs = {
            2, 0, 242, 5, 42, 1, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194, 147, 204,
            170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252, 0, 0, 0, 0, 0, 0,
            0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209, 222, 253,
            63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180,
            139, 235, 216, 54, 151, 78, 140, 249,
        },
        .coinbase_tx_locktime = 0,
        .merkle_path = {},
    };
}

sv2::SetCustomMiningJobSuccess success(uint32_t job_id, uint32_t channel_id = 1, uint32_t request_id = 1) {
    return sv2::SetCustomMiningJobSuccess{
        .channel_id = channel_id, .request_id = request_id, .job_id = job_id,
    };
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Client channels test", [] {
        using namespace sv2cpp::test;
        namespace alloc_err = sv2::sv2_extranonce_allocator_error;
        namespace ext_err = sv2::sv2_client_extended_channel_error;
        namespace group_err = sv2::sv2_client_group_channel_error;
        namespace std_err = sv2::sv2_client_standard_channel_error;
        namespace server_ext_err = sv2::sv2_server_extended_channel_error;
        namespace server_std_err = sv2::sv2_server_standard_channel_error;
        namespace strip_err = sv2::sv2_strip_bip141_error;

        auto extended_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, random_seed());
        auto standard_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, random_seed());

        const auto extended_server = [&] {
            auto server = sv2::Sv2ExtendedChannelServer::init(
                1, "test", extended_allocator->allocate_extended(20), easy_target(), 1.0F, true,
                20, 2, 1.0F, "test", std::nullopt
            );
            server->set_target(easy_target());
            return server;
        };
        const auto standard_server = [&] {
            auto server = sv2::Sv2StandardChannelServer::init(
                2, "test", standard_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                "test", std::nullopt
            );
            server->set_target(easy_target());
            return server;
        };

        // --- the prefix a client channel takes ---

        expect_error<alloc_err::ExceedsMaxLength>(
            [&] { (void)sv2::Sv2ExtranoncePrefix::from_wire(repeated_byte(0x00, 33)); },
            "wire prefix of 33 bytes"
        );
        auto wire = sv2::Sv2ExtranoncePrefix::from_wire({0x01, 0x02, 0x03});
        require(
            wire->as_bytes() == Bytes{0x01, 0x02, 0x03} && wire->len() == 3 &&
                wire->upstream_prefix_len() == 3 && !wire->is_empty(),
            "a wire prefix does not read back as given"
        );
        // A server channel does not take it, and leaves it in the object.
        expect_error<server_ext_err::FailedToConsumeExtranoncePrefix>(
            [&] {
                (void)sv2::Sv2ExtendedChannelServer::init(
                    1, "test", wire, easy_target(), 1.0F, true, 20, 2, 1.0F, "test", std::nullopt
                );
            },
            "server channel with a wire prefix"
        );
        require(wire->as_bytes() == Bytes{0x01, 0x02, 0x03}, "a server channel consumed a wire prefix it refused");
        (void)sv2::Sv2StandardChannelClient::init(2, "miner", wire, easy_target(), 1.0F, std::nullopt);
        // The channel consumed it.
        expect_error<alloc_err::PrefixAlreadyConsumed>(
            [&] { (void)wire->as_bytes(); }, "wire prefix given to a channel"
        );
        expect_error<std_err::FailedToConsumeExtranoncePrefix>(
            [&] {
                (void)sv2::Sv2StandardChannelClient::init(2, "miner", wire, easy_target(), 1.0F, std::nullopt);
            },
            "standard client channel with a consumed prefix"
        );

        // --- extended channel: what it is created with ---

        expect_error<ext_err::InvalidTarget>(
            [&] { (void)extended_client({0x01, 0x02}, repeated_byte(0x00, 32)); },
            "extended client channel with a zero target"
        );
        expect_error<ext_err::BadTarget>(
            [&] { (void)extended_client({0x01, 0x02}, repeated_byte(0xff, 31)); },
            "extended client channel with a target of 31 bytes"
        );
        // The prefix and the rollable extranonce have 32 bytes between them.
        (void)extended_client(repeated_byte(0x01, 12));
        expect_error<ext_err::NewExtranoncePrefixTooLarge>(
            [&] { (void)extended_client(repeated_byte(0x01, 13)); },
            "extended client channel with a full extranonce of 33 bytes"
        );

        auto server = extended_server();
        const auto prefix = server->get_extranonce_prefix();
        auto client = extended_client(prefix);
        require(
            client->get_channel_id() == 1 &&
                client->get_user_identity() == "miner" &&
                client->get_extranonce_prefix() == prefix &&
                client->upstream_prefix_len() == prefix.size() &&
                client->is_version_rolling() &&
                !client->get_chain_tip().has_value() &&
                client->get_full_extranonce_size() == 22 &&
                client->get_rollable_extranonce_size() == 20 &&
                client->get_target() == easy_target() &&
                client->get_nominal_hashrate() == 1.0F &&
                !client->get_active_job().has_value() &&
                client->get_future_jobs().empty() &&
                client->get_past_jobs().empty() &&
                client->get_stale_jobs().empty(),
            "a new extended client channel does not read back as created"
        );
        client->set_nominal_hashrate(2.0F);
        require(client->get_nominal_hashrate() == 2.0F, "the nominal hashrate was not set");

        // --- extended channel: a future job, activated by SetNewPrevHash ---

        server->on_new_template(make_template(true), make_outputs());
        const uint32_t job_id = server->get_future_job_id_from_template_id(1).value();
        const auto future_message = server->get_future_job(job_id)->get_job_message();
        client->on_new_extended_mining_job(future_message);
        {
            const auto kept = client->get_future_job(job_id);
            require(
                kept.has_value() &&
                    client->get_future_jobs_count() == 1 &&
                    !kept->job_message.ntime_start.has_value() &&
                    kept->extranonce_prefix == prefix &&
                    kept->target == easy_target() &&
                    !client->get_active_job().has_value(),
                "the future job is not kept as received"
            );
        }
        // A new target reaches the future jobs.
        client->set_target(hard_target());
        require(
            client->get_future_job(job_id).value().target == hard_target(),
            "the future job did not take the new target"
        );
        expect_error<ext_err::InvalidTarget>([&] { client->set_target(repeated_byte(0x00, 32)); }, "zero target");
        expect_error<ext_err::BadTarget>([&] { client->set_target({0x01}); }, "target of 1 byte");
        client->set_target(easy_target());

        expect_error<ext_err::JobIdNotFound>(
            [&] { client->on_set_new_prev_hash(prev_hash_mining(1, job_id + 1)); },
            "SetNewPrevHash for a job the channel does not keep"
        );
        require(
            !client->get_chain_tip().has_value() && client->get_future_jobs_count() == 1,
            "a refused SetNewPrevHash changed the channel"
        );
        expect_error<ext_err::FailedToConvertMessage>(
            [&] { client->on_set_new_prev_hash(prev_hash_mining(1, job_id, repeated_byte(0x00, 31))); },
            "SetNewPrevHash with a prev_hash of 31 bytes"
        );

        server->on_set_new_prev_hash(make_set_new_prev_hash());
        client->on_set_new_prev_hash(prev_hash_mining(1, job_id));
        {
            const auto active = client->get_active_job();
            const auto chain_tip = client->get_chain_tip();
            require(
                active.has_value() &&
                    active->job_message.job_id == job_id &&
                    active->job_message.ntime_start == NTIME &&
                    client->get_future_jobs_count() == 0 &&
                    chain_tip.value().prev_hash == prev_hash_bytes() &&
                    chain_tip->nbits == NBITS &&
                    chain_tip->ntime_start == NTIME,
                "SetNewPrevHash did not activate the future job"
            );
        }

        // --- extended channel: the shares it validates are the ones the server accepts ---

        uint32_t agreed = 0;
        uint32_t seen_nonce = 0;
        Bytes seen_hash;
        for (uint32_t nonce = 0; nonce < 50; ++nonce) {
            const auto ours = submit(client, extended_share(job_id, nonce));
            std::optional<sv2::ShareValidationResult> theirs;
            try {
                theirs = server->validate_share(extended_share(job_id, nonce));
                require(
                    std::holds_alternative<sv2::ShareValidationResult::kValid>(theirs->get_variant()),
                    "the server channel found a block at a difficulty no share meets"
                );
            } catch (const server_ext_err::ShareValidationFailed &e) {
                require(
                    e.error == sv2::ShareValidationError::kDoesNotMeetTarget,
                    "the server channel refused a share as " + std::to_string(static_cast<int32_t>(e.error))
                );
                theirs.reset();
            }
            require(
                ours.validated() == theirs.has_value(), "the client and the server channel disagree on a share"
            );
            if (ours.validated()) {
                require(
                    ours.is_valid() && share_hash(*ours.accepted) == share_hash(*theirs),
                    "the client and the server channel disagree on the hash of a share"
                );
                agreed += 1;
                seen_nonce = nonce;
                seen_hash = share_hash(*ours.accepted);
            } else {
                require(
                    ours.is(Refused::kDoesNotMeetTarget), "a share that misses the target is not refused as such"
                );
            }
        }
        require(agreed != 0, "no share out of 50 was validated");
        {
            const auto accounting = client->get_share_accounting();
            require(
                accounting->get_validated_shares() == agreed &&
                    accounting->get_validated_work_sum() > 0 &&
                    accounting->get_last_share_sequence_number() == seen_nonce &&
                    accounting->is_share_seen(seen_hash) &&
                    !accounting->is_share_seen(repeated_byte(0x00, 32)) &&
                    !accounting->is_share_seen({0x00}) &&
                    accounting->get_best_diff() > 0 &&
                    accounting->get_blocks_found() == 0 &&
                    accounting->get_acknowledged_shares() == 0,
                "the share accounting does not count the validated shares"
            );
        }

        // --- extended channel: what it refuses, and with which code ---

        const auto good = extended_share(job_id, seen_nonce);
        require(submit(client, good).is(Refused::kDuplicateShare), "a share validated twice is not a duplicate");
        require(
            refusal_code(client, good) == "duplicate-share", "a duplicate share does not carry its error code"
        );
        require(
            submit(client, extended_share(job_id + 1, 0)).is(Refused::kInvalidJobId),
            "a share on an unknown job is not refused as such"
        );
        require(
            submit(client, extended_share(job_id, 0, NTIME, VERSION, repeated_byte(0x00, 19)))
                .is(Refused::kBadExtranonceSize),
            "a share with a short extranonce is not refused as such"
        );
        // An extranonce longer than the 32 bytes the message holds does not reach the channel.
        expect_error<ext_err::FailedToConvertMessage>(
            [&] {
                (void)client->validate_share(extended_share(job_id, 0, NTIME, VERSION, repeated_byte(0x00, 33)));
            },
            "share with an extranonce of 33 bytes"
        );
        require(
            submit(client, extended_share(job_id, 0, NTIME - 1)).is(Refused::kInvalid),
            "a share below the job's ntime_start is not invalid"
        );
        require(
            submit(client, extended_share(job_id, 0, NTIME + TWO_HOURS + 1)).is(Refused::kInvalid),
            "a share more than two hours past the job's ntime_start is not invalid"
        );
        require(
            any_of_200([&](uint32_t n) {
                return submit(client, extended_share(job_id, n, NTIME + TWO_HOURS)).validated();
            }),
            "no share out of 200 was validated two hours past the job's ntime_start"
        );
        // A bit BIP323 does not leave to the miner.
        require(
            refusal_code(client, extended_share(job_id, 0, NTIME, VERSION | 1)) ==
                "invalid-non-rollable-version-bit",
            "a share that changes a version bit outside the mask does not carry its error code"
        );
        // A bit it does.
        require(
            any_of_200([&](uint32_t n) {
                return submit(client, extended_share(job_id, n, NTIME, VERSION | 0x2000)).validated();
            }),
            "no share out of 200 was validated with a rolled version"
        );
        require(
            client->get_share_accounting()->get_validated_shares() > agreed,
            "the refused shares aside, the validated ones were not counted"
        );

        // --- extended channel: acknowledgements and rejections from the upstream ---

        client->on_share_acknowledgement(3, 30);
        client->on_share_acknowledgement(1, 10);
        client->on_share_rejection("stale-share");
        client->on_share_rejection("stale-share");
        client->on_share_rejection("not a code the crate knows");
        {
            const auto accounting = client->get_share_accounting();
            std::map<std::string, uint32_t> rejected;
            for (const auto &entry : accounting->get_rejected_shares()) {
                rejected[entry.error_code] = entry.count;
            }
            require(
                accounting->get_acknowledged_shares() == 4 &&
                    accounting->get_acknowledged_work_sum() == 40 &&
                    accounting->get_rejected_shares_count() == 3 &&
                    accounting->get_rejected_shares_error_count("stale-share") == 2 &&
                    accounting->get_rejected_shares_error_count("unknown") == 1 &&
                    accounting->get_rejected_shares_error_count("not a code the crate knows") == 0 &&
                    rejected == std::map<std::string, uint32_t>{{"stale-share", 2}, {"unknown", 1}},
                "the share accounting does not count what the upstream answered"
            );
        }

        // --- extended channel: active jobs, past jobs and stale jobs ---

        expect_error<ext_err::JobNtimeStartBelowChainTip>(
            [&] { client->on_new_extended_mining_job(extended_job(50, NTIME - 1, future_message)); },
            "active job below the chain tip's ntime_start"
        );
        require(
            client->get_active_job().value().job_message.job_id == job_id, "a refused job changed the channel"
        );
        client->on_new_extended_mining_job(extended_job(50, NTIME, future_message));
        require(
            client->get_active_job().value().job_message.job_id == 50 &&
                client->get_past_job(job_id).has_value() &&
                client->get_past_jobs_count() == 1 &&
                job_ids(client->get_past_jobs()) == std::vector<uint32_t>{job_id},
            "a new active job did not make the previous one a past job"
        );
        // A past job still takes shares.
        require(
            any_of_200([&](uint32_t n) {
                return submit(client, extended_share(job_id, n, NTIME, VERSION | 0x4000)).validated();
            }),
            "no share out of 200 was validated on a past job"
        );

        // A new target leaves the active job and the past jobs theirs.
        client->set_target(hard_target());
        require(
            client->get_active_job().value().target == easy_target() &&
                client->get_past_job(job_id).value().target == easy_target(),
            "a new target reached a job that is not a future one"
        );
        client->set_target(easy_target());

        client->on_new_extended_mining_job(extended_job(51, std::nullopt, future_message));
        client->on_set_new_prev_hash(prev_hash_mining(1, 51, other_prev_hash_bytes()));
        require(
            client->get_active_job().value().job_message.job_id == 51 &&
                client->get_past_jobs_count() == 0 &&
                client->get_stale_jobs_count() == 2 &&
                client->get_stale_job(job_id).has_value() &&
                client->get_stale_job(50).has_value() &&
                sorted(job_ids(client->get_stale_jobs())) == sorted(std::vector<uint32_t>{job_id, 50}),
            "SetNewPrevHash did not make the active and past jobs stale"
        );
        require(submit(client, extended_share(50, 0)).is(Refused::kStale), "a share on a stale job is not stale");
        require(
            refusal_code(client, extended_share(50, 0)) == "stale-share",
            "a stale share does not carry its error code"
        );
        // An active job under the id of a stale one drops the stale one.
        client->on_new_extended_mining_job(extended_job(50, NTIME, future_message));
        require(
            !client->get_stale_job(50).has_value() && client->get_stale_jobs_count() == 1,
            "a job installed under the id of a stale job did not drop it"
        );

        // The channel returns to the prev_hash it left: the share validated there is a duplicate.
        client->on_new_extended_mining_job(extended_job(job_id, std::nullopt, future_message));
        client->on_set_new_prev_hash(prev_hash_mining(1, job_id));
        require(
            submit(client, good).is(Refused::kDuplicateShare),
            "a share validated on a prev_hash is not a duplicate when the channel returns to it"
        );

        // --- extended channel: at most 16 future jobs, and max_past_jobs past jobs ---

        auto capped = extended_client(prefix, easy_target(), true, 20, 1);
        for (uint32_t i = 0; i < 17; ++i) {
            capped->on_new_extended_mining_job(extended_job(100 + i, std::nullopt, future_message));
        }
        require(
            capped->get_future_jobs_count() == 16 &&
                !capped->get_future_job(100).has_value() &&
                capped->get_future_job(116).has_value() &&
                capped->get_future_jobs().size() == 16,
            "the 17th future job did not drop the oldest"
        );
        for (uint32_t i = 0; i < 3; ++i) {
            capped->on_new_extended_mining_job(extended_job(200 + i, NTIME, future_message));
        }
        require(
            capped->get_past_jobs_count() == 1 && capped->get_past_job(201).has_value() &&
                !capped->get_past_job(200).has_value(),
            "a channel with max_past_jobs of 1 does not keep exactly the last past job"
        );
        // An active job before any chain tip: its shares cannot be validated.
        require(
            submit(capped, extended_share(202, 0)).is(Refused::kNoChainTip),
            "a share on a channel without a chain tip is not refused as such"
        );
        {
            bool refused = false;
            try {
                (void)capped->validate_share(extended_share(202, 0));
            } catch (const ext_err::ShareValidationFailed &e) {
                require(!e.error_code.has_value(), "NoChainTip carries an error code");
                refused = true;
            }
            require(refused, "a share on a channel without a chain tip was validated");
        }

        // --- extended channel: the chain tip, set directly ---

        auto tipped = extended_client(prefix);
        expect_error<ext_err::BadChainTip>(
            [&] { tipped->set_chain_tip(tip(repeated_byte(0x00, 31))); },
            "chain tip with a prev_hash of 31 bytes"
        );
        expect_error<ext_err::BadChainTip>(
            [&] { tipped->on_chain_tip_update(tip(repeated_byte(0x00, 31))); },
            "chain tip update with a prev_hash of 31 bytes"
        );
        tipped->on_new_extended_mining_job(extended_job(1, NTIME, future_message));
        tipped->on_new_extended_mining_job(extended_job(2, std::nullopt, future_message));
        // A first tip only initializes the channel, and the same tip again changes nothing.
        tipped->set_chain_tip(tip());
        tipped->set_chain_tip(tip());
        require(
            tipped->get_active_job().has_value() && tipped->get_future_jobs_count() == 1 &&
                tipped->get_chain_tip().value().prev_hash == prev_hash_bytes(),
            "a first chain tip did more than initialize the channel"
        );
        // Another one drops the future jobs and makes the active job stale.
        tipped->set_chain_tip(tip(other_prev_hash_bytes()));
        require(
            !tipped->get_active_job().has_value() && tipped->get_future_jobs_count() == 0 &&
                tipped->get_stale_job(1).has_value(),
            "a different chain tip did not make the active job stale"
        );
        require(
            submit(tipped, extended_share(1, 0)).is(Refused::kStale),
            "a share on a job a different chain tip made stale is not stale"
        );
        tipped->on_new_extended_mining_job(extended_job(3, NTIME, future_message));
        tipped->on_chain_tip_update(tip());
        require(
            !tipped->get_active_job().has_value() && tipped->get_stale_job(3).has_value() &&
                tipped->get_chain_tip().value().prev_hash == prev_hash_bytes(),
            "a chain tip update did not make the active job stale"
        );
        require(
            submit(tipped, extended_share(3, 0)).is(Refused::kStale),
            "a share on a job a chain tip update made stale is not stale"
        );

        // --- extended channel: a block ---

        // The job target is one no hash meets, so every share validated here is a block that
        // misses it.
        auto finder = extended_client(prefix, hard_target());
        finder->on_new_extended_mining_job(extended_job(1, std::nullopt, future_message));
        finder->on_set_new_prev_hash(prev_hash_mining(1, 1, prev_hash_bytes(), EASY_NBITS));
        {
            std::vector<sv2::Sv2ClientShareValidationResult> blocks;
            for (uint32_t n = 0; n < 200; ++n) {
                const auto outcome = submit(finder, extended_share(1, n));
                if (outcome.is_block()) {
                    blocks.push_back(*outcome.accepted);
                }
            }
            require(
                !blocks.empty() && share_hash(blocks[0]).size() == 32,
                "no block out of 200 shares at the regtest difficulty"
            );
            const auto accounting = finder->get_share_accounting();
            require(
                accounting->get_blocks_found() == blocks.size() &&
                    accounting->get_validated_shares() == blocks.size(),
                "the share accounting does not count the blocks found"
            );
            // Each is credited the network difficulty, which is 2^-31 for 0x207fffff.
            if (std::abs(accounting->get_validated_work_sum() * std::pow(2.0, 31) -
                    static_cast<double>(blocks.size())) > 0.5) {
                std::ostringstream message;
                message << "blocks were not credited the network difficulty: "
                        << accounting->get_validated_work_sum();
                throw TestFailure(message.str());
            }
        }

        // --- extended channel: the validated shares it remembers ---

        // The channel remembers 4096 of them: one more drops the oldest, which is then validated
        // again instead of refused as a duplicate.
        {
            auto forgetful = extended_client(prefix);
            forgetful->on_new_extended_mining_job(extended_job(1, std::nullopt, future_message));
            forgetful->on_set_new_prev_hash(prev_hash_mining(1, 1));
            std::optional<std::pair<uint32_t, Bytes>> first;
            uint32_t remembered = 0;
            for (uint32_t nonce = 0; nonce < 30'000; ++nonce) {
                const auto result = submit(forgetful, extended_share(1, nonce));
                if (result.validated()) {
                    remembered += 1;
                    if (!first.has_value()) {
                        first.emplace(nonce, share_hash(*result.accepted));
                    }
                    if (remembered == 4096) {
                        require(
                            forgetful->get_share_accounting()->is_share_seen(first->second),
                            "the first of 4096 validated shares is not remembered"
                        );
                        require(
                            submit(forgetful, extended_share(1, first->first)).is(Refused::kDuplicateShare),
                            "the first of 4096 validated shares is not a duplicate"
                        );
                    }
                    if (remembered == 4097) {
                        break;
                    }
                }
            }
            require(
                remembered == 4097 && !forgetful->get_share_accounting()->is_share_seen(first->second),
                "the 4097th validated share did not drop the oldest"
            );
            require(
                submit(forgetful, extended_share(1, first->first)).validated(),
                "a share the channel no longer remembers was not validated again"
            );
            require(
                forgetful->get_share_accounting()->get_validated_shares() == 4098,
                "a share validated again was not counted again"
            );
        }

        // --- extended channel: a job that does not allow version rolling ---

        auto fixed = extended_client(prefix, easy_target(), false);
        fixed->on_new_extended_mining_job(sv2::NewExtendedMiningJob{
            .channel_id = 1,
            .job_id = 1,
            .ntime_start = std::nullopt,
            .version = VERSION,
            .version_rolling_allowed = false,
            .merkle_path = future_message.merkle_path,
            .coinbase_tx_prefix = future_message.coinbase_tx_prefix,
            .coinbase_tx_suffix = future_message.coinbase_tx_suffix,
        });
        fixed->on_set_new_prev_hash(prev_hash_mining(1, 1));
        require(
            !fixed->is_version_rolling() &&
                !fixed->get_active_job().value().job_message.version_rolling_allowed,
            "the job does not read back as one that forbids version rolling"
        );
        require(
            submit(fixed, extended_share(1, 0, NTIME, VERSION | 0x2000)).is(Refused::kVersionRollingNotAllowed),
            "a rolled version on a job that forbids it is not refused as such"
        );
        // The job decides, not the channel: a job that allows rolling on this channel takes it.
        fixed->on_new_extended_mining_job(extended_job(2, NTIME, future_message));
        require(
            any_of_200([&](uint32_t n) {
                return submit(fixed, extended_share(2, n, NTIME, VERSION | 0x2000)).validated();
            }),
            "no share out of 200 was validated with a rolled version on a job that allows it"
        );

        // --- extended channel: coinbases it cannot use ---

        auto broken = extended_client(prefix);
        broken->set_chain_tip(tip());
        // Each reason is told from the others by the type `throw_underlying` throws.
        const auto strip_reason = [](const ext_err::FailedToTryToStripBip141 &e) -> std::string {
            try {
                e.error->throw_underlying();
            } catch (const strip_err::FailedToDeserializeCoinbaseInputs &) {
                return "FailedToDeserializeCoinbaseInputs";
            } catch (const strip_err::UnsupportedBip141Flag &flag) {
                require(flag.flag == 2, "the refusal of a BIP141 flag does not carry the flag");
                return "UnsupportedBip141Flag";
            } catch (const strip_err::UnexpectedInputCount &) {
                return "UnexpectedInputCount";
            } catch (const strip_err::FailedToDeserializeCoinbaseLockTime &) {
                return "FailedToDeserializeCoinbaseLockTime";
            } catch (const sv2::Sv2StripBip141Error &other) {
                return other.what();
            }
            return "";
        };
        const std::vector<std::pair<Bytes, std::string>> unstrippable = {
            {{0x02, 0x00, 0x00}, "FailedToDeserializeCoinbaseInputs"},
            {{0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01}, "UnsupportedBip141Flag"},
            {{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02}, "UnexpectedInputCount"},
        };
        for (const auto &[coinbase_tx_prefix, reason] : unstrippable) {
            bool refused = false;
            try {
                broken->on_new_extended_mining_job(with_coinbase(coinbase_tx_prefix));
            } catch (const ext_err::FailedToTryToStripBip141 &e) {
                require(
                    strip_reason(e) == reason,
                    "a coinbase that cannot be stripped was refused as " + strip_reason(e)
                );
                refused = true;
            }
            require(refused, "a coinbase that cannot be stripped was accepted");
        }
        {
            bool refused = false;
            try {
                broken->on_new_extended_mining_job(
                    with_coinbase({0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01}, repeated_byte(0x00, 3))
                );
            } catch (const ext_err::FailedToTryToStripBip141 &e) {
                require(
                    strip_reason(e) == "FailedToDeserializeCoinbaseLockTime",
                    "a coinbase with a suffix of 3 bytes was refused as " + strip_reason(e)
                );
                refused = true;
            }
            require(refused, "a coinbase with a suffix of 3 bytes was accepted");
        }
        require(!broken->get_active_job().has_value(), "a refused job changed the channel");
        // Bytes without the BIP141 marker are kept as they are, and no share on them is valid.
        broken->on_new_extended_mining_job(with_coinbase({0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}));
        require(
            submit(broken, extended_share(9, 0)).is(Refused::kInvalid),
            "a share on a job whose coinbase is not a transaction is not invalid"
        );
        require(
            refusal_code(broken, extended_share(9, 0)) == "invalid-share",
            "an invalid share does not carry its error code"
        );

        // --- extended channel: its extranonce prefix ---

        auto rotated = extended_client(prefix);
        rotated->on_new_extended_mining_job(extended_job(1, std::nullopt, future_message));
        rotated->set_extranonce_prefix(sv2::Sv2ExtranoncePrefix::from_wire({0x0a, 0x0b}));
        rotated->on_new_extended_mining_job(extended_job(2, std::nullopt, future_message));
        require(
            rotated->get_extranonce_prefix() == Bytes{0x0a, 0x0b} &&
                rotated->get_future_job(1).value().extranonce_prefix == prefix &&
                rotated->get_future_job(2).value().extranonce_prefix == Bytes{0x0a, 0x0b},
            "a new prefix did not apply to the jobs received after it only"
        );
        auto too_long = sv2::Sv2ExtranoncePrefix::from_wire(repeated_byte(0x01, 13));
        expect_error<ext_err::NewExtranoncePrefixTooLarge>(
            [&] { rotated->set_extranonce_prefix(too_long); },
            "prefix that passes 32 bytes with the rollable size"
        );
        // A refused prefix is consumed all the same.
        expect_error<alloc_err::PrefixAlreadyConsumed>([&] { (void)too_long->as_bytes(); }, "refused prefix");
        rotated->set_upstream_extranonce_prefix(repeated_byte(0x0c, 12));
        require(
            rotated->get_extranonce_prefix() == repeated_byte(0x0c, 12) &&
                rotated->upstream_prefix_len() == 12 && rotated->get_full_extranonce_size() == 32,
            "the upstream prefix did not replace a wire prefix"
        );
        expect_error<ext_err::NewExtranoncePrefixTooLarge>(
            [&] { rotated->set_upstream_extranonce_prefix(repeated_byte(0x0c, 13)); },
            "upstream prefix that passes 32 bytes with the rollable size"
        );
        require(
            rotated->get_extranonce_prefix() == repeated_byte(0x0c, 12),
            "a refused upstream prefix changed the channel"
        );

        // A prefix an allocator produced keeps its local bytes, and its slot while the channel lives.
        auto proxy_allocator = sv2::Sv2ExtranonceAllocator::from_upstream_prefix(
            {0xaa, 0xbb}, {0xcc}, 12, 4, 0, random_seed()
        );
        auto allocated = proxy_allocator->allocate_extended(4);
        const auto allocated_bytes = allocated->as_bytes();
        const Bytes local(allocated_bytes.begin() + 2, allocated_bytes.end());
        auto proxied = sv2::Sv2ExtendedChannelClient::init(
            1, "miner", allocated, easy_target(), 1.0F, true, 4, std::nullopt
        );
        require(
            proxied->upstream_prefix_len() == 2 &&
                proxied->get_extranonce_prefix() == concat({0xaa, 0xbb}, local),
            "an allocated prefix does not read back from the client channel"
        );
        proxied->set_upstream_extranonce_prefix({0x01, 0x02, 0x03});
        require(
            proxied->upstream_prefix_len() == 3 &&
                proxied->get_extranonce_prefix() == concat({0x01, 0x02, 0x03}, local),
            "the upstream prefix did not keep the locally allocated bytes"
        );
        require(proxy_allocator->allocated_count() == 1, "the client channel does not hold its allocator slot");

        // A replaced prefix keeps its slot while a job received under it remains.
        auto holder = sv2::Sv2ExtendedChannelClient::init(
            1, "miner", proxy_allocator->allocate_extended(4), easy_target(), 1.0F, true, 4, std::nullopt
        );
        holder->on_new_extended_mining_job(extended_job(1, std::nullopt, future_message));
        holder->set_extranonce_prefix(sv2::Sv2ExtranoncePrefix::from_wire({0x01}));
        require(
            proxy_allocator->allocated_count() == 2,
            "a replaced prefix lost its slot while a job received under it remains"
        );
        // A chain tip update drops the future job, and the slot with it.
        holder->on_chain_tip_update(tip());
        require(
            holder->get_future_jobs_count() == 0 && proxy_allocator->allocated_count() == 1,
            "a replaced prefix kept its slot after its last job was dropped"
        );

        // --- extended channel: a custom job, for a Job Declaration Client ---

        auto declarator = extended_client(prefix, easy_target(), false);
        expect_error<ext_err::NoChainTip>(
            [&] { declarator->on_set_custom_mining_job_success(custom_job(), success(77)); },
            "custom job on a channel without a chain tip"
        );
        declarator->set_chain_tip(tip());
        expect_error<ext_err::ChannelIdMismatch>(
            [&] { declarator->on_set_custom_mining_job_success(custom_job(), success(77, 2)); },
            "custom job answered for another channel"
        );
        expect_error<ext_err::ChannelIdMismatch>(
            [&] {
                declarator->on_set_custom_mining_job_success(custom_job(repeated_byte(0x00, 2), 2), success(77, 2));
            },
            "custom job of another channel"
        );
        expect_error<ext_err::RequestIdMismatch>(
            [&] { declarator->on_set_custom_mining_job_success(custom_job(), success(77, 1, 2)); },
            "custom job answered for another request"
        );
        expect_error<ext_err::ChainTipMismatch>(
            [&] {
                declarator->on_set_custom_mining_job_success(
                    custom_job(repeated_byte(0x00, 2), 1, 1, other_prev_hash_bytes()), success(77)
                );
            },
            "custom job of another chain tip"
        );
        // The coinbase prefix and the full extranonce have 100 bytes between them.
        expect_error<ext_err::ScriptSigSizeTooLarge>(
            [&] { declarator->on_set_custom_mining_job_success(custom_job(repeated_byte(0x00, 79)), success(77)); },
            "custom job with a coinbase prefix one byte past the scriptSig"
        );
        // Coinbase outputs that are not a list of outputs.
        auto garbled = custom_job();
        garbled.coinbase_tx_outputs = {0x05, 0x00};
        expect_error<ext_err::FailedToDeserializeCoinbaseOutputs>(
            [&] { declarator->on_set_custom_mining_job_success(garbled, success(77)); },
            "custom job whose coinbase outputs do not deserialize"
        );
        require(!declarator->get_active_job().has_value(), "a refused custom job changed the channel");
        declarator->on_set_custom_mining_job_success(custom_job(repeated_byte(0x00, 78)), success(76));
        declarator->on_set_custom_mining_job_success(custom_job(), success(77));
        {
            const auto declared = declarator->get_active_job().value();
            require(
                declared.job_message.job_id == 77 &&
                    declared.job_message.ntime_start == NTIME &&
                    !declared.job_message.version_rolling_allowed &&
                    declarator->get_past_job(76).has_value(),
                "the custom job is not the active job under the id the upstream gave it"
            );
        }
        require(
            any_of_200([&](uint32_t n) { return submit(declarator, extended_share(77, n)).validated(); }),
            "no share out of 200 was validated on a custom job"
        );
        // The job advertises the channel's version rolling, which this channel was opened without.
        require(
            submit(declarator, extended_share(77, 0, NTIME, VERSION | 0x2000))
                .is(Refused::kVersionRollingNotAllowed),
            "a rolled version on a custom job of a channel without version rolling is not refused"
        );

        // --- standard channel ---

        expect_error<std_err::InvalidTarget>(
            [&] { (void)standard_client({0x01}, repeated_byte(0x00, 32)); },
            "standard client channel with a zero target"
        );
        expect_error<std_err::BadTarget>(
            [&] { (void)standard_client({0x01}, repeated_byte(0xff, 33)); },
            "standard client channel with a target of 33 bytes"
        );

        auto std_server = standard_server();
        const auto std_prefix = std_server->get_extranonce_prefix();
        auto std_client = standard_client(std_prefix);
        require(
            std_client->get_channel_id() == 2 &&
                std_client->get_user_identity() == "miner" &&
                std_client->get_extranonce_prefix() == std_prefix &&
                std_client->upstream_prefix_len() == std_prefix.size() &&
                !std_client->get_chain_tip().has_value() &&
                std_client->get_target() == easy_target() &&
                std_client->get_nominal_hashrate() == 1.0F &&
                !std_client->get_active_job().has_value() &&
                std_client->get_future_jobs().empty() &&
                std_client->get_past_jobs().empty() &&
                std_client->get_stale_jobs().empty(),
            "a new standard client channel does not read back as created"
        );

        std_server->on_new_template(make_template(true), make_outputs());
        const uint32_t std_job_id = std_server->get_future_job_id_from_template_id(1).value();
        const auto std_message = std_server->get_future_job(std_job_id)->get_job_message();
        std_client->on_new_mining_job(std_message);
        {
            const auto kept = std_client->get_future_job(std_job_id);
            require(
                kept.has_value() &&
                    std_client->get_future_jobs_count() == 1 &&
                    kept->job_message.merkle_root == std_message.merkle_root &&
                    kept->extranonce_prefix == std_prefix &&
                    kept->target == easy_target(),
                "the standard future job is not kept as received"
            );
        }
        std_client->set_target(hard_target());
        require(
            std_client->get_future_job(std_job_id).value().target == hard_target(),
            "the standard future job did not take the new target"
        );
        expect_error<std_err::InvalidTarget>(
            [&] { std_client->set_target(repeated_byte(0x00, 32)); }, "zero target"
        );
        std_client->set_target(easy_target());
        expect_error<std_err::JobIdNotFound>(
            [&] { std_client->on_set_new_prev_hash(prev_hash_mining(2, std_job_id + 1)); },
            "SetNewPrevHash for a job the standard channel does not keep"
        );
        expect_error<std_err::FailedToConvertMessage>(
            [&] {
                std_client->on_new_mining_job(sv2::NewMiningJob{
                    .channel_id = 2,
                    .job_id = 1,
                    .ntime_start = std::nullopt,
                    .version = VERSION,
                    .merkle_root = repeated_byte(0x00, 31),
                });
            },
            "NewMiningJob with a merkle root of 31 bytes"
        );
        std_server->on_set_new_prev_hash(make_set_new_prev_hash());
        std_client->on_set_new_prev_hash(prev_hash_mining(2, std_job_id));
        require(
            std_client->get_active_job().value().job_message.job_id == std_job_id &&
                std_client->get_active_job().value().job_message.ntime_start == NTIME &&
                std_client->get_chain_tip().value().prev_hash == prev_hash_bytes(),
            "SetNewPrevHash did not activate the standard future job"
        );

        uint32_t std_agreed = 0;
        uint32_t std_seen = 0;
        for (uint32_t nonce = 0; nonce < 50; ++nonce) {
            const auto ours = submit(std_client, standard_share(std_job_id, nonce));
            std::optional<sv2::ShareValidationResult> theirs;
            try {
                theirs = std_server->validate_share(standard_share(std_job_id, nonce));
                require(
                    std::holds_alternative<sv2::ShareValidationResult::kValid>(theirs->get_variant()),
                    "the standard server channel found a block at a difficulty no share meets"
                );
            } catch (const server_std_err::ShareValidationFailed &e) {
                require(
                    e.error == sv2::ShareValidationError::kDoesNotMeetTarget,
                    "the standard server channel refused a share as " +
                        std::to_string(static_cast<int32_t>(e.error))
                );
                theirs.reset();
            }
            require(
                ours.validated() == theirs.has_value(),
                "the standard client and server channels disagree on a share"
            );
            if (ours.validated()) {
                require(
                    ours.is_valid() && share_hash(*ours.accepted) == share_hash(*theirs),
                    "the standard client and server channels disagree on the hash of a share"
                );
                std_agreed += 1;
                std_seen = nonce;
            } else {
                require(
                    ours.is(Refused::kDoesNotMeetTarget),
                    "a standard share that misses the target is not refused as such"
                );
            }
        }
        require(std_agreed != 0, "no standard share out of 50 was validated");
        require(
            submit(std_client, standard_share(std_job_id, std_seen)).is(Refused::kDuplicateShare),
            "a standard share validated twice is not a duplicate"
        );
        require(
            submit(std_client, standard_share(std_job_id + 1, 0)).is(Refused::kInvalidJobId),
            "a standard share on an unknown job is not refused as such"
        );
        require(
            submit(std_client, standard_share(std_job_id, 0, NTIME - 1)).is(Refused::kInvalid),
            "a standard share below the job's ntime_start is not invalid"
        );
        require(
            submit(std_client, standard_share(std_job_id, 0, NTIME + TWO_HOURS + 1)).is(Refused::kInvalid),
            "a standard share more than two hours past the job's ntime_start is not invalid"
        );
        require(
            refusal_code(std_client, standard_share(std_job_id, 0, NTIME, VERSION | 1)) ==
                "invalid-non-rollable-version-bit",
            "a standard share that changes a version bit outside the mask does not carry its error code"
        );
        require(
            any_of_200([&](uint32_t n) {
                return submit(std_client, standard_share(std_job_id, n, NTIME, VERSION | 0x2000)).validated();
            }),
            "no standard share out of 200 was validated with a rolled version"
        );

        std_client->on_share_acknowledgement(2, 20);
        std_client->on_share_rejection("invalid-job-id");
        std_client->on_share_rejection("whatever");
        {
            const auto accounting = std_client->get_share_accounting();
            require(
                accounting->get_validated_shares() > std_agreed &&
                    accounting->get_acknowledged_shares() == 2 &&
                    accounting->get_acknowledged_work_sum() == 20 &&
                    accounting->get_rejected_shares_count() == 2 &&
                    accounting->get_rejected_shares_error_count("invalid-job-id") == 1 &&
                    accounting->get_rejected_shares_error_count("unknown") == 1,
                "the standard share accounting does not count what happened"
            );
        }

        expect_error<std_err::JobNtimeStartBelowChainTip>(
            [&] { std_client->on_new_mining_job(standard_job(50, NTIME - 1, std_message)); },
            "standard active job below the chain tip's ntime_start"
        );
        std_client->on_new_mining_job(standard_job(50, NTIME, std_message));
        require(
            std_client->get_active_job().value().job_message.job_id == 50 &&
                std_client->get_past_job(std_job_id).has_value() &&
                std_client->get_past_jobs_count() == 1 &&
                job_ids(std_client->get_past_jobs()) == std::vector<uint32_t>{std_job_id},
            "a new standard active job did not make the previous one a past job"
        );
        std_client->on_new_mining_job(standard_job(51, std::nullopt, std_message));
        std_client->on_set_new_prev_hash(prev_hash_mining(2, 51, other_prev_hash_bytes()));
        require(
            std_client->get_stale_jobs_count() == 2 &&
                std_client->get_stale_job(50).has_value() &&
                sorted(job_ids(std_client->get_stale_jobs())) == sorted(std::vector<uint32_t>{std_job_id, 50}) &&
                std_client->get_past_jobs_count() == 0,
            "SetNewPrevHash did not make the standard active and past jobs stale"
        );
        require(
            submit(std_client, standard_share(50, 0)).is(Refused::kStale),
            "a standard share on a stale job is not stale"
        );

        auto std_capped = standard_client(std_prefix, easy_target(), 1);
        for (uint32_t i = 0; i < 17; ++i) {
            std_capped->on_new_mining_job(standard_job(100 + i, std::nullopt, std_message));
        }
        require(
            std_capped->get_future_jobs_count() == 16 && !std_capped->get_future_job(100).has_value() &&
                std_capped->get_future_jobs().size() == 16,
            "the 17th standard future job did not drop the oldest"
        );
        for (uint32_t i = 0; i < 3; ++i) {
            std_capped->on_new_mining_job(standard_job(200 + i, NTIME, std_message));
        }
        require(
            std_capped->get_past_jobs_count() == 1 && std_capped->get_past_job(201).has_value(),
            "a standard channel with max_past_jobs of 1 does not keep exactly the last past job"
        );
        require(
            submit(std_capped, standard_share(202, 0)).is(Refused::kNoChainTip),
            "a standard share on a channel without a chain tip is not refused as such"
        );
        expect_error<std_err::BadChainTip>(
            [&] { std_capped->set_chain_tip(tip(repeated_byte(0x00, 33))); },
            "standard chain tip with a prev_hash of 33 bytes"
        );
        std_capped->set_chain_tip(tip());
        std_capped->set_chain_tip(tip(other_prev_hash_bytes()));
        require(
            !std_capped->get_active_job().has_value() && std_capped->get_stale_job(202).has_value() &&
                std_capped->get_future_jobs_count() == 0,
            "a different chain tip did not make the standard active job stale"
        );
        require(
            submit(std_capped, standard_share(202, 0)).is(Refused::kStale),
            "a standard share on a job a different chain tip made stale is not stale"
        );

        auto std_finder = standard_client(std_prefix);
        std_finder->on_new_mining_job(standard_job(1, std::nullopt, std_message));
        std_finder->on_set_new_prev_hash(prev_hash_mining(2, 1, prev_hash_bytes(), EASY_NBITS));
        require(
            any_of_200([&](uint32_t n) { return submit(std_finder, standard_share(1, n)).is_block(); }),
            "no standard block out of 200 shares at the regtest difficulty"
        );
        require(
            std_finder->get_share_accounting()->get_blocks_found() != 0,
            "the standard share accounting does not count the blocks found"
        );

        auto std_rotated = standard_client({0x01, 0x02});
        std_rotated->on_new_mining_job(standard_job(1, std::nullopt, std_message));
        std_rotated->set_extranonce_prefix(sv2::Sv2ExtranoncePrefix::from_wire({0x03, 0x04, 0x05}));
        std_rotated->on_new_mining_job(standard_job(2, std::nullopt, std_message));
        require(
            std_rotated->get_future_job(1).value().extranonce_prefix == Bytes{0x01, 0x02} &&
                std_rotated->get_future_job(2).value().extranonce_prefix == Bytes{0x03, 0x04, 0x05},
            "a new standard prefix did not apply to the jobs received after it only"
        );
        std_rotated->set_upstream_extranonce_prefix(repeated_byte(0x06, 32));
        require(
            std_rotated->get_extranonce_prefix() == repeated_byte(0x06, 32) &&
                std_rotated->upstream_prefix_len() == 32,
            "the upstream prefix did not replace a standard wire prefix"
        );
        expect_error<std_err::NewExtranoncePrefixTooLarge>(
            [&] { std_rotated->set_upstream_extranonce_prefix(repeated_byte(0x06, 33)); },
            "standard upstream prefix of 33 bytes"
        );

        // --- standard channel: a job of the group it belongs to ---

        auto group_server = sv2::Sv2GroupChannelServer::init(10, 22, true, "test");
        group_server->on_new_template(make_template(true), make_outputs());
        const uint32_t group_job_id = group_server->get_future_job_id_from_template_id(1).value();
        const auto group_message = group_server->get_future_job(group_job_id)->get_job_message();
        // The server channel of the same prefix derives the same merkle root from the group's job.
        auto member_server = standard_server();
        member_server->on_group_channel_job(group_server->get_future_job(group_job_id));
        auto member = standard_client(member_server->get_extranonce_prefix());
        member->on_new_group_channel_job(group_message);
        {
            const auto imported = member->get_future_job(group_job_id);
            require(
                imported.has_value() &&
                    imported->job_message.channel_id == 2 &&
                    imported->job_message.merkle_root ==
                        member_server->get_future_job(group_job_id)->get_job_message().merkle_root,
                "the group's job did not become the standard job the server channel has"
            );
        }
        member->set_chain_tip(tip());
        expect_error<std_err::JobNtimeStartBelowChainTip>(
            [&] { member->on_new_group_channel_job(extended_job(60, NTIME - 1, group_message)); },
            "group job below the chain tip's ntime_start"
        );
        expect_error<std_err::InvalidCoinbase>(
            [&] {
                member->on_new_group_channel_job(with_coinbase({0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}));
            },
            "group job whose coinbase is not a transaction"
        );
        require(
            !member->get_active_job().has_value() && member->get_future_jobs_count() == 1,
            "a refused group job changed the standard channel"
        );

        // --- group channel ---

        auto group = sv2::Sv2GroupChannelClient::init(10);
        require(
            group->get_group_channel_id() == 10 &&
                group->is_empty() &&
                group->get_channel_ids().empty() &&
                group->get_channel_ids_count() == 0 &&
                !group->get_full_extranonce_size().has_value() &&
                !group->get_active_job().has_value() &&
                group->get_future_jobs().empty(),
            "a new group client channel does not read back as created"
        );
        group->add_channel_id(1, 22);
        group->add_channel_id(2, 22);
        expect_error<group_err::FullExtranonceSizeMismatch>(
            [&] { group->add_channel_id(3, 23); }, "channel of another full extranonce size"
        );
        require(
            sorted(group->get_channel_ids()) == std::vector<uint32_t>{1, 2} &&
                group->get_channel_ids_count() == 2 &&
                !group->is_empty() &&
                group->has_channel_id(2) &&
                !group->has_channel_id(3) &&
                group->get_full_extranonce_size() == std::uint64_t{22},
            "the group does not hold the channels added to it"
        );
        group->remove_channel_id(2);
        require(
            !group->has_channel_id(2) && group->get_channel_ids() == std::vector<uint32_t>{1},
            "the channel was not removed from the group"
        );
        // A new size keeps the channels and is the one a joining channel is checked against.
        group->set_full_extranonce_size(23);
        group->add_channel_id(3, 23);
        expect_error<group_err::FullExtranonceSizeMismatch>(
            [&] { group->add_channel_id(4, 22); }, "channel of the previous full extranonce size"
        );
        require(
            group->get_full_extranonce_size() == std::uint64_t{23} &&
                sorted(group->get_channel_ids()) == std::vector<uint32_t>{1, 3},
            "a new full extranonce size did not keep the channels"
        );

        group->on_new_extended_mining_job(group_message);
        {
            std::vector<uint32_t> future_ids;
            for (const auto &job : group->get_future_jobs()) {
                future_ids.push_back(job.job_id);
            }
            require(
                group->get_future_jobs_count() == 1 &&
                    group->get_future_job(group_job_id).has_value() &&
                    group->get_future_job(group_job_id)->coinbase_tx_prefix == group_message.coinbase_tx_prefix &&
                    future_ids == std::vector<uint32_t>{group_job_id} &&
                    !group->get_active_job().has_value(),
                "the group does not keep its future job as received"
            );
        }
        expect_error<group_err::JobIdNotFound>(
            [&] { group->on_set_new_prev_hash(prev_hash_mining(10, group_job_id + 1)); },
            "SetNewPrevHash for a job the group does not keep"
        );
        expect_error<group_err::FailedToConvertMessage>(
            [&] { group->on_set_new_prev_hash(prev_hash_mining(10, group_job_id, repeated_byte(0x00, 31))); },
            "group SetNewPrevHash with a prev_hash of 31 bytes"
        );
        require(group->get_future_jobs_count() == 1, "a refused SetNewPrevHash changed the group");
        group->on_new_extended_mining_job(extended_job(group_job_id + 1, std::nullopt, group_message));
        group->on_set_new_prev_hash(prev_hash_mining(10, group_job_id));
        require(
            group->get_active_job().value().job_id == group_job_id &&
                group->get_active_job().value().ntime_start == NTIME &&
                group->get_future_jobs_count() == 0,
            "SetNewPrevHash did not activate the group's future job"
        );
        group->on_new_extended_mining_job(extended_job(70, NTIME, group_message));
        require(
            group->get_active_job().value().job_id == 70,
            "a job with an ntime_start is not the group's active job"
        );
        for (uint32_t i = 0; i < 17; ++i) {
            group->on_new_extended_mining_job(extended_job(100 + i, std::nullopt, group_message));
        }
        require(
            group->get_future_jobs_count() == 16 && !group->get_future_job(100).has_value() &&
                group->get_future_job(116).has_value(),
            "the 17th future job of the group did not drop the oldest"
        );
    });
}
