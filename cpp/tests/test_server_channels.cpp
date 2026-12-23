#include <algorithm>
#include <cmath>
#include <limits>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

#include "test_utils.hpp"

namespace {

constexpr uint64_t SATS_AVAILABLE_IN_TEMPLATE = 5'000'000'000ULL;
constexpr uint32_t NTIME = 1746839905;
constexpr uint32_t NBITS = 503543726;
constexpr uint32_t VERSION = 536870912;

std::vector<uint8_t> prev_hash_bytes() {
    return {
        200, 53, 253, 129, 214, 31, 43, 84,
        179, 58, 58, 76, 128, 213, 24, 53,
        38, 144, 205, 88, 172, 20, 251, 22,
        217, 141, 21, 221, 21, 0, 0, 0,
    };
}

std::vector<uint8_t> max_target() {
    auto target = sv2cpp::test::repeated_byte(0xff, 32);
    target[31] = 0x00;
    return target;
}

sv2::NewTemplate make_template() {
    return sv2::NewTemplate{
        .template_id = 1,
        .future_template = true,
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

sv2::Sv2PrebuiltJob prebuilt(const sv2::NewExtendedMiningJob &message, std::optional<uint32_t> ntime_start) {
    return sv2::Sv2PrebuiltJob{
        .ntime_start = ntime_start,
        .version = message.version,
        .coinbase_tx_prefix = message.coinbase_tx_prefix,
        .coinbase_tx_suffix = message.coinbase_tx_suffix,
        .merkle_path = {},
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

// `error_code` is the code the error must carry.
template <typename Error, typename Call>
void expect_error_code(const std::string &error_code, Call call, const std::string &what) {
    try {
        call();
    } catch (const Error &e) {
        sv2cpp::test::require(e.error_code == error_code, what + ": another error code");
        return;
    }
    throw std::runtime_error(what + ": expected error was not raised");
}

// `Inner` is the error that `Error` must wrap.
template <typename Error, typename Inner, typename Call>
void expect_wrapped_error(Call call, const std::string &what) {
    bool wrapped = false;
    try {
        call();
    } catch (const Error &e) {
        try {
            e.error->throw_underlying();
        } catch (const Inner &) {
            wrapped = true;
        } catch (...) {
        }
        sv2cpp::test::require(wrapped, what + ": another reason");
        return;
    }
    throw std::runtime_error(what + ": expected error was not raised");
}

void expect_refused(
    sv2::ShareValidationError reason,
    const std::shared_ptr<sv2::Sv2ExtendedChannelServer> &channel,
    const sv2::SubmitSharesExtended &share,
    const std::string &error_code,
    const std::string &what
) {
    try {
        (void)channel->validate_share(share);
    } catch (const sv2::sv2_server_extended_channel_error::ShareValidationFailed &e) {
        sv2cpp::test::require(e.error == reason, what + ": another reason");
        sv2cpp::test::require(e.error_code == error_code, what + ": another error code");
        return;
    }
    throw std::runtime_error(what + ": share was not refused");
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Server channels test", [] {
        using namespace sv2cpp::test;
        namespace ext_err = sv2::sv2_server_extended_channel_error;
        namespace factory_err = sv2::sv2_job_factory_error;
        namespace group_err = sv2::sv2_server_group_channel_error;
        namespace std_err = sv2::sv2_server_standard_channel_error;

        auto extended_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, sv2cpp::test::random_seed());
        auto standard_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 32, 256, 0, sv2cpp::test::random_seed());

        const auto extended = [&](
            const std::vector<uint8_t> &target, bool version_rolling_allowed, float hashrate = 10'000.0F
        ) {
            return sv2::Sv2ExtendedChannelServer::init(
                1, "test", extended_allocator->allocate_extended(20), target, hashrate,
                version_rolling_allowed, 20, 2, 1.0F, "test", 4
            );
        };

        // A zero max target is refused when the channel is opened, and the prefix it was
        // given stays reserved like the one of a closed channel.
        expect_error_code<ext_err::OpenChannelInvalidMaxTarget>(
            "max-target-out-of-range",
            [&] { (void)extended(repeated_byte(0x00, 32), true); }, "zero max_target"
        );
        require_eq(extended_allocator->allocated_count(), 0U, "refused channel holds a prefix");
        require_eq(extended_allocator->reserved_count(), 1U, "refused channel's prefix not reserved");

        const std::vector<float> not_hashrates = {
            std::numeric_limits<float>::quiet_NaN(),
            std::numeric_limits<float>::infinity(),
            -1.0F,
        };
        for (const float hashrate : not_hashrates) {
            expect_error_code<ext_err::OpenChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] { (void)extended(max_target(), true, hashrate); },
                "extended channel with a nominal hashrate that is not a hashrate"
            );
        }

        auto channel = extended(max_target(), true);

        // Targets.
        require(channel->get_hashrate_target() == channel->get_target(), "not at hashrate target");
        expect_error<ext_err::InvalidTarget>(
            [&] { channel->set_target(repeated_byte(0xff, 32)); }, "set_target above max_target"
        );
        expect_error<ext_err::InvalidTarget>(
            [&] { channel->set_target(repeated_byte(0x00, 32)); }, "zero set_target"
        );
        expect_error_code<ext_err::UpdateChannelInvalidMaxTarget>(
            "max-target-out-of-range",
            [&] { channel->update_channel(10'000.0F, repeated_byte(0x00, 32)); },
            "update_channel with a zero max target"
        );
        for (const float hashrate : {
                 std::numeric_limits<float>::quiet_NaN(),
                 std::numeric_limits<float>::infinity(),
                 -1.0F,
             }) {
            expect_error_code<ext_err::UpdateChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] { channel->update_channel(hashrate, std::nullopt); },
                "update_channel with a nominal hashrate that is not a hashrate"
            );
        }
        const auto hashrate_target = channel->get_hashrate_target();
        require(channel->set_upstream_target(max_target()), "easier upstream target changed nothing");
        require(channel->get_target() == max_target(), "not at the easier upstream target");
        require(channel->get_hashrate_target() == hashrate_target, "hashrate target changed");
        // An update of the channel moves its hashrate target and keeps the upstream one applied.
        const float nominal_hashrate = channel->get_nominal_hashrate();
        channel->update_channel(nominal_hashrate * 1000.0F, std::nullopt);
        require(
            channel->get_hashrate_target() != hashrate_target && channel->get_target() == max_target(),
            "update_channel did not keep the upstream target applied"
        );
        channel->update_channel(nominal_hashrate, std::nullopt);
        require(
            channel->get_hashrate_target() == hashrate_target && channel->get_target() == max_target(),
            "update_channel did not return the channel to its hashrate target"
        );
        require(channel->set_upstream_target(std::nullopt), "clearing upstream target changed nothing");
        require(channel->get_target() == hashrate_target, "did not return to hashrate target");

        require(!channel->get_stable_hashrate(), "new channel has a stable hashrate");
        channel->set_stable_hashrate(true);
        require(channel->get_stable_hashrate(), "set_stable_hashrate was not applied");

        // A job from a template, activated by its SetNewPrevHash.
        channel->on_new_template(make_template(), make_outputs());
        channel->on_set_new_prev_hash(make_set_new_prev_hash());
        const auto template_job = channel->get_active_job();
        require(
            std::holds_alternative<sv2::Sv2JobOrigin::kNewTemplate>(
                template_job->get_job_origin().get_variant()
            ),
            "the job of a template has another origin"
        );
        require(template_job->get_ntime_start() == NTIME, "job does not carry the tip's ntime_start");
        require(
            channel->get_job_target(template_job->get_job_id()) == channel->get_target(),
            "active job is not at the channel target"
        );
        require(!channel->get_job_target(12345).has_value(), "unknown job has a target");

        // A prebuilt job carries the bytes of a NewExtendedMiningJob as given.
        const auto message = template_job->get_job_message();
        expect_error<ext_err::JobNtimeStartBelowChainTip>(
            [&] { (void)channel->on_prebuilt_job(prebuilt(message, NTIME - 1)); },
            "prebuilt job below the chain tip"
        );
        expect_wrapped_error<ext_err::JobFactoryError, factory_err::InvalidPrebuiltCoinbase>(
            [&] {
                auto job = prebuilt(message, std::nullopt);
                job.coinbase_tx_prefix = {0x01};
                job.coinbase_tx_suffix = {0x02};
                (void)channel->on_prebuilt_job(job);
            },
            "prebuilt job that is not a coinbase"
        );
        // A transaction that deserializes but spends an output is not a coinbase either.
        {
            auto null_outpoint = repeated_byte(0x00, 32);
            null_outpoint.insert(null_outpoint.end(), 4, 0xff);
            auto spending = prebuilt(message, std::nullopt);
            auto &prefix = spending.coinbase_tx_prefix;
            const auto outpoint = std::search(prefix.begin(), prefix.end(), null_outpoint.begin(), null_outpoint.end());
            require(
                outpoint != prefix.end() &&
                    std::search(
                        outpoint + static_cast<std::ptrdiff_t>(null_outpoint.size()), prefix.end(),
                        null_outpoint.begin(), null_outpoint.end()
                    ) == prefix.end(),
                "the coinbase prefix does not hold one null outpoint"
            );
            *outpoint = 0x01;
            expect_wrapped_error<ext_err::JobFactoryError, factory_err::InvalidPrebuiltCoinbase>(
                [&] { (void)channel->on_prebuilt_job(spending); },
                "prebuilt job whose transaction spends an output"
            );
        }
        expect_error<ext_err::BadPrebuiltJob>(
            [&] {
                auto job = prebuilt(message, std::nullopt);
                job.merkle_path = {repeated_byte(0x00, 31)};
                (void)channel->on_prebuilt_job(job);
            },
            "prebuilt job with a short merkle path hash"
        );

        const auto active_job_id = channel->on_prebuilt_job(prebuilt(message, NTIME + 1));
        const auto active_job = channel->get_active_job();
        require_eq(active_job->get_job_id(), active_job_id, "prebuilt job is not the active job");
        require(
            std::holds_alternative<sv2::Sv2JobOrigin::kPrebuilt>(
                active_job->get_job_origin().get_variant()
            ),
            "a prebuilt job has another origin"
        );
        require(
            active_job->get_job_message().coinbase_tx_prefix == message.coinbase_tx_prefix,
            "a prebuilt job does not carry its bytes as given"
        );
        require(
            channel->get_past_job(template_job->get_job_id()) != nullptr,
            "the job a prebuilt job replaced is not a past job"
        );

        const auto future_job_id = channel->on_prebuilt_job(prebuilt(message, std::nullopt));
        require(channel->get_future_job(future_job_id)->is_future(), "not a future job");
        auto reversed_prev_hash = prev_hash_bytes();
        std::reverse(reversed_prev_hash.begin(), reversed_prev_hash.end());
        const sv2::Sv2ChainTip next_tip{
            .prev_hash = reversed_prev_hash,
            .nbits = NBITS,
            .ntime_start = NTIME + 600,
        };
        expect_error<ext_err::JobIdNotFound>(
            [&] { channel->activate_future_job(12345, next_tip); }, "activating an unknown job"
        );
        expect_error<ext_err::BadChainTip>(
            [&] {
                channel->activate_future_job(
                    future_job_id,
                    sv2::Sv2ChainTip{.prev_hash = {0x00}, .nbits = NBITS, .ntime_start = NTIME}
                );
            },
            "chain tip with a short prev_hash"
        );
        channel->activate_future_job(future_job_id, next_tip);
        require_eq(channel->get_active_job()->get_job_id(), future_job_id, "job was not activated");
        require(channel->get_chain_tip()->prev_hash == reversed_prev_hash, "chain tip did not move");
        require(channel->get_past_job(active_job_id) == nullptr, "past job survived the tip change");

        // Share validation: what is refused comes with the code for SubmitShares.Error, and
        // is counted.
        const auto share = [&](uint32_t job_id, uint32_t ntime, uint32_t version) {
            return sv2::SubmitSharesExtended{
                .channel_id = 1,
                .sequence_number = 0,
                .job_id = job_id,
                .nonce = 0,
                .ntime = ntime,
                .version = version,
                .extranonce = repeated_byte(0x00, 20),
            };
        };
        using Refused = sv2::ShareValidationError;
        expect_refused(
            Refused::kInvalidJobId, channel, share(12345, NTIME + 600, VERSION), "invalid-job-id", "unknown job"
        );
        expect_refused(
            Refused::kStale, channel, share(active_job_id, NTIME + 600, VERSION), "stale-share",
            "job of the previous chain tip"
        );
        expect_refused(
            Refused::kInvalid, channel, share(future_job_id, NTIME + 599, VERSION), "invalid-share",
            "ntime below the job's ntime_start"
        );
        expect_refused(
            Refused::kInvalid, channel, share(future_job_id, NTIME + 600 + 7201, VERSION), "invalid-share",
            "ntime more than 2 hours past the job's ntime_start"
        );
        expect_refused(
            Refused::kInvalid, channel, share(future_job_id, NTIME + 600, VERSION ^ 1),
            "invalid-non-rollable-version-bit", "version bit outside the BIP323 mask"
        );

        const auto accounting = channel->get_share_accounting();
        require_eq(accounting->get_rejected_shares_count(), 5U, "rejected shares count");
        require_eq(
            accounting->get_rejected_shares_error_count("invalid-share"), 2U, "invalid-share count"
        );
        const auto rejected = accounting->get_rejected_shares();
        require_eq(rejected.size(), std::size_t{4}, "rejected share codes");
        const auto rejected_count = [&](const std::string &code) -> uint32_t {
            for (const auto &entry : rejected) {
                if (entry.error_code == code) {
                    return entry.count;
                }
            }
            return 0;
        };
        require_eq(rejected_count("invalid-job-id"), 1U, "invalid-job-id count");
        require_eq(rejected_count("stale-share"), 1U, "stale-share count");
        require_eq(rejected_count("invalid-share"), 2U, "invalid-share count by code");
        require_eq(rejected_count("invalid-non-rollable-version-bit"), 1U, "version bit count");
        require(!accounting->is_seen_shares_budget_exhausted(), "seen shares budget exhausted");
        require(!channel->close_partial_share_batch(), "empty batch needs no SubmitShares.Success");

        // Group channel.
        auto group = sv2::Sv2GroupChannelServer::init(10, 22, true, "test");
        require(group->is_empty(), "a new group channel has channels");
        require_eq(group->get_channel_ids_count(), std::uint64_t{0}, "a new group channel has channels");
        group->add_channel_id(1, 22);
        require(!group->is_empty() && group->has_channel_id(1), "add_channel_id was not applied");
        require_eq(group->get_channel_ids_count(), std::uint64_t{1}, "channel ids count");
        require(!group->has_channel_id(2), "the group has a channel that was not added");
        expect_error<group_err::ChainTipNotSet>(
            [&] { (void)group->on_prebuilt_job(prebuilt(message, NTIME)); },
            "active prebuilt job without a chain tip"
        );
        const auto group_job_id = group->on_prebuilt_job(prebuilt(message, std::nullopt));
        expect_error<group_err::JobIdNotFound>(
            [&] { group->activate_future_job(12345, next_tip); }, "activating an unknown group job"
        );
        group->activate_future_job(group_job_id, next_tip);
        require_eq(group->get_active_job()->get_job_id(), group_job_id, "group job was not activated");
        require_eq(group->get_chain_tip()->ntime_start, NTIME + 600, "group chain tip not updated");

        // An extended channel refuses a group job that allows version rolling when it does not.
        auto strict = extended(max_target(), false);
        expect_error<ext_err::GroupJobVersionRollingNotAllowed>(
            [&] { strict->on_group_channel_job(channel->get_active_job()); },
            "group job looser than the channel"
        );

        // The upstream's bytes replace the front of the channel's prefix, which keeps the rest.
        const auto local_prefix = strict->get_extranonce_prefix();
        std::vector<uint8_t> with_upstream = {0x01, 0x02};
        with_upstream.insert(with_upstream.end(), local_prefix.begin(), local_prefix.end());
        strict->set_upstream_extranonce_prefix({0x01, 0x02});
        require(
            strict->get_extranonce_prefix() == with_upstream,
            "the upstream prefix was not put in front of the channel's"
        );
        require_eq(
            strict->get_full_extranonce_size(), std::uint64_t{24},
            "the full extranonce did not grow with the upstream prefix"
        );
        expect_error<ext_err::ExtranoncePrefixTooLarge>(
            [&] { strict->set_upstream_extranonce_prefix(repeated_byte(0x00, 12)); },
            "upstream prefix that makes the extranonce longer than 32 bytes"
        );
        require(
            strict->get_extranonce_prefix() == with_upstream,
            "a refused upstream prefix changed the channel"
        );

        // Standard channel.
        const auto standard_channel = [&](const std::vector<uint8_t> &target, float hashrate) {
            return sv2::Sv2StandardChannelServer::init(
                2, "test", standard_allocator->allocate_standard(), target, hashrate, 2, 1.0F,
                "test", std::nullopt
            );
        };
        expect_error_code<std_err::OpenChannelInvalidMaxTarget>(
            "max-target-out-of-range",
            [&] { (void)standard_channel(repeated_byte(0x00, 32), 10'000.0F); },
            "standard channel with a zero max_target"
        );
        for (const float hashrate : not_hashrates) {
            expect_error_code<std_err::OpenChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] { (void)standard_channel(max_target(), hashrate); },
                "standard channel with a nominal hashrate that is not a hashrate"
            );
        }
        auto standard = standard_channel(max_target(), 10'000.0F);
        expect_error<std_err::InvalidTarget>(
            [&] { standard->set_target(repeated_byte(0xff, 32)); },
            "standard set_target above max_target"
        );
        expect_error<std_err::InvalidTarget>(
            [&] { standard->set_target(repeated_byte(0x00, 32)); }, "standard set_target of zero"
        );
        expect_error_code<std_err::UpdateChannelInvalidMaxTarget>(
            "max-target-out-of-range",
            [&] { standard->update_channel(10'000.0F, repeated_byte(0x00, 32)); },
            "standard update_channel with a zero max target"
        );
        for (const float hashrate : not_hashrates) {
            expect_error_code<std_err::UpdateChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] { standard->update_channel(hashrate, std::nullopt); },
                "standard update_channel with a nominal hashrate that is not a hashrate"
            );
        }
        // A standard channel's prefix is the whole extranonce, so it has no room for more.
        const auto standard_prefix = standard->get_extranonce_prefix();
        expect_error<std_err::ExtranoncePrefixTooLarge>(
            [&] { standard->set_upstream_extranonce_prefix({0x01}); },
            "upstream prefix on a standard channel with a 32 byte extranonce"
        );
        require(
            standard->get_extranonce_prefix() == standard_prefix,
            "a refused upstream prefix changed the standard channel"
        );
        standard->on_new_template(make_template(), make_outputs());
        standard->on_set_new_prev_hash(make_set_new_prev_hash());
        const auto standard_job = standard->get_active_job();
        require(
            std::holds_alternative<sv2::Sv2JobOrigin::kNewTemplate>(
                standard_job->get_job_origin().get_variant()
            ),
            "the standard job of a template has another origin"
        );
        require_eq(standard_job->get_version(), VERSION, "standard job version");
        require(standard_job->get_ntime_start() == NTIME, "standard job ntime_start");
        require(!standard_job->get_coinbase_tx_prefix().empty(), "standard job has no coinbase prefix");
        require(!standard_job->get_coinbase_tx_suffix().empty(), "standard job has no coinbase suffix");
        const auto standard_refused = [&](
            uint32_t ntime, uint32_t version, const std::string &error_code, const std::string &what
        ) {
            try {
                (void)standard->validate_share(sv2::SubmitSharesStandard{
                    .channel_id = 2,
                    .sequence_number = 0,
                    .job_id = standard_job->get_job_id(),
                    .nonce = 0,
                    .ntime = ntime,
                    .version = version,
                });
            } catch (const std_err::ShareValidationFailed &e) {
                require(e.error == sv2::ShareValidationError::kInvalid, what + ": another reason");
                require(e.error_code == error_code, what + ": another error code");
                return;
            }
            throw std::runtime_error(what + ": share was not refused");
        };
        standard_refused(NTIME - 1, VERSION, "invalid-share", "standard ntime below ntime_start");
        standard_refused(
            NTIME + 7201, VERSION, "invalid-share", "standard ntime 2 hours past ntime_start"
        );
        standard_refused(
            NTIME, VERSION ^ 1, "invalid-non-rollable-version-bit", "standard version bit"
        );
        require_eq(
            standard->get_share_accounting()->get_rejected_shares_count(), 3U,
            "the standard channel did not count its rejected shares"
        );
        require(
            standard->get_job_target(standard_job->get_job_id()) == standard->get_target(),
            "active standard job is not at the channel target"
        );
        require(standard->get_hashrate_target() == standard->get_target(), "not at hashrate target");
        require(!standard->set_upstream_target(std::nullopt), "no upstream target to clear");
        require(!standard->close_partial_share_batch(), "empty batch needs no SubmitShares.Success");
        // An upstream target is kept applied across an update of the channel, as on an
        // extended channel.
        const auto standard_hashrate_target = standard->get_hashrate_target();
        require(
            standard->set_upstream_target(max_target()) && standard->get_target() == max_target(),
            "the standard channel is not at the easier upstream target"
        );
        const float standard_hashrate = standard->get_nominal_hashrate();
        standard->update_channel(standard_hashrate * 1000.0F, std::nullopt);
        require(
            standard->get_hashrate_target() != standard_hashrate_target &&
                standard->get_target() == max_target(),
            "standard update_channel did not keep the upstream target applied"
        );
        standard->update_channel(standard_hashrate, std::nullopt);
        require(
            standard->set_upstream_target(std::nullopt) &&
                standard->get_target() == standard_hashrate_target,
            "the standard channel did not return to its hashrate target"
        );
        standard->set_stable_hashrate(true);
        require(standard->get_stable_hashrate(), "set_stable_hashrate was not applied");

        // The bytes of a prebuilt job leave room for the channel's full extranonce, which is
        // 32 bytes on this channel.
        auto group_32 = sv2::Sv2GroupChannelServer::init(11, 32, true, "test");
        group_32->on_new_template(make_template(), make_outputs());
        const auto message_32 =
            group_32->get_future_job(*group_32->get_future_job_id_from_template_id(1))
                ->get_job_message();
        const auto standard_job_id = standard->on_prebuilt_job(prebuilt(message_32, std::nullopt));
        standard->activate_future_job(standard_job_id, next_tip);
        require(
            std::holds_alternative<sv2::Sv2JobOrigin::kPrebuilt>(
                standard->get_active_job()->get_job_origin().get_variant()
            ),
            "the standard channel's prebuilt job has another origin"
        );
    });
}
