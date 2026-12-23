#include <algorithm>
#include <cmath>
#include <cstdint>
#include <functional>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <variant>
#include <vector>

#include "test_utils.hpp"

// Shares are mined against targets easy enough for a handful of nonces to do: what a
// channel accepts, remembers and counts, and which jobs it keeps.

namespace {

constexpr uint64_t SATS_AVAILABLE_IN_TEMPLATE = 5'000'000'000ULL;
constexpr uint32_t NTIME = 1746839905;
constexpr uint32_t NBITS = 503543726;
constexpr uint32_t VERSION = 536870912;
// The regtest proof of work limit, which half of all hashes meet.
constexpr uint32_t EASY_NBITS = 0x207fffff;

std::vector<uint8_t> prev_hash_bytes() {
    return {
        200, 53, 253, 129, 214, 31, 43, 84,
        179, 58, 58, 76, 128, 213, 24, 53,
        38, 144, 205, 88, 172, 20, 251, 22,
        217, 141, 21, 221, 21, 0, 0, 0,
    };
}

std::vector<uint8_t> other_prev_hash_bytes() {
    auto bytes = prev_hash_bytes();
    std::reverse(bytes.begin(), bytes.end());
    return bytes;
}

// Half of all hashes meet it.
std::vector<uint8_t> easy_target() {
    auto target = sv2cpp::test::repeated_byte(0xff, 32);
    target[31] = 0x7f;
    return target;
}

sv2::NewTemplate make_template(bool future_template, uint64_t template_id = 1) {
    return sv2::NewTemplate{
        .template_id = template_id,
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

sv2::SetNewPrevHashTemplateDistribution make_set_new_prev_hash(
    const std::vector<uint8_t> &prev_hash, uint32_t nbits = NBITS
) {
    auto target = sv2cpp::test::repeated_byte(0x00, 32);
    target[27] = 174;
    target[28] = 119;
    target[29] = 3;
    return sv2::SetNewPrevHashTemplateDistribution{
        .template_id = 1,
        .prev_hash = prev_hash,
        .ntime_start = NTIME,
        .nbits = nbits,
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

using Channel = std::shared_ptr<sv2::Sv2ExtendedChannelServer>;

// The same template every time, so the same header on the same prev_hash. For an extended or a
// standard server channel.
template <typename AnyChannel>
uint32_t put_on_tip(const AnyChannel &channel, const std::vector<uint8_t> &prev_hash, uint32_t nbits = NBITS) {
    channel->on_new_template(make_template(true), make_outputs());
    channel->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash, nbits));
    return channel->get_active_job()->get_job_id();
}

struct Outcome {
    std::optional<sv2::ShareValidationResult> accepted;
    std::optional<sv2::ShareValidationError> refused;

    bool is(sv2::ShareValidationError reason) const { return refused == reason; }
    bool is_block() const {
        return accepted.has_value() &&
            std::holds_alternative<sv2::ShareValidationResult::kBlockFound>(accepted->get_variant());
    }
};

Outcome submit(const Channel &channel, uint32_t job_id, uint32_t nonce) {
    try {
        return Outcome{
            channel->validate_share(sv2::SubmitSharesExtended{
                .channel_id = 1,
                .sequence_number = nonce,
                .job_id = job_id,
                .nonce = nonce,
                .ntime = NTIME,
                .version = VERSION,
                .extranonce = sv2cpp::test::repeated_byte(0x00, 20),
            }),
            std::nullopt,
        };
    } catch (const sv2::sv2_server_extended_channel_error::ShareValidationFailed &e) {
        return Outcome{std::nullopt, e.error};
    }
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Share validation test", [] {
        using namespace sv2cpp::test;
        namespace ext_err = sv2::sv2_server_extended_channel_error;
        namespace factory_err = sv2::sv2_job_factory_error;
        namespace group_err = sv2::sv2_server_group_channel_error;
        namespace std_err = sv2::sv2_server_standard_channel_error;
        namespace job_err = sv2::sv2_standard_job_error;
        using Refused = sv2::ShareValidationError;

        auto extended_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, sv2cpp::test::random_seed());
        auto standard_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 32, 256, 0, sv2cpp::test::random_seed());

        const auto extended = [&](const std::string &tag, std::optional<uint32_t> max_past_jobs) {
            return sv2::Sv2ExtendedChannelServer::init(
                1, "test", extended_allocator->allocate_extended(20), easy_target(), 1.0F, true,
                20, 2, 1.0F, tag, max_past_jobs
            );
        };
        const auto standard = [&](const std::string &tag) {
            return sv2::Sv2StandardChannelServer::init(
                2, "test", standard_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                tag, std::nullopt
            );
        };
        const auto group = [&](const std::string &tag) {
            return sv2::Sv2GroupChannelServer::init(10, 22, true, tag);
        };

        // A tag that does not fit the coinbase scriptSig is refused when the channel is opened.
        const std::string long_tag(80, 'x');
        expect_error<ext_err::ScriptSigSizeTooLarge>(
            [&] { (void)extended(long_tag, std::nullopt); }, "extended channel with a long tag"
        );
        expect_error<std_err::ScriptSigSizeTooLarge>(
            [&] { (void)standard(long_tag); }, "standard channel with a long tag"
        );
        expect_error<group_err::ScriptSigSizeTooLarge>(
            [&] { (void)group(long_tag); }, "group channel with a long tag"
        );
        // The tag and the full extranonce have 84 bytes between them.
        {
            const auto full_size = extended("test", std::nullopt)->get_full_extranonce_size();
            (void)extended(std::string(84 - full_size, 'x'), std::nullopt);
            expect_error<ext_err::ScriptSigSizeTooLarge>(
                [&] { (void)extended(std::string(85 - full_size, 'x'), std::nullopt); },
                "extended channel with a tag one byte past the budget"
            );
        }

        // The setters make the same check: a tag of 60 characters leaves no room for a longer
        // extranonce.
        {
            auto tight = extended(std::string(60, 'x'), std::nullopt);
            const auto tight_prefix = tight->get_extranonce_prefix();
            expect_error<ext_err::ScriptSigSizeTooLarge>(
                [&] { tight->set_upstream_extranonce_prefix(repeated_byte(0x01, 4)); },
                "upstream prefix that does not fit the scriptSig"
            );
            auto longer_allocator = sv2::Sv2ExtranonceAllocator::init(repeated_byte(0xff, 9), 30, 256, 0, sv2cpp::test::random_seed());
            expect_error<ext_err::ScriptSigSizeTooLarge>(
                [&] { tight->set_extranonce_prefix(longer_allocator->allocate_extended(20)); },
                "extranonce prefix that does not fit the scriptSig"
            );
            require(tight->get_extranonce_prefix() == tight_prefix, "a refused prefix changed the channel");
            // A prefix that passes 32 bytes with the channel's rollable size is refused.
            auto roomy = extended("test", std::nullopt);
            auto wide_allocator = sv2::Sv2ExtranonceAllocator::init(repeated_byte(0xff, 20), 32, 256, 0, sv2cpp::test::random_seed());
            auto wide_prefix = wide_allocator->allocate_extended(11);
            require(wide_prefix->len() + roomy->get_rollable_extranonce_size() > 32, "the prefix and the rollable size do not pass 32 bytes");
            expect_error<ext_err::ExtranoncePrefixTooLarge>(
                [&] { roomy->set_extranonce_prefix(wide_prefix); },
                "extranonce prefix that passes 32 bytes with the rollable size"
            );
            // A standard channel with room for it takes the upstream's bytes in front of its
            // prefix.
            auto short_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 8, 256, 0, sv2cpp::test::random_seed());
            auto short_standard = sv2::Sv2StandardChannelServer::init(
                2, "test", short_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                "test", std::nullopt
            );
            std::vector<uint8_t> with_upstream = {0x01, 0x02};
            const auto short_prefix = short_standard->get_extranonce_prefix();
            with_upstream.insert(with_upstream.end(), short_prefix.begin(), short_prefix.end());
            short_standard->set_upstream_extranonce_prefix({0x01, 0x02});
            require(
                short_standard->get_extranonce_prefix() == with_upstream,
                "the upstream prefix was not put in front of the standard channel's"
            );

            auto sized_group = group("test");
            sized_group->set_full_extranonce_size(80);
            expect_error<group_err::ScriptSigSizeTooLarge>(
                [&] { sized_group->set_full_extranonce_size(91); },
                "full extranonce size that does not fit the scriptSig"
            );
            require_eq(
                sized_group->get_full_extranonce_size(), std::uint64_t{80},
                "a refused full extranonce size changed the group channel"
            );
        }

        // A standard channel imports the job an extended channel of the same full extranonce
        // size holds, with that job's id and coinbase outputs.
        {
            auto shared_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, sv2cpp::test::random_seed());
            const auto rollable = shared_allocator->rollable_extranonce_size();
            const auto importing_standard = [&] {
                return sv2::Sv2StandardChannelServer::init(
                    2, "test", shared_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                    "other", std::nullopt
                );
            };
            auto source = sv2::Sv2ExtendedChannelServer::init(
                1, "test", shared_allocator->allocate_extended(rollable), easy_target(), 1.0F, true,
                static_cast<uint16_t>(rollable), 2, 1.0F, "test", std::nullopt
            );
            source->on_new_template(make_template(true), make_outputs());
            source->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            const auto source_job = source->get_active_job();
            const auto same_outputs = [](const std::vector<sv2::TxOutput> &a, const std::vector<sv2::TxOutput> &b) {
                return !a.empty() && a.size() == b.size() &&
                    std::equal(a.begin(), a.end(), b.begin(), [](const auto &x, const auto &y) {
                        return x.value == y.value && x.script_pubkey == y.script_pubkey;
                    });
            };

            auto importer = importing_standard();
            importer->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            importer->on_group_channel_job(source_job);
            const auto imported = importer->get_active_job();
            require_eq(imported->get_job_id(), source_job->get_job_id(), "the imported job has another id");
            require(
                same_outputs(imported->get_coinbase_outputs(), source_job->get_coinbase_outputs()),
                "the imported job does not have the coinbase outputs of the job it was built from"
            );

            // A job below the importing channel's chain tip is refused.
            auto ahead = importing_standard();
            auto later_tip = make_set_new_prev_hash(prev_hash_bytes());
            later_tip.ntime_start = NTIME + 10;
            ahead->on_set_new_prev_hash(later_tip);
            expect_error<std_err::JobNtimeStartBelowChainTip>(
                [&] { ahead->on_group_channel_job(source_job); },
                "group job below the standard channel's chain tip"
            );
        }

        // The job a group channel builds goes to its member channels as it is: an extended and
        // a standard channel of the group's full extranonce size take it under the group's id.
        {
            auto fan_out_group = group("test");
            fan_out_group->on_new_template(make_template(true), make_outputs());
            fan_out_group->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            const auto group_job = fan_out_group->get_active_job();
            require(!group_job->is_future(), "the group's active job is a future job");
            auto member_extended = extended("test", std::nullopt);
            member_extended->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            member_extended->on_group_channel_job(group_job);
            require_eq(
                member_extended->get_active_job()->get_job_id(), group_job->get_job_id(),
                "the extended channel did not take the group's job under its id"
            );
            auto member_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, sv2cpp::test::random_seed());
            auto member_standard = sv2::Sv2StandardChannelServer::init(
                2, "test", member_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                "other", std::nullopt
            );
            member_standard->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            member_standard->on_group_channel_job(group_job);
            require_eq(
                member_standard->get_active_job()->get_job_id(), group_job->get_job_id(),
                "the standard channel did not take the group's job under its id"
            );
            fan_out_group->on_new_template(make_template(true), make_outputs());
            const auto future_group_job_id = fan_out_group->get_future_job_id_from_template_id(1);
            require(
                fan_out_group->get_future_job(*future_group_job_id)->is_future(),
                "the group's future job is not a future job"
            );
            require(fan_out_group->get_future_job(12345) == nullptr, "the group has a job it was not given");
        }

        // A future template with the template_id of a kept future job replaces that job.
        {
            auto replaced = extended("test", std::nullopt);
            replaced->on_new_template(make_template(true), make_outputs());
            const auto first_job_id = *replaced->get_future_job_id_from_template_id(1);
            replaced->on_new_template(make_template(true), make_outputs());
            const auto second_job_id = *replaced->get_future_job_id_from_template_id(1);
            require(second_job_id != first_job_id, "the reused template_id kept its job id");
            require(replaced->get_future_job(first_job_id) == nullptr, "the replaced future job was kept");
            require(replaced->get_future_job(second_job_id) != nullptr, "the replacing future job is not kept");
        }

        // A future job under the job id of a kept future job replaces it, and the template of
        // the replaced job no longer leads to a job.
        {
            const auto first_future_job_of_a_group = [&](uint64_t template_id) {
                auto source_group = group("test");
                source_group->on_new_template(make_template(true, template_id), make_outputs());
                return source_group->get_future_job(*source_group->get_future_job_id_from_template_id(template_id));
            };
            const auto earlier = first_future_job_of_a_group(1);
            const auto later = first_future_job_of_a_group(2);
            require(earlier->get_job_id() == later->get_job_id(), "the first future jobs of two groups do not share a job id");
            auto renamed = extended("test", std::nullopt);
            renamed->on_group_channel_job(earlier);
            require(
                renamed->get_future_job_id_from_template_id(1) == std::optional<uint32_t>(earlier->get_job_id()),
                "an imported future job is not found by its template_id"
            );
            renamed->on_group_channel_job(later);
            require(
                !renamed->get_future_job_id_from_template_id(1).has_value(),
                "the template of a future job replaced under its job id still leads to a job"
            );
            require(
                renamed->get_future_job_id_from_template_id(2) == std::optional<uint32_t>(later->get_job_id()),
                "the future job that took a job id is not found by its template_id"
            );
        }

        // A job imported under the id of a stale job replaces it: shares that name the id are
        // validated against the imported job.
        {
            auto reusing = extended("test", std::nullopt);
            reusing->set_target(easy_target());
            const auto stale_job_id = put_on_tip(reusing, prev_hash_bytes());
            put_on_tip(reusing, other_prev_hash_bytes());
            require(submit(reusing, stale_job_id, 0).is(Refused::kStale), "the job of a left tip is not stale");
            auto same_id_group = group("test");
            same_id_group->on_new_template(make_template(true), make_outputs());
            same_id_group->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes()));
            const auto same_id_job = same_id_group->get_active_job();
            require_eq(same_id_job->get_job_id(), stale_job_id, "the group's first job has another id");
            reusing->on_group_channel_job(same_id_job);
            bool any_accepted = false;
            for (uint32_t n = 1; n < 60; ++n) {
                const auto outcome = submit(reusing, stale_job_id, n);
                require(!outcome.is(Refused::kStale), "a share on a job imported under a stale id is stale");
                any_accepted = any_accepted || outcome.accepted.has_value();
            }
            require(any_accepted, "no share on a job imported under a stale id was accepted");
        }

        // The job declaration client constructors add the miner's tag after the pool's.
        {
            const auto carries = [](const std::vector<uint8_t> &bytes, const std::string &tag) {
                return std::search(bytes.begin(), bytes.end(), tag.begin(), tag.end()) != bytes.end();
            };
            auto jdc_extended = sv2::Sv2ExtendedChannelServer::new_for_job_declaration_client(
                1, "test", extended_allocator->allocate_extended(20), easy_target(), 1.0F, true, 20,
                2, 1.0F, std::string("pool"), "miner", std::nullopt
            );
            auto jdc_standard = sv2::Sv2StandardChannelServer::new_for_job_declaration_client(
                2, "test", standard_allocator->allocate_standard(), easy_target(), 1.0F, 2, 1.0F,
                std::nullopt, "miner", std::nullopt
            );
            auto jdc_group = sv2::Sv2GroupChannelServer::new_for_job_declaration_client(
                10, 22, true, std::string("pool"), "miner"
            );
            jdc_extended->on_new_template(make_template(true), make_outputs());
            jdc_extended->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            jdc_group->on_new_template(make_template(true), make_outputs());
            jdc_group->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            jdc_standard->on_new_template(make_template(true), make_outputs());
            jdc_standard->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            const auto told = jdc_extended->get_active_job();
            const auto told_message = told->get_job_message();
            require(carries(told_message.coinbase_tx_prefix, "Sv2/pool/miner/"), "extended tags");
            require(
                carries(jdc_group->get_active_job()->get_job_message().coinbase_tx_prefix, "Sv2/pool/miner/"),
                "group tags"
            );
            const auto jdc_standard_job = jdc_standard->get_active_job();
            require(carries(jdc_standard_job->get_coinbase_tx_prefix(), "Sv2//miner/"), "standard tags");

            // What a job tells about itself.
            require_eq(told->get_version(), VERSION, "extended job version");
            require(told->version_rolling_allowed(), "extended job rolling policy");
            require(told->get_merkle_path().empty(), "extended job merkle path");
            require(
                told->get_coinbase_tx_prefix_without_bip141() == told_message.coinbase_tx_prefix,
                "the coinbase prefix without BIP141 data is not the one of the job message"
            );
            require(
                told->get_coinbase_tx_suffix_without_bip141() == told_message.coinbase_tx_suffix,
                "the coinbase suffix without BIP141 data is not the one of the job message"
            );
            const auto with_bip141 = told->get_coinbase_tx_prefix_with_bip141();
            require(with_bip141[4] == 0x00 && with_bip141[5] == 0x01, "no marker and flag with BIP141 data");
            require(
                told->get_coinbase_tx_suffix_with_bip141().size() > told_message.coinbase_tx_suffix.size(),
                "the coinbase suffix with BIP141 data has no witness"
            );
            require(
                jdc_standard_job->get_merkle_root() == jdc_standard_job->get_job_message().merkle_root,
                "the standard job's merkle root is not the one of its message"
            );
            require_eq(sv2::sv2_seen_shares_budget(1.0), std::uint64_t{4096}, "seen shares budget");
            // The channel constructors take the rate as a 32-bit float and widen it: the budget of a
            // channel is the one at that value, not the one at the 64-bit value it was rounded from.
            require_eq(
                sv2::sv2_seen_shares_budget(3.415), std::uint64_t{4098},
                "the seen shares budget at 3.415 shares per minute"
            );
            require_eq(
                sv2::sv2_seen_shares_budget(static_cast<double>(3.415F)), std::uint64_t{4097},
                "the seen shares budget of a channel at 3.415 shares per minute"
            );
        }

        // An accepted share, the batch it starts, and its duplicates.
        auto channel = extended("test", std::nullopt);
        channel->set_target(easy_target());
        const auto job_id = put_on_tip(channel, prev_hash_bytes());
        uint32_t nonce = 0;
        while (nonce < 1000 && !submit(channel, job_id, nonce).accepted.has_value()) {
            ++nonce;
        }
        require(nonce < 1000, "no share was accepted out of 1000 nonces");
        require(submit(channel, job_id, nonce).is(Refused::kDuplicateShare), "accepted share accepted again");
        auto accounting = channel->get_share_accounting();
        require_eq(accounting->get_shares_accepted(), 1U, "shares accepted");
        require(!accounting->should_acknowledge(), "one accepted share fills a batch of two");
        require_eq(
            accounting->get_rejected_shares_error_count("duplicate-share"), 1U,
            "the duplicate share was not counted"
        );
        require(channel->close_partial_share_batch(), "a batch with a share needs a SubmitShares.Success");
        require_eq(
            channel->get_share_accounting()->get_last_batch_accepted(), 1U,
            "the closed batch does not report its share"
        );
        // The work of a batch is whole, as SubmitShares.Success carries it: a share worth less
        // than 1 adds to the channel's sum and leaves the batch at 0.
        {
            const auto closed = channel->get_share_accounting();
            const auto work_sum = closed->get_share_work_sum();
            require(
                0.0 < work_sum && work_sum < 1.0 && closed->get_last_batch_work_sum() == 0,
                "the work of a batch is not the truncated work of its shares"
            );
        }
        require(!channel->close_partial_share_batch(), "a closed batch needs no other SubmitShares.Success");

        // The share is still a duplicate when the channel returns to the prev_hash it was
        // accepted on, on a job that gives it the same header.
        put_on_tip(channel, other_prev_hash_bytes());
        require(submit(channel, job_id, nonce).is(Refused::kStale), "share on a left tip is not stale");
        const auto same_header_job_id = put_on_tip(channel, prev_hash_bytes());
        require(
            submit(channel, same_header_job_id, nonce).is(Refused::kDuplicateShare),
            "a share accepted on a prev_hash was accepted again on returning to it"
        );

        // The channel refuses shares once it remembers as many as its budget allows.
        auto budget_channel = extended("test", std::nullopt);
        budget_channel->set_target(easy_target());
        const auto budget_job_id = put_on_tip(budget_channel, prev_hash_bytes());
        bool exhausted = false;
        for (uint32_t n = 0; n < 30'000 && !exhausted; ++n) {
            exhausted = submit(budget_channel, budget_job_id, n).is(Refused::kSeenSharesBudgetExhausted);
        }
        accounting = budget_channel->get_share_accounting();
        require(exhausted, "the seen shares budget was not exhausted");
        require(accounting->is_seen_shares_budget_exhausted(), "accounting does not report the budget");
        require_eq(accounting->get_shares_accepted(), 4096U, "shares accepted before the budget");

        // A share that meets the network target is a block, also when it misses the job
        // target, which no hash meets here.
        auto block_channel = extended("test", std::nullopt);
        auto hardest_target = repeated_byte(0x00, 32);
        hardest_target[0] = 0x01;
        block_channel->set_target(hardest_target);
        const auto block_job_id = put_on_tip(block_channel, prev_hash_bytes(), EASY_NBITS);
        uint32_t blocks = 0;
        std::optional<sv2::ShareValidationResult::kBlockFound> first_block;
        for (uint32_t n = 0; n < 200; ++n) {
            const auto outcome = submit(block_channel, block_job_id, n);
            require(outcome.is_block() || !outcome.accepted.has_value(), "a share that is not a block was accepted");
            if (outcome.is_block()) {
                ++blocks;
                if (!first_block.has_value()) {
                    first_block = std::get<sv2::ShareValidationResult::kBlockFound>(outcome.accepted->get_variant());
                }
            }
        }
        require(blocks >= 50, "fewer than 50 blocks out of 200 nonces");
        require(first_block->template_id == uint64_t{1}, "a found block does not carry its template");
        require(!first_block->coinbase.empty(), "a found block does not carry its coinbase");
        // The template's outputs hold a witness commitment, so the coinbase has a witness: the
        // marker and flag bytes follow its version.
        require(
            first_block->coinbase[4] == 0x00 && first_block->coinbase[5] == 0x01,
            "the coinbase of a template with a witness commitment has no witness"
        );
        require_eq(first_block->share_hash.size(), std::size_t{32}, "a found block's hash");
        accounting = block_channel->get_share_accounting();
        require_eq(accounting->get_blocks_found(), blocks, "blocks found");
        require_eq(accounting->get_shares_accepted(), blocks, "blocks counted as accepted shares");
        // None of these blocks meets the job target, so each is credited the network
        // difficulty, which is 2^-31 for 0x207fffff.
        require(
            std::abs(accounting->get_share_work_sum() * std::pow(2.0, 31) - blocks) < 0.5,
            "blocks were not credited the network difficulty"
        );
        require(accounting->get_best_diff() > 0.0, "a block was not counted in best_diff");

        // A block closes the batch it lands in, full or not: its SubmitShares.Success is sent
        // then, and there is nothing left to close.
        auto lone_block_channel = extended("test", std::nullopt);
        lone_block_channel->set_target(hardest_target);
        const auto lone_block_job_id = put_on_tip(lone_block_channel, prev_hash_bytes(), EASY_NBITS);
        bool lone_block_found = false;
        for (uint32_t n = 0; n < 200 && !lone_block_found; ++n) {
            lone_block_found = submit(lone_block_channel, lone_block_job_id, n).is_block();
        }
        require(lone_block_found, "no block out of 200 nonces");
        accounting = lone_block_channel->get_share_accounting();
        require(
            accounting->get_last_batch_accepted() == 1 && !accounting->should_acknowledge(),
            "one block does not make a batch of one share that is not full"
        );
        require(!lone_block_channel->close_partial_share_batch(), "the batch a block closed was closed again");

        // Without a witness commitment in the template's outputs the coinbase has no witness.
        {
            auto bare_channel = extended("test", std::nullopt);
            bare_channel->set_target(hardest_target);
            auto bare_template = make_template(true);
            bare_template.coinbase_tx_outputs_count = 0;
            bare_template.coinbase_tx_outputs = {};
            bare_channel->on_new_template(bare_template, make_outputs());
            bare_channel->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes(), EASY_NBITS));
            const auto bare_job_id = bare_channel->get_active_job()->get_job_id();
            std::optional<std::vector<uint8_t>> bare_coinbase;
            for (uint32_t n = 0; n < 200 && !bare_coinbase.has_value(); ++n) {
                const auto outcome = submit(bare_channel, bare_job_id, n);
                if (outcome.is_block()) {
                    bare_coinbase = std::get<sv2::ShareValidationResult::kBlockFound>(
                        outcome.accepted->get_variant()
                    ).coinbase;
                }
            }
            require(bare_coinbase.has_value(), "no block out of 200 nonces");
            require(
                (*bare_coinbase)[4] == 0x01,
                "the coinbase of a template without a witness commitment has a witness"
            );
        }

        // A template that is not a future one needs the chain tip, and one whose coinbase
        // prefix does not fit the coinbase scriptSig is refused.
        {
            auto long_prefix_template = make_template(true);
            long_prefix_template.coinbase_prefix = repeated_byte(0x00, 70);
            auto e = extended("test", std::nullopt);
            expect_error<ext_err::ChainTipNotSet>(
                [&] { e->on_new_template(make_template(false), make_outputs()); }, "extended template without a tip"
            );
            expect_wrapped_error<ext_err::JobFactoryError, factory_err::ScriptSigSizeTooLarge>(
                [&] { e->on_new_template(long_prefix_template, make_outputs()); }, "extended template with a long prefix"
            );
            auto s = standard("test");
            expect_error<std_err::ChainTipNotSet>(
                [&] { s->on_new_template(make_template(false), make_outputs()); }, "standard template without a tip"
            );
            expect_wrapped_error<std_err::JobFactoryError, factory_err::ScriptSigSizeTooLarge>(
                [&] { s->on_new_template(long_prefix_template, make_outputs()); }, "standard template with a long prefix"
            );
            auto g = group("test");
            expect_error<group_err::ChainTipNotSet>(
                [&] { g->on_new_template(make_template(false), make_outputs()); }, "group template without a tip"
            );
            expect_wrapped_error<group_err::JobFactoryError, factory_err::ScriptSigSizeTooLarge>(
                [&] { g->on_new_template(long_prefix_template, make_outputs()); }, "group template with a long prefix"
            );
        }

        // Past jobs are kept up to max_past_jobs.
        auto capped = extended("test", 1);
        std::vector<uint32_t> job_ids = {put_on_tip(capped, prev_hash_bytes())};
        for (int i = 0; i < 2; ++i) {
            capped->on_new_template(make_template(false), make_outputs());
            job_ids.push_back(capped->get_active_job()->get_job_id());
        }
        require(capped->get_past_job(job_ids[0]) == nullptr, "the oldest past job was kept");
        require(capped->get_past_job(job_ids[1]) != nullptr, "the last past job was dropped");
        require(capped->get_past_job(job_ids[2]) == nullptr, "the active job is a past job");
        // A share on the job that was dropped is a share on a job the channel does not know.
        require(
            submit(capped, job_ids[0], 0).is(Refused::kInvalidJobId),
            "a share on an evicted job was not refused as an unknown job"
        );
        require_eq(
            capped->get_share_accounting()->get_rejected_shares_error_count("invalid-job-id"), 1U,
            "the share on an evicted job was not counted as invalid-job-id"
        );

        // Future jobs are kept up to 16.
        auto futures = extended("test", std::nullopt);
        for (uint64_t template_id = 1; template_id <= 17; ++template_id) {
            futures->on_new_template(make_template(true, template_id), make_outputs());
        }
        require(!futures->get_future_job_id_from_template_id(1).has_value(), "the oldest of 17 future jobs was kept");
        require(futures->get_future_job_id_from_template_id(2).has_value(), "the 2nd of 17 future jobs was dropped");
        require(futures->get_future_job_id_from_template_id(17).has_value(), "the newest future job was dropped");

        // The pool tag goes into the coinbase scriptSig as Sv2/<tag>//.
        {
            auto tagged = extended("test", std::nullopt);
            put_on_tip(tagged, prev_hash_bytes());
            const auto prefix = tagged->get_active_job()->get_job_message().coinbase_tx_prefix;
            const std::string tag = "Sv2/test//";
            require(
                std::search(prefix.begin(), prefix.end(), tag.begin(), tag.end()) != prefix.end(),
                "the coinbase does not carry the pool tag as Sv2/test//"
            );
        }

        // A SetNewPrevHash that names a template none of the kept future jobs is of fails, and
        // leaves the chain tip as it was.
        {
            auto unknown_template = make_set_new_prev_hash(prev_hash_bytes());
            unknown_template.template_id = 99;
            auto e = extended("test", std::nullopt);
            e->on_new_template(make_template(true), make_outputs());
            expect_error<ext_err::TemplateIdNotFound>(
                [&] { e->on_set_new_prev_hash(unknown_template); }, "extended SetNewPrevHash for an unknown template"
            );
            require(!e->get_chain_tip().has_value(), "a refused SetNewPrevHash set the extended chain tip");
            auto s = standard("test");
            s->on_new_template(make_template(true), make_outputs());
            expect_error<std_err::TemplateIdNotFound>(
                [&] { s->on_set_new_prev_hash(unknown_template); }, "standard SetNewPrevHash for an unknown template"
            );
            require(!s->get_chain_tip().has_value(), "a refused SetNewPrevHash set the standard chain tip");
            auto g = group("test");
            g->on_new_template(make_template(true), make_outputs());
            expect_error<group_err::TemplateIdNotFound>(
                [&] { g->on_set_new_prev_hash(unknown_template); }, "group SetNewPrevHash for an unknown template"
            );
            require(!g->get_chain_tip().has_value(), "a refused SetNewPrevHash set the group chain tip");

            // A channel of another full extranonce size is not added to a group.
            auto sized = group("test");
            expect_error<group_err::FullExtranonceSizeMismatch>(
                [&] { sized->add_channel_id(5, 23); }, "channel of another full extranonce size"
            );
            require(!sized->has_channel_id(5) && sized->is_empty(), "a refused channel was added to the group");
        }

        // A SetNewPrevHash with no future job kept is applied, and the active job goes.
        {
            auto channel_group = group("test");
            channel_group->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            require(channel_group->get_chain_tip()->prev_hash == prev_hash_bytes(), "group chain tip not set");
            channel_group->on_new_template(make_template(false), make_outputs());
            require(channel_group->get_active_job() != nullptr, "group has no active job");
            channel_group->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes()));
            require(channel_group->get_chain_tip()->prev_hash == other_prev_hash_bytes(), "group chain tip not moved");
            expect_error<group_err::FailedToGetActiveJob>(
                [&] { (void)channel_group->get_active_job(); }, "group active job after the tip moved"
            );
        }
        {
            auto channel_standard = standard("test");
            channel_standard->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            require(channel_standard->get_chain_tip()->prev_hash == prev_hash_bytes(), "standard chain tip not set");
            channel_standard->on_new_template(make_template(false), make_outputs());
            (void)channel_standard->get_active_job();
            channel_standard->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes()));
            require(channel_standard->get_chain_tip()->prev_hash == other_prev_hash_bytes(), "standard chain tip not moved");
            expect_error<std_err::FailedToGetActiveJob>(
                [&] { (void)channel_standard->get_active_job(); }, "standard active job after the tip moved"
            );
        }

        // A custom job whose coinbase prefix does not fit the coinbase scriptSig is refused.
        const auto custom_job = [&](std::size_t coinbase_prefix_size) {
            return sv2::SetCustomMiningJob{
                .channel_id = 1,
                .request_id = 1,
                .mining_job_token = {},
                .version = VERSION,
                .prev_hash = prev_hash_bytes(),
                .ntime_start = NTIME,
                .nbits = NBITS,
                .coinbase_tx_version = 2,
                .coinbase_prefix = repeated_byte(0x00, coinbase_prefix_size),
                .coinbase_tx_input_nsequence = 4294967295,
                .coinbase_tx_outputs = {
                    2, 0, 242, 5, 42, 1, 0, 0, 0, 22, 0, 20,
                    235, 225, 183, 220, 194, 147, 204, 170, 14, 231,
                    67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
                    0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
                    33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
                    253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
                    105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
                    54, 151, 78, 140, 249,
                },
                .coinbase_tx_locktime = 0,
                .merkle_path = {},
            };
        };
        auto custom = extended("test", std::nullopt);
        (void)custom->on_set_custom_mining_job(custom_job(2));
        expect_wrapped_error<ext_err::JobFactoryError, factory_err::ScriptSigSizeTooLarge>(
            [&] { (void)custom->on_set_custom_mining_job(custom_job(90)); },
            "custom job with a 90 byte coinbase prefix"
        );

        // A custom job goes stale when the chain tip moves, and a share on it is told so.
        {
            auto moved = extended("test", std::nullopt);
            const auto moved_job_id = moved->on_set_custom_mining_job(custom_job(2));
            moved->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes()));
            require(
                submit(moved, moved_job_id, 0).is(Refused::kStale),
                "a share on a custom job of the tip the channel left is not stale"
            );
            auto tipless = extended("test", std::nullopt);
            tipless->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            require(tipless->get_chain_tip()->prev_hash == prev_hash_bytes(), "extended chain tip not set");
            tipless->on_new_template(make_template(false), make_outputs());
            require(tipless->get_active_job() != nullptr, "extended channel has no active job");
            tipless->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes()));
            require(tipless->get_chain_tip()->prev_hash == other_prev_hash_bytes(), "extended chain tip not moved");
            expect_error<ext_err::FailedToGetActiveJob>(
                [&] { (void)tipless->get_active_job(); }, "extended active job after the tip moved"
            );
        }

        // A job imported under the id of a past job replaces it.
        {
            auto past_namesake = extended("test", std::nullopt);
            const auto first_id = put_on_tip(past_namesake, prev_hash_bytes());
            past_namesake->on_new_template(make_template(false), make_outputs());
            const auto second_id = past_namesake->get_active_job()->get_job_id();
            require(past_namesake->get_past_job(first_id) != nullptr, "the replaced job is not a past job");
            auto namesake_group = group("test");
            namesake_group->on_new_template(make_template(true), make_outputs());
            namesake_group->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            const auto namesake = namesake_group->get_active_job();
            require_eq(namesake->get_job_id(), first_id, "the group's first job has another id");
            past_namesake->on_group_channel_job(namesake);
            require_eq(past_namesake->get_active_job()->get_job_id(), first_id, "the imported job is not active");
            require(past_namesake->get_past_job(first_id) == nullptr, "the past namesake was kept");
            require(past_namesake->get_past_job(second_id) != nullptr, "the replaced job is not a past job");
        }

        // The tag pushed into the scriptSig, `Sv2/<pool tag>/<miner tag>/`, is at most 75 bytes:
        // a longer one passes the constructor and is refused when a job is built.
        {
            const auto tagged_group = [](std::size_t tag_len) {
                return sv2::Sv2GroupChannelServer::init(10, 10, true, std::string(tag_len, 'x'));
            };
            auto short_prefix_template = make_template(true);
            short_prefix_template.coinbase_prefix = repeated_byte(0x00, 4);
            tagged_group(69)->on_new_template(short_prefix_template, make_outputs());
            auto long_tagged = tagged_group(70);
            expect_wrapped_error<group_err::JobFactoryError, factory_err::CoinbaseTxPrefixError>(
                [&] { long_tagged->on_new_template(short_prefix_template, make_outputs()); },
                "template on a group whose tag is longer than a push of 75 bytes"
            );
        }

        const auto accepts_one_of_200 = [](const Channel &on, uint32_t job) {
            for (uint32_t n = 0; n < 200; ++n) {
                if (submit(on, job, n).accepted.has_value()) {
                    return true;
                }
            }
            return false;
        };

        // A SetNewPrevHash that is refused leaves the active job as it was: its target is kept
        // and its shares are accepted.
        auto kept = extended("test", std::nullopt);
        kept->set_target(easy_target());
        {
            const auto kept_job_id = put_on_tip(kept, prev_hash_bytes());
            kept->on_new_template(make_template(true, 5), make_outputs());
            auto unknown_template = make_set_new_prev_hash(other_prev_hash_bytes());
            unknown_template.template_id = 99;
            expect_error<ext_err::TemplateIdNotFound>(
                [&] { kept->on_set_new_prev_hash(unknown_template); },
                "SetNewPrevHash that names no kept template, with an active job"
            );
            const auto kept_tip = kept->get_chain_tip();
            require(
                kept_tip.has_value() && kept_tip->prev_hash == prev_hash_bytes() &&
                    kept->get_job_target(kept_job_id).has_value(),
                "a refused SetNewPrevHash changed the chain tip or dropped a job target"
            );
            require(
                accepts_one_of_200(kept, kept_job_id),
                "no share out of 200 was accepted on the active job after a refused SetNewPrevHash"
            );
        }

        // A second custom job on the same chain tip makes the first a past job, whose shares
        // are still accepted; one that changes prev_hash, nbits or ntime_start makes it stale.
        auto same_tip = extended("test", std::nullopt);
        same_tip->set_target(easy_target());
        {
            const auto first_custom = same_tip->on_set_custom_mining_job(custom_job(2));
            const auto second_custom = same_tip->on_set_custom_mining_job(custom_job(2));
            require(
                first_custom != second_custom && same_tip->get_past_job(first_custom) != nullptr,
                "a second custom job on the same chain tip did not make the first a past job"
            );
            require(
                accepts_one_of_200(same_tip, first_custom),
                "no share out of 200 was accepted on a past custom job"
            );
            const std::vector<std::pair<std::string, std::function<void(sv2::SetCustomMiningJob &)>>> changes = {
                {"prev_hash", [](sv2::SetCustomMiningJob &job) { job.prev_hash = other_prev_hash_bytes(); }},
                {"nbits", [](sv2::SetCustomMiningJob &job) { job.nbits = EASY_NBITS; }},
                {"ntime_start", [](sv2::SetCustomMiningJob &job) { job.ntime_start = NTIME + 1; }},
            };
            for (const auto &[field, change] : changes) {
                auto other_tip = extended("test", std::nullopt);
                const auto left_custom = other_tip->on_set_custom_mining_job(custom_job(2));
                auto next_custom = custom_job(2);
                change(next_custom);
                (void)other_tip->on_set_custom_mining_job(next_custom);
                require(
                    other_tip->get_past_job(left_custom) == nullptr,
                    "a custom job with another " + field + " kept the job before it as a past job"
                );
                require(
                    submit(other_tip, left_custom, 0).is(Refused::kStale),
                    "a share on the job a custom job with another " + field + " replaced is not stale"
                );
            }
        }

        // A standard channel does not take a custom job, which belongs to one extended channel.
        expect_wrapped_error<std_err::StandardJobError, job_err::InvalidJobOrigin>(
            [&] { standard("test")->on_group_channel_job(same_tip->get_active_job()); },
            "custom job handed to a standard channel"
        );

        expect_error<ext_err::InvalidJobOrigin>(
            [&] { extended("test", std::nullopt)->on_group_channel_job(same_tip->get_active_job()); },
            "custom job handed to another extended channel"
        );
        // Nor a job of another full extranonce size, whose coinbase does not hold together
        // around the standard channel's prefix.
        expect_wrapped_error<std_err::StandardJobError, job_err::FailedToCalculateMerkleRoot>(
            [&] { standard("test")->on_group_channel_job(kept->get_active_job()); },
            "job of another full extranonce size handed to a standard channel"
        );

        // A job keeps the target the channel had when the job was created.
        {
            auto harder_target = repeated_byte(0xff, 32);
            harder_target[31] = 0x3f;
            auto retargeted = extended("test", std::nullopt);
            retargeted->set_target(easy_target());
            const auto easy_job_id = put_on_tip(retargeted, prev_hash_bytes());
            retargeted->set_target(harder_target);
            retargeted->on_new_template(make_template(false), make_outputs());
            const auto harder_job_id = retargeted->get_active_job()->get_job_id();
            require(
                retargeted->get_job_target(easy_job_id) == std::optional{easy_target()} &&
                    retargeted->get_job_target(harder_job_id) == std::optional{harder_target},
                "a job did not keep the target the channel had when it was created"
            );

            // And so does a job of a standard channel, which tells the target of each by its id.
            auto std_retargeted = standard("test");
            std_retargeted->set_target(easy_target());
            const auto std_easy_job_id = put_on_tip(std_retargeted, prev_hash_bytes());
            std_retargeted->set_target(harder_target);
            std_retargeted->on_new_template(make_template(false), make_outputs());
            const auto std_harder_job_id = std_retargeted->get_active_job()->get_job_id();
            require(
                std_retargeted->get_job_target(std_easy_job_id) == std::optional{easy_target()} &&
                    std_retargeted->get_job_target(std_harder_job_id) == std::optional{harder_target} &&
                    !std_retargeted->get_job_target(12345).has_value(),
                "a standard job did not keep the target the channel had when it was created"
            );

            // A standard channel's batch with one accepted share is closed before it is full, once.
            const auto std_accepted = [&](uint32_t n) {
                try {
                    (void)std_retargeted->validate_share(sv2::SubmitSharesStandard{
                        .channel_id = 2,
                        .sequence_number = n,
                        .job_id = std_harder_job_id,
                        .nonce = n,
                        .ntime = NTIME,
                        .version = VERSION,
                    });
                    return true;
                } catch (const std_err::ShareValidationFailed &) {
                    return false;
                }
            };
            bool std_share_accepted = false;
            for (uint32_t n = 0; n < 200 && !std_share_accepted; ++n) {
                std_share_accepted = std_accepted(n);
            }
            require(std_share_accepted, "no share out of 200 was accepted on the standard channel");
            require(
                !std_retargeted->get_share_accounting()->should_acknowledge(),
                "one accepted share fills a standard batch of two"
            );
            require(
                std_retargeted->close_partial_share_batch(),
                "a standard batch with an accepted share needs a SubmitShares.Success"
            );
            require(
                std_retargeted->get_share_accounting()->get_last_batch_accepted() == 1,
                "the closed standard batch does not report its share"
            );
            require(
                !std_retargeted->close_partial_share_batch(),
                "a standard batch closed already needs no other SubmitShares.Success"
            );
        }

        // A change of chain tip with the past jobs at their cap makes every one of them stale,
        // the oldest included.
        {
            auto full = extended("test", 1);
            std::vector<uint32_t> full_ids = {put_on_tip(full, prev_hash_bytes())};
            for (int i = 0; i < 2; ++i) {
                full->on_new_template(make_template(false), make_outputs());
                full_ids.push_back(full->get_active_job()->get_job_id());
            }
            full->on_new_template(make_template(true, 7), make_outputs());
            auto next_tip = make_set_new_prev_hash(other_prev_hash_bytes());
            next_tip.template_id = 7;
            full->on_set_new_prev_hash(next_tip);
            for (std::size_t i = 1; i < full_ids.size(); ++i) {
                require(
                    submit(full, full_ids[i], 0).is(Refused::kStale),
                    "a share on a job of the chain tip the channel left is not stale"
                );
            }
        }

        // A share is bounded by the ntime_start of its job, also when the channel's chain tip
        // has an earlier one: a group's job taken before the channel is told of the new tip.
        {
            auto ahead_group = group("test");
            ahead_group->on_new_template(make_template(true), make_outputs());
            auto ahead_tip = make_set_new_prev_hash(prev_hash_bytes());
            ahead_tip.ntime_start = NTIME + 600;
            ahead_group->on_set_new_prev_hash(ahead_tip);
            auto behind = extended("test", std::nullopt);
            behind->set_target(easy_target());
            (void)put_on_tip(behind, prev_hash_bytes());
            behind->on_group_channel_job(ahead_group->get_active_job());
            const auto ahead_job_id = behind->get_active_job()->get_job_id();
            const auto behind_tip = behind->get_chain_tip();
            require(
                behind_tip.has_value() && behind_tip->ntime_start == NTIME &&
                    behind->get_active_job()->get_ntime_start() == std::optional<uint32_t>{NTIME + 600},
                "the imported job does not carry an ntime_start past the channel's chain tip"
            );
            const auto submit_at = [&](uint32_t ntime, uint32_t n) {
                try {
                    return Outcome{
                        behind->validate_share(sv2::SubmitSharesExtended{
                            .channel_id = 1,
                            .sequence_number = n,
                            .job_id = ahead_job_id,
                            .nonce = n,
                            .ntime = ntime,
                            .version = VERSION,
                            .extranonce = repeated_byte(0x00, 20),
                        }),
                        std::nullopt,
                    };
                } catch (const ext_err::ShareValidationFailed &e) {
                    return Outcome{std::nullopt, e.error};
                }
            };
            for (uint32_t n = 0; n < 20; ++n) {
                require(
                    submit_at(NTIME + 599, n).is(Refused::kInvalid),
                    "a share below its job's ntime_start was not refused"
                );
            }
            bool accepted_at_start = false;
            for (uint32_t n = 0; n < 200 && !accepted_at_start; ++n) {
                accepted_at_start = submit_at(NTIME + 600, n).accepted.has_value();
            }
            require(accepted_at_start, "no share out of 200 was accepted at its job's ntime_start");
        }

        // A custom job's coinbase has a witness when its outputs carry a commitment, and none
        // when they do not.
        {
            const auto has_witness = [](const std::vector<uint8_t> &coinbase_prefix) {
                return coinbase_prefix.size() >= 6 && coinbase_prefix[4] == 0x00 && coinbase_prefix[5] == 0x01;
            };
            auto witnessed = extended("test", std::nullopt);
            (void)witnessed->on_set_custom_mining_job(custom_job(2));
            require(
                has_witness(witnessed->get_active_job()->get_coinbase_tx_prefix_with_bip141()),
                "the coinbase of a custom job with a witness commitment has no witness"
            );
            auto bare_custom = custom_job(2);
            bare_custom.coinbase_tx_outputs.resize(32);
            bare_custom.coinbase_tx_outputs[0] = 1;
            (void)witnessed->on_set_custom_mining_job(bare_custom);
            require(
                !has_witness(witnessed->get_active_job()->get_coinbase_tx_prefix_with_bip141()),
                "the coinbase of a custom job without a witness commitment has a witness"
            );
        }

        // The largest finite hashrate opens and updates a channel.
        {
            const float largest = std::numeric_limits<float>::max();
            auto largest_extended = extended("test", std::nullopt);
            largest_extended->update_channel(largest, std::nullopt);
            require(
                largest_extended->get_nominal_hashrate() == largest,
                "the largest finite hashrate was not taken by the extended channel"
            );
            auto largest_standard = standard("test");
            largest_standard->update_channel(largest, std::nullopt);
            require(
                largest_standard->get_nominal_hashrate() == largest,
                "the largest finite hashrate was not taken by the standard channel"
            );
            (void)sv2::Sv2StandardChannelServer::init(
                2, "test", standard_allocator->allocate_standard(), easy_target(), largest, 2, 1.0F,
                "test", std::nullopt
            );
            (void)sv2::Sv2ExtendedChannelServer::init(
                1, "test", extended_allocator->allocate_extended(20), easy_target(), largest, true,
                20, 2, 1.0F, "test", std::nullopt
            );
        }

        // An extended job hands out the merkle path of its template.
        {
            const std::vector<std::vector<uint8_t>> merkle_path = {repeated_byte(0x11, 32), repeated_byte(0x22, 32)};
            auto pathed = extended("test", std::nullopt);
            auto pathed_template = make_template(true);
            pathed_template.merkle_path = merkle_path;
            pathed->on_new_template(pathed_template, make_outputs());
            pathed->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes()));
            require(
                pathed->get_active_job()->get_merkle_path() == merkle_path,
                "an extended job does not hand out the merkle path of its template"
            );
        }

        // An expected share rate that is not one is refused when the channel is opened.
        for (const float rate : {
                 std::numeric_limits<float>::quiet_NaN(),
                 std::numeric_limits<float>::infinity(),
                 0.0F,
                 -1.0F,
             }) {
            expect_error_code<ext_err::OpenChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] {
                    (void)sv2::Sv2ExtendedChannelServer::init(
                        1, "test", extended_allocator->allocate_extended(20), easy_target(), 1.0F,
                        true, 20, 2, rate, "test", std::nullopt
                    );
                },
                "extended channel with an expected share rate that is not one"
            );
            expect_error_code<std_err::OpenChannelInvalidNominalHashrate>(
                "invalid-nominal-hashrate",
                [&] {
                    (void)sv2::Sv2StandardChannelServer::init(
                        2, "test", standard_allocator->allocate_standard(), easy_target(), 1.0F, 2,
                        rate, "test", std::nullopt
                    );
                },
                "standard channel with an expected share rate that is not one"
            );
        }

        // The coinbase of a block found on a standard channel carries the prefix of its job,
        // also after the channel was given a prefix of another length.
        {
            auto allocator_8 = sv2::Sv2ExtranonceAllocator::init({0xff}, 8, 256, 0, sv2cpp::test::random_seed());
            auto allocator_12 = sv2::Sv2ExtranonceAllocator::init({0xee}, 12, 256, 0, sv2cpp::test::random_seed());
            auto rotated = sv2::Sv2StandardChannelServer::init(
                2, "test", allocator_8->allocate_standard(), easy_target(), 1.0F, 2, 1.0F, "test",
                std::nullopt
            );
            rotated->on_new_template(make_template(true), make_outputs());
            rotated->on_set_new_prev_hash(make_set_new_prev_hash(prev_hash_bytes(), EASY_NBITS));
            const auto rotated_job_id = rotated->get_active_job()->get_job_id();
            auto job_prefix = rotated->get_extranonce_prefix();
            rotated->set_extranonce_prefix(allocator_12->allocate_standard());
            const auto channel_prefix = rotated->get_extranonce_prefix();
            require(job_prefix.size() == 8 && channel_prefix.size() == 12, "prefix lengths");
            // The prefix the channel left stays allocated while a job that uses it accepts shares.
            require_eq(
                allocator_8->allocated_count(), 1U,
                "the prefix of a live job was released when the channel left it"
            );
            std::optional<sv2::ShareValidationResult::kBlockFound> found;
            for (uint32_t n = 0; n < 200 && !found.has_value(); ++n) {
                try {
                    const auto result = rotated->validate_share(sv2::SubmitSharesStandard{
                        .channel_id = 2,
                        .sequence_number = n,
                        .job_id = rotated_job_id,
                        .nonce = n,
                        .ntime = NTIME,
                        .version = VERSION,
                    });
                    if (std::holds_alternative<sv2::ShareValidationResult::kBlockFound>(result.get_variant())) {
                        found = std::get<sv2::ShareValidationResult::kBlockFound>(result.get_variant());
                    }
                } catch (const std_err::ShareValidationFailed &) {
                }
            }
            require(found.has_value(), "no block out of 200 nonces on the standard channel");
            const auto carries = [&](const std::vector<uint8_t> &bytes) {
                return std::search(found->coinbase.begin(), found->coinbase.end(), bytes.begin(), bytes.end()) !=
                    found->coinbase.end();
            };
            job_prefix.insert(job_prefix.begin(), 8);
            require(carries(job_prefix), "the coinbase of a found block does not carry the prefix of its job");
            require(!carries(channel_prefix), "the coinbase of a found block carries the channel's new prefix");

            // The channel tells whether it remembers a share.
            const auto rotated_accounting = rotated->get_share_accounting();
            require(rotated_accounting->is_share_seen(found->share_hash), "the accepted share is not remembered");
            require(!rotated_accounting->is_share_seen(repeated_byte(0x00, 32)), "a share not given is remembered");
            require(!rotated_accounting->is_share_seen({0x01}), "a hash of another length is remembered");
            // Once that job is stale its prefix is released, and stays reserved like the one of
            // a closed channel.
            rotated->on_set_new_prev_hash(make_set_new_prev_hash(other_prev_hash_bytes(), EASY_NBITS));
            require(
                allocator_8->allocated_count() == 0 && allocator_8->reserved_count() == 1,
                "the prefix of a stale job was not released into its reservation"
            );
        }
    });
}
