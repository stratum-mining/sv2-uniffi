#include <algorithm>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "test_utils.hpp"

namespace {

constexpr uint64_t SATS_AVAILABLE_IN_TEMPLATE = 5'000'000'000ULL;
constexpr uint32_t NTIME = 1746839905;
constexpr uint32_t NBITS = 503543726;
constexpr uint32_t VERSION = 536870912;
const std::string TAG = "Sv2/pool/miner/";

using Bytes = std::vector<uint8_t>;

Bytes prev_hash_bytes() {
    return {
        200, 53, 253, 129, 214, 31, 43, 84,
        179, 58, 58, 76, 128, 213, 24, 53,
        38, 144, 205, 88, 172, 20, 251, 22,
        217, 141, 21, 221, 21, 0, 0, 0,
    };
}

Bytes max_target() {
    auto target = sv2cpp::test::repeated_byte(0xff, 32);
    target[31] = 0x00;
    return target;
}

sv2::NewTemplate make_template(bool future, uint32_t outputs_count = 1, std::vector<Bytes> merkle_path = {}) {
    return sv2::NewTemplate{
        .template_id = 1,
        .future_template = future,
        .version = VERSION,
        .coinbase_tx_version = 2,
        .coinbase_prefix = sv2cpp::test::repeated_byte(0x00, 32),
        .coinbase_tx_input_sequence = 4294967295,
        .coinbase_tx_value_remaining = SATS_AVAILABLE_IN_TEMPLATE,
        .coinbase_tx_outputs_count = outputs_count,
        .coinbase_tx_outputs = {
            0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
            33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
            253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
            105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
            54, 151, 78, 140, 249,
        },
        .coinbase_tx_locktime = 0,
        .merkle_path = std::move(merkle_path),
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

// One output too long for a field of 64 KiB.
std::vector<sv2::TxOutput> long_outputs() {
    return {sv2::TxOutput{
        .value = SATS_AVAILABLE_IN_TEMPLATE,
        .script_pubkey = sv2cpp::test::repeated_byte(0x00, 70'000),
    }};
}

sv2::Sv2ChainTip tip(Bytes prev_hash = prev_hash_bytes()) {
    return sv2::Sv2ChainTip{.prev_hash = std::move(prev_hash), .nbits = NBITS, .ntime_start = NTIME};
}

Bytes short_prev_hash() {
    auto prev_hash = prev_hash_bytes();
    prev_hash.pop_back();
    return prev_hash;
}

sv2::Sv2PrebuiltJob prebuilt(
    const sv2::NewExtendedMiningJob &message, std::optional<Bytes> coinbase_tx_prefix = std::nullopt,
    std::vector<Bytes> merkle_path = {}
) {
    return sv2::Sv2PrebuiltJob{
        .ntime_start = std::nullopt,
        .version = message.version,
        .coinbase_tx_prefix = coinbase_tx_prefix ? *coinbase_tx_prefix : message.coinbase_tx_prefix,
        .coinbase_tx_suffix = message.coinbase_tx_suffix,
        .merkle_path = std::move(merkle_path),
    };
}

Bytes concat(std::initializer_list<Bytes> parts) {
    Bytes out;
    for (const auto &part : parts) {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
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

template <typename Variant, typename Job>
bool has_origin(const Job &job) {
    return std::holds_alternative<Variant>(job->get_job_origin().get_variant());
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Job factory test", [] {
        using namespace sv2cpp::test;
        namespace factory_err = sv2::sv2_job_factory_error;
        namespace ext_job_err = sv2::sv2_extended_job_error;
        namespace std_job_err = sv2::sv2_standard_job_error;
        namespace prefix_err = sv2::sv2_extranonce_allocator_error;
        namespace ext_err = sv2::sv2_server_extended_channel_error;
        using Origin = sv2::Sv2JobOrigin;

        const Bytes tag(TAG.begin(), TAG.end());
        const Bytes short_hash = repeated_byte(0x00, 31);

        // The tag of the factory and the scriptSig it makes.
        auto factory = sv2::Sv2JobFactory::init(true, "pool", "miner");
        require(
            factory->op_pushbytes_pool_miner_tag() == concat({{static_cast<uint8_t>(tag.size())}, tag}), "tag push"
        );
        require(factory->pool_miner_tag_size() == 16, "tag size");
        require(factory->script_sig_size(8, 32) == 57, "scriptSig size");
        require(factory->fits_script_sig_budget(32), "a scriptSig within the budget does not fit");
        require(!factory->fits_script_sig_budget(76), "a scriptSig past the budget fits");
        const uint64_t huge = uint64_t{1} << 63;
        require(factory->script_sig_size(8, huge) == huge + 25, "scriptSig size of a huge extranonce");
        require(
            factory->script_sig_size(huge / 2, huge / 2) == huge + 17, "scriptSig size of two huge sizes"
        );
        require(!factory->fits_script_sig_budget(huge), "a scriptSig of a huge extranonce fits");
        auto untagged = sv2::Sv2JobFactory::init(false, std::nullopt, std::nullopt);
        require(
            untagged->op_pushbytes_pool_miner_tag() == Bytes({0x06, 'S', 'v', '2', '/', '/', '/'}),
            "tag push without tags"
        );
        auto long_tagged = sv2::Sv2JobFactory::init(true, std::string(80, 'p'), std::nullopt);
        expect_error<factory_err::CoinbaseTxPrefixError>(
            [&] { (void)long_tagged->op_pushbytes_pool_miner_tag(); }, "tag longer than one push"
        );

        // A standard job, from a future template and under a chain tip.
        const Bytes standard_prefix = repeated_byte(0x11, 32);
        auto standard_job =
            factory->new_standard_job(1, std::nullopt, standard_prefix, make_template(true), make_outputs());
        require(standard_job->get_job_id() == 1, "the first job of a factory does not have the id 1");
        require(standard_job->is_future(), "the job of a future template is not a future job");
        require(has_origin<Origin::kNewTemplate>(standard_job), "the standard job of a template has another origin");
        require(standard_job->get_extranonce_prefix() == standard_prefix, "standard job extranonce prefix");
        require(standard_job->get_coinbase_outputs().size() == 2, "standard job coinbase outputs");
        standard_job->activate(NTIME);
        require(
            !standard_job->is_future() && standard_job->get_ntime_start() == std::optional<uint32_t>{NTIME} &&
                standard_job->get_job_message().ntime_start == std::optional<uint32_t>{NTIME},
            "the standard job was not activated"
        );
        auto tipped_standard_job =
            factory->new_standard_job(1, tip(), standard_prefix, make_template(false), make_outputs());
        require(
            tipped_standard_job->get_ntime_start() == std::optional<uint32_t>{NTIME},
            "a standard job does not carry the chain tip's ntime_start"
        );
        require(tipped_standard_job->get_job_id() == 2, "job ids are not sequential");

        // What the factory refuses.
        expect_error<factory_err::ChainTipRequired>(
            [&] {
                (void)factory->new_standard_job(
                    1, std::nullopt, standard_prefix, make_template(false), make_outputs()
                );
            },
            "template that is not a future one without a chain tip"
        );
        expect_error<factory_err::BadChainTip>(
            [&] {
                (void)factory->new_standard_job(
                    1, tip(short_prev_hash()), standard_prefix, make_template(false), make_outputs()
                );
            },
            "chain tip with a short prev_hash"
        );
        expect_error<factory_err::InvalidCoinbaseOutputsSum>(
            [&] { (void)factory->new_standard_job(1, tip(), standard_prefix, make_template(false), {}); },
            "outputs that do not add up"
        );
        expect_error<factory_err::ScriptSigSizeTooLarge>(
            [&] {
                (void)factory->new_standard_job(
                    1, tip(), repeated_byte(0x11, 60), make_template(false), make_outputs()
                );
            },
            "extranonce past the scriptSig budget"
        );
        expect_error<factory_err::DeserializeCoinbaseOutputsError>(
            [&] {
                (void)factory->new_standard_job(1, tip(), standard_prefix, make_template(false, 2), make_outputs());
            },
            "template with fewer outputs than it counts"
        );
        expect_error<factory_err::FailedToConvertMessage>(
            [&] {
                (void)factory->new_standard_job(
                    1, tip(), standard_prefix, make_template(false, 1, {short_hash}), make_outputs()
                );
            },
            "template with a short merkle path hash"
        );

        // An extended job, whose prefix is replaced, and a future one that is activated.
        const Bytes extended_prefix = {0x01, 0x02};
        auto extended_job =
            factory->new_extended_job(1, tip(), extended_prefix, make_template(false), make_outputs(), 22);
        require(has_origin<Origin::kNewTemplate>(extended_job), "the extended job of a template has another origin");
        require(
            extended_job->version_rolling_allowed(), "the extended job does not follow the factory on version rolling"
        );
        require(
            extended_job->get_ntime_start() == std::optional<uint32_t>{NTIME},
            "an extended job does not carry the chain tip's ntime_start"
        );
        {
            const auto prefix = extended_job->get_job_message().coinbase_tx_prefix;
            require(
                std::search(prefix.begin(), prefix.end(), tag.begin(), tag.end()) != prefix.end(),
                "the coinbase does not carry the tag"
            );
        }
        require(extended_job->get_extranonce_prefix() == extended_prefix, "extended job extranonce prefix");
        extended_job->set_extranonce_prefix({0xaa, 0xbb, 0xcc});
        require(
            extended_job->get_extranonce_prefix() == Bytes({0xaa, 0xbb, 0xcc}),
            "the extranonce prefix was not replaced"
        );
        auto future_job =
            factory->new_extended_job(1, std::nullopt, extended_prefix, make_template(true), make_outputs(), 22);
        require(future_job->is_future(), "the extended job of a future template is not a future job");
        future_job->activate(NTIME + 1);
        require(
            !future_job->is_future() && future_job->get_ntime_start() == std::optional<uint32_t>{NTIME + 1} &&
                future_job->get_job_message().ntime_start == std::optional<uint32_t>{NTIME + 1},
            "the extended job was not activated"
        );
        expect_error<factory_err::ScriptSigSizeTooLarge>(
            [&] {
                (void)factory->new_extended_job(1, tip(), extended_prefix, make_template(false), make_outputs(), 60);
            },
            "full extranonce past the scriptSig budget"
        );
        expect_error<factory_err::CoinbaseTxSuffixError>(
            [&] {
                (void)factory->new_extended_job(1, tip(), extended_prefix, make_template(false), long_outputs(), 22);
            },
            "coinbase too long for the job message"
        );

        // The coinbase of a template, for a DeclareMiningJob.
        const auto coinbase = factory->new_coinbase_tx_prefix_and_suffix(make_template(false), make_outputs(), 22);
        require(
            coinbase.coinbase_tx_prefix == extended_job->get_coinbase_tx_prefix_with_bip141() &&
                coinbase.coinbase_tx_suffix == extended_job->get_coinbase_tx_suffix_with_bip141(),
            "the coinbase prefix and suffix are not those of the job of the same template"
        );
        expect_error<factory_err::InvalidCoinbaseOutputsSum>(
            [&] { (void)factory->new_coinbase_tx_prefix_and_suffix(make_template(false), {}, 22); },
            "coinbase with outputs that do not add up"
        );

        // A SetCustomMiningJob from a template, and the job a pool builds from it.
        const auto new_custom = [&] {
            return factory->new_custom_job(1, 7, {0x01, 0x02}, tip(), make_template(false), make_outputs(), 22);
        };
        auto custom = new_custom();
        require(
            custom.channel_id == 1 && custom.request_id == 7 && custom.mining_job_token == Bytes({0x01, 0x02}) &&
                custom.prev_hash == prev_hash_bytes() && custom.ntime_start == NTIME && custom.nbits == NBITS,
            "the custom job does not carry what it was given"
        );
        require(
            custom.coinbase_prefix ==
                concat({repeated_byte(0x00, 32), {static_cast<uint8_t>(tag.size())}, tag, {22}}),
            "the coinbase prefix of the custom job is not the template's, the tag and the extranonce push"
        );
        expect_error<factory_err::BadToken>(
            [&] {
                (void)factory->new_custom_job(
                    1, 7, repeated_byte(0x00, 256), tip(), make_template(false), make_outputs(), 22
                );
            },
            "token longer than 255 bytes"
        );
        expect_error<factory_err::BadChainTip>(
            [&] {
                (void)factory->new_custom_job(
                    1, 7, {}, tip(short_prev_hash()), make_template(false), make_outputs(), 22
                );
            },
            "custom job under a chain tip with a short prev_hash"
        );
        expect_error<factory_err::ScriptSigSizeTooLarge>(
            [&] { (void)factory->new_custom_job(1, 7, {}, tip(), make_template(false), make_outputs(), 60); },
            "custom job with a full extranonce past the scriptSig budget"
        );
        expect_error<factory_err::InvalidCoinbaseOutputsSum>(
            [&] { (void)factory->new_custom_job(1, 7, {}, tip(), make_template(false), {}, 22); },
            "custom job with outputs that do not add up"
        );
        expect_error<factory_err::FailedToSerializeCoinbaseOutputs>(
            [&] { (void)factory->new_custom_job(1, 7, {}, tip(), make_template(false), long_outputs(), 22); },
            "custom job with outputs too long for the message"
        );
        auto custom_job = untagged->new_extended_job_from_custom_job(custom, extended_prefix, 22);
        require(has_origin<Origin::kSetCustomMiningJob>(custom_job), "the job of a custom job has another origin");
        require(
            !custom_job->is_future() && custom_job->get_ntime_start() == std::optional<uint32_t>{NTIME},
            "the job of a custom job does not carry its ntime_start"
        );
        require(
            !custom_job->version_rolling_allowed(),
            "the job of a custom job does not follow the factory on version rolling"
        );
        require(custom_job->get_coinbase_outputs().size() == 2, "custom job coinbase outputs");
        expect_error<factory_err::ScriptSigSizeTooLarge>(
            [&] { (void)untagged->new_extended_job_from_custom_job(custom, extended_prefix, 60); },
            "custom job whose coinbase prefix and extranonce pass the scriptSig budget"
        );
        custom.coinbase_tx_outputs = {0xff};
        expect_error<factory_err::DeserializeCoinbaseOutputsError>(
            [&] { (void)untagged->new_extended_job_from_custom_job(custom, extended_prefix, 22); },
            "custom job whose outputs are not outputs"
        );
        custom.prev_hash = short_prev_hash();
        expect_error<factory_err::FailedToConvertMessage>(
            [&] { (void)untagged->new_extended_job_from_custom_job(custom, extended_prefix, 22); },
            "custom job with a short prev_hash"
        );
        custom = new_custom();

        // A job from prebuilt bytes.
        auto message = extended_job->get_job_message();
        auto prebuilt_job = factory->new_extended_job_from_prebuilt_job(1, extended_prefix, prebuilt(message), 22);
        require(has_origin<Origin::kPrebuilt>(prebuilt_job), "the job of a prebuilt job has another origin");
        require(prebuilt_job->is_future(), "a prebuilt job without an ntime_start is not a future job");
        require(prebuilt_job->get_coinbase_outputs().empty(), "a prebuilt job has coinbase outputs");
        require(
            prebuilt_job->get_coinbase_tx_prefix_with_bip141() == message.coinbase_tx_prefix,
            "the bytes of a prebuilt job were not kept as given"
        );
        // A size no allocation can have is refused, where the crate would allocate it.
        expect_error<factory_err::ScriptSigSizeTooLarge>(
            [&] {
                (void)factory->new_extended_job_from_prebuilt_job(
                    1, extended_prefix, prebuilt(message), uint64_t{1} << 63
                );
            },
            "prebuilt job with a full extranonce size no allocation has"
        );
        expect_error<factory_err::InvalidPrebuiltCoinbase>(
            [&] {
                (void)factory->new_extended_job_from_prebuilt_job(
                    1, extended_prefix, prebuilt(message, Bytes{0x00}), 22
                );
            },
            "prebuilt bytes that are not a coinbase"
        );
        expect_error<factory_err::BadPrebuiltJob>(
            [&] {
                (void)factory->new_extended_job_from_prebuilt_job(
                    1, extended_prefix, prebuilt(message, std::nullopt, {short_hash}), 22
                );
            },
            "prebuilt job with a short merkle path hash"
        );

        // Jobs built from their parts.
        auto from_template = sv2::Sv2ExtendedJob::from_template(
            make_template(false), extended_prefix, make_outputs(),
            extended_job->get_coinbase_tx_prefix_with_bip141(), extended_job->get_coinbase_tx_suffix_with_bip141(),
            message
        );
        require(
            from_template->get_job_id() == extended_job->get_job_id() &&
                from_template->get_coinbase_outputs().size() == 2 &&
                from_template->get_extranonce_prefix() == extended_prefix &&
                from_template->get_coinbase_tx_prefix_with_bip141() ==
                    extended_job->get_coinbase_tx_prefix_with_bip141() &&
                has_origin<Origin::kNewTemplate>(from_template),
            "an extended job built from its parts does not carry them"
        );
        expect_error<ext_job_err::FailedToDeserializeCoinbaseOutputs>(
            [&] {
                (void)sv2::Sv2ExtendedJob::from_template(
                    make_template(false, 2), extended_prefix, make_outputs(), {}, {}, message
                );
            },
            "extended job from a template with fewer outputs than it counts"
        );
        expect_error<ext_job_err::FailedToConvertMessage>(
            [&] {
                (void)sv2::Sv2ExtendedJob::from_template(
                    make_template(false, 1, {short_hash}), extended_prefix, make_outputs(), {}, {}, message
                );
            },
            "extended job from a template with a short merkle path hash"
        );
        auto from_custom = sv2::Sv2ExtendedJob::from_custom_job(
            custom, extended_prefix, make_outputs(), {0x01}, {0x02}, custom_job->get_job_message()
        );
        require(
            has_origin<Origin::kSetCustomMiningJob>(from_custom) && from_custom->get_coinbase_outputs().size() == 1 &&
                from_custom->get_coinbase_tx_prefix_with_bip141() == Bytes({0x01}) &&
                from_custom->get_coinbase_tx_suffix_with_bip141() == Bytes({0x02}),
            "an extended job built from a custom job and its parts does not carry them"
        );
        custom.prev_hash = short_prev_hash();
        expect_error<ext_job_err::FailedToConvertMessage>(
            [&] {
                (void)sv2::Sv2ExtendedJob::from_custom_job(custom, extended_prefix, make_outputs(), {}, {}, message);
            },
            "extended job from a custom job with a short prev_hash"
        );
        auto from_prebuilt = sv2::Sv2ExtendedJob::from_prebuilt_job(extended_prefix, prebuilt_job->get_job_message());
        require(
            has_origin<Origin::kPrebuilt>(from_prebuilt) && from_prebuilt->get_coinbase_outputs().empty() &&
                from_prebuilt->get_coinbase_tx_prefix_with_bip141() == message.coinbase_tx_prefix &&
                from_prebuilt->get_coinbase_tx_suffix_with_bip141() == message.coinbase_tx_suffix,
            "an extended job built from a prebuilt message does not carry its bytes"
        );
        message.merkle_path = {short_hash};
        expect_error<ext_job_err::FailedToConvertMessage>(
            [&] { (void)sv2::Sv2ExtendedJob::from_prebuilt_job(extended_prefix, message); },
            "extended job from a message with a short merkle path hash"
        );
        auto standard_from_template = sv2::Sv2StandardJob::from_template(
            make_template(true), standard_prefix, make_outputs(), standard_job->get_coinbase_tx_prefix(),
            standard_job->get_coinbase_tx_suffix(), standard_job->get_job_message()
        );
        require(
            standard_from_template->get_merkle_root() == standard_job->get_merkle_root() &&
                standard_from_template->get_job_id() == standard_job->get_job_id() &&
                standard_from_template->get_coinbase_outputs().size() == 2 &&
                standard_from_template->get_coinbase_tx_prefix() == standard_job->get_coinbase_tx_prefix(),
            "a standard job built from its parts does not carry them"
        );
        expect_error<std_job_err::FailedToDeserializeCoinbaseOutputs>(
            [&] {
                (void)sv2::Sv2StandardJob::from_template(
                    make_template(true, 2), standard_prefix, make_outputs(), {}, {}, standard_job->get_job_message()
                );
            },
            "standard job from a template with fewer outputs than it counts"
        );
        auto standard_message = standard_job->get_job_message();
        standard_message.merkle_root = short_hash;
        expect_error<std_job_err::FailedToConvertMessage>(
            [&] {
                (void)sv2::Sv2StandardJob::from_template(
                    make_template(true), standard_prefix, make_outputs(), {}, {}, standard_message
                );
            },
            "standard job from a message with a short merkle root"
        );

        // A channel takes a job a factory built.
        auto extended_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, random_seed());
        auto standard_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 32, 256, 0, random_seed());
        const auto extended_channel = [&](const std::shared_ptr<sv2::Sv2ExtranoncePrefix> &prefix) {
            return sv2::Sv2ExtendedChannelServer::init(
                1, "test", prefix, max_target(), 10'000.0F, true, 20, 2, 1.0F, "test", 4
            );
        };
        auto channel = extended_channel(extended_allocator->allocate_extended(20));
        require(channel->get_active_job() == nullptr, "a new extended channel has an active job");
        auto group_job = factory->new_extended_job(9, tip(), {}, make_template(false), make_outputs(), 22);
        channel->on_group_channel_job(group_job);
        require(
            channel->get_active_job()->get_job_id() == group_job->get_job_id() &&
                channel->get_active_job()->get_extranonce_prefix() == channel->get_extranonce_prefix(),
            "the extended channel did not take the job of a factory"
        );
        channel->on_group_channel_job(future_job);
        require(
            channel->get_active_job()->get_job_id() == future_job->get_job_id(),
            "the extended channel did not take a job activated outside of it"
        );
        expect_error<ext_err::InvalidJobOrigin>(
            [&] { channel->on_group_channel_job(custom_job); }, "job of a custom job handed over as a group job"
        );
        auto standard = sv2::Sv2StandardChannelServer::init(
            2, "test", standard_allocator->allocate_standard(), max_target(), 10'000.0F, 2, 1.0F, "test", 4
        );
        require(standard->get_active_job() == nullptr, "a new standard channel has an active job");
        auto wide_group_job = factory->new_extended_job(9, tip(), {}, make_template(false), make_outputs(), 32);
        standard->on_group_channel_job(wide_group_job);
        require(
            standard->get_active_job()->get_job_id() == wide_group_job->get_job_id(),
            "the standard channel did not take the job of a factory"
        );

        // An allocated prefix, before and after it is converted.
        auto allocated = extended_allocator->allocate_extended(20);
        const auto local = allocated->as_bytes();
        const auto with_upstream = concat({{0xaa}, local});
        expect_error<prefix_err::PrefixIsAllocated>(
            [&] { (void)allocated->holds_allocator_slot(); }, "holds_allocator_slot on an allocated prefix"
        );
        expect_error<prefix_err::PrefixIsAllocated>(
            [&] { allocated->set_upstream_prefix({0xaa}); }, "set_upstream_prefix on an allocated prefix"
        );
        const auto allocated_count = extended_allocator->allocated_count();
        allocated->convert_to_extranonce_prefix();
        require(
            allocated->as_bytes() == local && extended_allocator->allocated_count() == allocated_count,
            "the conversion changed the prefix or its slot"
        );
        require(allocated->holds_allocator_slot(), "a converted prefix does not hold its slot");
        expect_error<prefix_err::PrefixNotAllocated>(
            [&] { allocated->convert_to_extranonce_prefix(); }, "converting a prefix twice"
        );
        allocated->set_upstream_prefix({0xaa});
        require(
            allocated->as_bytes() == with_upstream && allocated->upstream_prefix_len() == 1,
            "the upstream prefix was not put in front of the local bytes"
        );
        expect_error<prefix_err::ExceedsMaxLength>(
            [&] { allocated->set_upstream_prefix(repeated_byte(0xaa, 32)); },
            "upstream prefix that makes the prefix longer than 32 bytes"
        );
        require(allocated->as_bytes() == with_upstream, "a refused upstream prefix changed the prefix");
        expect_error<ext_err::FailedToConsumeExtranoncePrefix>(
            [&] { (void)extended_channel(allocated); }, "server channel with a converted prefix"
        );
        auto client = sv2::Sv2ExtendedChannelClient::init(
            1, "miner", allocated, max_target(), 1.0F, true, 4, std::nullopt
        );
        require(
            client->get_extranonce_prefix() == with_upstream, "a client channel did not take a converted prefix"
        );
        expect_error<prefix_err::PrefixAlreadyConsumed>(
            [&] { allocated->convert_to_extranonce_prefix(); }, "converting a prefix a channel took"
        );
        expect_error<prefix_err::PrefixAlreadyConsumed>(
            [&] { (void)allocated->holds_allocator_slot(); }, "holds_allocator_slot on a prefix a channel took"
        );
        expect_error<prefix_err::PrefixAlreadyConsumed>(
            [&] { allocated->set_upstream_prefix({0xaa}); }, "set_upstream_prefix on a prefix a channel took"
        );

        // A converted prefix whose allocator is gone.
        auto orphan_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, random_seed());
        auto orphan = orphan_allocator->allocate_extended(20);
        orphan->convert_to_extranonce_prefix();
        require(orphan->holds_allocator_slot(), "a converted prefix does not hold its slot");
        orphan_allocator.reset();
        require(!orphan->holds_allocator_slot(), "a prefix holds a slot in an allocator that is gone");

        // A prefix from the wire.
        auto wire = sv2::Sv2ExtranoncePrefix::from_wire({0x01, 0x02});
        require(!wire->holds_allocator_slot(), "a prefix from the wire holds a slot");
        expect_error<prefix_err::PrefixNotAllocated>(
            [&] { wire->convert_to_extranonce_prefix(); }, "converting a prefix from the wire"
        );
        wire->set_upstream_prefix({0x09});
        require(
            wire->as_bytes() == Bytes({0x09}) && wire->upstream_prefix_len() == 1,
            "a prefix from the wire was not replaced as a whole"
        );
        expect_error<prefix_err::ExceedsMaxLength>(
            [&] { wire->set_upstream_prefix(repeated_byte(0x09, 33)); }, "upstream prefix longer than 32 bytes"
        );
    });
}
