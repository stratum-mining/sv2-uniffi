// The variable difficulty state, the conversions between a hashrate and a target, the merkle
// root computations, the deserialization of outputs and the stripping of BIP141 data.

#include <cmath>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <vector>

#include "test_utils.hpp"

namespace {

constexpr uint64_t SATS_AVAILABLE_IN_TEMPLATE = 5'000'000'000ULL;
constexpr uint32_t NTIME = 1746839905;
constexpr uint32_t NBITS = 503543726;
// (2^256 - 1 - 6000) / 6001, the target of 1000 H/s at 10 shares per minute, little-endian.
const std::string TARGET_1000_HS_10_SPM = "354451ff0f99bceb0a006f364451ff0f99bceb0a006f364451ff0f99bceb0a00";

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

std::vector<Bytes> merkle_path() {
    return {sv2cpp::test::repeated_byte(0x11, 32), sv2cpp::test::repeated_byte(0x22, 32)};
}

Bytes template_outputs() {
    return {
        0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
        33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
        253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
        105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
        54, 151, 78, 140, 249,
    };
}

sv2::NewTemplate make_template() {
    return sv2::NewTemplate{
        .template_id = 1,
        .future_template = true,
        .version = 536870912,
        .coinbase_tx_version = 2,
        .coinbase_prefix = sv2cpp::test::repeated_byte(0x00, 32),
        .coinbase_tx_input_sequence = 4294967295,
        .coinbase_tx_value_remaining = SATS_AVAILABLE_IN_TEMPLATE,
        .coinbase_tx_outputs_count = 1,
        .coinbase_tx_outputs = template_outputs(),
        .coinbase_tx_locktime = 0,
        .merkle_path = merkle_path(),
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

Bytes first(const Bytes &bytes, std::size_t count) {
    return Bytes(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(count));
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

} // namespace

int main() {
    return sv2cpp::test::run_test("Channel utilities test", [] {
        using namespace sv2cpp::test;
        namespace to_target_err = sv2::sv2_hash_rate_to_target_error;
        namespace input_err = sv2::sv2_input_error;
        namespace vardiff_err = sv2::sv2_vardiff_error;
        namespace merkle_err = sv2::sv2_merkle_root_error;
        namespace outputs_err = sv2::sv2_outputs_deserialization_error;
        namespace strip_err = sv2::sv2_strip_bip141_error;

        // --- the conversions between a hashrate and a target ---

        const auto target = sv2::sv2_hash_rate_to_target(1000.0, 10.0);
        require(hex(target) == TARGET_1000_HS_10_SPM, "the target of 1000 H/s at 10 shares per minute");
        require(
            sv2::sv2_hash_rate_from_target(target, 10.0) == 1000.0,
            "the hashrate of that target at 10 shares per minute"
        );
        expect_error<to_target_err::NonFiniteInput>(
            [&] { (void)sv2::sv2_hash_rate_to_target(std::numeric_limits<double>::quiet_NaN(), 10.0); },
            "target of a hashrate that is not a number"
        );
        expect_error<to_target_err::NonFiniteInput>(
            [&] { (void)sv2::sv2_hash_rate_to_target(1000.0, std::numeric_limits<double>::infinity()); },
            "target at an infinite share rate"
        );
        expect_error<to_target_err::DivisionByZero>(
            [&] { (void)sv2::sv2_hash_rate_to_target(1000.0, 0.0); }, "target at a share rate of zero"
        );
        expect_error<to_target_err::NegativeInput>(
            [&] { (void)sv2::sv2_hash_rate_to_target(-1.0, 10.0); }, "target of a negative hashrate"
        );
        expect_error<to_target_err::NegativeInput>(
            [&] { (void)sv2::sv2_hash_rate_to_target(1000.0, -1.0); }, "target at a negative share rate"
        );
        expect_error<input_err::InvalidTarget>(
            [&] { (void)sv2::sv2_hash_rate_from_target(first(target, 31), 10.0); },
            "hashrate of a target of 31 bytes"
        );
        expect_error<input_err::DivisionByZero>(
            [&] { (void)sv2::sv2_hash_rate_from_target(target, 0.0); }, "hashrate at a share rate of zero"
        );
        expect_error<input_err::DivisionByZero>(
            [&] { (void)sv2::sv2_hash_rate_from_target(target, 6001.0); }, "hashrate at a share rate past 6000"
        );
        expect_error<input_err::NegativeInput>(
            [&] { (void)sv2::sv2_hash_rate_from_target(target, -1.0); }, "hashrate at a negative share rate"
        );
        expect_error<input_err::ArithmeticOverflow>(
            [&] { (void)sv2::sv2_hash_rate_from_target(repeated_byte(0x00, 32), 10.0); },
            "hashrate of a zero target"
        );
        expect_error<input_err::ArithmeticOverflow>(
            [&] { (void)sv2::sv2_hash_rate_from_target(repeated_byte(0xff, 32), 10.0); },
            "hashrate of the highest target"
        );
        // a target of 1 at 60 shares per minute is a hashrate of 2^255, past what fits
        auto target_of_one = repeated_byte(0x00, 32);
        target_of_one[0] = 0x01;
        expect_error<input_err::ArithmeticOverflow>(
            [&] { (void)sv2::sv2_hash_rate_from_target(target_of_one, 60.0); },
            "hashrate past 128 bits"
        );

        // --- the variable difficulty state ---

        auto vardiff = sv2::Sv2VardiffState::init();
        const auto now = vardiff->last_update_timestamp();
        require(now > NTIME, "a new state does not carry the current time");
        require(vardiff->shares_since_last_update() == 0, "a new state has shares counted");
        require(vardiff->min_allowed_hashrate() == 1.0F, "the default minimum hashrate is not 1 H/s");
        require(
            sv2::Sv2VardiffState::new_with_min(5.0F)->min_allowed_hashrate() == 5.0F,
            "the minimum hashrate given is not kept"
        );
        require(
            sv2::Sv2VardiffState::new_with_min(-1.0F)->min_allowed_hashrate() == 1.0F,
            "a negative minimum hashrate does not fall back to the default"
        );
        vardiff->set_shares_since_last_update(10);
        vardiff->increment_shares_since_last_update();
        require(vardiff->shares_since_last_update() == 11, "the shares set and the one added are not counted");
        require(
            !vardiff->try_vardiff(1000.0F, target, 10.0F).has_value(),
            "an update within 15 seconds of the last one"
        );

        // 600 shares in a minute where 10 were expected: the estimate is capped at three times
        // the hashrate, and the counter is reset.
        vardiff->set_timestamp_of_last_update(now - 60);
        require(vardiff->last_update_timestamp() == now - 60, "the timestamp set is not kept");
        vardiff->set_shares_since_last_update(600);
        require(
            vardiff->try_vardiff(1000.0F, target, 10.0F) == std::optional<float>(3000.0F),
            "the estimate of a channel far above its share rate"
        );
        require(vardiff->shares_since_last_update() == 0, "an update did not reset the shares");
        require(vardiff->last_update_timestamp() >= now, "an update did not reset the timestamp");

        // No share in a minute: a third of the hashrate, and not less than the minimum.
        vardiff->set_timestamp_of_last_update(now - 60);
        require(
            vardiff->try_vardiff(300.0F, target, 10.0F) == std::optional<float>(100.0F),
            "the estimate of a channel without shares"
        );
        vardiff->set_min_allowed_hashrate(200.0F);
        require(vardiff->min_allowed_hashrate() == 200.0F, "the minimum hashrate set is not kept");
        vardiff->set_timestamp_of_last_update(now - 60);
        require(
            vardiff->try_vardiff(300.0F, target, 10.0F) == std::optional<float>(200.0F),
            "an estimate below the minimum hashrate"
        );

        // A hashrate that is not finite, or not above the minimum, is taken as the minimum,
        // and so is a minimum set to a value that is not above zero.
        for (const float unusable :
             {std::numeric_limits<float>::infinity(), std::numeric_limits<float>::quiet_NaN(), 0.0F}) {
            auto floored = sv2::Sv2VardiffState::init();
            floored->set_timestamp_of_last_update(now - 60);
            require(
                floored->try_vardiff(unusable, target, 10.0F) == std::optional<float>(1.0F),
                "the estimate from an unusable hashrate"
            );
        }
        auto floored = sv2::Sv2VardiffState::init();
        floored->set_min_allowed_hashrate(-5.0F);
        require(floored->min_allowed_hashrate() == -5.0F, "the minimum hashrate is not returned as set");
        floored->set_timestamp_of_last_update(now - 60);
        require(
            floored->try_vardiff(0.0F, target, 10.0F) == std::optional<float>(1.0F),
            "the estimate under a minimum hashrate below zero"
        );

        // A last update in the future resets the counter and updates nothing.
        vardiff->set_timestamp_of_last_update(now + 1000);
        vardiff->set_shares_since_last_update(5);
        require(
            !vardiff->try_vardiff(1000.0F, target, 10.0F).has_value(),
            "an update with the last one in the future"
        );
        require(
            vardiff->shares_since_last_update() == 0 && vardiff->last_update_timestamp() < now + 1000,
            "a last update in the future did not reset the counter"
        );
        vardiff->set_shares_since_last_update(7);
        vardiff->set_timestamp_of_last_update(1);
        vardiff->reset_counter();
        require(
            vardiff->shares_since_last_update() == 0 && vardiff->last_update_timestamp() >= now,
            "the counter was not reset"
        );
        expect_error<vardiff_err::InvalidTarget>(
            [&] { (void)vardiff->try_vardiff(1000.0F, first(target, 31), 10.0F); },
            "vardiff on a target of 31 bytes"
        );

        // --- the merkle root of a job a standard channel built ---

        auto standard_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 32, 256, 0, random_seed());
        auto standard = sv2::Sv2StandardChannelServer::init(
            2, "test", standard_allocator->allocate_standard(), max_target(), 10'000.0F, 2, 1.0F,
            "test", std::nullopt
        );
        standard->on_new_template(make_template(), make_outputs());
        standard->on_set_new_prev_hash(make_set_new_prev_hash());
        const auto standard_job = standard->get_active_job();
        const auto coinbase_tx_prefix = standard_job->get_coinbase_tx_prefix();
        const auto coinbase_tx_suffix = standard_job->get_coinbase_tx_suffix();
        const auto extranonce = standard_job->get_extranonce_prefix();
        const auto merkle_root = standard_job->get_merkle_root();
        require(
            sv2::sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, extranonce, merkle_path()) ==
                std::optional<Bytes>(merkle_root),
            "the merkle root from the coinbase is not the job's"
        );
        const auto coinbase_id = sv2::sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, extranonce, {});
        require(
            coinbase_id.has_value() && coinbase_id->size() == 32 && *coinbase_id != merkle_root,
            "no coinbase id from an empty path"
        );
        require(
            sv2::sv2_merkle_root_from_coinbase_id(*coinbase_id, merkle_path()) == merkle_root,
            "the merkle root from the coinbase id is not the job's"
        );
        require(
            sv2::sv2_merkle_root_from_coinbase_id(*coinbase_id, {}) == *coinbase_id,
            "the root of an empty path is not the coinbase id"
        );
        require(
            !sv2::sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, first(extranonce, 31), merkle_path())
                 .has_value(),
            "a merkle root from bytes that are not a transaction"
        );
        expect_error<merkle_err::InvalidCoinbaseId>(
            [&] { (void)sv2::sv2_merkle_root_from_coinbase_id(first(*coinbase_id, 31), merkle_path()); },
            "merkle root from a coinbase id of 31 bytes"
        );

        // --- the outputs of the template, and of a list ---

        const auto serialized = template_outputs();
        const Bytes script(serialized.begin() + 9, serialized.end());
        const auto from_template = sv2::sv2_deserialize_template_outputs(serialized, 1);
        require(
            from_template.size() == 1 && from_template[0].value == 0 && from_template[0].script_pubkey == script,
            "the output of the template"
        );
        require(sv2::sv2_deserialize_template_outputs({}, 0).empty(), "no outputs from a count of zero");
        expect_error<outputs_err::FailedToDeserializeOutputs>(
            [&] { (void)sv2::sv2_deserialize_template_outputs(serialized, 2); },
            "template outputs fewer than their count"
        );
        expect_error<outputs_err::FailedToDeserializeOutputs>(
            [&] { (void)sv2::sv2_deserialize_template_outputs(repeated_byte(0xff, 3), 1); },
            "template outputs from garbage"
        );
        Bytes list = {0x01};
        list.insert(list.end(), serialized.begin(), serialized.end());
        const auto listed = sv2::sv2_deserialize_outputs(list);
        require(
            listed.size() == 1 && listed[0].value == 0 && listed[0].script_pubkey == script,
            "the output of a list"
        );
        expect_error<outputs_err::FailedToDeserializeOutputs>(
            [&] { (void)sv2::sv2_deserialize_outputs(serialized); }, "a list of outputs without its count"
        );
        expect_error<outputs_err::FailedToDeserializeOutputs>(
            [&] { (void)sv2::sv2_deserialize_outputs(repeated_byte(0xff, 3)); }, "a list of outputs from garbage"
        );

        // --- the coinbase of a job an extended channel built, with and without BIP141 data ---

        auto extended_allocator = sv2::Sv2ExtranonceAllocator::init({0xff}, 22, 256, 0, random_seed());
        auto extended = sv2::Sv2ExtendedChannelServer::init(
            1, "test", extended_allocator->allocate_extended(20), max_target(), 10'000.0F, true, 20, 2, 1.0F,
            "test", 4
        );
        extended->on_new_template(make_template(), make_outputs());
        extended->on_set_new_prev_hash(make_set_new_prev_hash());
        const auto extended_job = extended->get_active_job();
        const auto with_prefix = extended_job->get_coinbase_tx_prefix_with_bip141();
        const auto with_suffix = extended_job->get_coinbase_tx_suffix_with_bip141();
        const auto without_prefix = extended_job->get_coinbase_tx_prefix_without_bip141();
        const auto without_suffix = extended_job->get_coinbase_tx_suffix_without_bip141();
        const auto stripped = sv2::sv2_try_strip_bip141(with_prefix, with_suffix);
        require(
            stripped.has_value() && stripped->coinbase_tx_prefix == without_prefix &&
                stripped->coinbase_tx_suffix == without_suffix && without_prefix != with_prefix,
            "the stripped coinbase is not the job's without BIP141 data"
        );
        require(
            !sv2::sv2_try_strip_bip141(without_prefix, without_suffix).has_value(),
            "a coinbase without BIP141 data was stripped"
        );

        const Bytes marked = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01};
        expect_error<strip_err::FailedToDeserializeCoinbaseInputs>(
            [&] { (void)sv2::sv2_try_strip_bip141({0x02, 0x00, 0x00}, with_suffix); },
            "coinbase prefix too short for a marker and flag"
        );
        expect_error<strip_err::FailedToDeserializeCoinbaseInputs>(
            [&] { (void)sv2::sv2_try_strip_bip141(first(marked, 6), with_suffix); },
            "coinbase prefix too short for an input count"
        );
        {
            std::optional<uint8_t> flag;
            try {
                (void)sv2::sv2_try_strip_bip141({0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01}, with_suffix);
            } catch (const strip_err::UnsupportedBip141Flag &e) {
                flag = e.flag;
            }
            require(flag.has_value(), "coinbase with the flag 2: expected error was not raised");
            require(*flag == 2, "the refusal of a BIP141 flag does not carry the flag");
        }
        expect_error<strip_err::UnexpectedInputCount>(
            [&] { (void)sv2::sv2_try_strip_bip141({0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02}, with_suffix); },
            "coinbase with two inputs"
        );
        expect_error<strip_err::FailedToDeserializeCoinbaseLockTime>(
            [&] { (void)sv2::sv2_try_strip_bip141(marked, repeated_byte(0x00, 3)); }, "coinbase suffix of 3 bytes"
        );
        expect_error<strip_err::FailedToDeserializeCoinbaseWitness>(
            [&] { (void)sv2::sv2_try_strip_bip141(marked, repeated_byte(0x00, 37)); }, "coinbase suffix of 37 bytes"
        );
        expect_error<strip_err::UnexpectedWitnessFraming>(
            [&] { (void)sv2::sv2_try_strip_bip141(marked, repeated_byte(0x00, 38)); },
            "coinbase suffix without a witness of one item"
        );
    });
}
