/*
 * Example of how a Stratum v2 Mining Client keeps the state of an Extended Channel.
 *
 * Please note that the context is highly over-simplified, and reading this example should not
 * replace a good understanding of the Sv2 protocol.
 *
 * The client opens a channel, receives a future job and the SetNewPrevHash that activates it,
 * and validates its shares before it sends them upstream. The upstream is a server channel in
 * the same process here, so the example runs on its own: in a real client, the messages come
 * decoded from the connection.
 */

#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <variant>
#include <vector>

#include "example_utils.hpp"
#include "sv2.hpp"

namespace {

using sv2cpp::example::bytes_from_hex;

constexpr std::uint32_t CHANNEL_ID = 1;
constexpr std::uint16_t ROLLABLE_EXTRANONCE_SIZE = 8;
constexpr std::uint32_t NTIME = 1754401525;
constexpr std::uint32_t NBITS = 503543726;
constexpr std::uint32_t VERSION = 536870912;

// A target half of all hashes meet, so the example finds shares at once.
std::vector<std::uint8_t> target() {
    auto bytes = sv2cpp::example::repeated_byte(0xff, 32);
    bytes[31] = 0x7f;
    return bytes;
}

std::vector<std::uint8_t> prev_hash() {
    return bytes_from_hex("809F529E2C93330426149012CB31AB5A83D5E59F7D089EE41DCD9F4174010000");
}

struct Upstream {
    // The allocator is kept for as long as the server channel lives.
    std::shared_ptr<sv2::Sv2ExtranonceAllocator> allocator;
    std::shared_ptr<sv2::Sv2ExtendedChannelServer> server;
};

// The server side of the channel, with a future job.
Upstream upstream_channel() {
    auto allocator = sv2::Sv2ExtranonceAllocator::init({0x01}, 12, 256, 0, sv2cpp::example::random_seed());
    auto server = sv2::Sv2ExtendedChannelServer::init(
        CHANNEL_ID,
        "miner",
        allocator->allocate_extended(ROLLABLE_EXTRANONCE_SIZE),
        target(),
        1.0F,
        true,
        ROLLABLE_EXTRANONCE_SIZE,
        1,
        1.0F,
        "pool",
        std::nullopt
    );
    server->set_target(target());
    server->on_new_template(
        sv2::NewTemplate{
            .template_id = 1,
            .future_template = true,
            .version = VERSION,
            .coinbase_tx_version = 2,
            .coinbase_prefix = bytes_from_hex("022c0700"),
            .coinbase_tx_input_sequence = 4294967294,
            .coinbase_tx_value_remaining = 5000000000ULL,
            .coinbase_tx_outputs_count = 1,
            .coinbase_tx_outputs = bytes_from_hex(
                "0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9"
            ),
            .coinbase_tx_locktime = 1835,
            .merkle_path = {},
        },
        {sv2::TxOutput{
            .value = 5000000000ULL,
            .script_pubkey = bytes_from_hex("0014ebe1b7dcc293ccaa0ee743a86f89df8258c208fc"),
        }}
    );
    return Upstream{.allocator = allocator, .server = server};
}

} // namespace

int main() {
    try {
        std::cout << "Stratum v2 Extended Channel Client Example" << std::endl;

        const auto upstream = upstream_channel();
        const auto &server = upstream.server;

        // OpenExtendedMiningChannel.Success carries the channel id, the target, the extranonce
        // prefix and the size of the extranonce the client rolls.
        auto client = sv2::Sv2ExtendedChannelClient::init(
            CHANNEL_ID,
            "miner",
            sv2::Sv2ExtranoncePrefix::from_wire(server->get_extranonce_prefix()),
            server->get_target(),
            1.0F,
            true,
            server->get_rollable_extranonce_size(),
            std::nullopt
        );

        // NewExtendedMiningJob without an ntime_start: a future job.
        const std::uint32_t job_id = server->get_future_job_id_from_template_id(1).value();
        client->on_new_extended_mining_job(server->get_future_job(job_id)->get_job_message());
        std::cout << "future jobs: " << client->get_future_jobs_count() << std::endl;

        // SetNewPrevHash activates it.
        server->on_set_new_prev_hash(sv2::SetNewPrevHashTemplateDistribution{
            .template_id = 1,
            .prev_hash = prev_hash(),
            .ntime_start = NTIME,
            .nbits = NBITS,
            .target = sv2cpp::example::repeated_byte(0x00, 32),
        });
        client->on_set_new_prev_hash(sv2::SetNewPrevHashMining{
            .channel_id = CHANNEL_ID,
            .job_id = job_id,
            .prev_hash = prev_hash(),
            .ntime_start = NTIME,
            .nbits = NBITS,
        });
        std::cout << "active job: " << client->get_active_job().value().job_message.job_id << std::endl;

        // The miner tries nonces; only a share the channel validates is sent upstream.
        bool validated = false;
        for (std::uint32_t nonce = 0; nonce < 1000 && !validated; ++nonce) {
            const sv2::SubmitSharesExtended share{
                .channel_id = CHANNEL_ID,
                .sequence_number = nonce,
                .job_id = job_id,
                .nonce = nonce,
                .ntime = NTIME,
                .version = VERSION,
                .extranonce = sv2cpp::example::repeated_byte(0x00, ROLLABLE_EXTRANONCE_SIZE),
            };
            std::optional<sv2::Sv2ClientShareValidationResult> result;
            try {
                result = client->validate_share(share);
            } catch (const sv2::sv2_client_extended_channel_error::ShareValidationFailed &) {
                continue;
            }
            if (std::holds_alternative<sv2::Sv2ClientShareValidationResult::kBlockFound>(result->get_variant())) {
                std::cout << "block found" << std::endl;
            }
            const auto share_hash = std::visit(
                [](const auto &variant) { return variant.share_hash; }, result->get_variant()
            );
            std::cout << "share " << nonce << " validated: " << sv2cpp::example::hex(share_hash) << std::endl;

            // The upstream accepts it and answers with SubmitShares.Success, which the client
            // reports to the channel.
            (void)server->validate_share(share);
            const auto accounting = server->get_share_accounting();
            client->on_share_acknowledgement(
                accounting->get_last_batch_accepted(), accounting->get_last_batch_work_sum()
            );
            validated = true;
        }
        if (!validated) {
            throw std::runtime_error("no share out of 1000 was validated");
        }

        const auto accounting = client->get_share_accounting();
        std::cout
            << "validated: " << accounting->get_validated_shares()
            << ", acknowledged: " << accounting->get_acknowledged_shares()
            << std::endl;
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "Example failed: " << error.what() << std::endl;
        return 1;
    } catch (...) {
        std::cerr << "Example failed with an unknown error" << std::endl;
        return 1;
    }
}
