#include <functional>
#include <iostream>
#include <vector>

#include "test_utils.hpp"

int main() {
    return sv2cpp::test::run_test("Extranonce allocator test", [] {
        using namespace sv2cpp::test;

        constexpr uint32_t max_channels = 256;
        const std::vector<uint8_t> local_prefix_bytes = {0xff};
        constexpr uint32_t client_search_space_bytes = 8;

        const auto local_index_bytes = sv2::sv2_extranonce_bytes_needed(max_channels);
        const auto total_extranonce_len =
            static_cast<uint32_t>(local_prefix_bytes.size()) +
            local_index_bytes +
            client_search_space_bytes;

        require_eq(
            local_index_bytes,
            1U,
            "sv2_extranonce_bytes_needed returned unexpected local index length"
        );

        auto allocator = sv2::Sv2ExtranonceAllocator::init(
            local_prefix_bytes,
            total_extranonce_len,
            max_channels,
            0,
            sv2cpp::test::random_seed()
        );

        require(allocator != nullptr, "Sv2ExtranonceAllocator::init returned null");

        const auto extended_prefix_a = allocator->allocate_extended(4);

        require(
            extended_prefix_a != nullptr,
            "allocate_extended returned null for first extended prefix"
        );
        require_eq(
            extended_prefix_a->len(),
            static_cast<uint32_t>(local_prefix_bytes.size()) + local_index_bytes,
            "extended prefix length was not local_prefix_len + local_index_len"
        );
        require_eq(
            allocator->rollable_extranonce_size(),
            client_search_space_bytes,
            "allocator rollable extranonce size was unexpected"
        );
        require_eq(
            allocator->local_prefix_len(),
            static_cast<uint32_t>(local_prefix_bytes.size()),
            "allocator local prefix length was unexpected"
        );
        require_eq(
            allocator->local_index_len(),
            local_index_bytes,
            "allocator local index length was unexpected"
        );
        require_eq(
            allocator->full_prefix_len(),
            static_cast<uint32_t>(local_prefix_bytes.size()) + local_index_bytes,
            "allocator full prefix length was unexpected"
        );
        require_eq(
            allocator->total_extranonce_len(),
            total_extranonce_len,
            "allocator total extranonce length was unexpected"
        );
        require_eq(
            allocator->max_channels(),
            max_channels,
            "allocator max channel count was unexpected"
        );
        require_eq(
            allocator->allocated_count(),
            1U,
            "allocator allocated count was not incremented after first allocation"
        );

        bool invalid_rollable_size_failed = false;

        try {
            (void)allocator->allocate_extended(client_search_space_bytes + 1);
        } catch (const sv2::Sv2ExtranonceAllocatorError &) {
            invalid_rollable_size_failed = true;
        }

        require(
            invalid_rollable_size_failed,
            "allocate_extended accepted a min_rollable_size larger than the available client search space"
        );

        const auto extended_prefix_b = allocator->allocate_extended(4);

        require(
            extended_prefix_b != nullptr,
            "allocate_extended returned null for second extended prefix"
        );
        require_ne(
            extended_prefix_a->as_bytes(),
            extended_prefix_b->as_bytes(),
            "two extended allocations produced the same prefix bytes"
        );

        const auto standard_prefix = allocator->allocate_standard();

        require(
            standard_prefix != nullptr,
            "allocate_standard returned null"
        );
        require_eq(
            standard_prefix->len(),
            total_extranonce_len,
            "standard prefix length did not match total extranonce length"
        );
        require_ne(
            standard_prefix->as_bytes(),
            extended_prefix_a->as_bytes(),
            "standard allocation produced the same bytes as the first extended allocation"
        );
        require_ne(
            standard_prefix->as_bytes(),
            extended_prefix_b->as_bytes(),
            "standard allocation produced the same bytes as the second extended allocation"
        );
        require_eq(
            allocator->allocated_count(),
            3U,
            "allocator allocated count did not match successful allocations"
        );

        // The upstream's bytes go in front of the local layout, which keeps its sizes.
        allocator->set_upstream_prefix({0x01, 0x02});
        require_eq(
            allocator->total_extranonce_len(),
            total_extranonce_len + 2,
            "upstream prefix did not grow the total extranonce length"
        );
        require_eq(
            allocator->rollable_extranonce_size(),
            client_search_space_bytes,
            "upstream prefix changed the rollable extranonce size"
        );
        const auto after_upstream = allocator->allocate_standard()->as_bytes();
        require(
            after_upstream.size() >= 2 && after_upstream[0] == 0x01 && after_upstream[1] == 0x02,
            "a prefix allocated below an upstream does not start with its bytes"
        );
        bool long_upstream_prefix_failed = false;
        try {
            allocator->set_upstream_prefix(sv2cpp::test::repeated_byte(0x00, 32));
        } catch (const sv2::sv2_extranonce_allocator_error::ExceedsMaxLength &) {
            long_upstream_prefix_failed = true;
        }
        require(long_upstream_prefix_failed, "an upstream prefix past 32 bytes was accepted");
        require_eq(
            allocator->total_extranonce_len(),
            total_extranonce_len + 2,
            "a refused upstream prefix changed the total extranonce length"
        );

        // An allocator below an upstream starts every prefix with the upstream's bytes.
        auto below = sv2::Sv2ExtranonceAllocator::from_upstream_prefix(
            {0x01, 0x02, 0x03}, {0xbb}, 16, 256, 0,
            sv2cpp::test::random_seed()
        );
        require(below->upstream_prefix() == std::vector<uint8_t>({0x01, 0x02, 0x03}), "upstream prefix");
        require_eq(below->upstream_prefix_len(), 3U, "upstream prefix length");
        require(below->local_prefix() == std::vector<uint8_t>({0xbb}), "local prefix");
        require(allocator->local_prefix() == local_prefix_bytes, "local prefix of the first allocator");
        require(allocator->upstream_prefix() == std::vector<uint8_t>({0x01, 0x02}), "upstream prefix set later");
        const auto below_allocated = below->allocate_extended(4);
        require_eq(below_allocated->upstream_prefix_len(), 3U, "upstream prefix length of a prefix");
        require_eq(extended_prefix_a->upstream_prefix_len(), 0U, "upstream prefix length without an upstream");
        const auto below_prefix = below_allocated->as_bytes();
        require(
            std::vector<uint8_t>(below_prefix.begin(), below_prefix.begin() + 4) ==
                std::vector<uint8_t>({0x01, 0x02, 0x03, 0xbb}),
            "a prefix below an upstream does not start with the upstream's bytes"
        );

        // The seed is 16 bytes.
        bool short_seed_failed = false;
        try {
            (void)sv2::Sv2ExtranonceAllocator::init({0xaa}, 12, 1, 2, {0x01, 0x02});
        } catch (const sv2::sv2_extranonce_allocator_error::InvalidSeed &) {
            short_seed_failed = true;
        }
        require(short_seed_failed, "a seed that is not 16 bytes was accepted");

        // Each prefix carries random_len bytes of its own.
        auto single = sv2::Sv2ExtranonceAllocator::init({0xaa}, 12, 1, 2, sv2cpp::test::random_seed());
        require_eq(single->random_len(), uint8_t{2}, "random_len was unexpected");
        require_eq(
            single->full_prefix_len(),
            1U + single->local_index_len() + 2U,
            "full prefix length does not count the random bytes"
        );

        // A dropped prefix stays reserved until the allocator has moved past every prev_hash
        // it was tracking when the prefix was dropped.
        auto prefix = single->allocate_standard();
        require_eq(single->allocated_count(), 1U, "allocated_count after allocation");
        require_eq(single->reserved_count(), 0U, "reserved_count after allocation");
        prefix.reset();
        require_eq(single->allocated_count(), 0U, "allocated_count after drop");
        require_eq(single->reserved_count(), 1U, "reserved_count after drop");
        // The first prev_hash told is the one the prefix was dropped under, and the allocator
        // tracks it for as long as it is the current one or one of the 3 left before it.
        for (uint8_t i = 1; i <= 4; ++i) {
            single->set_prev_hash(sv2cpp::test::repeated_byte(i, 32));
            require_eq(single->reserved_count(), 1U, "prefix released while its prev_hash is tracked");
            bool exhausted = false;
            try {
                (void)single->allocate_standard();
            } catch (const sv2::sv2_extranonce_allocator_error::CapacityExhausted &) {
                exhausted = true;
            }
            require(exhausted, "a reserved prefix was allocated again");
        }
        single->set_prev_hash(sv2cpp::test::repeated_byte(5, 32));
        require_eq(single->reserved_count(), 0U, "prefix still reserved after its prev_hash was forgotten");
        require(single->allocate_standard() != nullptr, "released prefix was not allocated");

        bool short_prev_hash_failed = false;
        try {
            single->set_prev_hash({0x00});
        } catch (const sv2::sv2_extranonce_allocator_error::InvalidPrevHash &) {
            short_prev_hash_failed = true;
        }
        require(short_prev_hash_failed, "a short prev_hash was accepted");
    });
}