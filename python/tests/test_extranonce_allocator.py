"""
Extranonce allocator tests for sv2-uniffi.

Tests that verify allocator-backed extranonce prefix functionality.
"""

import os
import traceback


def test_extranonce_allocator():
    """Test extranonce allocator functionality."""
    try:
        from sv2 import (
            Sv2ExtranonceAllocator,
            Sv2ExtranonceAllocatorError,
            sv2_extranonce_bytes_needed,
        )

        max_channels = 256
        local_prefix_bytes = b"\xff"
        client_search_space_bytes = 8
        total_extranonce_len = (
            len(local_prefix_bytes)
            + sv2_extranonce_bytes_needed(max_channels)
            + client_search_space_bytes
        )

        allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=local_prefix_bytes,
            total_extranonce_len=total_extranonce_len,
            max_channels=max_channels,
            random_len=0,
            seed=os.urandom(16),
        )

        extended_prefix_a = allocator.allocate_extended(min_rollable_size=4)
        assert extended_prefix_a.len() == len(local_prefix_bytes) + 1
        assert allocator.rollable_extranonce_size() == client_search_space_bytes
        assert allocator.local_prefix_len() == len(local_prefix_bytes)
        assert allocator.local_index_len() == sv2_extranonce_bytes_needed(max_channels)
        assert allocator.full_prefix_len() == len(local_prefix_bytes) + 1

        failed = False
        try:
            allocator.allocate_extended(min_rollable_size=client_search_space_bytes + 1)
        except Exception:
            failed = True
        assert failed

        extended_prefix_b = allocator.allocate_extended(min_rollable_size=4)
        assert extended_prefix_a.as_bytes() != extended_prefix_b.as_bytes()

        standard_prefix = allocator.allocate_standard()
        assert standard_prefix.len() == total_extranonce_len
        assert standard_prefix.as_bytes() != extended_prefix_a.as_bytes()

        # the upstream's bytes go in front of the local layout, which keeps its sizes
        allocator.set_upstream_prefix(b"\x01\x02")
        assert allocator.total_extranonce_len() == total_extranonce_len + 2
        assert allocator.rollable_extranonce_size() == client_search_space_bytes
        assert allocator.allocate_standard().as_bytes()[:2] == b"\x01\x02"
        try:
            allocator.set_upstream_prefix(b"\x00" * 32)
            raise Exception("an upstream prefix past 32 bytes was accepted")
        except Sv2ExtranonceAllocatorError.ExceedsMaxLength:
            pass
        assert allocator.total_extranonce_len() == total_extranonce_len + 2

        # an allocator below an upstream starts every prefix with the upstream's bytes
        below = Sv2ExtranonceAllocator.from_upstream_prefix(
            upstream_prefix_bytes=b"\x01\x02\x03",
            local_prefix_bytes=b"\xbb",
            total_extranonce_len=16,
            max_channels=256,
            random_len=0,
            seed=os.urandom(16),
        )
        assert below.upstream_prefix() == b"\x01\x02\x03"
        assert below.upstream_prefix_len() == 3
        assert below.local_prefix() == b"\xbb"
        assert allocator.local_prefix() == local_prefix_bytes
        assert allocator.upstream_prefix() == b"\x01\x02"
        below_prefix = below.allocate_extended(min_rollable_size=4)
        assert below_prefix.as_bytes()[:4] == b"\x01\x02\x03\xbb"
        assert below_prefix.upstream_prefix_len() == 3
        assert extended_prefix_a.upstream_prefix_len() == 0
        assert below.full_prefix_len() == 3 + 1 + below.local_index_len()

        # the seed is 16 bytes
        try:
            Sv2ExtranonceAllocator(
                local_prefix_bytes=b"\xaa",
                total_extranonce_len=12,
                max_channels=1,
                random_len=2,
                seed=b"short",
            )
            raise Exception("a seed that is not 16 bytes was accepted")
        except Sv2ExtranonceAllocatorError.InvalidSeed:
            pass

        # each prefix carries random_len bytes of its own
        single = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xaa",
            total_extranonce_len=12,
            max_channels=1,
            random_len=2,
            seed=os.urandom(16),
        )
        assert single.random_len() == 2
        assert single.full_prefix_len() == 1 + single.local_index_len() + 2

        # a dropped prefix stays reserved until the allocator has moved past every prev_hash
        # it was tracking when the prefix was dropped
        prefix = single.allocate_standard()
        assert (single.allocated_count(), single.reserved_count()) == (1, 0)
        del prefix
        assert (single.allocated_count(), single.reserved_count()) == (0, 1)
        # the first prev_hash told is the one the prefix was dropped under, and the allocator
        # tracks it for as long as it is the current one or one of the 3 left before it
        for i in range(1, 5):
            single.set_prev_hash(bytes([i]) * 32)
            assert single.reserved_count() == 1
            try:
                single.allocate_standard()
                raise Exception("a reserved prefix was allocated again")
            except Sv2ExtranonceAllocatorError.CapacityExhausted:
                pass
        single.set_prev_hash(bytes([5]) * 32)
        assert single.reserved_count() == 0
        assert single.allocate_standard() is not None

        try:
            single.set_prev_hash(b"\x00")
            raise Exception("a short prev_hash was accepted")
        except Sv2ExtranonceAllocatorError.InvalidPrevHash:
            pass

        return True

    except Exception as e:
        print(f"Extranonce allocator test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_extranonce_allocator()
    if success:
        print("Extranonce allocator test passed")
    else:
        print("Extranonce allocator test failed")
