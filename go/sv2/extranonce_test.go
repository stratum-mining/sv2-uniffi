package sv2_test

import (
	"bytes"
	"errors"
	"runtime"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestExtranonceAllocator(t *testing.T) {
	const maxChannels = uint32(256)
	localPrefixBytes := []byte{0xff}
	const clientSearchBytes = uint32(8)

	localIndexBytes := sv2.Sv2ExtranonceBytesNeeded(maxChannels)
	if localIndexBytes != 1 {
		t.Fatalf("Sv2ExtranonceBytesNeeded(%d) = %d, want 1", maxChannels, localIndexBytes)
	}

	totalExtranonceLen := uint32(len(localPrefixBytes)) + localIndexBytes + clientSearchBytes

	allocator, err := sv2.NewSv2ExtranonceAllocator(localPrefixBytes, totalExtranonceLen, maxChannels, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	extendedPrefixA, err := allocator.AllocateExtended(4)
	if err != nil {
		t.Fatalf("AllocateExtended(A) failed: %v", err)
	}
	defer extendedPrefixA.Destroy()

	lenA, err := extendedPrefixA.Len()
	if err != nil {
		t.Fatalf("extendedPrefixA.Len failed: %v", err)
	}
	expectedPrefixLen := uint32(len(localPrefixBytes)) + localIndexBytes
	if lenA != expectedPrefixLen {
		t.Fatalf("extendedPrefixA.Len() = %d, want %d", lenA, expectedPrefixLen)
	}

	if got, err := allocator.RollableExtranonceSize(); err != nil || got != clientSearchBytes {
		t.Fatalf("RollableExtranonceSize() = (%d, %v), want (%d, nil)", got, err, clientSearchBytes)
	}
	if got, err := allocator.LocalPrefixLen(); err != nil || got != uint32(len(localPrefixBytes)) {
		t.Fatalf("LocalPrefixLen() = (%d, %v), want (%d, nil)", got, err, len(localPrefixBytes))
	}
	if got, err := allocator.LocalIndexLen(); err != nil || got != localIndexBytes {
		t.Fatalf("LocalIndexLen() = (%d, %v), want (%d, nil)", got, err, localIndexBytes)
	}
	if got, err := allocator.FullPrefixLen(); err != nil || got != expectedPrefixLen {
		t.Fatalf("FullPrefixLen() = (%d, %v), want (%d, nil)", got, err, expectedPrefixLen)
	}
	if got, err := allocator.TotalExtranonceLen(); err != nil || got != totalExtranonceLen {
		t.Fatalf("TotalExtranonceLen() = (%d, %v), want (%d, nil)", got, err, totalExtranonceLen)
	}
	if got, err := allocator.MaxChannels(); err != nil || got != maxChannels {
		t.Fatalf("MaxChannels() = (%d, %v), want (%d, nil)", got, err, maxChannels)
	}
	if got, err := allocator.AllocatedCount(); err != nil || got != 1 {
		t.Fatalf("AllocatedCount() = (%d, %v), want (1, nil)", got, err)
	}

	if _, err := allocator.AllocateExtended(clientSearchBytes + 1); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorInvalidRollableSize) {
		t.Fatalf("expected ErrSv2ExtranonceAllocatorErrorInvalidRollableSize, got %v", err)
	}

	extendedPrefixB, err := allocator.AllocateExtended(4)
	if err != nil {
		t.Fatalf("AllocateExtended(B) failed: %v", err)
	}
	defer extendedPrefixB.Destroy()

	bytesA, err := extendedPrefixA.AsBytes()
	if err != nil {
		t.Fatalf("extendedPrefixA.AsBytes failed: %v", err)
	}
	bytesB, err := extendedPrefixB.AsBytes()
	if err != nil {
		t.Fatalf("extendedPrefixB.AsBytes failed: %v", err)
	}
	if bytes.Equal(bytesA, bytesB) {
		t.Fatalf("two extended allocations produced identical prefix bytes: %x", bytesA)
	}

	standardPrefix, err := allocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer standardPrefix.Destroy()

	stdLen, err := standardPrefix.Len()
	if err != nil || stdLen != totalExtranonceLen {
		t.Fatalf("standardPrefix.Len() = (%d, %v), want (%d, nil)", stdLen, err, totalExtranonceLen)
	}
	stdBytes, err := standardPrefix.AsBytes()
	if err != nil {
		t.Fatalf("standardPrefix.AsBytes failed: %v", err)
	}
	if bytes.Equal(stdBytes, bytesA) || bytes.Equal(stdBytes, bytesB) {
		t.Fatalf("standard prefix collided with an extended prefix: %x", stdBytes)
	}

	if got, err := allocator.AllocatedCount(); err != nil || got != 3 {
		t.Fatalf("AllocatedCount() = (%d, %v), want (3, nil)", got, err)
	}
}

func TestChannelSlotReleasedOnceItsPrevHashesAreForgotten(t *testing.T) {
	// Capacity of 1 channel: a second allocation succeeds only once the slot is released.
	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xaa}, 22, 1, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	prefix, err := allocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	// Calling prefix.Destroy() after NewSv2ExtendedChannelServer consumes it must remain a safe no-op.
	defer prefix.Destroy()

	channel, err := sv2.NewSv2ExtendedChannelServer(
		1,
		"worker-1",
		prefix,
		repeatedByte(0xff, 32),
		10_000.0,
		true,
		20,
		1,
		1.0,
		"pool",
		nil,
	)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer failed: %v", err)
	}

	// Prefix handle was consumed by channel creation.
	if _, err := prefix.AsBytes(); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed) {
		t.Fatalf("expected PrefixAlreadyConsumed on consumed handle, got %v", err)
	}

	// Even across forced GC cycles, holding a reference to the closed channel keeps
	// its extranonce slot reserved under the current chain tip.
	runtime.GC()
	if _, err := allocator.AllocateExtended(20); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorCapacityExhausted) {
		t.Fatalf("expected CapacityExhausted while channel handle is retained, got %v", err)
	}
	runtime.KeepAlive(channel)

	// Destroy() drops the channel's prefix without waiting for Go GC, but its slot stays
	// reserved: shares may have been accepted on it under the prev_hashes still tracked.
	channel.Destroy()
	if got, err := allocator.AllocatedCount(); err != nil || got != 0 {
		t.Fatalf("AllocatedCount() after channel.Destroy() = (%d, %v), want (0, nil)", got, err)
	}
	if _, err := allocator.AllocateExtended(20); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorCapacityExhausted) {
		t.Fatalf("expected CapacityExhausted while the slot is reserved, got %v", err)
	}
	if got, err := allocator.ReservedCount(); err != nil || got != 1 {
		t.Fatalf("ReservedCount() after channel.Destroy() = (%d, %v), want (1, nil)", got, err)
	}

	// The first prev_hash told is the one the prefix was dropped under, and the allocator
	// tracks it for as long as it is the current one or one of the 3 left before it.
	for i := byte(1); i <= 4; i++ {
		if err := allocator.SetPrevHash(repeatedByte(i, 32)); err != nil {
			t.Fatalf("SetPrevHash failed: %v", err)
		}
		if got, err := allocator.ReservedCount(); err != nil || got != 1 {
			t.Fatalf("ReservedCount() after prev_hash %d = (%d, %v), want (1, nil)", i, got, err)
		}
		if _, err := allocator.AllocateExtended(20); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorCapacityExhausted) {
			t.Fatalf("expected CapacityExhausted after prev_hash %d, got %v", i, err)
		}
	}
	if err := allocator.SetPrevHash(repeatedByte(5, 32)); err != nil {
		t.Fatalf("SetPrevHash failed: %v", err)
	}
	if got, err := allocator.ReservedCount(); err != nil || got != 0 {
		t.Fatalf("ReservedCount() after prev_hash 5 = (%d, %v), want (0, nil)", got, err)
	}
	reallocated, err := allocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended after the slot was released failed: %v", err)
	}
	reallocated.Destroy()

	if err := allocator.SetPrevHash([]byte{0x00}); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorInvalidPrevHash) {
		t.Fatalf("expected InvalidPrevHash for a short prev_hash, got %v", err)
	}
}

func TestAllocatorRandomBytesAndUpstreamPrefix(t *testing.T) {
	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xaa}, 12, 256, 2, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	if got, err := allocator.RandomLen(); err != nil || got != 2 {
		t.Fatalf("RandomLen() = (%d, %v), want (2, nil)", got, err)
	}
	indexLen, err := allocator.LocalIndexLen()
	if err != nil {
		t.Fatalf("LocalIndexLen failed: %v", err)
	}
	if got, err := allocator.FullPrefixLen(); err != nil || got != 1+indexLen+2 {
		t.Fatalf("FullPrefixLen() = (%d, %v), want (%d, nil)", got, err, 1+indexLen+2)
	}

	// The upstream's bytes go in front of the local layout, which keeps its sizes.
	rollable, err := allocator.RollableExtranonceSize()
	if err != nil {
		t.Fatalf("RollableExtranonceSize failed: %v", err)
	}
	before, err := allocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer before.Destroy()
	if got, err := before.UpstreamPrefixLen(); err != nil || got != 0 {
		t.Fatalf("UpstreamPrefixLen() of a prefix with no upstream = (%d, %v), want (0, nil)", got, err)
	}
	if err := allocator.SetUpstreamPrefix([]byte{0x01, 0x02}); err != nil {
		t.Fatalf("SetUpstreamPrefix failed: %v", err)
	}
	if got, err := allocator.UpstreamPrefix(); err != nil || !bytes.Equal(got, []byte{0x01, 0x02}) {
		t.Fatalf("UpstreamPrefix() = (%x, %v), want 0102", got, err)
	}
	if got, err := allocator.LocalPrefix(); err != nil || !bytes.Equal(got, []byte{0xaa}) {
		t.Fatalf("LocalPrefix() = (%x, %v), want aa", got, err)
	}
	if got, err := allocator.TotalExtranonceLen(); err != nil || got != 14 {
		t.Fatalf("TotalExtranonceLen() = (%d, %v), want (14, nil)", got, err)
	}
	if got, err := allocator.RollableExtranonceSize(); err != nil || got != rollable {
		t.Fatalf("RollableExtranonceSize() = (%d, %v), want (%d, nil)", got, err, rollable)
	}
	prefix, err := allocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer prefix.Destroy()
	if got, err := prefix.AsBytes(); err != nil || !bytes.HasPrefix(got, []byte{0x01, 0x02}) {
		t.Fatalf("prefix = (%x, %v), want the upstream prefix first", got, err)
	}
	if err := allocator.SetUpstreamPrefix(repeatedByte(0x00, 32)); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorExceedsMaxLength) {
		t.Fatalf("expected ExceedsMaxLength for an upstream prefix past 32 bytes, got %v", err)
	}
	if got, err := allocator.TotalExtranonceLen(); err != nil || got != 14 {
		t.Fatalf("TotalExtranonceLen() after a refused upstream prefix = (%d, %v), want (14, nil)", got, err)
	}
}

func TestAllocatorBelowAnUpstream(t *testing.T) {
	// An allocator below an upstream starts every prefix with the upstream's bytes.
	below, err := sv2.Sv2ExtranonceAllocatorFromUpstreamPrefix([]byte{0x01, 0x02, 0x03}, []byte{0xbb}, 16, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("Sv2ExtranonceAllocatorFromUpstreamPrefix failed: %v", err)
	}
	defer below.Destroy()
	if got, err := below.UpstreamPrefix(); err != nil || !bytes.Equal(got, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("UpstreamPrefix() = (%x, %v), want 010203", got, err)
	}
	if got, err := below.UpstreamPrefixLen(); err != nil || got != 3 {
		t.Fatalf("UpstreamPrefixLen() = (%d, %v), want (3, nil)", got, err)
	}
	if got, err := below.LocalPrefix(); err != nil || !bytes.Equal(got, []byte{0xbb}) {
		t.Fatalf("LocalPrefix() = (%x, %v), want bb", got, err)
	}
	prefix, err := below.AllocateExtended(4)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer prefix.Destroy()
	if got, err := prefix.AsBytes(); err != nil || !bytes.HasPrefix(got, []byte{0x01, 0x02, 0x03, 0xbb}) {
		t.Fatalf("prefix = (%x, %v), want it to start with 010203bb", got, err)
	}
	if got, err := prefix.UpstreamPrefixLen(); err != nil || got != 3 {
		t.Fatalf("prefix.UpstreamPrefixLen() = (%d, %v), want (3, nil)", got, err)
	}
}

func TestAllocatorSeed(t *testing.T) {
	// The seed is 16 bytes.
	if _, err := sv2.NewSv2ExtranonceAllocator([]byte{0xaa}, 12, 1, 2, []byte{0x01, 0x02}); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorInvalidSeed) {
		t.Fatalf("expected InvalidSeed for a seed of 2 bytes, got %v", err)
	}
}
