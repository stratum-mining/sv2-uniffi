package sv2_test

import (
	"bytes"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func assertInitialAccounting(t *testing.T, accounting *sv2.ShareAccounting, expectedBatchSize uint64) {
	t.Helper()
	if accounting == nil {
		t.Fatal("share accounting snapshot is nil")
	}
	defer accounting.Destroy()

	if got := accounting.GetLastShareSequenceNumber(); got != 0 {
		t.Fatalf("GetLastShareSequenceNumber() = %d, want 0", got)
	}
	if got := accounting.GetSharesAccepted(); got != 0 {
		t.Fatalf("GetSharesAccepted() = %d, want 0", got)
	}
	if got := accounting.GetShareWorkSum(); got != 0.0 {
		t.Fatalf("GetShareWorkSum() = %v, want 0.0", got)
	}
	if got := accounting.GetLastBatchAccepted(); got != 0 {
		t.Fatalf("GetLastBatchAccepted() = %d, want 0", got)
	}
	if got := accounting.GetLastBatchWorkSum(); got != 0 {
		t.Fatalf("GetLastBatchWorkSum() = %v, want 0", got)
	}
	if got := accounting.GetShareBatchSize(); got != expectedBatchSize {
		t.Fatalf("GetShareBatchSize() = %d, want %d", got, expectedBatchSize)
	}
	if accounting.ShouldAcknowledge() {
		t.Fatal("ShouldAcknowledge() = true initially, want false")
	}
	if got := accounting.GetBestDiff(); got != 0.0 {
		t.Fatalf("GetBestDiff() = %v, want 0.0", got)
	}
	if got := accounting.GetBlocksFound(); got != 0 {
		t.Fatalf("GetBlocksFound() = %d, want 0", got)
	}
}

func TestShareAccounting(t *testing.T) {
	extendedAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(extended) failed: %v", err)
	}
	defer extendedAllocator.Destroy()

	standardAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 32, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(standard) failed: %v", err)
	}
	defer standardAllocator.Destroy()

	extendedPrefix, err := extendedAllocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer extendedPrefix.Destroy()

	standardPrefix, err := standardAllocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer standardPrefix.Destroy()

	extendedChannel, err := sv2.NewSv2ExtendedChannelServer(
		1,
		"test",
		extendedPrefix,
		repeatedByte(0xff, 32),
		10_000.0,
		true,
		20,
		2,
		1.0,
		"test",
		nil,
	)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer failed: %v", err)
	}
	defer extendedChannel.Destroy()

	standardChannel, err := sv2.NewSv2StandardChannelServer(
		2,
		"test",
		standardPrefix,
		repeatedByte(0xff, 32),
		10_000.0,
		3,
		1.0,
		"test",
		nil,
	)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer standardChannel.Destroy()

	extAccounting, err := extendedChannel.GetShareAccounting()
	if err != nil {
		t.Fatalf("extendedChannel.GetShareAccounting failed: %v", err)
	}
	assertInitialAccounting(t, extAccounting, 2)

	stdAccounting, err := standardChannel.GetShareAccounting()
	if err != nil {
		t.Fatalf("standardChannel.GetShareAccounting failed: %v", err)
	}
	assertInitialAccounting(t, stdAccounting, 3)

	notSoPermissiveMaxTarget := append(repeatedByte(0xff, 31), 0x00)

	if err := extendedChannel.UpdateChannel(0.1, &notSoPermissiveMaxTarget); err != nil {
		t.Fatalf("extendedChannel.UpdateChannel failed: %v", err)
	}
	if got, err := extendedChannel.GetTarget(); err != nil || !bytes.Equal(got, notSoPermissiveMaxTarget) {
		t.Fatalf("extended target not clamped to max target: got %x, err %v", got, err)
	}
	if got, err := extendedChannel.GetRequestedMaxTarget(); err != nil || !bytes.Equal(got, notSoPermissiveMaxTarget) {
		t.Fatalf("extended requested max target not updated: got %x, err %v", got, err)
	}

	if err := standardChannel.UpdateChannel(0.1, &notSoPermissiveMaxTarget); err != nil {
		t.Fatalf("standardChannel.UpdateChannel failed: %v", err)
	}
	if got, err := standardChannel.GetTarget(); err != nil || !bytes.Equal(got, notSoPermissiveMaxTarget) {
		t.Fatalf("standard target not clamped to max target: got %x, err %v", got, err)
	}
	if got, err := standardChannel.GetRequestedMaxTarget(); err != nil || !bytes.Equal(got, notSoPermissiveMaxTarget) {
		t.Fatalf("standard requested max target not updated: got %x, err %v", got, err)
	}

	extAccountingAfter, err := extendedChannel.GetShareAccounting()
	if err != nil {
		t.Fatalf("extendedChannel.GetShareAccounting after update failed: %v", err)
	}
	assertInitialAccounting(t, extAccountingAfter, 2)

	stdAccountingAfter, err := standardChannel.GetShareAccounting()
	if err != nil {
		t.Fatalf("standardChannel.GetShareAccounting after update failed: %v", err)
	}
	assertInitialAccounting(t, stdAccountingAfter, 3)
}
