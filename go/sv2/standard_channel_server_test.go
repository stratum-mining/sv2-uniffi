package sv2_test

import (
	"bytes"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestStandardChannelServerLifecycle(t *testing.T) {
	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 32, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	prefix, err := allocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer prefix.Destroy()

	channel, err := sv2.NewSv2StandardChannelServer(
		2,
		"standard-worker",
		prefix,
		repeatedByte(0xff, 32),
		10_000.0,
		1,
		1.0,
		"test",
		nil,
	)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer channel.Destroy()

	if id, err := channel.GetChannelId(); err != nil || id != 2 {
		t.Fatalf("GetChannelId() = (%d, %v), want (2, nil)", id, err)
	}
	if user, err := channel.GetUserIdentity(); err != nil || user != "standard-worker" {
		t.Fatalf("GetUserIdentity() = (%q, %v), want (\"standard-worker\", nil)", user, err)
	}

	txOutput := makeTxOutput()
	if err := channel.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{txOutput}); err != nil {
		t.Fatalf("OnNewTemplate(future=true) failed: %v", err)
	}

	futureJobID, err := channel.GetFutureJobIdFromTemplateId(1)
	if err != nil || futureJobID == nil {
		t.Fatalf("GetFutureJobIdFromTemplateId(1) = (%v, %v)", futureJobID, err)
	}

	futureJobPtr, err := channel.GetFutureJob(*futureJobID)
	if err != nil || futureJobPtr == nil || *futureJobPtr == nil {
		t.Fatalf("GetFutureJob(%d) = (%v, %v)", *futureJobID, futureJobPtr, err)
	}
	futureJob := *futureJobPtr
	defer futureJob.Destroy()

	if isFuture, err := futureJob.IsFuture(); err != nil || !isFuture {
		t.Fatalf("futureJob.IsFuture() = (%v, %v), want (true, nil)", isFuture, err)
	}

	const ntime = uint32(1746839905)
	if err := channel.OnSetNewPrevHash(makeSetNewPrevHash(ntime)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}

	activeJob, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	defer activeJob.Destroy()

	if isFuture, err := activeJob.IsFuture(); err != nil || isFuture {
		t.Fatalf("activeJob.IsFuture() = (%v, %v), want (false, nil)", isFuture, err)
	}
	firstActiveID, err := activeJob.GetJobId()
	if err != nil {
		t.Fatalf("activeJob.GetJobId failed: %v", err)
	}
	msg, err := activeJob.GetJobMessage()
	if err != nil {
		t.Fatalf("activeJob.GetJobMessage failed: %v", err)
	}
	if len(msg.MerkleRoot) != 32 {
		t.Fatalf("NewMiningJob.MerkleRoot len = %d, want 32", len(msg.MerkleRoot))
	}

	if err := channel.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{txOutput}); err != nil {
		t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
	}

	activeJob2, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob after non-future template failed: %v", err)
	}
	defer activeJob2.Destroy()

	secondActiveID, err := activeJob2.GetJobId()
	if err != nil {
		t.Fatalf("activeJob2.GetJobId failed: %v", err)
	}
	if secondActiveID == firstActiveID {
		t.Fatalf("standard channel active job id did not advance (still %d)", secondActiveID)
	}

	beforeTarget, err := channel.GetTarget()
	if err != nil {
		t.Fatalf("GetTarget failed: %v", err)
	}
	if err := channel.UpdateChannel(1_000_000_000.0, nil); err != nil {
		t.Fatalf("UpdateChannel failed: %v", err)
	}
	afterTarget, err := channel.GetTarget()
	if err != nil {
		t.Fatalf("GetTarget after UpdateChannel failed: %v", err)
	}
	if bytes.Equal(beforeTarget, afterTarget) {
		t.Fatal("standard channel target did not change after hashrate update")
	}
}
