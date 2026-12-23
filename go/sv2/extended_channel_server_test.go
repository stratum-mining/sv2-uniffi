package sv2_test

import (
	"bytes"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestExtendedChannelServerLifecycle(t *testing.T) {
	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	prefix, err := allocator.AllocateExtended(uint32(clientSearchSpaceBytes))
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer prefix.Destroy()

	channel, err := sv2.NewSv2ExtendedChannelServer(
		1,
		"test",
		prefix,
		repeatedByte(0xff, 32),
		10_000.0,
		true,
		clientSearchSpaceBytes,
		1,
		1.0,
		"test",
		nil,
	)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer failed: %v", err)
	}
	defer channel.Destroy()

	if id, err := channel.GetChannelId(); err != nil || id != 1 {
		t.Fatalf("GetChannelId() = (%d, %v), want (1, nil)", id, err)
	}
	if user, err := channel.GetUserIdentity(); err != nil || user != "test" {
		t.Fatalf("GetUserIdentity() = (%q, %v), want (\"test\", nil)", user, err)
	}
	if rollable, err := channel.GetRollableExtranonceSize(); err != nil || rollable != clientSearchSpaceBytes {
		t.Fatalf("GetRollableExtranonceSize() = (%d, %v), want (%d, nil)", rollable, err, clientSearchSpaceBytes)
	}
	if fullSize, err := channel.GetFullExtranonceSize(); err != nil || fullSize != 22 {
		t.Fatalf("GetFullExtranonceSize() = (%d, %v), want (22, nil)", fullSize, err)
	}

	txOutput := makeTxOutput()
	if err := channel.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{txOutput}); err != nil {
		t.Fatalf("OnNewTemplate(future=true) failed: %v", err)
	}

	futureJobID, err := channel.GetFutureJobIdFromTemplateId(1)
	if err != nil {
		t.Fatalf("GetFutureJobIdFromTemplateId failed: %v", err)
	}
	if futureJobID == nil {
		t.Fatal("no future job id found for template_id=1")
	}

	futureJobPtr, err := channel.GetFutureJob(*futureJobID)
	if err != nil {
		t.Fatalf("GetFutureJob failed: %v", err)
	}
	if futureJobPtr == nil || *futureJobPtr == nil {
		t.Fatal("GetFutureJob returned nil for generated job id")
	}
	futureJob := *futureJobPtr
	defer futureJob.Destroy()

	isFuture, err := futureJob.IsFuture()
	if err != nil || !isFuture {
		t.Fatalf("futureJob.IsFuture() = (%v, %v), want (true, nil)", isFuture, err)
	}

	const ntime = uint32(1746839905)
	if err := channel.OnSetNewPrevHash(makeSetNewPrevHash(ntime)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}

	activeJob, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed after OnSetNewPrevHash: %v", err)
	}
	defer activeJob.Destroy()

	if isFuture, err := activeJob.IsFuture(); err != nil || isFuture {
		t.Fatalf("activeJob.IsFuture() = (%v, %v), want (false, nil)", isFuture, err)
	}
	activatedJobID, err := activeJob.GetJobId()
	if err != nil {
		t.Fatalf("activeJob.GetJobId failed: %v", err)
	}

	if err := channel.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{txOutput}); err != nil {
		t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
	}

	activeJob2, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed after non-future template: %v", err)
	}
	defer activeJob2.Destroy()

	cachedJobID, err := activeJob2.GetJobId()
	if err != nil {
		t.Fatalf("activeJob2.GetJobId failed: %v", err)
	}
	if cachedJobID == activatedJobID {
		t.Fatalf("active job id was not updated by non-future template (still %d)", cachedJobID)
	}

	currentTarget, err := channel.GetTarget()
	if err != nil {
		t.Fatalf("GetTarget failed: %v", err)
	}

	if err := channel.UpdateChannel(1_000_000_000.0, nil); err != nil {
		t.Fatalf("UpdateChannel failed: %v", err)
	}

	updatedTarget, err := channel.GetTarget()
	if err != nil {
		t.Fatalf("GetTarget after UpdateChannel failed: %v", err)
	}
	if bytes.Equal(currentTarget, updatedTarget) {
		t.Fatal("target was not updated after hashrate change")
	}

	returnedJobID, err := channel.OnSetCustomMiningJob(makeSetCustomMiningJob(ntime))
	if err != nil {
		t.Fatalf("OnSetCustomMiningJob failed: %v", err)
	}

	activeJob3, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed after custom mining job: %v", err)
	}
	defer activeJob3.Destroy()

	customJobID, err := activeJob3.GetJobId()
	if err != nil {
		t.Fatalf("activeJob3.GetJobId failed: %v", err)
	}
	if customJobID == cachedJobID {
		t.Fatalf("active job id was not updated by custom mining job (still %d)", customJobID)
	}
	if customJobID != returnedJobID {
		t.Fatalf("OnSetCustomMiningJob returned job id %d, the active job is %d", returnedJobID, customJobID)
	}
}
