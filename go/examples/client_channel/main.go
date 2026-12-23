// Command client_channel shows how a Stratum V2 Mining Client keeps the state of an
// Extended Channel.
//
// Please note that the context is highly over-simplified, and reading this example should
// not replace a good understanding of the Sv2 protocol.
//
// The client opens a channel, receives a future job and the SetNewPrevHash that activates
// it, and validates its shares before it sends them upstream. The upstream is a server
// channel in the same process here, so the example runs on its own: in a real client, the
// messages come decoded from the connection.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

const (
	channelID             uint32 = 1
	rollableExtranonceLen uint16 = 8
	ntime                 uint32 = 1754401525
	nbits                 uint32 = 503543726
	version               uint32 = 536870912
)

// target is one half of all hashes meet, so the example finds shares at once.
var target = append(repeatedByte(0xff, 31), 0x7f)

var prevHash = mustHex("809F529E2C93330426149012CB31AB5A83D5E59F7D089EE41DCD9F4174010000")

func repeatedByte(b byte, count int) []byte {
	repeated := make([]byte, count)
	for i := range repeated {
		repeated[i] = b
	}
	return repeated
}

func mustHex(s string) []byte {
	decoded, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return decoded
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

// upstreamChannel returns the server side of the channel, with a future job, and the
// allocator its extranonce prefix came from.
func upstreamChannel() (*sv2.Sv2ExtranonceAllocator, *sv2.Sv2ExtendedChannelServer, error) {
	seed := make([]byte, 16)
	if _, err := rand.Read(seed); err != nil {
		return nil, nil, fmt.Errorf("draw the allocator seed: %w", err)
	}
	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0x01}, 12, 256, 0, seed)
	if err != nil {
		return nil, nil, fmt.Errorf("create the extranonce allocator: %w", err)
	}
	prefix, err := allocator.AllocateExtended(uint32(rollableExtranonceLen))
	if err != nil {
		allocator.Destroy()
		return nil, nil, fmt.Errorf("allocate an extranonce prefix: %w", err)
	}
	// The channel consumes the prefix: destroying the object afterwards is safe.
	defer prefix.Destroy()
	server, err := sv2.NewSv2ExtendedChannelServer(
		channelID, "miner", prefix, target, 1.0, true, rollableExtranonceLen, 1, 1.0, "pool", nil,
	)
	if err != nil {
		allocator.Destroy()
		return nil, nil, fmt.Errorf("create the server channel: %w", err)
	}
	if err := server.SetTarget(target); err != nil {
		server.Destroy()
		allocator.Destroy()
		return nil, nil, fmt.Errorf("set the target of the server channel: %w", err)
	}
	template := sv2.NewTemplate{
		TemplateId:               1,
		FutureTemplate:           true,
		Version:                  version,
		CoinbaseTxVersion:        2,
		CoinbasePrefix:           mustHex("022c0700"),
		CoinbaseTxInputSequence:  4294967294,
		CoinbaseTxValueRemaining: 5000000000,
		CoinbaseTxOutputsCount:   1,
		CoinbaseTxOutputs: mustHex(
			"0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9",
		),
		CoinbaseTxLocktime: 1835,
		MerklePath:         [][]byte{},
	}
	outputs := []sv2.TxOutput{
		{Value: 5000000000, ScriptPubkey: mustHex("0014ebe1b7dcc293ccaa0ee743a86f89df8258c208fc")},
	}
	if err := server.OnNewTemplate(template, outputs); err != nil {
		server.Destroy()
		allocator.Destroy()
		return nil, nil, fmt.Errorf("give the server channel a template: %w", err)
	}
	return allocator, server, nil
}

func run() error {
	fmt.Println("Stratum v2 Extended Channel Client Example")

	// The allocator is kept for as long as the server channel lives.
	allocator, server, err := upstreamChannel()
	if err != nil {
		return err
	}
	defer allocator.Destroy()
	defer server.Destroy()

	// OpenExtendedMiningChannel.Success carries the channel id, the target, the extranonce
	// prefix and the size of the extranonce the client rolls.
	serverPrefix, err := server.GetExtranoncePrefix()
	if err != nil {
		return fmt.Errorf("read the extranonce prefix: %w", err)
	}
	channelTarget, err := server.GetTarget()
	if err != nil {
		return fmt.Errorf("read the target: %w", err)
	}
	rollableExtranonceSize, err := server.GetRollableExtranonceSize()
	if err != nil {
		return fmt.Errorf("read the rollable extranonce size: %w", err)
	}
	prefix, err := sv2.Sv2ExtranoncePrefixFromWire(serverPrefix)
	if err != nil {
		return fmt.Errorf("take the extranonce prefix: %w", err)
	}
	defer prefix.Destroy()
	client, err := sv2.NewSv2ExtendedChannelClient(
		channelID, "miner", prefix, channelTarget, 1.0, true, rollableExtranonceSize, nil,
	)
	if err != nil {
		return fmt.Errorf("create the client channel: %w", err)
	}
	defer client.Destroy()

	// NewExtendedMiningJob without an ntime_start: a future job.
	jobID, err := server.GetFutureJobIdFromTemplateId(1)
	if err != nil {
		return fmt.Errorf("find the future job: %w", err)
	}
	if jobID == nil {
		return errors.New("the server channel has no future job for the template")
	}
	futureJob, err := server.GetFutureJob(*jobID)
	if err != nil {
		return fmt.Errorf("read the future job: %w", err)
	}
	if futureJob == nil {
		return errors.New("the server channel does not keep its future job")
	}
	defer (*futureJob).Destroy()
	jobMessage, err := (*futureJob).GetJobMessage()
	if err != nil {
		return fmt.Errorf("read the job message: %w", err)
	}
	if err := client.OnNewExtendedMiningJob(jobMessage); err != nil {
		return fmt.Errorf("receive NewExtendedMiningJob: %w", err)
	}
	futureJobs, err := client.GetFutureJobsCount()
	if err != nil {
		return fmt.Errorf("count the future jobs: %w", err)
	}
	fmt.Printf("future jobs: %d\n", futureJobs)

	// SetNewPrevHash activates it.
	if err := server.OnSetNewPrevHash(sv2.SetNewPrevHashTemplateDistribution{
		TemplateId: 1, PrevHash: prevHash, NtimeStart: ntime, Nbits: nbits, Target: make([]byte, 32),
	}); err != nil {
		return fmt.Errorf("give the server channel a prev_hash: %w", err)
	}
	if err := client.OnSetNewPrevHash(sv2.SetNewPrevHashMining{
		ChannelId: channelID, JobId: *jobID, PrevHash: prevHash, NtimeStart: ntime, Nbits: nbits,
	}); err != nil {
		return fmt.Errorf("receive SetNewPrevHash: %w", err)
	}
	activeJob, err := client.GetActiveJob()
	if err != nil {
		return fmt.Errorf("read the active job: %w", err)
	}
	if activeJob == nil {
		return errors.New("the client channel has no active job")
	}
	fmt.Printf("active job: %d\n", activeJob.JobMessage.JobId)

	// The miner tries nonces; only a share the channel validates is sent upstream.
	found := false
	for nonce := uint32(0); nonce < 1000 && !found; nonce++ {
		share := sv2.SubmitSharesExtended{
			ChannelId:      channelID,
			SequenceNumber: nonce,
			JobId:          *jobID,
			Nonce:          nonce,
			Ntime:          ntime,
			Version:        version,
			Extranonce:     make([]byte, rollableExtranonceLen),
		}
		result, err := client.ValidateShare(share)
		if errors.Is(err, sv2.ErrSv2ClientExtendedChannelErrorShareValidationFailed) {
			continue
		}
		if err != nil {
			return fmt.Errorf("validate a share: %w", err)
		}
		switch validated := result.(type) {
		case sv2.Sv2ClientShareValidationResultBlockFound:
			fmt.Println("block found")
			fmt.Printf("share %d validated: %x\n", nonce, validated.ShareHash)
		case sv2.Sv2ClientShareValidationResultValid:
			fmt.Printf("share %d validated: %x\n", nonce, validated.ShareHash)
		}

		// The upstream accepts it and answers with SubmitShares.Success, which the client
		// reports to the channel.
		if _, err := server.ValidateShare(share); err != nil {
			return fmt.Errorf("the upstream refused a share the client validated: %w", err)
		}
		accounting, err := server.GetShareAccounting()
		if err != nil {
			return fmt.Errorf("read the share accounting of the server channel: %w", err)
		}
		accepted, workSum := accounting.GetLastBatchAccepted(), accounting.GetLastBatchWorkSum()
		accounting.Destroy()
		if err := client.OnShareAcknowledgement(accepted, workSum); err != nil {
			return fmt.Errorf("receive SubmitShares.Success: %w", err)
		}
		found = true
	}
	if !found {
		return errors.New("no share out of 1000 was validated")
	}

	accounting, err := client.GetShareAccounting()
	if err != nil {
		return fmt.Errorf("read the share accounting of the client channel: %w", err)
	}
	defer accounting.Destroy()
	fmt.Printf("validated: %d, acknowledged: %d\n", accounting.GetValidatedShares(), accounting.GetAcknowledgedShares())
	return nil
}
