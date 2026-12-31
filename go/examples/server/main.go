// Command server is a Stratum V2 mining server example.
//
// Miners and proxies can connect to this server and mine. It opens standard and extended
// channels, keeps them in work, checks every share, and answers the other requests of a
// client.
//
//	go run ./examples/server [-addr host:port]
//
// It listens on 127.0.0.1:34254 unless told otherwise. Clients need the public key of its
// authority, which is the one of the SRI examples:
//
//	9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72
//
// Where it stops:
//
//   - No Bitcoin node is behind it. It makes up a block template every 20 seconds and a
//     block every 60, so a block that a miner finds goes nowhere. Real templates come from
//     a Template Provider: see python/examples/template_distribution_example.py. Those for
//     the next block come ahead of it, and each says what its coinbase can pay.
//   - It sets the target of a channel by the hashrate its client names, and leaves it
//     there. Pools adjust it to the shares that arrive: see Sv2VardiffState. Here,
//     thousands of shares on one channel within a few blocks end the connection.
//   - It logs shares and forgets them, and takes any user identity. A pool pays for
//     shares, so it stores them, and it knows its users.
//   - It has no Job Declaration, so it refuses clients that want to choose their own
//     transactions.
//   - It supports no extension of the protocol, except for the negotiation of extensions
//     itself.
//   - Every channel gets jobs of its own. On a connection with many channels, one job for
//     the whole group saves bandwidth: see Sv2GroupChannelServer.
//   - It does not limit how many connections or channels one client opens, nor how fast it
//     sends. That fills the log, and even a channel that is refused can use up an
//     extranonce prefix.
//   - It signs its certificates with the secret key of its authority, which is in this
//     file. Outside of development that key is kept elsewhere: see
//     Sv2CodecStateNewResponder.
//
// The error codes it sends are those of Sv2CommonMessagesConstants, Sv2MiningConstants and
// the channels of the bindings. A pool has to document what its error codes mean.
package main

import (
	"bytes"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// The secret key of the authority of the SRI examples. Never use it outside of them.
var authoritySecretKey = []byte{
	101, 153, 94, 177, 150, 49, 244, 120,
	164, 111, 250, 92, 241, 229, 69, 9,
	30, 254, 149, 14, 174, 172, 116, 130,
	255, 220, 6, 235, 106, 137, 246, 151,
}

const (
	certificateSeconds = 24 * 60 * 60

	// The protocol version this server speaks.
	supportedVersion = 2

	templateInterval  = 20 * time.Second
	templatesPerBlock = 3
	// About as hard as mining on the Bitcoin network, so hardly any share is a block.
	nbits   = 0x1701f0cc
	poolTag = "example"

	sharesPerMinute = 6.0
	// Every accepted share is acknowledged at once. A bigger batch also needs a timer that
	// calls ClosePartialShareBatch, because no share may wait for more than 60 seconds.
	shareBatchSize = 1

	// All the channels of a connection are in this group. Groups and channels share their
	// IDs, so the IDs of the channels start after it.
	groupID = 1

	// How long a client may go without an open channel, connecting included.
	noChannelTimeout = 60 * time.Second
	// How long a client may take to read what it is sent at once, which can be new jobs for all
	// of its channels.
	writeTimeout = 10 * time.Second
)

// The only output of every coinbase, with a made-up script.
var reward = sv2.TxOutput{
	Value:        312_500_000,
	ScriptPubkey: append([]byte{0x00, 0x14}, make([]byte, 20)...),
}

// An extranonce is made of the ID of the server, the index of the channel, random bytes
// that keep a client from guessing which prefix comes next, and the bytes an extended
// channel leaves to its client. Servers whose shares are accounted together need different
// IDs.
var serverID = []byte{0x01}

const (
	maxChannels = 1 << 24
	randomBytes = 4
	clientBytes = 16
)

// random returns secure random bytes. rand.Read never fails.
func random(size int) []byte {
	b := make([]byte, size)
	rand.Read(b)
	return b
}

// work is a block template and the block it builds on, both made up. A Template Provider
// sends the first as NewTemplate and the second as SetNewPrevHash.
type work struct {
	templateID uint64
	prevHash   []byte
	ntimeStart uint32
	merklePath [][]byte
}

// next returns the work that follows w.
func (w work) next() *work {
	w.templateID++
	if w.templateID%templatesPerBlock == 1 {
		w.prevHash = random(32)
		w.ntimeStart = uint32(time.Now().Unix())
	}
	// The other transactions of the block, made up anew as if more had arrived. A node picks
	// them by their fees: choosing them to extend the search space is forbidden.
	w.merklePath = [][]byte{random(32)}
	return &w
}

func (w *work) newTemplate(future bool) sv2.NewTemplate {
	return sv2.NewTemplate{
		TemplateId:               w.templateID,
		FutureTemplate:           future,
		Version:                  0x20000000,
		CoinbaseTxVersion:        2,
		CoinbasePrefix:           []byte{0x03, 0xa0, 0xbb, 0x0d}, // BIP34: the height, here 900,000
		CoinbaseTxInputSequence:  0xffffffff,
		CoinbaseTxValueRemaining: reward.Value,
		MerklePath:               w.merklePath,
	}
}

func (w *work) setNewPrevHash() sv2.SetNewPrevHashTemplateDistribution {
	return sv2.SetNewPrevHashTemplateDistribution{
		TemplateId: w.templateID,
		PrevHash:   w.prevHash,
		NtimeStart: w.ntimeStart,
		Nbits:      nbits,
		Target:     make([]byte, 32), // not looked at: a channel takes the network target from nbits
	}
}

// serverChannel is what the two kinds of channel have in common.
type serverChannel interface {
	GetExtranoncePrefix() ([]byte, error)
	GetFutureJobIdFromTemplateId(templateID uint64) (*uint32, error)
	GetShareAccounting() (*sv2.ShareAccounting, error)
	GetTarget() ([]byte, error)
	OnNewTemplate(template sv2.NewTemplate, outputs []sv2.TxOutput) error
	OnSetNewPrevHash(prevHash sv2.SetNewPrevHashTemplateDistribution) error
	UpdateChannel(hashrate float32, maxTarget *[]byte) error
	Destroy()
}

// channel is an open channel, standard or extended, and what the server keeps next to it.
type channel struct {
	client *client
	id     uint32
	inner  serverChannel
	work   *work
}

// setWork puts the channel on new work, and tells the client.
func (c *channel) setWork(w *work) error {
	if c.work == w {
		return nil // it was opened with this work a moment ago
	}
	newBlock := c.work == nil || !bytes.Equal(c.work.prevHash, w.prevHash)
	c.work = w
	if err := c.inner.OnNewTemplate(w.newTemplate(newBlock), []sv2.TxOutput{reward}); err != nil {
		return err
	}
	if !newBlock {
		return c.sendJob(nil)
	}
	// Work on another block, the first of a channel included, takes two messages: a job
	// without a start time, and SetNewPrevHash, which starts it.
	jobID, err := c.inner.GetFutureJobIdFromTemplateId(w.templateID)
	if err != nil {
		return err
	}
	if err := c.sendJob(jobID); err != nil {
		return err
	}
	if err := c.inner.OnSetNewPrevHash(w.setNewPrevHash()); err != nil {
		return err
	}
	return c.client.send(sv2.Sv2MessageSetNewPrevHashMining{Message: sv2.SetNewPrevHashMining{
		ChannelId:  c.id,
		JobId:      *jobID,
		PrevHash:   w.prevHash,
		NtimeStart: w.ntimeStart,
		Nbits:      nbits,
	}})
}

// sendJob sends a future job of the channel, or the active one when there is no ID.
func (c *channel) sendJob(futureID *uint32) error {
	switch inner := c.inner.(type) {
	case *sv2.Sv2ExtendedChannelServer:
		get := inner.GetActiveJob
		if futureID != nil {
			get = func() (**sv2.Sv2ExtendedJob, error) { return inner.GetFutureJob(*futureID) }
		}
		message, err := jobMessage(get())
		if err != nil {
			return err
		}
		return c.client.send(sv2.Sv2MessageNewExtendedMiningJob{Message: message})
	case *sv2.Sv2StandardChannelServer:
		get := inner.GetActiveJob
		if futureID != nil {
			get = func() (**sv2.Sv2StandardJob, error) { return inner.GetFutureJob(*futureID) }
		}
		message, err := jobMessage(get())
		if err != nil {
			return err
		}
		return c.client.send(sv2.Sv2MessageNewMiningJob{Message: message})
	}
	return fmt.Errorf("no jobs for a %T", c.inner)
}

// jobMessage returns the message of a job that a channel handed out, and releases the job.
func jobMessage[J interface {
	GetJobMessage() (M, error)
	Destroy()
}, M any](job *J, err error) (message M, _ error) {
	if err != nil {
		return message, err
	}
	if job == nil {
		return message, errors.New("the channel does not have the job")
	}
	defer (*job).Destroy()
	return (*job).GetJobMessage()
}

// client is one connection and its channels.
type client struct {
	server               *server
	conn                 net.Conn
	log                  *log.Logger
	codec                *sv2.Sv2CodecState
	encoder              *sv2.Sv2Encoder
	decoder              *sv2.Sv2Decoder
	requiresStandardJobs bool
	channels             map[uint32]*channel
	lastChannelID        uint32
}

// run talks to the client until one side ends the connection.
func (c *client) run() error {
	c.conn.SetDeadline(time.Now().Add(noChannelTimeout))
	if err := c.handshake(); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	if err := c.setUp(); err != nil {
		return err
	}

	// One goroutine reads, and this one does all the rest, so nothing of the client is locked.
	messages := make(chan sv2.Sv2Message)
	var readError error
	go func() {
		defer close(messages)
		for {
			message, err := c.receive()
			if err != nil {
				readError = err
				return
			}
			messages <- message
		}
	}()
	// The other goroutine has to be done before anything it uses is destroyed.
	defer func() {
		c.conn.Close()
		for range messages {
		}
	}()

	work, outdated := c.server.currentWork()
	for {
		select {
		case <-outdated:
			work, outdated = c.server.currentWork()
			c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			for _, channel := range c.channels {
				if err := channel.setWork(work); err != nil {
					return err
				}
			}
		case message, ok := <-messages:
			if !ok {
				return readError
			}
			c.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := c.answer(message); err != nil {
				return err
			}
		}
	}
}

func (c *client) handshake() error {
	frame := make([]byte, sv2.Sv2CodecConstants().ResponderExpectedMessageSize)
	if _, err := io.ReadFull(c.conn, frame); err != nil {
		return err
	}
	frame, err := c.codec.Step1(frame)
	if err != nil {
		return err
	}
	_, err = c.conn.Write(frame)
	return err
}

// receive returns the next message. One of an extension the server does not know is
// skipped.
func (c *client) receive() (sv2.Sv2Message, error) {
	for {
		size, err := c.decoder.BufferSize()
		if err != nil {
			return nil, err
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(c.conn, data); err != nil {
			return nil, err
		}
		message, err := c.decoder.TryDecode(data, c.codec)
		var unknown *sv2.Sv2CodecErrorUnknownExtension
		switch {
		case err == nil:
			return message, nil
		case errors.As(err, &unknown):
			c.log.Printf("ignored a message of extension %#04x", unknown.ExtensionType)
		case !errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes):
			return nil, err
		}
	}
}

func (c *client) send(message sv2.Sv2Message) error {
	frame, err := c.encoder.Encode(message, c.codec)
	if err != nil {
		return fmt.Errorf("encode %T: %w", message, err)
	}
	_, err = c.conn.Write(frame)
	return err
}

// setUp accepts or refuses the SetupConnection of the client.
func (c *client) setUp() error {
	message, err := c.receive()
	if err != nil {
		return err
	}
	first, ok := message.(sv2.Sv2MessageSetupConnection)
	if !ok {
		return errors.New("SetupConnection has to come first")
	}
	setup := first.Message
	constants := sv2.Sv2CommonMessagesConstants()
	usedVersion, err := sv2.Sv2SetupConnectionGetVersion(setup, supportedVersion, supportedVersion)
	if err != nil {
		return err
	}
	var refusal sv2.SetupConnectionError
	switch {
	case setup.Protocol != constants.Sv2MiningProtocolDiscriminant:
		refusal.ErrorCode = constants.ErrorCodeSetupConnectionUnsupportedProtocol
	case sv2.Sv2HasWorkSelection(setup.Flags):
		// The error names every flag the server does not support, and here that is only
		// REQUIRES_WORK_SELECTION, bit 1. The bindings have no constants for the flag bits:
		// https://github.com/stratum-mining/stratum/issues/2075
		refusal.Flags = 0b010
		refusal.ErrorCode = constants.ErrorCodeSetupConnectionUnsupportedFeatureFlags
	case usedVersion == nil:
		refusal.ErrorCode = constants.ErrorCodeSetupConnectionProtocolVersionMismatch
	default:
		c.requiresStandardJobs = sv2.Sv2HasRequiresStdJob(setup.Flags)
		c.log.Printf("connected: %s %s %s", setup.Vendor, setup.HardwareVersion, setup.Firmware)
		// The flags of this answer are what the server requires of the client: nothing.
		return c.send(sv2.Sv2MessageSetupConnectionSuccess{
			Message: sv2.SetupConnectionSuccess{UsedVersion: *usedVersion, Flags: 0},
		})
	}
	if err := c.send(sv2.Sv2MessageSetupConnectionError{Message: refusal}); err != nil {
		return err
	}
	// Closing with bytes of the client left unread resets the connection, so the refusal gets
	// a second to arrive first. One that takes longer can still be lost.
	time.Sleep(time.Second)
	return fmt.Errorf("refused: %s", refusal.ErrorCode)
}

func (c *client) answer(message sv2.Sv2Message) error {
	switch message := message.(type) {
	case sv2.Sv2MessageSubmitSharesStandard:
		share := message.Message
		return checkShare(c, share, share.ChannelId, share.SequenceNumber)
	case sv2.Sv2MessageSubmitSharesExtended:
		share := message.Message
		return checkShare(c, share, share.ChannelId, share.SequenceNumber)
	case sv2.Sv2MessageOpenStandardMiningChannel:
		return c.openStandardChannel(message.Message)
	case sv2.Sv2MessageOpenExtendedMiningChannel:
		return c.openExtendedChannel(message.Message)
	case sv2.Sv2MessageUpdateChannel:
		return c.updateChannel(message.Message)
	case sv2.Sv2MessageCloseChannel:
		c.closeChannel(message.Message)
		return nil
	case sv2.Sv2MessageSetCustomMiningJob:
		return c.send(sv2.Sv2MessageSetCustomMiningJobError{Message: sv2.SetCustomMiningJobError{
			ChannelId: message.Message.ChannelId,
			RequestId: message.Message.RequestId,
			ErrorCode: sv2.Sv2MiningConstants().ErrorCodeSetCustomMiningJobJdNotSupported,
		}})
	case sv2.Sv2MessageRequestExtensions:
		return c.negotiateExtensions(message.Message)
	}
	// Nothing else is for a mining server, and a message it has no use for does no harm.
	c.log.Printf("ignored %T", message)
	return nil
}

func (c *client) openStandardChannel(request sv2.OpenStandardMiningChannel) error {
	prefix, err := c.server.allocator.AllocateStandard()
	if err != nil {
		return c.refuseChannel(request.RequestId, err)
	}
	defer prefix.Destroy()
	c.lastChannelID++
	inner, err := sv2.NewSv2StandardChannelServer(
		c.lastChannelID, request.UserIdentity, prefix, request.MaxTarget, request.NominalHashRate,
		shareBatchSize, sharesPerMinute, poolTag, nil,
	)
	if err != nil {
		return c.refuseChannel(request.RequestId, err)
	}
	return c.addChannel(inner, request.UserIdentity, func(target, prefix []byte) sv2.Sv2Message {
		return sv2.Sv2MessageOpenStandardMiningChannelSuccess{Message: sv2.OpenStandardMiningChannelSuccess{
			RequestId:        request.RequestId,
			ChannelId:        c.lastChannelID,
			GroupChannelId:   groupID,
			Target:           target,
			ExtranoncePrefix: prefix,
		}}
	})
}

func (c *client) openExtendedChannel(request sv2.OpenExtendedMiningChannel) error {
	if c.requiresStandardJobs {
		constants := sv2.Sv2MiningConstants()
		return c.refuseChannel(request.RequestId,
			refusal(constants.ErrorCodeOpenMiningChannelExtendedChannelsNotSupportedForStandardJobs))
	}
	prefix, err := c.server.allocator.AllocateExtended(uint32(request.MinExtranonceSize))
	if err != nil {
		return c.refuseChannel(request.RequestId, err)
	}
	defer prefix.Destroy()
	c.lastChannelID++
	const versionRollingAllowed = true
	inner, err := sv2.NewSv2ExtendedChannelServer(
		c.lastChannelID, request.UserIdentity, prefix, request.MaxTarget, request.NominalHashRate,
		versionRollingAllowed, clientBytes, shareBatchSize, sharesPerMinute, poolTag, nil,
	)
	if err != nil {
		return c.refuseChannel(request.RequestId, err)
	}
	extranonceSize, err := inner.GetRollableExtranonceSize()
	if err != nil {
		return err
	}
	return c.addChannel(inner, request.UserIdentity, func(target, prefix []byte) sv2.Sv2Message {
		return sv2.Sv2MessageOpenExtendedMiningChannelSuccess{Message: sv2.OpenExtendedMiningChannelSuccess{
			RequestId:        request.RequestId,
			ChannelId:        c.lastChannelID,
			GroupChannelId:   groupID,
			Target:           target,
			ExtranoncePrefix: prefix,
			ExtranonceSize:   extranonceSize,
		}}
	})
}

// addChannel keeps a new channel, tells the client that it is open, and gives it work.
func (c *client) addChannel(inner serverChannel, user string, success func(target, prefix []byte) sv2.Sv2Message) error {
	target, err := inner.GetTarget()
	if err != nil {
		return err
	}
	prefix, err := inner.GetExtranoncePrefix()
	if err != nil {
		return err
	}
	channel := &channel{client: c, id: c.lastChannelID, inner: inner}
	c.channels[channel.id] = channel
	c.conn.SetReadDeadline(time.Time{})
	c.log.Printf("opened channel %d for %q", channel.id, user)
	if err := c.send(success(target, prefix)); err != nil {
		return err
	}
	work, _ := c.server.currentWork()
	return channel.setWork(work)
}

func (c *client) refuseChannel(requestID uint32, reason error) error {
	errorCode, err := errorCodeOf(reason)
	if err != nil {
		return err
	}
	c.log.Printf("was refused a channel: %s", errorCode)
	return c.send(sv2.Sv2MessageOpenMiningChannelError{
		Message: sv2.OpenMiningChannelError{RequestId: requestID, ErrorCode: errorCode},
	})
}

func (c *client) updateChannel(request sv2.UpdateChannel) error {
	var reason error = refusal(sv2.Sv2MiningConstants().ErrorCodeUpdateChannelInvalidChannelId)
	if channel := c.channels[request.ChannelId]; channel != nil {
		reason = channel.inner.UpdateChannel(request.NominalHashRate, &request.MaxTarget)
		if reason == nil {
			target, err := channel.inner.GetTarget()
			if err != nil {
				return err
			}
			// There is no answer that accepts an UpdateChannel, only the target that follows
			// from it. It holds for the jobs to come.
			return c.send(sv2.Sv2MessageSetTarget{
				Message: sv2.SetTarget{ChannelId: channel.id, Target: target},
			})
		}
	}
	errorCode, err := errorCodeOf(reason)
	if err != nil {
		return err
	}
	return c.send(sv2.Sv2MessageUpdateChannelError{
		Message: sv2.UpdateChannelError{ChannelId: request.ChannelId, ErrorCode: errorCode},
	})
}

func (c *client) closeChannel(request sv2.CloseChannel) {
	c.log.Printf("closes channel %d: %s", request.ChannelId, request.ReasonCode)
	hadChannels := len(c.channels) > 0
	for id, channel := range c.channels {
		// Closing the group closes every channel in it.
		if id == request.ChannelId || request.ChannelId == groupID {
			channel.inner.Destroy() // gives its extranonce prefix back
			delete(c.channels, id)
		}
	}
	if hadChannels && len(c.channels) == 0 {
		c.conn.SetReadDeadline(time.Now().Add(noChannelTimeout))
	}
}

// checkShare takes a SubmitSharesStandard or a SubmitSharesExtended. Only a channel of that
// kind takes the share.
func checkShare[S any](c *client, share S, channelID, sequenceNumber uint32) error {
	constants := sv2.Sv2MiningConstants()
	var result sv2.ShareValidationResult
	var reason error = refusal(constants.ErrorCodeSubmitSharesInvalidChannelId)
	channel := c.channels[channelID]
	if channel != nil {
		inner, ok := channel.inner.(interface {
			ValidateShare(S) (sv2.ShareValidationResult, error)
		})
		if ok {
			// The channel may not have been put on the newest block yet, and the allocator may
			// have forgotten the one it is on. So a share counts only on the newest block, and no
			// other block can come in while it is checked.
			c.server.mu.RLock()
			if bytes.Equal(channel.work.prevHash, c.server.work.prevHash) {
				result, reason = inner.ValidateShare(share)
			} else {
				reason = refusal(constants.ErrorCodeSubmitSharesStaleShare)
			}
			c.server.mu.RUnlock()
		}
	}
	if reason != nil {
		errorCode, err := errorCodeOf(reason)
		if err != nil {
			return err
		}
		c.log.Printf("share refused on channel %d: %s", channelID, errorCode)
		return c.send(sv2.Sv2MessageSubmitSharesError{Message: sv2.SubmitSharesError{
			ChannelId:      channelID,
			SequenceNumber: sequenceNumber,
			ErrorCode:      errorCode,
		}})
	}

	c.log.Printf("share accepted on channel %d", channelID)
	_, foundBlock := result.(sv2.ShareValidationResultBlockFound)
	if foundBlock {
		// With a Template Provider, this is where SubmitSolution is sent, if the hash meets the
		// target of its SetNewPrevHash too.
		c.log.Print("found a block")
	}
	accounting, err := channel.inner.GetShareAccounting()
	if err != nil {
		return err
	}
	defer accounting.Destroy()
	// A block closes its batch, full or not.
	if !foundBlock && !accounting.ShouldAcknowledge() {
		return nil
	}
	return c.send(sv2.Sv2MessageSubmitSharesSuccess{Message: sv2.SubmitSharesSuccess{
		ChannelId:               channelID,
		LastSequenceNumber:      accounting.GetLastShareSequenceNumber(),
		NewSubmitsAcceptedCount: accounting.GetLastBatchAccepted(),
		NewSharesSum:            accounting.GetLastBatchWorkSum(),
	}})
}

// negotiateExtensions answers a request for extensions. The only one the server supports is
// 0x0001, which defines this request.
func (c *client) negotiateExtensions(request sv2.RequestExtensions) error {
	supported := sv2.Sv2ExtensionsConstants().ExtensionTypeExtensionsNegotiation
	if slices.Contains(request.RequestedExtensions, supported) {
		return c.send(sv2.Sv2MessageRequestExtensionsSuccess{Message: sv2.RequestExtensionsSuccess{
			RequestId:           request.RequestId,
			SupportedExtensions: []uint16{supported},
		}})
	}
	return c.send(sv2.Sv2MessageRequestExtensionsError{Message: sv2.RequestExtensionsError{
		RequestId:             request.RequestId,
		UnsupportedExtensions: request.RequestedExtensions,
	}})
}

// refusal is an error that is nothing but the error code to answer with.
type refusal string

func (r refusal) Error() string { return string(r) }

// errorCodeOf returns the error code to answer with. An error without one comes back as it
// is, and ends the connection.
func errorCodeOf(err error) (string, error) {
	if code, ok := err.(refusal); ok {
		return string(code), nil
	}
	constants := sv2.Sv2MiningConstants()
	var shareErrorCode *string
	switch reason := errors.Unwrap(err).(type) {
	case *sv2.Sv2ExtranonceAllocatorErrorInvalidRollableSize:
		return constants.ErrorCodeOpenMiningChannelMinExtranonceSizeTooLarge, nil
	case *sv2.Sv2ExtranonceAllocatorErrorCapacityExhausted:
		return constants.ErrorCodeOpenMiningChannelChannelCapacityExhausted, nil
	case *sv2.Sv2ServerStandardChannelErrorOpenChannelInvalidNominalHashrate:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerStandardChannelErrorOpenChannelInvalidMaxTarget:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerStandardChannelErrorUpdateChannelInvalidNominalHashrate:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerStandardChannelErrorUpdateChannelInvalidMaxTarget:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerStandardChannelErrorShareValidationFailed:
		shareErrorCode = reason.ErrorCode
	case *sv2.Sv2ServerExtendedChannelErrorOpenChannelInvalidNominalHashrate:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerExtendedChannelErrorOpenChannelInvalidMaxTarget:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerExtendedChannelErrorUpdateChannelInvalidNominalHashrate:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerExtendedChannelErrorUpdateChannelInvalidMaxTarget:
		return reason.ErrorCode, nil
	case *sv2.Sv2ServerExtendedChannelErrorShareValidationFailed:
		shareErrorCode = reason.ErrorCode
	}
	if shareErrorCode != nil {
		return *shareErrorCode, nil
	}
	return "", err
}

// server is what the connections share.
type server struct {
	allocator *sv2.Sv2ExtranonceAllocator

	mu       sync.RWMutex
	work     *work
	outdated chan struct{} // closed as soon as there is newer work
}

func newServer() (*server, error) {
	extranonceBytes := uint32(len(serverID)) + sv2.Sv2ExtranonceBytesNeeded(maxChannels) + randomBytes + clientBytes
	allocator, err := sv2.NewSv2ExtranonceAllocator(serverID, extranonceBytes, maxChannels, randomBytes, random(16))
	if err != nil {
		return nil, err
	}
	s := &server{allocator: allocator, work: &work{}, outdated: make(chan struct{})}
	return s, s.newWork()
}

func (s *server) newWork() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.work = s.work.next()
	log.Printf("template %d on block %x", s.work.templateID, s.work.prevHash)
	// The allocator hands out the prefix of a closed channel again some blocks later. It has
	// to know each block before a channel works on it.
	if err := s.allocator.SetPrevHash(s.work.prevHash); err != nil {
		return err
	}
	close(s.outdated)
	s.outdated = make(chan struct{})
	return nil
}

// currentWork returns the newest work, and a channel that is closed once it is not that any
// more.
func (s *server) currentWork() (*work, <-chan struct{}) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.work, s.outdated
}

func (s *server) serve(conn net.Conn) {
	defer conn.Close()
	logger := log.New(os.Stderr, conn.RemoteAddr().String()+" ", log.LstdFlags|log.Lmsgprefix)
	codec, err := sv2.Sv2CodecStateNewResponderWithAuthority(authoritySecretKey, certificateSeconds)
	if err != nil {
		logger.Printf("no certificate: %v", err)
		return
	}
	c := &client{
		server:        s,
		conn:          conn,
		log:           logger,
		codec:         codec,
		encoder:       sv2.NewSv2Encoder(),
		decoder:       sv2.NewSv2Decoder(),
		channels:      make(map[uint32]*channel),
		lastChannelID: groupID,
	}
	logger.Printf("disconnected: %v", c.run())
	for _, channel := range c.channels {
		channel.inner.Destroy()
	}
	c.codec.Destroy()
	c.encoder.Destroy()
	c.decoder.Destroy()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:34254", "address to listen on")
	flag.Parse()

	server, err := newServer()
	if err != nil {
		log.Fatal(err)
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("listening on %s", listener.Addr())
	go func() {
		for range time.Tick(templateInterval) {
			if err := server.newWork(); err != nil {
				log.Fatal(err)
			}
		}
	}()
	for {
		conn, err := listener.Accept()
		if err != nil {
			// Too many open files, for example, which passes.
			log.Printf("accept: %v", err)
			time.Sleep(time.Second)
			continue
		}
		go server.serve(conn)
	}
}
