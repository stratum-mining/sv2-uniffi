// Command server is a Stratum V2 server example. It:
//
//  1. listens for TCP connections
//  2. performs the Noise_NX handshake as responder
//  3. receives and decodes Stratum V2 messages
//  4. accepts or refuses each SetupConnection
//  5. refuses each request to open a channel, because it has no work to give
//
// Run it, then run the client example to see the complete flow.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// certValiditySecs is how long the certificate signed during the handshake is valid.
const certValiditySecs = 86400

// supportedVersion is the protocol version this server speaks.
const supportedVersion = 2

// The authority key pair of the SRI examples. Never use it outside of them.
var (
	authorityPublicKey = []byte{
		36, 238, 60, 56, 4, 161, 170, 164,
		192, 59, 128, 234, 25, 247, 165, 134,
		60, 145, 110, 137, 148, 183, 219, 148,
		163, 186, 215, 238, 9, 43, 108, 231,
	}
	authorityPrivateKey = []byte{
		101, 153, 94, 177, 150, 49, 244, 120,
		164, 111, 250, 92, 241, 229, 69, 9,
		30, 254, 149, 14, 174, 172, 116, 130,
		255, 220, 6, 235, 106, 137, 246, 151,
	}
)

func main() {
	addr := flag.String("addr", "127.0.0.1:34254", "address to listen on")
	flag.Parse()

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen on %s: %v", *addr, err)
	}
	defer listener.Close()
	log.Printf("Stratum V2 server listening on %s", listener.Addr())

	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Fatalf("accept: %v", err)
		}
		go func() {
			defer conn.Close()
			log.Printf("client connected from %s", conn.RemoteAddr())
			if err := handleClient(conn); err != nil {
				log.Printf("client %s: %v", conn.RemoteAddr(), err)
			}
			log.Printf("connection closed for %s", conn.RemoteAddr())
		}()
	}
}

// handleClient runs the handshake and then answers messages until the client
// disconnects, is refused or sends a message out of order.
func handleClient(conn net.Conn) error {
	// Signing the certificate here keeps the example short: a server outside
	// development holds a static key and a certificate issued elsewhere, see
	// Sv2CodecStateNewResponder.
	responder, err := sv2.Sv2CodecStateNewResponderWithAuthority(authorityPrivateKey, certValiditySecs)
	if err != nil {
		return fmt.Errorf("create responder: %w", err)
	}
	defer responder.Destroy()

	if err := performHandshake(conn, responder); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	log.Print("handshake completed, secure channel established")

	decoder := sv2.NewSv2Decoder()
	defer decoder.Destroy()
	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()

	// This example never gives up on a silent client. A server SHOULD close a
	// connection that opens no channel within a reasonable period (section 5.3.2
	// of the specification).
	for first := true; ; first = false {
		message, err := readMessage(conn, decoder, responder)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read message: %w", err)
		}
		// A client sends SetupConnection first, and only then. Nothing is
		// answered before it.
		if _, ok := message.(sv2.Sv2MessageSetupConnection); ok != first {
			return fmt.Errorf("unexpected message: %T", message)
		}
		if err := handleMessage(conn, encoder, responder, message); err != nil {
			return err
		}
	}
}

// performHandshake runs the Noise_NX handshake as responder: it reads the
// initiator's frame and answers with its own, which completes the handshake on
// this side.
func performHandshake(conn net.Conn, responder *sv2.Sv2CodecState) error {
	initiatorFrame := make([]byte, sv2.Sv2CodecConstants().ResponderExpectedMessageSize)
	if _, err := io.ReadFull(conn, initiatorFrame); err != nil {
		return fmt.Errorf("read initiator frame: %w", err)
	}

	responderFrame, err := responder.Step1(initiatorFrame)
	if err != nil {
		return fmt.Errorf("step 1: %w", err)
	}
	if _, err := conn.Write(responderFrame); err != nil {
		return fmt.Errorf("send responder frame: %w", err)
	}
	return nil
}

// readMessage reads one encrypted message from conn. The decoder says how many
// bytes it needs next, and reports MissingBytes until a whole frame has arrived.
func readMessage(conn net.Conn, decoder *sv2.Sv2Decoder, state *sv2.Sv2CodecState) (sv2.Sv2Message, error) {
	for {
		size, err := decoder.BufferSize()
		if err != nil {
			return nil, err
		}
		chunk := make([]byte, size)
		if _, err := io.ReadFull(conn, chunk); err != nil {
			return nil, err
		}

		message, err := decoder.TryDecode(chunk, state)
		if err == nil {
			return message, nil
		}
		if !errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
			return nil, err
		}
	}
}

// answerSetupConnection accepts a SetupConnection, or refuses it when the
// server does not support what it asks for.
func answerSetupConnection(request sv2.SetupConnection) (sv2.Sv2Message, error) {
	constants := sv2.Sv2CommonMessagesConstants()
	refuse := func(flags uint32, errorCode string) (sv2.Sv2Message, error) {
		return sv2.Sv2MessageSetupConnectionError{
			Message: sv2.SetupConnectionError{Flags: flags, ErrorCode: errorCode},
		}, nil
	}

	if request.Protocol != constants.Sv2MiningProtocolDiscriminant {
		return refuse(0, constants.ErrorCodeSetupConnectionUnsupportedProtocol)
	}

	// Accepting a connection commits the server to what the client's flags
	// require, and this server has none of these three features. Once it honours
	// one, its check and its bit go. The flags are checked before the version:
	// whatever else is wrong, a client that requires standard jobs has to be told
	// that there are none.
	if sv2.Sv2HasRequiresStdJob(request.Flags) ||
		sv2.Sv2HasWorkSelection(request.Flags) ||
		sv2.Sv2HasVersionRolling(request.Flags) {
		// The error names every flag the server does not support, not only the
		// ones it was sent: REQUIRES_STANDARD_JOBS is bit 0,
		// REQUIRES_WORK_SELECTION bit 1 and REQUIRES_VERSION_ROLLING bit 2. The
		// bindings have no constants for the flag bits:
		// https://github.com/stratum-mining/stratum/issues/2075
		return refuse(0b111, constants.ErrorCodeSetupConnectionUnsupportedFeatureFlags)
	}

	usedVersion, err := sv2.Sv2SetupConnectionGetVersion(request, supportedVersion, supportedVersion)
	if err != nil {
		return nil, err
	}
	if usedVersion == nil {
		return refuse(0, constants.ErrorCodeSetupConnectionProtocolVersionMismatch)
	}

	// The flags of the answer are not the client's: they are what the server
	// requires in turn. One without standard channels says so with
	// REQUIRES_EXTENDED_CHANNELS (bit 1). Once it has them, this bit goes,
	// together with the check for REQUIRES_STANDARD_JOBS.
	return sv2.Sv2MessageSetupConnectionSuccess{
		Message: sv2.SetupConnectionSuccess{UsedVersion: *usedVersion, Flags: 0b10},
	}, nil
}

// refuseChannel answers a request to open a channel. This server has no work to
// give, so it has room for none. One that has work has to support extended
// channels.
func refuseChannel(requestID uint32) sv2.Sv2Message {
	return sv2.Sv2MessageOpenMiningChannelError{
		Message: sv2.OpenMiningChannelError{
			RequestId: requestID,
			ErrorCode: sv2.Sv2MiningConstants().ErrorCodeOpenMiningChannelChannelCapacityExhausted,
		},
	}
}

// handleMessage answers a SetupConnection or a request to open a channel, and
// prints the type of any other message. It returns an error when the connection
// has to be closed, which includes refusing it.
func handleMessage(conn net.Conn, encoder *sv2.Sv2Encoder, responder *sv2.Sv2CodecState, message sv2.Sv2Message) error {
	var answer sv2.Sv2Message
	switch message := message.(type) {
	case sv2.Sv2MessageSetupConnection:
		request := message.Message
		log.Printf("received SetupConnection: protocol=%d versions=%d-%d flags=%d endpoint=%s:%d vendor=%q hardware=%q firmware=%q device=%q",
			request.Protocol, request.MinVersion, request.MaxVersion, request.Flags,
			request.EndpointHost, request.EndpointPort,
			request.Vendor, request.HardwareVersion, request.Firmware, request.DeviceId)

		var err error
		if answer, err = answerSetupConnection(request); err != nil {
			return fmt.Errorf("answer SetupConnection: %w", err)
		}
	case sv2.Sv2MessageOpenStandardMiningChannel:
		log.Print("received OpenStandardMiningChannel")
		answer = refuseChannel(message.Message.RequestId)
	case sv2.Sv2MessageOpenExtendedMiningChannel:
		log.Print("received OpenExtendedMiningChannel")
		answer = refuseChannel(message.Message.RequestId)
	default:
		log.Printf("received message of type %T", message)
		return nil
	}

	frame, err := encoder.Encode(answer, responder)
	if err != nil {
		return fmt.Errorf("encode %T: %w", answer, err)
	}
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("send %T: %w", answer, err)
	}
	log.Printf("sent %+v", answer)

	if refusal, ok := answer.(sv2.Sv2MessageSetupConnectionError); ok {
		// Closing with bytes of the client left unread resets the connection, so
		// the refusal gets a second to arrive first. One that takes longer can
		// still be lost.
		time.Sleep(time.Second)
		return fmt.Errorf("connection refused: %s", refusal.Message.ErrorCode)
	}
	return nil
}
