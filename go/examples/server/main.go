// Command server is a Stratum V2 server example. It:
//
//  1. listens for TCP connections
//  2. performs the Noise_NX handshake as responder
//  3. receives and decodes Stratum V2 messages
//  4. answers SetupConnection with SetupConnectionSuccess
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

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// initiatorFrameSize is the size of the first handshake frame: the initiator's
// ElligatorSwift-encoded ephemeral public key.
const initiatorFrameSize = 64

// certValiditySecs is how long the certificate signed during the handshake is valid.
const certValiditySecs = 86400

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
// disconnects or sends a message out of order.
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
	initiatorFrame := make([]byte, initiatorFrameSize)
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
// prints the type of any other message.
func handleMessage(conn net.Conn, encoder *sv2.Sv2Encoder, responder *sv2.Sv2CodecState, message sv2.Sv2Message) error {
	var answer sv2.Sv2Message
	switch message := message.(type) {
	case sv2.Sv2MessageSetupConnection:
		request := message.Message
		log.Printf("received SetupConnection: protocol=%d versions=%d-%d flags=%d endpoint=%s:%d vendor=%q hardware=%q firmware=%q device=%q",
			request.Protocol, request.MinVersion, request.MaxVersion, request.Flags,
			request.EndpointHost, request.EndpointPort,
			request.Vendor, request.HardwareVersion, request.Firmware, request.DeviceId)

		answer = sv2.Sv2MessageSetupConnectionSuccess{
			Message: sv2.SetupConnectionSuccess{
				UsedVersion: request.MaxVersion,
				Flags:       request.Flags,
			},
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
	return nil
}
