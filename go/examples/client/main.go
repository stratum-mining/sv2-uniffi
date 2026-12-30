// Command client is a Stratum V2 client example. It:
//
//  1. connects to a Stratum V2 server
//  2. performs the Noise_NX handshake as initiator
//  3. sends a SetupConnection message
//  4. checks whether the server accepted it
//
// Run the server example first, then run this client to see the complete flow.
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

// responderFrameSize is the size of the second handshake frame: the responder's
// ephemeral key, its encrypted static key and the encrypted certificate.
const responderFrameSize = 234

// supportedVersion is the protocol version this client speaks.
const supportedVersion = 2

// The authority public key of the SRI examples, which the server example signs
// its certificate with.
var authorityPublicKey = []byte{
	36, 238, 60, 56, 4, 161, 170, 164,
	192, 59, 128, 234, 25, 247, 165, 134,
	60, 145, 110, 137, 148, 183, 219, 148,
	163, 186, 215, 238, 9, 43, 108, 231,
}

func main() {
	addr := flag.String("addr", "127.0.0.1:34254", "address of the server")
	flag.Parse()

	if err := run(*addr); err != nil {
		log.Fatal(err)
	}
}

func run(addr string) error {
	conn, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return fmt.Errorf("connect to %s (is the server example running?): %w", addr, err)
	}
	defer conn.Close()
	log.Printf("connected to %s", addr)

	initiator, err := sv2.Sv2CodecStateNewInitiator(authorityPublicKey)
	if err != nil {
		return fmt.Errorf("create initiator: %w", err)
	}
	defer initiator.Destroy()

	if err := performHandshake(conn, initiator); err != nil {
		return fmt.Errorf("handshake: %w", err)
	}
	log.Print("handshake completed, secure channel established")

	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()
	decoder := sv2.NewSv2Decoder()
	defer decoder.Destroy()

	server := conn.RemoteAddr().(*net.TCPAddr)
	setupConnection := sv2.Sv2MessageSetupConnection{
		Message: sv2.SetupConnection{
			Protocol:        sv2.Sv2CommonMessagesConstants().Sv2MiningProtocolDiscriminant,
			MinVersion:      supportedVersion,
			MaxVersion:      supportedVersion,
			Flags:           0,
			EndpointHost:    server.IP.String(),
			EndpointPort:    uint16(server.Port),
			Vendor:          "Example Go Client",
			HardwareVersion: "v1.0.0",
			Firmware:        "go-client-1.0",
			DeviceId:        "go-client-001",
		},
	}
	frame, err := encoder.Encode(setupConnection, initiator)
	if err != nil {
		return fmt.Errorf("encode SetupConnection: %w", err)
	}
	if _, err := conn.Write(frame); err != nil {
		return fmt.Errorf("send SetupConnection: %w", err)
	}
	log.Printf("sent SetupConnection (%d bytes)", len(frame))

	message, err := readMessage(conn, decoder, initiator)
	if err != nil {
		return fmt.Errorf("read response: %w", err)
	}
	switch answer := message.(type) {
	case sv2.Sv2MessageSetupConnectionSuccess:
		log.Printf("received SetupConnectionSuccess: used_version=%d flags=%d",
			answer.Message.UsedVersion, answer.Message.Flags)
		if answer.Message.UsedVersion != supportedVersion {
			return errors.New("server chose a version this client did not offer")
		}
		// The flags are what the server requires, and a client that goes on has
		// to honour them: no version rolling with REQUIRES_FIXED_VERSION (bit 0),
		// no standard channels with REQUIRES_EXTENDED_CHANNELS (bit 1). This
		// client stops here and does neither.
		return nil
	case sv2.Sv2MessageSetupConnectionError:
		return fmt.Errorf("server refused the connection: %s (flags=%d)",
			answer.Message.ErrorCode, answer.Message.Flags)
	default:
		return fmt.Errorf("expected the answer to SetupConnection, got %T", message)
	}
}

// performHandshake runs the Noise_NX handshake as initiator: it sends its
// ephemeral key, reads the responder's frame and checks the certificate in it
// against the authority public key.
func performHandshake(conn net.Conn, initiator *sv2.Sv2CodecState) error {
	initiatorFrame, err := initiator.Step0()
	if err != nil {
		return fmt.Errorf("step 0: %w", err)
	}
	if _, err := conn.Write(initiatorFrame); err != nil {
		return fmt.Errorf("send initiator frame: %w", err)
	}

	responderFrame := make([]byte, responderFrameSize)
	if _, err := io.ReadFull(conn, responderFrame); err != nil {
		return fmt.Errorf("read responder frame: %w", err)
	}
	if _, err := initiator.Step2(responderFrame); err != nil {
		return fmt.Errorf("step 2: %w", err)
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
