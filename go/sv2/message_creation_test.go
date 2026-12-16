package sv2_test

import (
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestMessageCreation(t *testing.T) {
	setupConnection := sv2.SetupConnection{
		Protocol:        1,
		MinVersion:      2,
		MaxVersion:      2,
		Flags:           0,
		EndpointHost:    "test.example.com",
		EndpointPort:    4444,
		Vendor:          "Test Miner",
		HardwareVersion: "v1.0",
		Firmware:        "test-1.0.0",
		DeviceId:        "test-device",
	}

	var sv2Msg sv2.Sv2Message = sv2.Sv2MessageSetupConnection{
		Message: setupConnection,
	}

	wrappedSetup, ok := sv2Msg.(sv2.Sv2MessageSetupConnection)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnection, got %T", sv2Msg)
	}

	got := wrappedSetup.Message
	if got.Protocol != 1 ||
		got.MinVersion != 2 ||
		got.MaxVersion != 2 ||
		got.Flags != 0 ||
		got.EndpointHost != "test.example.com" ||
		got.EndpointPort != 4444 ||
		got.Vendor != "Test Miner" ||
		got.HardwareVersion != "v1.0" ||
		got.Firmware != "test-1.0.0" ||
		got.DeviceId != "test-device" {
		t.Fatalf("SetupConnection fields were not preserved: %+v", got)
	}

	var successMsg sv2.Sv2Message = sv2.Sv2MessageSetupConnectionSuccess{
		Message: sv2.SetupConnectionSuccess{
			UsedVersion: 2,
			Flags:       0,
		},
	}

	wrappedSuccess, ok := successMsg.(sv2.Sv2MessageSetupConnectionSuccess)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnectionSuccess, got %T", successMsg)
	}
	if wrappedSuccess.Message.UsedVersion != 2 || wrappedSuccess.Message.Flags != 0 {
		t.Fatalf("SetupConnectionSuccess fields were not preserved: %+v", wrappedSuccess.Message)
	}
}
