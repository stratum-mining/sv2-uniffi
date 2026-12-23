#!/usr/bin/env python3
"""
Error handling tests for sv2-uniffi.

Tests that verify proper error handling and exception raising.
"""

import traceback

def test_error_handling():
    """Test error handling."""
    try:
        from sv2 import Sv2CodecState, Sv2CodecError
        
        # Test invalid key size
        try:
            invalid_key = b"too_short"
            Sv2CodecState.new_initiator(invalid_key)
            print("✗ Error handling test failed - should have thrown exception")
            return False
        except Sv2CodecError.BadKey:
            # Expected error
            pass
        try:
            Sv2CodecState.new_responder_with_authority(b"bad_private", 86400)
            raise Exception("a short authority private key was accepted")
        except Sv2CodecError.BadKey:
            pass
        try:
            Sv2CodecState.new_responder_with_authority(b"\x07" * 32, 86400).step_1(b"\x00\x01\x02")
            raise Exception("a short first handshake message was accepted")
        except Sv2CodecError.BadInitiatorFrame:
            pass
        
        # Note: Random 32-byte keys may or may not fail depending on the cryptographic implementation
        # so we don't test that case to avoid flaky tests

        print("✓ Error handling test passed")
        return True
    except Exception as e:
        print(f"✗ Error handling test failed: {e}")
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = test_error_handling()
    exit(0 if success else 1) 