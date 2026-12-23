#!/usr/bin/env python3
"""
Test runner for sv2-uniffi.

Runs all tests and provides a summary of results.
"""

from test_import import test_import
from test_handshake import test_handshake
from test_message_creation import test_message_creation
from test_encoding_decoding import test_encoding_decoding
from test_error_handling import test_error_handling
from test_extended_channel_server import test_extended_channel_server
from test_examples import test_examples
from test_extranonce_allocator import test_extranonce_allocator
from test_share_accounting import test_share_accounting
from test_certificates import test_certificates
from test_server_channels import test_server_channels
from test_share_validation import test_share_validation
from test_client_channels import test_client_channels
from test_job_factory import test_job_factory
from test_channel_utilities import test_channel_utilities
from test_message_utilities import test_message_utilities

def run_all_tests():
    """Run all tests and report results."""
    print("Running sv2-uniffi Tests")
    print("=" * 40)
    
    results = []
    
    # Test 1: Import
    print("\n1. Import Test:")
    results.append(test_import())
    
    # Test 2: Handshake
    print("\n2. Handshake Test:")
    handshake_success, initiator, responder = test_handshake()
    results.append(handshake_success)
    
    # Test 3: Message creation
    print("\n3. Message Creation Test:")
    message_success, message = test_message_creation()
    results.append(message_success)
    
    # Test 4: Encoding/decoding (depends on previous tests)
    print("\n4. Encoding/Decoding Test:")
    results.append(test_encoding_decoding(initiator, responder, message))
    
    # Test 5: Error handling
    print("\n5. Error Handling Test:")
    results.append(test_error_handling())
    
    # Test 6: Extended channel server
    print("\n6. Extended Channel Server Test:")
    results.append(test_extended_channel_server())

    # Test 7: Extranonce allocator
    print("\n7. Extranonce Allocator Test:")
    results.append(test_extranonce_allocator())

    # Test 8: Share accounting
    print("\n8. Share Accounting Test:")
    results.append(test_share_accounting())

    # Test 9: Certificates
    print("\n9. Certificate Test:")
    results.append(test_certificates())

    # Test 10: Server channels
    print("\n10. Server Channels Test:")
    results.append(test_server_channels())

    # Test 11: Share validation
    print("\n11. Share Validation Test:")
    results.append(test_share_validation())

    # Test 12: Client channels
    print("\n12. Client Channels Test:")
    results.append(test_client_channels())

    # Test 13: Job factory
    print("\n13. Job Factory Test:")
    results.append(test_job_factory())

    # Test 14: Channel utilities
    print("\n14. Channel Utilities Test:")
    results.append(test_channel_utilities())

    # Test 15: Message utilities
    print("\n15. Message Utilities Test:")
    results.append(test_message_utilities())

    # Test 16: Self-contained Python examples
    print("\n16. Example Smoke Tests:")
    results.append(test_examples())
    
    # Summary
    print("\n" + "=" * 40)
    passed = sum(results)
    total = len(results)
    
    print(f"Tests passed: {passed}/{total}")
    
    if passed == total:
        print("✓ All tests passed!")
        return True
    else:
        print("✗ Some tests failed!")
        return False

if __name__ == "__main__":
    success = run_all_tests()
    exit(0 if success else 1)
