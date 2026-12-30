#!/usr/bin/env python3
"""
Stratum v2 Server Example

This example demonstrates how to create a TCP server that:
1. Listens for incoming connections
2. Performs Noise_NX handshake as a responder
3. Receives and decodes Stratum v2 messages
4. Accepts or refuses each SetupConnection
5. Refuses each request to open a channel, because it has no work to give
6. Prints other messages as they are received

Run this server, then use a client to connect and send messages.
"""

import socket
import base58
import threading
import time
from typing import Optional

from sv2 import (
    Sv2CodecState,
    Sv2Decoder,
    Sv2Encoder,
    Sv2Message,
    OpenMiningChannelError,
    SetupConnection,
    SetupConnectionError,
    SetupConnectionSuccess,
    sv2_codec_constants,
    sv2_common_messages_constants,
    sv2_has_requires_std_job,
    sv2_has_version_rolling,
    sv2_has_work_selection,
    sv2_mining_constants,
    sv2_setup_connection_get_version,
)

# The protocol version this server speaks.
SUPPORTED_VERSION = 2

def get_authority_keypair() -> tuple[bytes, bytes]:
    """Get authority keypair for the server."""
    # The authority key pair of the SRI examples, base58 encoded. Never use it outside of them.
    authority_pub_key_b58 = "9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72"
    authority_priv_key_b58 = "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n"
    
    # Decode from base58 to bytes and extract 32-byte keys according to SV2 spec
    pub_key_full = base58.b58decode(authority_pub_key_b58)
    priv_key_full = base58.b58decode(authority_priv_key_b58)
    
    # Extract the 32-byte keys according to SV2 specification
    authority_pub_key = pub_key_full[2:34]   # Skip 2-byte version prefix
    authority_priv_key = priv_key_full[:32]  # First 32 bytes
    
    return authority_pub_key, authority_priv_key

def recv_exact(sock: socket.socket, size: int) -> bytes:
    """Read exactly size bytes. A single recv may return only the first of them."""
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("peer closed the connection while reading")
        data += chunk
    return data

def perform_handshake(client_socket: socket.socket, responder: Sv2CodecState) -> bool:
    """
    Perform the 3-step Noise_NX handshake as responder.
    
    Returns True if handshake successful, False otherwise.
    """
    try:
        print("--- Starting Handshake as Responder ---")
        
        # Step 1: Receive initiator's ephemeral public key
        print("Step 1: Waiting for initiator's ephemeral public key...")
        step_0_data = recv_exact(client_socket, sv2_codec_constants().responder_expected_message_size)
        
        print(f"✓ Received step 0 frame: {len(step_0_data)} bytes")
        print(f"  Ephemeral key: {step_0_data.hex()[:32]}...")
        
        # Step 2: Process initiator frame and send response
        print("Step 2: Processing initiator frame and sending response...")
        step_1_frame = responder.step_1(step_0_data)
        client_socket.sendall(step_1_frame)
        
        print(f"✓ Sent step 1 response: {len(step_1_frame)} bytes")
        print(f"  Response includes: ephemeral key + encrypted static key + signature")
        
        # Step 3: Wait for initiator to complete handshake
        # Note: In Noise_NX, step 2 is sent by initiator, but our current implementation
        # doesn't require the responder to process it. The handshake is complete after step 1.
        print("Step 3: Handshake completed")
        print("✓ Secure channel established")
        
        return True
        
    except Exception as e:  # Catch all exceptions since Sv2CodecError might be a subclass
        # Check if it's a codec error by checking the type name
        if 'Sv2CodecError' in str(type(e)):
            print(f"✗ Handshake failed with codec error: {e}")
        else:
            print(f"✗ Handshake failed with error: {e}")
        return False

def handle_messages(client_socket: socket.socket, responder: Sv2CodecState):
    """
    Handle incoming encrypted messages after handshake.
    """
    decoder = Sv2Decoder()
    encoder = Sv2Encoder()
    print("\n--- Message Handling Phase ---")
    print("Waiting for encrypted messages...")
    
    try:
        message_count = 0
        
        # This example never gives up on a silent client. A server SHOULD close a connection that
        # opens no channel within a reasonable period (section 5.3.2 of the specification).
        while True:
            try:
                # Get the size of buffer that needs to be filled
                buffer_size = decoder.buffer_size()
                
                if buffer_size > 0:
                    # Read exactly the number of bytes the decoder needs
                    data = client_socket.recv(buffer_size)
                    
                    if not data:
                        print("Client disconnected")
                        break
                    
                    if len(data) != buffer_size:
                        print(f"⚠ Expected {buffer_size} bytes, got {len(data)} bytes")
                        # For TCP, we might get partial data, so we need to keep reading
                        while len(data) < buffer_size:
                            more_data = client_socket.recv(buffer_size - len(data))
                            if not more_data:
                                print("Client disconnected while reading")
                                return
                            data += more_data
                                        
                    # Try to decode with the exact amount of data
                    try:
                        decoded_message = decoder.try_decode(data, responder)
                        
                        # Successfully decoded a message!
                        message_count += 1
                        print(f"\n--- Message #{message_count} Decoded ---")
                        if not handle_decoded_message(decoded_message, encoder, responder, client_socket, message_count):
                            break
                        
                    except Exception as e:
                        # Check if it's a MissingBytes error
                        error_type = type(e).__name__
                        
                        # Handle MissingBytes error
                        if "MissingBytes" in error_type:
                            # Decoder needs more data, will check buffer_size again
                            continue
                        else:
                            print(f"✗ Unexpected decoding error: {e}")
                            break
                else:
                    # If buffer_size is 0, try calling try_decode with empty data to trigger buffer_size calculation
                    try:
                        decoded_message = decoder.try_decode(bytes(), responder)
                        # If this succeeds, we have a message (shouldn't happen on first call)
                        message_count += 1
                        print(f"\n--- Message #{message_count} Decoded (unexpected) ---")
                        if not handle_decoded_message(decoded_message, encoder, responder, client_socket, message_count):
                            break
                    except Exception as e:
                        # Check if it's a MissingBytes error
                        error_type = type(e).__name__
                        
                        # Handle MissingBytes error
                        if "MissingBytes" in error_type:
                            # Decoder updated buffer size, will check buffer_size again
                            continue
                        else:
                            print(f"✗ Unexpected error on initial decode: {e}")
                            break
                        
            except Exception as e:
                print(f"⚠ Error in message loop: {e}")
                break
                
    except Exception as e:
        print(f"✗ Error in message handling: {e}")
        
    finally:
        print(f"📊 Total messages received: {message_count}")

def answer_setup_connection(setup_connection: SetupConnection) -> Sv2Message:
    """
    Accept a SetupConnection, or refuse it when the server does not support what it asks for.
    """
    constants = sv2_common_messages_constants()

    def refuse(flags: int, error_code: str) -> Sv2Message:
        return Sv2Message.SETUP_CONNECTION_ERROR(  # type: ignore
            SetupConnectionError(flags=flags, error_code=error_code)
        )

    if setup_connection.protocol != constants.sv2_mining_protocol_discriminant:
        return refuse(0, constants.error_code_setup_connection_unsupported_protocol)

    # Accepting a connection commits the server to what the client's flags require, and this server
    # has none of these three features. Once it honours one, its check and its bit go. The flags are
    # checked before the version: whatever else is wrong, a client that requires standard jobs has to
    # be told that there are none.
    flags = setup_connection.flags
    if (
        sv2_has_requires_std_job(flags)
        or sv2_has_work_selection(flags)
        or sv2_has_version_rolling(flags)
    ):
        # The error names every flag the server does not support, not only the ones it was sent:
        # REQUIRES_STANDARD_JOBS is bit 0, REQUIRES_WORK_SELECTION bit 1 and
        # REQUIRES_VERSION_ROLLING bit 2. The bindings have no constants for the flag bits:
        # https://github.com/stratum-mining/stratum/issues/2075
        return refuse(0b111, constants.error_code_setup_connection_unsupported_feature_flags)

    used_version = sv2_setup_connection_get_version(
        setup_connection, SUPPORTED_VERSION, SUPPORTED_VERSION
    )
    if used_version is None:
        return refuse(0, constants.error_code_setup_connection_protocol_version_mismatch)

    # The flags of the answer are not the client's: they are what the server requires in turn. One
    # without standard channels says so with REQUIRES_EXTENDED_CHANNELS (bit 1). Once it has them,
    # this bit goes, together with the check for REQUIRES_STANDARD_JOBS.
    return Sv2Message.SETUP_CONNECTION_SUCCESS(  # type: ignore
        SetupConnectionSuccess(used_version=used_version, flags=0b10)
    )

def refuse_channel(request_id: int) -> Sv2Message:
    """
    Answer a request to open a channel. This server has no work to give, so it has room for none. One
    that has work has to support extended channels.
    """
    return Sv2Message.OPEN_MINING_CHANNEL_ERROR(  # type: ignore
        OpenMiningChannelError(
            request_id=request_id,
            error_code=sv2_mining_constants().error_code_open_mining_channel_channel_capacity_exhausted,
        )
    )

def handle_decoded_message(decoded_message, encoder, responder, client_socket, message_count) -> bool:
    """
    Answer a SetupConnection or a request to open a channel, and print the type of any other message.

    Returns False when the connection has to be closed.
    """
    
    # A client sends SetupConnection first, and only then. Nothing is answered before it.
    if decoded_message.is_SETUP_CONNECTION() != (message_count == 1):
        print(f"✗ Unexpected message #{message_count}: {type(decoded_message).__name__}")
        return False
    
    # Handle different message types
    if decoded_message.is_SETUP_CONNECTION():
        print("\n🎉 Received SetupConnection Message!")
        
        # Extract the SetupConnection data
        setup_connection = decoded_message.message
            
        print("--- SetupConnection Details ---")
        print(f"Protocol: {setup_connection.protocol}")
        print(f"Version Range: {setup_connection.min_version}-{setup_connection.max_version}")
        print(f"Flags: {setup_connection.flags}")
        print(f"Endpoint: {setup_connection.endpoint_host}:{setup_connection.endpoint_port}")
        print(f"Vendor: {setup_connection.vendor}")
        print(f"Hardware Version: {setup_connection.hardware_version}")
        print(f"Firmware: {setup_connection.firmware}")
        print(f"Device ID: {setup_connection.device_id}")
        
        answer = answer_setup_connection(setup_connection)
        
    elif decoded_message.is_OPEN_STANDARD_MINING_CHANNEL() or decoded_message.is_OPEN_EXTENDED_MINING_CHANNEL():
        print("📨 Received a request to open a channel")
        answer = refuse_channel(decoded_message.message.request_id)
        
    else:
        print(f"📨 Received message type: {type(decoded_message).__name__}")
        return True
    
    print(f"\n✓ Answering with: {answer.message}")
    
    # Encode and send the response
    try:
        encoded_response = encoder.encode(answer, responder)
        client_socket.sendall(encoded_response)
        print(f"✓ Sent response: {len(encoded_response)} bytes")
        print(f"  Response data: {encoded_response.hex()[:64]}...")
        
    except Exception as e:
        print(f"✗ Failed to encode/send response: {e}")
        return False
    
    if answer.is_SETUP_CONNECTION_ERROR():
        # Closing with bytes of the client left unread resets the connection, so the refusal gets a
        # second to arrive first. One that takes longer can still be lost.
        time.sleep(1)
        return False
    
    return True

def handle_client(client_socket: socket.socket, client_address: tuple):
    """
    Handle a single client connection.
    """
    print(f"\n🔗 New client connected from {client_address[0]}:{client_address[1]}")
    
    try:
        # Get authority keypair
        authority_pub_key, authority_priv_key = get_authority_keypair()
        print(f"✓ Using authority keys:")
        print(f"  Public key: {authority_pub_key.hex()[:16]}...")
        print(f"  Private key: {authority_priv_key.hex()[:16]}...")
        
        # Create responder
        cert_validity_secs = 86400  # 24 hours
        # signing the certificate here keeps the example short: a server outside development
        # holds a static key and a certificate issued elsewhere, see Sv2CodecState.new_responder
        responder = Sv2CodecState.new_responder_with_authority(
            authority_priv_key,
            cert_validity_secs
        )
        print("✓ Responder created successfully")
        
        # Perform handshake
        if perform_handshake(client_socket, responder):
            # Handle messages after successful handshake
            handle_messages(client_socket, responder)
        else:
            print("✗ Handshake failed, closing connection")
            
    except Exception as e:
        print(f"✗ Error handling client: {e}")
        
    finally:
        client_socket.close()
        print(f"🔌 Connection closed for {client_address[0]}:{client_address[1]}")

def start_server(host: str = "0.0.0.0", port: int = 34254):
    """
    Start the Stratum v2 server.
    """
    print("🚀 Starting Stratum v2 Server")
    print("=" * 50)
    print(f"Listening on {host}:{port}")
    print("Press Ctrl+C to stop the server")
    print("=" * 50)
    
    # Create server socket
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    
    try:
        server_socket.bind((host, port))
        server_socket.listen(5)
        print(f"✓ Server listening on {host}:{port}")
        
        while True:
            try:
                # Accept incoming connections
                client_socket, client_address = server_socket.accept()
                
                # Handle each client in a separate thread
                client_thread = threading.Thread(
                    target=handle_client,
                    args=(client_socket, client_address),
                    daemon=True
                )
                client_thread.start()
                
            except KeyboardInterrupt:
                print("\n🛑 Server shutdown requested")
                break
                
    except Exception as e:
        print(f"✗ Server error: {e}")
        
    finally:
        server_socket.close()
        print("✓ Server socket closed")

def main():
    """
    Main function to start the server.
    """
    print("Stratum v2 Server Example")
    print("This server will:")
    print("1. Listen for TCP connections")
    print("2. Perform Noise_NX handshake as responder")
    print("3. Receive and decode SetupConnection messages")
    print()
    
    try:
        start_server()
    except KeyboardInterrupt:
        print("\n👋 Server stopped by user")
    except Exception as e:
        print(f"✗ Server failed to start: {e}")

if __name__ == "__main__":
    main()
