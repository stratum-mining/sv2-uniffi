mod certificate;
mod constants;
mod decoder;
mod encoder;
mod error;
mod plain;
mod state;

#[cfg(test)]
mod tests {
    use binary_sv2::B0255Owned;
    use std::convert::TryInto;
    use std::sync::{Arc, Barrier};
    use std::thread;

    use crate::codec::{
        decoder::Sv2Decoder,
        encoder::Sv2Encoder,
        error::Sv2CodecError,
        state::{InnerCodecState, Sv2CodecState},
    };
    use crate::messages::{
        common::{SetupConnection, SetupConnectionSuccess},
        error::Sv2MessageError,
        mining::UpdateChannel,
        template_distribution::RequestTransactionDataSuccess,
        Sv2Message,
    };

    /// `SetupConnectionError` with its string as the bytes it is on the wire, to write one
    /// the message type itself refuses.
    #[derive(binary_sv2::Serialize)]
    struct RawSetupConnectionError {
        flags: u32,
        error_code: B0255Owned,
    }

    /// A message with no field, to write a frame that declares no payload.
    #[derive(binary_sv2::Serialize)]
    struct NoPayload {}

    fn authority_public_key() -> Vec<u8> {
        vec![
            36, 238, 60, 56, 4, 161, 170, 164, 192, 59, 128, 234, 25, 247, 165, 134, 60, 145, 110,
            137, 148, 183, 219, 148, 163, 186, 215, 238, 9, 43, 108, 231,
        ]
    }

    fn authority_private_key() -> Vec<u8> {
        vec![
            101, 153, 94, 177, 150, 49, 244, 120, 164, 111, 250, 92, 241, 229, 69, 9, 30, 254, 149,
            14, 174, 172, 116, 130, 255, 220, 6, 235, 106, 137, 246, 151,
        ]
    }

    fn decode_frame(
        decoder: &Sv2Decoder,
        frame: &[u8],
        state: &Arc<Sv2CodecState>,
    ) -> Result<Sv2Message, Sv2CodecError> {
        let mut offset = 0usize;
        for _ in 0..8 {
            let needed = decoder.buffer_size()? as usize;
            let chunk = if needed == 0 {
                Vec::new()
            } else {
                let end = offset + needed;
                assert!(
                    end <= frame.len(),
                    "decoder requested {} bytes at offset {}, frame len {}",
                    needed,
                    offset,
                    frame.len()
                );
                let slice = frame[offset..end].to_vec();
                offset = end;
                slice
            };

            match decoder.try_decode(chunk, Arc::clone(state)) {
                Ok(msg) => {
                    assert_eq!(offset, frame.len(), "unconsumed trailing frame bytes");
                    return Ok(msg);
                }
                Err(Sv2CodecError::MissingBytes) => continue,
                Err(err) => return Err(err),
            }
        }
        panic!("decoder did not yield a message within expected steps");
    }

    fn transport_pair() -> (Arc<Sv2CodecState>, Arc<Sv2CodecState>) {
        let initiator = Arc::new(Sv2CodecState::new_initiator(authority_public_key()).unwrap());
        let responder = Arc::new(
            Sv2CodecState::new_responder_with_authority(authority_private_key(), 86_400).unwrap(),
        );
        let step_1 = responder.step_1(initiator.step_0().unwrap()).unwrap();
        initiator.step_2(step_1).unwrap();
        (initiator, responder)
    }

    fn setup_connection(protocol: u8, vendor: &str) -> Sv2Message {
        Sv2Message::SetupConnection {
            message: SetupConnection {
                protocol,
                min_version: 2,
                max_version: 2,
                flags: 0,
                endpoint_host: "pool.example.com".to_string(),
                endpoint_port: 3333,
                vendor: vendor.to_string(),
                hardware_version: "v1".to_string(),
                firmware: "1.0.0".to_string(),
                device_id: "dev".to_string(),
            },
        }
    }

    #[test]
    fn a_protocol_the_crate_has_no_name_for_round_trips() {
        let (initiator, responder) = transport_pair();
        let frame = Sv2Encoder::new()
            .encode(setup_connection(0x7f, "Miner"), Arc::clone(&initiator))
            .unwrap();
        match decode_frame(&Sv2Decoder::new(), &frame, &responder).unwrap() {
            Sv2Message::SetupConnection { message } => assert_eq!(message.protocol, 0x7f),
            _ => panic!("unexpected message"),
        }
    }

    #[test]
    fn a_string_outside_printable_ascii_is_not_encoded() {
        let (initiator, _) = transport_pair();
        for vendor in ["Min\ner", "Minér"] {
            assert!(matches!(
                Sv2Encoder::new().encode(setup_connection(0, vendor), Arc::clone(&initiator)),
                Err(Sv2CodecError::Sv2MessagesError {
                    error: Sv2MessageError::FailedToSerializeString
                })
            ));
        }
    }

    #[test]
    fn a_float_that_is_not_a_hashrate_is_not_encoded() {
        let (initiator, _) = transport_pair();
        for nominal_hash_rate in [f32::NAN, f32::INFINITY, -1.0, -0.0] {
            let message = Sv2Message::UpdateChannel {
                message: UpdateChannel {
                    channel_id: 1,
                    nominal_hash_rate,
                    max_target: vec![0xff; 32],
                },
            };
            assert!(matches!(
                Sv2Encoder::new().encode(message, Arc::clone(&initiator)),
                Err(Sv2CodecError::FailedToConvertMessageToFrame)
            ));
        }
    }

    #[test]
    fn a_frame_that_fails_to_decrypt_ends_the_session() {
        let (initiator, responder) = transport_pair();
        let encoder = Sv2Encoder::new();
        let intact = encoder
            .encode(setup_connection(0, "Miner"), Arc::clone(&initiator))
            .unwrap();
        let mut tampered = intact.clone();
        tampered[0] ^= 1;

        assert!(matches!(
            decode_frame(&Sv2Decoder::new(), &tampered, &responder),
            Err(Sv2CodecError::FailedToDecryptFrame)
        ));
        // the same frame as it was sent would still decrypt under the nonce the failure left,
        // had the session kept its decrypting half
        assert!(matches!(
            decode_frame(&Sv2Decoder::new(), &intact, &responder),
            Err(Sv2CodecError::FailedToDecryptFrame)
        ));
        // the handshake stays complete: only reading is over
        assert!(responder.handshake_complete().unwrap());
    }

    #[test]
    fn a_float_the_protocol_forbids_is_decoded_as_it_is() {
        let mut frame = plain_frame(Sv2Message::UpdateChannel {
            message: UpdateChannel {
                channel_id: 1,
                nominal_hash_rate: 1.0,
                max_target: vec![0xff; 32],
            },
        });
        // the float follows the 6 bytes of the header and the 4 of the channel id
        frame[10..14].copy_from_slice(&f32::NAN.to_le_bytes());
        let decoder = crate::codec::plain::Sv2PlainDecoder::new();
        let mut offset = 0;
        let decoded = loop {
            let size = decoder.buffer_size().unwrap() as usize;
            match decoder.try_decode(frame[offset..offset + size].to_vec()) {
                Ok(message) => break message,
                Err(Sv2CodecError::MissingBytes) => offset += size,
                Err(error) => panic!("unexpected error: {}", error),
            }
        };
        match decoded {
            Sv2Message::UpdateChannel { message } => assert!(message.nominal_hash_rate.is_nan()),
            _ => panic!("unexpected message"),
        }
    }

    #[test]
    fn a_frame_that_is_not_a_message_does_not_end_the_session() {
        let (initiator, responder) = transport_pair();
        // a frame of a message type no subprotocol has, encrypted as the session would
        let unknown = {
            let mut state = initiator.inner.lock().unwrap();
            let InnerCodecState::Transport { encrypt, .. } = &mut *state else {
                panic!("the handshake is complete");
            };
            let message = common_messages_sv2::SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            };
            let frame = codec_sv2::MessageFrame::from_message(message, 0xff, 0, false).unwrap();
            let bytes = codec_sv2::NoiseEncoder::new()
                .encode_transport(frame, encrypt)
                .unwrap();
            bytes.as_ref().to_vec()
        };
        let decoder = Sv2Decoder::new();
        assert!(matches!(
            decode_frame(&decoder, &unknown, &responder),
            Err(Sv2CodecError::FailedToDecodeFrame)
        ));

        // a frame of an extension the crates do not know is its own error
        let unknown_extension = {
            let mut state = initiator.inner.lock().unwrap();
            let InnerCodecState::Transport { encrypt, .. } = &mut *state else {
                panic!("the handshake is complete");
            };
            let message = common_messages_sv2::SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            };
            let frame = codec_sv2::MessageFrame::from_message(message, 0x01, 0x7777, true).unwrap();
            let bytes = codec_sv2::NoiseEncoder::new()
                .encode_transport(frame, encrypt)
                .unwrap();
            bytes.as_ref().to_vec()
        };
        assert!(matches!(
            decode_frame(&decoder, &unknown_extension, &responder),
            Err(Sv2CodecError::UnknownExtension {
                extension_type: 0x7777
            })
        ));

        // a frame of a message with the channel_msg bit its type does not have
        let wrong_bit = {
            let mut state = initiator.inner.lock().unwrap();
            let InnerCodecState::Transport { encrypt, .. } = &mut *state else {
                panic!("the handshake is complete");
            };
            let message = common_messages_sv2::SetupConnectionSuccess {
                used_version: 2,
                flags: 0,
            };
            let frame = codec_sv2::MessageFrame::from_message(
                message,
                common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS,
                0,
                true,
            )
            .unwrap();
            let bytes = codec_sv2::NoiseEncoder::new()
                .encode_transport(frame, encrypt)
                .unwrap();
            bytes.as_ref().to_vec()
        };
        assert!(matches!(
            decode_frame(&decoder, &wrong_bit, &responder),
            Err(Sv2CodecError::FailedToDecodeFrame)
        ));

        // a frame of a message with a string that is not printable ASCII, next to the same
        // frame with one that is
        let raw_error = |error_code: Vec<u8>| {
            let mut state = initiator.inner.lock().unwrap();
            let InnerCodecState::Transport { encrypt, .. } = &mut *state else {
                panic!("the handshake is complete");
            };
            let message = RawSetupConnectionError {
                flags: 0,
                error_code: error_code.try_into().unwrap(),
            };
            let frame = codec_sv2::MessageFrame::from_message(
                message,
                common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR,
                0,
                false,
            )
            .unwrap();
            let bytes = codec_sv2::NoiseEncoder::new()
                .encode_transport(frame, encrypt)
                .unwrap();
            bytes.as_ref().to_vec()
        };
        assert!(matches!(
            decode_frame(&decoder, &raw_error(vec![b'a', b'b']), &responder),
            Ok(Sv2Message::SetupConnectionError { .. })
        ));
        assert!(matches!(
            decode_frame(&decoder, &raw_error(vec![b'a', 0x07]), &responder),
            Err(Sv2CodecError::FailedToDecodeFrame)
        ));

        let next = Sv2Encoder::new()
            .encode(setup_connection(0, "Miner"), Arc::clone(&initiator))
            .unwrap();
        assert!(matches!(
            decode_frame(&decoder, &next, &responder),
            Ok(Sv2Message::SetupConnection { .. })
        ));
    }

    /// A frame that declares no payload is whole once its header is decrypted: the call that
    /// received the header reports it, with no round for a payload.
    ///
    /// The exported API cannot send such a frame, since every message it encodes has a
    /// payload, so the frame is written with the crate's encoder here and the tests of the
    /// other languages cover this through `Sv2PlainDecoder`, which takes the bytes of a frame
    /// as they are.
    #[test]
    fn a_frame_with_no_payload_is_reported_with_its_header() {
        let (initiator, responder) = transport_pair();
        let no_payload = {
            let mut state = initiator.inner.lock().unwrap();
            let InnerCodecState::Transport { encrypt, .. } = &mut *state else {
                panic!("the handshake is complete");
            };
            let frame =
                codec_sv2::MessageFrame::from_message(NoPayload {}, 0x01, 0x7777, false).unwrap();
            let bytes = codec_sv2::NoiseEncoder::new()
                .encode_transport(frame, encrypt)
                .unwrap();
            bytes.as_ref().to_vec()
        };
        let decoder = Sv2Decoder::new();
        let header = decoder.buffer_size().unwrap();
        assert_eq!(no_payload.len(), header as usize);
        assert!(matches!(
            decoder.try_decode(no_payload, Arc::clone(&responder)),
            Err(Sv2CodecError::UnknownExtension {
                extension_type: 0x7777
            })
        ));
        assert_eq!(decoder.buffer_size().unwrap(), header);

        let next = Sv2Encoder::new()
            .encode(setup_connection(0, "Miner"), Arc::clone(&initiator))
            .unwrap();
        assert!(matches!(
            decode_frame(&decoder, &next, &responder),
            Ok(Sv2Message::SetupConnection { .. })
        ));
    }

    #[test]
    fn a_frame_longer_than_a_chunk_is_read_a_chunk_at_a_time() {
        let (initiator, responder) = transport_pair();
        let transaction = vec![0xab; 200_000];
        let message = Sv2Message::RequestTransactionDataSuccess {
            message: RequestTransactionDataSuccess {
                template_id: 1,
                excess_data: vec![],
                transaction_list: vec![transaction.clone()],
            },
        };
        let frame = Sv2Encoder::new()
            .encode(message, Arc::clone(&initiator))
            .unwrap();

        let decoder = Sv2Decoder::new();
        let mut offset = 0;
        let decoded = loop {
            let needed = decoder.buffer_size().unwrap() as usize;
            assert!((1..=65535).contains(&needed));
            let chunk = frame[offset..offset + needed].to_vec();
            offset += needed;
            match decoder.try_decode(chunk, Arc::clone(&responder)) {
                Ok(message) => break message,
                Err(Sv2CodecError::MissingBytes) => continue,
                Err(e) => panic!("decode failed: {:?}", e),
            }
        };
        assert_eq!(offset, frame.len());
        match decoded {
            Sv2Message::RequestTransactionDataSuccess { message } => {
                assert_eq!(message.transaction_list, vec![transaction]);
            }
            _ => panic!("unexpected message"),
        }
        // the decoder asks for the next encrypted header
        assert_eq!(decoder.buffer_size().unwrap(), 22);
    }

    /// The frame a message is written as, before encryption: header and payload.
    fn plain_frame(message: Sv2Message) -> Vec<u8> {
        crate::codec::plain::Sv2PlainEncoder::new()
            .encode(message)
            .unwrap()
    }

    #[test]
    fn messages_are_written_as_the_specification_has_them() {
        use crate::messages::job_declaration::PushSolution;
        use crate::messages::mining::{
            SetCustomMiningJob, SetCustomMiningJobError, SetCustomMiningJobSuccess,
        };
        // the channel_msg bit is the highest of the extension type, the second byte of a frame
        let channel_msg = |frame: &[u8]| frame[1] & 0x80 != 0;

        // PushSolution: no channel, and nonce before ntime after the extranonce (one length
        // byte here) and the prev_hash
        let push_solution = plain_frame(Sv2Message::PushSolution {
            message: PushSolution {
                extranonce: vec![],
                prev_hash: vec![0; 32],
                nonce: 0x1111_1111,
                ntime: 0x2222_2222,
                nbits: 0x3333_3333,
                version: 0x4444_4444,
            },
        });
        assert!(!channel_msg(&push_solution));
        let mut fields = vec![0x11; 4];
        fields.extend([0x22; 4]);
        fields.extend([0x33; 4]);
        fields.extend([0x44; 4]);
        assert_eq!(push_solution[6 + 1 + 32..], fields);

        // the three SetCustomMiningJob messages are channel messages
        assert!(channel_msg(&plain_frame(Sv2Message::SetCustomMiningJob {
            message: SetCustomMiningJob {
                channel_id: 1,
                request_id: 1,
                mining_job_token: vec![],
                version: 0x2000_0000,
                prev_hash: vec![0; 32],
                ntime_start: 0,
                nbits: 0,
                coinbase_tx_version: 2,
                coinbase_prefix: vec![],
                coinbase_tx_input_nsequence: 0,
                coinbase_tx_outputs: vec![],
                coinbase_tx_locktime: 0,
                merkle_path: vec![],
            },
        })));
        assert!(channel_msg(&plain_frame(
            Sv2Message::SetCustomMiningJobSuccess {
                message: SetCustomMiningJobSuccess {
                    channel_id: 1,
                    request_id: 1,
                    job_id: 1,
                },
            }
        )));
        assert!(channel_msg(&plain_frame(
            Sv2Message::SetCustomMiningJobError {
                message: SetCustomMiningJobError {
                    channel_id: 1,
                    request_id: 1,
                    error_code: "invalid-job".to_string(),
                },
            }
        )));
        // and a message that has no channel is not
        assert!(!channel_msg(&plain_frame(setup_connection(0, "Miner"))));
    }

    #[test]
    fn nothing_is_encoded_or_read_before_the_handshake_is_complete() {
        let initiator = Arc::new(Sv2CodecState::new_initiator(authority_public_key()).unwrap());
        assert!(matches!(
            Sv2Encoder::new().encode(setup_connection(0, "Miner"), Arc::clone(&initiator)),
            Err(Sv2CodecError::NotInTransportMode)
        ));
        let decoder = Sv2Decoder::new();
        let buffer_size = decoder.buffer_size().unwrap();
        assert!(matches!(
            decoder.try_decode(vec![0; buffer_size as usize], Arc::clone(&initiator)),
            Err(Sv2CodecError::NotInTransportMode)
        ));
        assert_eq!(decoder.buffer_size().unwrap(), buffer_size);
    }

    #[test]
    fn a_handshake_step_that_fails_ends_the_handshake() {
        let initiator = Sv2CodecState::new_initiator(authority_public_key()).unwrap();
        let responder =
            Sv2CodecState::new_responder_with_authority(authority_private_key(), 86_400).unwrap();
        let step_1 = responder.step_1(initiator.step_0().unwrap()).unwrap();

        let mut tampered = step_1.clone();
        tampered[100] ^= 1;
        assert!(matches!(
            initiator.step_2(tampered),
            Err(Sv2CodecError::FailedHandshakeStep2)
        ));
        // the reply as the responder sent it is refused too: the handshake starts over
        assert!(matches!(
            initiator.step_2(step_1),
            Err(Sv2CodecError::FailedHandshakeStep2)
        ));
        assert!(!initiator.handshake_complete().unwrap());
    }

    #[test]
    fn a_handshake_step_is_not_taken_twice() {
        let initiator = Sv2CodecState::new_initiator(authority_public_key()).unwrap();
        initiator.step_0().unwrap();
        assert!(matches!(
            initiator.step_0(),
            Err(Sv2CodecError::FailedHandshakeStep0)
        ));
        // a step refused for the phase the session is in leaves the session as it was
        let responder =
            Sv2CodecState::new_responder_with_authority(authority_private_key(), 86_400).unwrap();
        assert!(matches!(
            responder.step_0(),
            Err(Sv2CodecError::FailedHandshakeStep0)
        ));
        // and so does a message of the wrong length
        assert!(matches!(
            responder.step_1(vec![0; 3]),
            Err(Sv2CodecError::BadInitiatorFrame)
        ));
        let other = Sv2CodecState::new_initiator(authority_public_key()).unwrap();
        let step_1 = responder.step_1(other.step_0().unwrap()).unwrap();
        assert!(matches!(
            other.step_2(vec![0; 3]),
            Err(Sv2CodecError::BadResponderFrame)
        ));
        assert!(other.step_2(step_1).is_ok());
    }

    #[test]
    fn concurrent_encode_and_decode_preserves_noise_nonces() {
        const EXCHANGES: usize = 2_000;

        let initiator = Arc::new(
            Sv2CodecState::new_initiator(authority_public_key())
                .expect("initiator creation should succeed"),
        );
        let responder = Arc::new(
            Sv2CodecState::new_responder_with_authority(authority_private_key(), 86_400)
                .expect("responder creation should succeed"),
        );

        let step_0 = initiator.step_0().expect("step_0 should succeed");
        let step_1 = responder.step_1(step_0).expect("step_1 should succeed");
        initiator.step_2(step_1).expect("step_2 should succeed");

        assert!(initiator.handshake_complete().unwrap());
        assert!(responder.handshake_complete().unwrap());

        // Pre-encode inbound frames from initiator -> responder sequentially so the concurrent
        // phase exercises full-duplex encode + decode strictly against the shared `responder` state.
        let initiator_encoder = Sv2Encoder::new();
        let mut inbound_frames = Vec::with_capacity(EXCHANGES);
        for i in 0..EXCHANGES {
            let msg = Sv2Message::SetupConnection {
                message: SetupConnection {
                    protocol: 0,
                    min_version: 2,
                    max_version: 2,
                    flags: i as u32,
                    endpoint_host: "pool.example.com".to_string(),
                    endpoint_port: 3333,
                    vendor: "Miner".to_string(),
                    hardware_version: "v1".to_string(),
                    firmware: "1.0.0".to_string(),
                    device_id: format!("dev-{i}"),
                },
            };
            inbound_frames.push(
                initiator_encoder
                    .encode(msg, Arc::clone(&initiator))
                    .expect("initiator encode should succeed"),
            );
        }

        let barrier = Arc::new(Barrier::new(2));

        let reader_state = Arc::clone(&responder);
        let reader_barrier = Arc::clone(&barrier);
        let reader_handle = thread::spawn(move || {
            let responder_decoder = Sv2Decoder::new();
            reader_barrier.wait();

            for (i, frame) in inbound_frames.iter().enumerate() {
                let decoded = decode_frame(&responder_decoder, frame, &reader_state)
                    .unwrap_or_else(|e| panic!("responder decode failed at frame {}: {:?}", i, e));
                match decoded {
                    Sv2Message::SetupConnection { message } => {
                        assert_eq!(message.flags, i as u32);
                    }
                    _ => panic!("unexpected decoded message variant at frame {}", i),
                }
            }
        });

        let writer_state = Arc::clone(&responder);
        let writer_barrier = Arc::clone(&barrier);
        let writer_handle = thread::spawn(move || {
            let responder_encoder = Sv2Encoder::new();
            let mut outbound_frames = Vec::with_capacity(EXCHANGES);
            writer_barrier.wait();

            for i in 0..EXCHANGES {
                let msg = Sv2Message::SetupConnectionSuccess {
                    message: SetupConnectionSuccess {
                        used_version: 2,
                        flags: i as u32,
                    },
                };
                let frame = responder_encoder
                    .encode(msg, Arc::clone(&writer_state))
                    .unwrap_or_else(|e| panic!("responder encode failed at frame {}: {:?}", i, e));
                outbound_frames.push(frame);
            }
            outbound_frames
        });

        reader_handle.join().expect("reader thread panicked");
        let outbound_frames = writer_handle.join().expect("writer thread panicked");

        // Verify every outbound frame encrypted by the responder decrypts in order on the initiator
        // (proving zero send-nonce updates were overwritten by concurrent decode calls).
        let initiator_decoder = Sv2Decoder::new();
        for (i, frame) in outbound_frames.iter().enumerate() {
            let decoded = decode_frame(&initiator_decoder, frame, &initiator).unwrap_or_else(|e| {
                panic!("initiator decode of outbound frame {} failed: {:?}", i, e)
            });
            match decoded {
                Sv2Message::SetupConnectionSuccess { message } => {
                    assert_eq!(message.flags, i as u32);
                }
                _ => panic!("unexpected outbound message variant at frame {}", i),
            }
        }
    }
}
