mod decoder;
mod encoder;
mod error;
mod state;

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use crate::codec::{
        decoder::Sv2Decoder, encoder::Sv2Encoder, error::Sv2CodecError, state::Sv2CodecState,
    };
    use crate::messages::{
        common::{SetupConnection, SetupConnectionSuccess},
        Sv2Message,
    };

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

    #[test]
    fn concurrent_encode_and_decode_preserves_noise_nonces() {
        const EXCHANGES: usize = 2_000;

        let initiator = Arc::new(
            Sv2CodecState::new_initiator(authority_public_key())
                .expect("initiator creation should succeed"),
        );
        let responder = Arc::new(
            Sv2CodecState::new_responder(authority_public_key(), authority_private_key(), 86_400)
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
