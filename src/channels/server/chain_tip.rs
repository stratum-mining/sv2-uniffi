use channels_sv2::chain_tip::ChainTip;
use std::convert::TryInto;

#[derive(uniffi::Record, Clone, Debug)]
pub struct Sv2ChainTip {
    pub prev_hash: Vec<u8>,
    pub nbits: u32,
    pub ntime_start: u32,
}

impl From<&ChainTip> for Sv2ChainTip {
    fn from(tip: &ChainTip) -> Self {
        Self {
            prev_hash: tip.prev_hash().into_bytes(),
            nbits: tip.nbits(),
            ntime_start: tip.ntime_start(),
        }
    }
}

impl Sv2ChainTip {
    /// `None` unless `prev_hash` is 32 bytes.
    pub fn into_inner(self) -> Option<ChainTip> {
        let prev_hash: [u8; 32] = self.prev_hash.try_into().ok()?;
        Some(ChainTip::new(
            prev_hash.into(),
            self.nbits,
            self.ntime_start,
        ))
    }
}
