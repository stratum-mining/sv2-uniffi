use channels_sv2::chain_tip::ChainTip;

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
