use crate::{ROUND_CONSTANTS_16, SpongeState, TaegeukDualRadixSponge};
use digest::{ExtendableOutput, Reset, Update, XofReader};

/// 원본 TaegeukDualRadixSponge(18라운드, r=256, c=256)의 스트리밍 & XOF 표준 래퍼
pub struct TaegeukSponge {
    engine: TaegeukDualRadixSponge,
    state: SpongeState,
    buffer: [u8; 32],
    pos: usize,
}

impl Clone for TaegeukSponge {
    fn clone(&self) -> Self {
        Self {
            engine: TaegeukDualRadixSponge::new(self.engine.rounds),
            state: SpongeState {
                words: self.state.words,
                b27: self.state.b27,
            },
            buffer: self.buffer,
            pos: self.pos,
        }
    }
}

impl Default for TaegeukSponge {
    fn default() -> Self {
        let mut init_words = [0u16; 32];
        init_words[16..32].copy_from_slice(&ROUND_CONSTANTS_16[..16]);
        Self {
            engine: TaegeukDualRadixSponge::default(),
            state: SpongeState {
                words: init_words,
                b27: 9,
            },
            buffer: [0u8; 32],
            pos: 0,
        }
    }
}

impl TaegeukSponge {
    #[inline]
    fn absorb_block(&mut self, block: &[u8; 32]) {
        for i in 0..16 {
            let word = u16::from_be_bytes([block[i * 2], block[i * 2 + 1]]);
            self.state.words[i] ^= word;
        }
        self.engine.permute_512(&mut self.state);
    }
}

impl Update for TaegeukSponge {
    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            let take = (32 - self.pos).min(data.len());
            self.buffer[self.pos..self.pos + take].copy_from_slice(&data[..take]);
            self.pos += take;
            data = &data[take..];

            if self.pos == 32 {
                let block = self.buffer;
                self.absorb_block(&block);
                self.pos = 0;
            }
        }
    }
}

impl Reset for TaegeukSponge {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

pub struct TaegeukXofReader {
    engine: TaegeukDualRadixSponge,
    state: SpongeState,
    offset: usize,
}

impl XofReader for TaegeukXofReader {
    fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.offset == 32 {
                self.engine.permute_512(&mut self.state);
                self.offset = 0;
            }

            // 현재 state.words[0..16]에서 바이트 단위로 추출
            let byte_idx = self.offset;
            let word = self.state.words[byte_idx / 2].to_be_bytes();
            out[0] = word[byte_idx % 2];

            self.offset += 1;
            out = &mut out[1..];
        }
    }
}

impl ExtendableOutput for TaegeukSponge {
    type Reader = TaegeukXofReader;

    fn finalize_xof(mut self) -> Self::Reader {
        // 원본 hash_with_parity()와 100% 동일한 패딩 적용
        let mut last_block = [0u8; 32];
        last_block[..self.pos].copy_from_slice(&self.buffer[..self.pos]);
        last_block[self.pos] = 0x80;
        last_block[31] |= 0x01;

        self.absorb_block(&last_block);

        TaegeukXofReader {
            engine: self.engine,
            state: self.state,
            offset: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_xof_matches_original_hash_bytes() {
        let msg = b"Taegeuk Dual-Radix Sponge 2026 Verification";
        let orig = TaegeukDualRadixSponge::default().hash_bytes(msg);

        let mut xof = TaegeukSponge::default();
        xof.update(msg);
        let mut out = [0u8; 32];
        xof.finalize_xof().read(&mut out);

        assert_eq!(
            orig, out,
            "XOF 첫 32바이트 출력이 원본 hash_bytes()와 완벽히 일치해야 합니다.\nThe first 32 bytes of XOF output must match the original hash_bytes() output exactly."
        );
    }
}
