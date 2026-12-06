//! Constant-Time 512-bit Taegeuk Dual-Radix Sponge & AiJungEum Codec (Rust 2024 Edition)

use core::hint::black_box;
use core::ptr::write_volatile;

pub mod adaptive_slh_dsa;
pub mod cipher;
pub mod digest_impl;
pub mod slh_dsa_generic;
pub mod taegeuk_rsa_like;
pub mod zero_lattice_pke;
pub mod zk_arithmetization;
pub const PUA_A_START: u32 = 0xF0000;
pub const PUA_A_LIMIT: u32 = 0xF7FFF;
pub const PUA_B_START: u32 = 0x100000;
pub const PUA_B_LIMIT: u32 = 0x107FFF;
pub const JUMP_THRESHOLD: u16 = 0x8000;
pub const BASE27_PUA_START: u32 = 0xE200;

pub(crate) const ROUND_CONSTANTS_16: [u16; 18] = [
    0x243F, 0x6A88, 0x85A3, 0x08D3, 0x1319, 0x8A2E, 0x0370, 0x7344, 0xA409, 0x3822, 0x299F, 0x31D0,
    0x082E, 0xFA98, 0xEC4E, 0x6C89, 0x4528, 0x21E6,
];

/// 상수 시간(Constant-Time) 4비트 PRESENT S-Box (불리언 대수식 기반, 메모리 룩업 제거)
/// 상수 시간(Constant-Time) 4비트 PRESENT S-Box (64비트 단일 레지스터 SWAR 방식, 메모리 룩업 0)
#[inline(always)]
pub const fn sbox_4bit_ct(x: u8) -> u8 {
    const PACKED_SBOX: u64 = 0x2174_8FE3_DA09_B65C;
    let shift = ((x & 0xF) as u32) * 4;
    ((PACKED_SBOX >> shift) & 0xF) as u8
}

/// 상수 시간(Constant-Time) GF(2^4) 곱셈 (기약다항식 x^4 + x + 1 = 0x13)
#[inline(always)]
pub const fn gf16_mul_ct(a: u8, b: u8) -> u8 {
    let mut p = 0u8;
    let mut aa = a & 0xF;

    p ^= aa & (0u8.wrapping_sub(b & 1));
    aa = ((aa << 1) & 0xF) ^ (0x3 & (0u8.wrapping_sub((aa >> 3) & 1)));

    p ^= aa & (0u8.wrapping_sub((b >> 1) & 1));
    aa = ((aa << 1) & 0xF) ^ (0x3 & (0u8.wrapping_sub((aa >> 3) & 1)));

    p ^= aa & (0u8.wrapping_sub((b >> 2) & 1));
    aa = ((aa << 1) & 0xF) ^ (0x3 & (0u8.wrapping_sub((aa >> 3) & 1)));

    p ^= aa & (0u8.wrapping_sub((b >> 3) & 1));

    p & 0xF
}

/// AI정음 4성분(ja1~ja4)에 대한 GF(2^4) 순환 MDS 행렬 곱셈 (Branch Number = 5)
#[inline(always)]
pub const fn mds_mix_4nibbles_ct(c0: u8, c1: u8, c2: u8, c3: u8) -> (u8, u8, u8, u8) {
    let r0 = c0 ^ gf16_mul_ct(2, c1) ^ gf16_mul_ct(4, c2) ^ gf16_mul_ct(9, c3);
    let r1 = gf16_mul_ct(9, c0) ^ c1 ^ gf16_mul_ct(2, c2) ^ gf16_mul_ct(4, c3);
    let r2 = gf16_mul_ct(4, c0) ^ gf16_mul_ct(9, c1) ^ c2 ^ gf16_mul_ct(2, c3);
    let r3 = gf16_mul_ct(2, c0) ^ gf16_mul_ct(4, c1) ^ gf16_mul_ct(9, c2) ^ c3;
    (r0, r1, r2, r3)
}

/// 상수 시간 바이트 슬라이스 비교 (타이밍 공격 방어)
#[inline]
pub fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    black_box(diff) == 0
}

/// AI정음(16^4) & Base27(3^3) 무손실 코덱
pub struct AiJungEumCodec;

impl AiJungEumCodec {
    /// 무분기(Branchless) 16비트 -> AI정음 PUA 코드포인트 변환
    #[inline(always)]
    pub fn encode_u16(val: u16) -> char {
        let is_high = (val >> 15) as u32;
        let mask = black_box(0u32.wrapping_sub(is_high));
        let low_cp = PUA_A_START + (val as u32);
        let high_cp = PUA_B_START + ((val & 0x7FFF) as u32);
        let cp = (low_cp & !mask) | (high_cp & mask);
        // SAFETY: 0xF0000..=0xF7FFF 및 0x100000..=0x107FFF는 유효한 유니코드 스칼라 값임
        unsafe { char::from_u32_unchecked(cp) }
    }

    pub fn decode_u16(ch: char) -> Result<u16, &'static str> {
        let cp = ch as u32;
        if (PUA_A_START..=PUA_A_LIMIT).contains(&cp) {
            Ok((cp - PUA_A_START) as u16)
        } else if (PUA_B_START..=PUA_B_LIMIT).contains(&cp) {
            Ok(((cp - PUA_B_START) as u16) + JUMP_THRESHOLD)
        } else {
            Err("Invalid AiJungEum codepoint")
        }
    }

    #[inline(always)]
    pub fn encode_base27(val27: u8) -> char {
        let cp = BASE27_PUA_START + ((val27 % 27) as u32);
        // SAFETY: 0xE200..=0xE21A는 유효한 유니코드 BMP PUA 스칼라 값임
        unsafe { char::from_u32_unchecked(cp) }
    }

    pub fn decode_base27(ch: char) -> Result<u8, &'static str> {
        let cp = ch as u32;
        if (BASE27_PUA_START..(BASE27_PUA_START + 27)).contains(&cp) {
            Ok((cp - BASE27_PUA_START) as u8)
        } else {
            Err("Invalid Base27 codepoint")
        }
    }

    /// 32바이트 다이제스트 -> 17글자 AI정음 문자열(UTF-8 68바이트, 표현 길이 단축)
    pub fn encode_digest(digest: &[u8; 32], base27_parity: u8) -> String {
        let mut out = String::with_capacity(68);
        for chunk in digest.chunks_exact(2) {
            let word = u16::from_be_bytes([chunk[0], chunk[1]]);
            out.push(Self::encode_u16(word));
        }
        out.push(Self::encode_base27(base27_parity));
        out
    }

    /// 17글자 AI정음 문자열 -> 원본 32바이트 + Base27 패리티 복원
    pub fn decode_digest(aje_str: &str) -> Result<([u8; 32], u8), &'static str> {
        let mut iter = aje_str.chars();
        let mut digest = [0u8; 32];

        for i in 0..16 {
            let ch = iter.next().ok_or("Digest too short (expected 17 chars)")?;
            let word = Self::decode_u16(ch)?;
            let bytes = word.to_be_bytes();
            digest[i * 2] = bytes[0];
            digest[i * 2 + 1] = bytes[1];
        }

        let parity_ch = iter.next().ok_or("Missing Base27 parity char")?;
        if iter.next().is_some() {
            return Err("Digest too long (expected 17 chars)");
        }

        let parity = Self::decode_base27(parity_ch)?;
        Ok((digest, parity))
    }
}

/// 메모리 잔류 데이터를 안전하게 소거(Zeroize)하는 내부 스펀지 상태
pub(crate) struct SpongeState {
    words: [u16; 32],
    b27: i32,
}

impl Drop for SpongeState {
    fn drop(&mut self) {
        for word in &mut self.words {
            unsafe { write_volatile(word, 0) };
        }
        unsafe { write_volatile(&mut self.b27, 0) };
    }
}

/// 512비트 이중 진법 MDS 스펀지 해시 (Constant-Time)
pub struct TaegeukDualRadixSponge {
    pub rounds: usize,
}

impl Default for TaegeukDualRadixSponge {
    fn default() -> Self {
        Self { rounds: 18 }
    }
}

impl TaegeukDualRadixSponge {
    pub const fn new(rounds: usize) -> Self {
        Self { rounds }
    }

    #[inline(always)]
    fn sub_and_mds_glyph(word: u16) -> u16 {
        let n0 = sbox_4bit_ct(((word >> 12) & 0xF) as u8);
        let n1 = sbox_4bit_ct(((word >> 8) & 0xF) as u8);
        let n2 = sbox_4bit_ct(((word >> 4) & 0xF) as u8);
        let n3 = sbox_4bit_ct((word & 0xF) as u8);

        let (m0, m1, m2, m3) = mds_mix_4nibbles_ct(n0, n1, n2, n3);
        ((m0 as u16) << 12) | ((m1 as u16) << 8) | ((m2 as u16) << 4) | (m3 as u16)
    }

    #[inline(always)]
    fn cross_word_mds(w0: u16, w1: u16, w2: u16, w3: u16) -> (u16, u16, u16, u16) {
        let mut out0 = 0u16;
        let mut out1 = 0u16;
        let mut out2 = 0u16;
        let mut out3 = 0u16;

        let mut shift = 0u32;
        while shift < 16 {
            let c0 = ((w0 >> shift) & 0xF) as u8;
            let c1 = ((w1 >> shift) & 0xF) as u8;
            let c2 = ((w2 >> shift) & 0xF) as u8;
            let c3 = ((w3 >> shift) & 0xF) as u8;

            let (m0, m1, m2, m3) = mds_mix_4nibbles_ct(c0, c1, c2, c3);
            out0 |= (m0 as u16) << shift;
            out1 |= (m1 as u16) << shift;
            out2 |= (m2 as u16) << shift;
            out3 |= (m3 as u16) << shift;
            shift += 4;
        }
        (out0, out1, out2, out3)
    }

    pub(crate) fn permute_512(&self, state: &mut SpongeState) {
        let mut polarity: i32 = 1;

        for r in 0..self.rounds {
            let rc = ROUND_CONSTANTS_16[r % ROUND_CONSTANTS_16.len()];

            // 1: 글자 단위 상수 시간 S-Box + Intra-Glyph MDS
            for i in 0..32 {
                state.words[i] = Self::sub_and_mds_glyph(state.words[i] ^ rc.rotate_left(i as u32));
            }

            // 2: 중심축 Base27(3^3) 밸런스드 3진 파동 전이
            let mut energy: i32 = 0;
            let mut idx = 0;
            while idx < 32 {
                energy += state.words[idx] as i32;
                idx += 4;
            }
            state.b27 = (state.b27 * 7 + energy * polarity + (r as i32) + 13).rem_euclid(27);
            let t1 = ((state.b27 / 9) % 3) - 1;
            let t2 = ((state.b27 / 3) % 3) - 1;
            let t3 = (state.b27 % 3) - 1;
            let wave_16 = ((t1 * 0x4924) + (t2 * 0x1249) + (t3 * 0x0492)) as u16;

            // 3: 4개 위상팔 Cross-Arm MDS + ARX 와류 회전
            let mut next_s = [0u16; 32];
            for slice_idx in 0..8 {
                let b0 = slice_idx * 4;
                let (mut w0, mut w1, mut w2, mut w3) = Self::cross_word_mds(
                    state.words[b0],
                    state.words[b0 + 1],
                    state.words[b0 + 2],
                    state.words[b0 + 3],
                );

                w0 = w0.wrapping_add(wave_16);
                w1 ^= w0.rotate_left(5);
                w2 = w2.wrapping_add(rc.rotate_left(slice_idx as u32));
                w3 ^= w2.rotate_left(11);

                let ns0 = ((slice_idx + 1) % 8) * 4;
                next_s[ns0] = w1.rotate_left(3);
                next_s[ns0 + 1] = w2.rotate_left(7);
                next_s[ns0 + 2] = w3.rotate_left(11);
                next_s[ns0 + 3] = w0.rotate_left(13);
            }

            state.words = next_s;

            // 무분기 극성 반전: 4라운드마다 polarity *= -1
            let flip_cond = (((r + 1) & 3) == 0) as i32;
            let flip_mask = black_box(0i32.wrapping_sub(flip_cond));
            polarity = (polarity & !flip_mask) | ((-polarity) & flip_mask);
        }
    }

    pub fn hash_with_parity(&self, data: &[u8]) -> ([u8; 32], u8) {
        let mut init_words = [0u16; 32];
        init_words[16..32].copy_from_slice(&ROUND_CONSTANTS_16[..16]);
        let mut state = SpongeState {
            words: init_words,
            b27: 9,
        };

        let mut chunks = data.chunks_exact(32);
        for block in &mut chunks {
            for i in 0..16 {
                let word = u16::from_be_bytes([block[i * 2], block[i * 2 + 1]]);
                state.words[i] ^= word;
            }
            self.permute_512(&mut state);
        }

        let rem = chunks.remainder();
        let mut last_block = [0u8; 32];
        last_block[..rem.len()].copy_from_slice(rem);
        last_block[rem.len()] = 0x80;
        last_block[31] |= 0x01;

        for i in 0..16 {
            let word = u16::from_be_bytes([last_block[i * 2], last_block[i * 2 + 1]]);
            state.words[i] ^= word;
        }
        self.permute_512(&mut state);

        let mut digest = [0u8; 32];
        for i in 0..16 {
            let bytes = state.words[i].to_be_bytes();
            digest[i * 2] = bytes[0];
            digest[i * 2 + 1] = bytes[1];
        }
        (digest, state.b27 as u8)
    }

    #[inline]
    pub fn hash_bytes(&self, data: &[u8]) -> [u8; 32] {
        self.hash_with_parity(data).0
    }

    pub fn hash_aje(&self, data: &[u8]) -> String {
        let (digest, parity) = self.hash_with_parity(data);
        AiJungEumCodec::encode_digest(&digest, parity)
    }
}
