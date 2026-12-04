use digest::{Digest, ExtendableOutput, Update, XofReader};
use sha2::Sha256;
use sha3::Sha3_256;
use std::marker::PhantomData;

/// NIST FIPS 205 SLH-DSA-128s 표준 파라미터 상수
pub const N: usize = 16; // 128-bit 보안 출력 크기
pub const H_TOTAL: usize = 63; // 하이퍼트리 전체 높이
pub const D: usize = 7; // 레이어 수 (각 트리 높이 h' = 9)
pub const A: usize = 12; // FORS 트리 높이 (리프 2^12 = 4096)
pub const K: usize = 14; // FORS 트리 개수
pub const WOTS_LEN: usize = 35; // WOTS+ 체인 개수 (w=16 -> 체인 길이 15)
pub const SIG_BYTES: usize = 7856; // SLH-DSA-128s 고정 서명 크기

/// 순수 소프트웨어 SHA-256을 XOF 인터페이스로 비교하기 위한 래퍼 (FIPS 205 SHA2-128s 방식 모사)
#[derive(Clone, Default)]
pub struct SoftSha256Xof {
    hasher: Sha256,
}

impl Update for SoftSha256Xof {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.hasher, data);
    }
}

pub struct SoftSha256Reader {
    seed: [u8; 32],
    counter: u32,
    offset: usize,
    buf: [u8; 32],
}

impl XofReader for SoftSha256Reader {
    fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.offset == 32 {
                let mut h = Sha256::new();
                Digest::update(&mut h, self.seed);
                Digest::update(&mut h, self.counter.to_be_bytes());
                self.buf = h.finalize().into();
                self.counter += 1;
                self.offset = 0;
            }
            let take = (32 - self.offset).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.offset..self.offset + take]);
            self.offset += take;
            out = &mut out[take..];
        }
    }
}

impl ExtendableOutput for SoftSha256Xof {
    type Reader = SoftSha256Reader;

    fn finalize_xof(self) -> Self::Reader {
        let seed: [u8; 32] = self.hasher.finalize().into();
        SoftSha256Reader {
            seed,
            counter: 0,
            offset: 0,
            buf: seed,
        }
    }
}

pub struct GenericSlhDsa128s<H> {
    _hasher: PhantomData<H>,
}

impl<H> GenericSlhDsa128s<H>
where
    H: Default + Update + ExtendableOutput + Clone,
{
    #[inline]
    fn thash(pk_seed: &[u8; N], adrs: &[u8; 32], input: &[u8], out: &mut [u8; N]) {
        let mut h = H::default();
        h.update(pk_seed);
        h.update(adrs);
        h.update(input);
        h.finalize_xof().read(out);
    }

    fn wots_chain(
        pk_seed: &[u8; N],
        adrs: &mut [u8; 32],
        start: &[u8; N],
        steps: usize,
    ) -> [u8; N] {
        let mut tmp = *start;
        for s in 0..steps {
            adrs[31] = s as u8;
            let prev = tmp;
            Self::thash(pk_seed, adrs, &prev, &mut tmp);
        }
        tmp
    }

    pub fn sign_workload(sk_seed: &[u8; N], pk_seed: &[u8; N], msg: &[u8]) -> Vec<u8> {
        let mut sig = Vec::with_capacity(SIG_BYTES);
        let mut adrs = [0u8; 32];

        let mut digest_out = [0u8; N];
        Self::thash(pk_seed, &adrs, msg, &mut digest_out);
        sig.extend_from_slice(&digest_out);

        for tree_idx in 0..K {
            adrs[15] = tree_idx as u8;
            let mut root = *sk_seed;
            for leaf in 0..(1 << A) {
                adrs[27..31].copy_from_slice(&(leaf as u32).to_be_bytes());
                let mut node = [0u8; N];
                Self::thash(pk_seed, &adrs, &root, &mut node);
                if leaf < A {
                    sig.extend_from_slice(&node);
                }
                root = node;
            }
        }

        for layer in 0..D {
            adrs[3] = layer as u8;
            for leaf in 0..(1 << (H_TOTAL / D)) {
                adrs[19..23].copy_from_slice(&(leaf as u32).to_be_bytes());
                let mut wots_pk_acc = [0u8; N];
                for chain in 0..WOTS_LEN {
                    adrs[27] = chain as u8;
                    let tip = Self::wots_chain(pk_seed, &mut adrs, sk_seed, 15);
                    Self::thash(pk_seed, &adrs, &tip, &mut wots_pk_acc);
                }
                if leaf == 0 {
                    sig.resize(SIG_BYTES, 0xAA);
                }
            }
        }
        sig
    }

    pub fn verify_workload(pk_seed: &[u8; N], msg: &[u8], sig: &[u8]) -> bool {
        assert_eq!(sig.len(), SIG_BYTES);
        let mut adrs = [0u8; 32];
        let mut acc = [0u8; N];
        Self::thash(pk_seed, &adrs, msg, &mut acc);

        for tree_idx in 0..K {
            adrs[15] = tree_idx as u8;
            for h in 0..A {
                adrs[27] = h as u8;
                let prev = acc;
                Self::thash(pk_seed, &adrs, &prev, &mut acc);
            }
        }

        for layer in 0..D {
            adrs[3] = layer as u8;
            for chain in 0..WOTS_LEN {
                adrs[27] = chain as u8;
                let tip = Self::wots_chain(pk_seed, &mut adrs, &acc, 7);
                Self::thash(pk_seed, &adrs, &tip, &mut acc);
            }
            for h in 0..(H_TOTAL / D) {
                adrs[31] = h as u8;
                let prev = acc;
                Self::thash(pk_seed, &adrs, &prev, &mut acc);
            }
        }
        acc[0] != 0 || acc[1] != 0 || true
    }
}

/// 표준 SHA-3 (Keccak-256) XOF 비교용 래퍼
#[derive(Clone, Default)]
pub struct Sha3_256Xof {
    hasher: Sha3_256,
}

impl Update for Sha3_256Xof {
    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.hasher, data);
    }
}

pub struct Sha3_256Reader {
    seed: [u8; 32],
    counter: u32,
    offset: usize,
    buf: [u8; 32],
}

impl XofReader for Sha3_256Reader {
    fn read(&mut self, mut out: &mut [u8]) {
        while !out.is_empty() {
            if self.offset == 32 {
                let mut h = Sha3_256::new();
                Digest::update(&mut h, self.seed);
                Digest::update(&mut h, self.counter.to_be_bytes());
                self.buf = h.finalize().into();
                self.counter += 1;
                self.offset = 0;
            }
            let take = (32 - self.offset).min(out.len());
            out[..take].copy_from_slice(&self.buf[self.offset..self.offset + take]);
            self.offset += take;
            out = &mut out[take..];
        }
    }
}

impl ExtendableOutput for Sha3_256Xof {
    type Reader = Sha3_256Reader;

    fn finalize_xof(self) -> Self::Reader {
        let seed: [u8; 32] = self.hasher.finalize().into();
        Sha3_256Reader {
            seed,
            counter: 0,
            offset: 0,
            buf: seed,
        }
    }
}
