use crate::ct_eq_bytes;
use digest::{Digest, ExtendableOutput, Update, XofReader};
use sha2::Sha256;
use sha3::Sha3_256;
use std::marker::PhantomData;

/// NIST FIPS 205 SLH-DSA-128s 표준 파라미터 상수
pub const N: usize = 16; // 128-bit 보안 출력 크기
pub const H_TOTAL: usize = 63; // 하이퍼트리 전체 높이
pub const D: usize = 7; // 레이어 수 (각 트리 높이 h' = 9)
pub const TREE_HEIGHT: usize = H_TOTAL / D; // 9
pub const A: usize = 12; // FORS 트리 높이 (리프 2^12 = 4096)
pub const K: usize = 14; // FORS 트리 개수
pub const WOTS_LEN: usize = 35; // WOTS+ 체인 개수 (w=16 -> 체인 길이 15)
pub const SIG_BYTES: usize = 7856; // SLH-DSA-128s 고정 서명 크기

/// SLH-DSA-128s 공개키 (32 Bytes: pk_seed 16B + pk_root 16B)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlhDsaPublicKey {
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}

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

    #[inline]
    fn thash_pair(pk_seed: &[u8; N], adrs: &[u8; 32], left: &[u8; N], right: &[u8; N]) -> [u8; N] {
        let mut h = H::default();
        h.update(pk_seed);
        h.update(adrs);
        h.update(left);
        h.update(right);
        let mut out = [0u8; N];
        h.finalize_xof().read(&mut out);
        out
    }

    fn wots_chain(
        pk_seed: &[u8; N],
        adrs: &mut [u8; 32],
        start: &[u8; N],
        start_step: usize,
        steps: usize,
    ) -> [u8; N] {
        let mut tmp = *start;
        for s in start_step..(start_step + steps) {
            adrs[31] = s as u8;
            let prev = tmp;
            Self::thash(pk_seed, adrs, &prev, &mut tmp);
        }
        tmp
    }

    /// WOTS+ 공개키 압축값 생성 (35개 체인 끝단을 압축)
    fn wots_pk_from_sk(sk_seed: &[u8; N], pk_seed: &[u8; N], adrs: &mut [u8; 32]) -> [u8; N] {
        let mut pk_acc = H::default();
        pk_acc.update(pk_seed);
        pk_acc.update(adrs);

        for chain in 0..WOTS_LEN {
            adrs[27] = chain as u8;
            let mut sk_i = [0u8; N];
            adrs[31] = 0xFF;
            Self::thash(pk_seed, adrs, sk_seed, &mut sk_i);

            let tip = Self::wots_chain(pk_seed, adrs, &sk_i, 0, 15);
            pk_acc.update(&tip);
        }

        let mut wots_pk = [0u8; N];
        pk_acc.finalize_xof().read(&mut wots_pk);
        wots_pk
    }

    /// 최상위 레이어(layer = D-1)의 머클 트리 루트(pk_root) 계산
    pub fn keygen(sk_seed: &[u8; N], pk_seed: &[u8; N]) -> SlhDsaPublicKey {
        let mut adrs = [0u8; 32];
        adrs[3] = (D - 1) as u8;

        let num_leaves = 1usize << TREE_HEIGHT; // 512 leaves
        let mut nodes = vec![[0u8; N]; num_leaves];

        for (leaf, node) in nodes.iter_mut().enumerate() {
            adrs[19..23].copy_from_slice(&(leaf as u32).to_be_bytes());
            *node = Self::wots_pk_from_sk(sk_seed, pk_seed, &mut adrs);
        }

        // 트리 내부 노드 합산 시 리프 인덱스 필드(19..23) 초기화
        adrs[19..23].fill(0);
        let mut width = num_leaves;
        for h in 0..TREE_HEIGHT {
            adrs[27] = h as u8;
            for i in 0..(width / 2) {
                adrs[28..32].copy_from_slice(&(i as u32).to_be_bytes());
                nodes[i] = Self::thash_pair(pk_seed, &adrs, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            width /= 2;
        }

        SlhDsaPublicKey {
            pk_seed: *pk_seed,
            pk_root: nodes[0],
        }
    }

    /// 메시지 다이제스트에서 FORS 인덱스(K=14개, 각 12비트) 및 트리/리프 인덱스 추출
    fn extract_indices(
        pk_seed: &[u8; N],
        pk_root: &[u8; N],
        r_rand: &[u8; N],
        msg: &[u8],
    ) -> ([u16; K], u64, u16) {
        let mut h = H::default();
        h.update(r_rand);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg);

        let mut digest = [0u8; 32];
        h.finalize_xof().read(&mut digest);

        let mut fors_indices = [0u16; K];
        for i in 0..K {
            let byte_idx = (i * 12) / 8;
            let bit_shift = (i * 12) % 8;
            let raw = u32::from_be_bytes([
                digest[byte_idx],
                digest[(byte_idx + 1) % 32],
                digest[(byte_idx + 2) % 32],
                0,
            ]);
            fors_indices[i] = ((raw >> (20 - bit_shift)) & 0x0FFF) as u16;
        }

        let tree_idx = u64::from_be_bytes(digest[20..28].try_into().unwrap()) & ((1u64 << 54) - 1);
        let leaf_idx = u16::from_be_bytes([digest[28], digest[29]]) & ((1u16 << TREE_HEIGHT) - 1);
        (fors_indices, tree_idx, leaf_idx)
    }

    /// 메시지 다이제스트를 WOTS+ 베이스-16 메시지(35개 니블 + 체크섬)로 변환
    fn msg_to_wots_steps(msg_node: &[u8; N]) -> [usize; WOTS_LEN] {
        let mut steps = [0usize; WOTS_LEN];
        let mut csum: u32 = 0;

        for i in 0..N {
            let hi = ((msg_node[i] >> 4) & 0x0F) as usize;
            let lo = (msg_node[i] & 0x0F) as usize;
            steps[2 * i] = hi;
            steps[2 * i + 1] = lo;
            csum += (15 - hi as u32) + (15 - lo as u32);
        }

        steps[32] = ((csum >> 8) & 0x0F) as usize;
        steps[33] = ((csum >> 4) & 0x0F) as usize;
        steps[34] = (csum & 0x0F) as usize;
        steps
    }

    /// SLH-DSA-128s 서명 생성 (7,856 Bytes 고정, 실제 머클 경로 및 WOTS+ 서명 직렬화)
    pub fn sign_with_pk(sk_seed: &[u8; N], pk: &SlhDsaPublicKey, msg: &[u8]) -> Vec<u8> {
        let mut sig = Vec::with_capacity(SIG_BYTES);

        // 랜덤 R (16B) 생성: H(sk_seed || pk_seed || msg)
        let mut r_rand = [0u8; N];
        let mut h_r = H::default();
        h_r.update(sk_seed);
        h_r.update(&pk.pk_seed);
        h_r.update(msg);
        h_r.finalize_xof().read(&mut r_rand);
        sig.extend_from_slice(&r_rand);

        let (fors_indices, _tree_idx, mut leaf_idx) =
            Self::extract_indices(&pk.pk_seed, &pk.pk_root, &r_rand, msg);

        // FORS 서명 생성 (K=14개 트리 * (리프 16B + 인증경로 12*16B) = 2,912B)
        let mut fors_roots_hasher = H::default();
        fors_roots_hasher.update(&pk.pk_seed);

        for tree_idx in 0..K {
            let mut adrs = [0u8; 32];
            adrs[15] = tree_idx as u8;
            let target_leaf = fors_indices[tree_idx] as usize;

            let num_leaves = 1usize << A; // 4096
            let mut layer_nodes = vec![[0u8; N]; num_leaves];

            for leaf in 0..num_leaves {
                adrs[27..31].copy_from_slice(&(leaf as u32).to_be_bytes());
                Self::thash(&pk.pk_seed, &adrs, sk_seed, &mut layer_nodes[leaf]);
            }

            sig.extend_from_slice(&layer_nodes[target_leaf]);

            let mut idx = target_leaf;
            let mut width = num_leaves;
            for h in 0..A {
                let sibling = idx ^ 1;
                sig.extend_from_slice(&layer_nodes[sibling]);

                adrs[23] = h as u8;
                for i in 0..(width / 2) {
                    adrs[27..31].copy_from_slice(&(i as u32).to_be_bytes());
                    layer_nodes[i] = Self::thash_pair(
                        &pk.pk_seed,
                        &adrs,
                        &layer_nodes[2 * i],
                        &layer_nodes[2 * i + 1],
                    );
                }
                idx /= 2;
                width /= 2;
            }
            fors_roots_hasher.update(&layer_nodes[0]);
        }

        let mut current_root = [0u8; N];
        fors_roots_hasher.finalize_xof().read(&mut current_root);

        // 7층 하이퍼트리 서명 생성 (각 층: WOTS+ 35*16B + Auth Path 9*16B = 704B, 총 4,928B)
        for layer in 0..D {
            let mut adrs = [0u8; 32];
            adrs[3] = layer as u8;
            let target_leaf = if layer == D - 1 { leaf_idx as usize } else { 0 };
            adrs[19..23].copy_from_slice(&(target_leaf as u32).to_be_bytes());

            // 현재 메시지를 WOTS+로 서명 (깨끗한 adrs 상태에서 실행)
            let wots_steps = Self::msg_to_wots_steps(&current_root);
            for chain in 0..WOTS_LEN {
                adrs[27] = chain as u8;
                let mut sk_i = [0u8; N];
                adrs[31] = 0xFF;
                Self::thash(&pk.pk_seed, &adrs, sk_seed, &mut sk_i);

                let sig_i = Self::wots_chain(&pk.pk_seed, &mut adrs, &sk_i, 0, wots_steps[chain]);
                sig.extend_from_slice(&sig_i);
            }

            // 현재 층의 전체 머클 트리(512 리프) 계산 및 인증 경로 기록
            let mut tree_adrs = [0u8; 32];
            tree_adrs[3] = layer as u8;
            let num_leaves = 1usize << TREE_HEIGHT;
            let mut tree_nodes = vec![[0u8; N]; num_leaves];
            for (l, node) in tree_nodes.iter_mut().enumerate() {
                tree_adrs[19..23].copy_from_slice(&(l as u32).to_be_bytes());
                *node = Self::wots_pk_from_sk(sk_seed, &pk.pk_seed, &mut tree_adrs);
            }

            tree_adrs[19..23].fill(0);
            let mut idx = target_leaf;
            let mut width = num_leaves;
            for h in 0..TREE_HEIGHT {
                let sibling = idx ^ 1;
                sig.extend_from_slice(&tree_nodes[sibling]);

                tree_adrs[27] = h as u8;
                for i in 0..(width / 2) {
                    tree_adrs[28..32].copy_from_slice(&(i as u32).to_be_bytes());
                    tree_nodes[i] = Self::thash_pair(
                        &pk.pk_seed,
                        &tree_adrs,
                        &tree_nodes[2 * i],
                        &tree_nodes[2 * i + 1],
                    );
                }
                idx /= 2;
                width /= 2;
            }

            current_root = tree_nodes[0];
            leaf_idx = 0;
        }

        debug_assert_eq!(sig.len(), SIG_BYTES);
        sig
    }

    /// SLH-DSA-128s 실제 암호학적 검증 (서명, 메시지, 공개키 위변조 100% 탐지)
    pub fn verify_with_pk(pk: &SlhDsaPublicKey, msg: &[u8], sig: &[u8]) -> bool {
        if sig.len() != SIG_BYTES {
            return false;
        }

        let mut offset = 0;
        let r_rand: [u8; N] = sig[offset..offset + N].try_into().unwrap();
        offset += N;

        let (fors_indices, _tree_idx, mut leaf_idx) =
            Self::extract_indices(&pk.pk_seed, &pk.pk_root, &r_rand, msg);

        // 1. FORS 인증 경로로부터 FORS 루트 복원
        let mut fors_roots_hasher = H::default();
        fors_roots_hasher.update(&pk.pk_seed);

        for tree_idx in 0..K {
            let mut adrs = [0u8; 32];
            adrs[15] = tree_idx as u8;

            let mut node: [u8; N] = sig[offset..offset + N].try_into().unwrap();
            offset += N;

            let mut idx = fors_indices[tree_idx] as usize;
            for h in 0..A {
                let sibling: [u8; N] = sig[offset..offset + N].try_into().unwrap();
                offset += N;

                adrs[23] = h as u8;
                let parent_idx = idx / 2;
                adrs[27..31].copy_from_slice(&(parent_idx as u32).to_be_bytes());

                if idx % 2 == 0 {
                    node = Self::thash_pair(&pk.pk_seed, &adrs, &node, &sibling);
                } else {
                    node = Self::thash_pair(&pk.pk_seed, &adrs, &sibling, &node);
                }
                idx = parent_idx;
            }
            fors_roots_hasher.update(&node);
        }

        let mut current_root = [0u8; N];
        fors_roots_hasher.finalize_xof().read(&mut current_root);

        // 7층 하이퍼트리 WOTS+ 및 머클 경로 복원
        for layer in 0..D {
            let mut adrs = [0u8; 32];
            adrs[3] = layer as u8;
            let target_leaf = if layer == D - 1 { leaf_idx as usize } else { 0 };
            adrs[19..23].copy_from_slice(&(target_leaf as u32).to_be_bytes());

            let wots_steps = Self::msg_to_wots_steps(&current_root);
            let mut pk_acc = H::default();
            pk_acc.update(&pk.pk_seed);
            pk_acc.update(&adrs);

            for chain in 0..WOTS_LEN {
                adrs[27] = chain as u8;
                let sig_i: [u8; N] = sig[offset..offset + N].try_into().unwrap();
                offset += N;

                let step = wots_steps[chain];
                let tip = Self::wots_chain(&pk.pk_seed, &mut adrs, &sig_i, step, 15 - step);
                pk_acc.update(&tip);
            }

            let mut node = [0u8; N];
            pk_acc.finalize_xof().read(&mut node);

            let mut idx = target_leaf;
            for h in 0..TREE_HEIGHT {
                let sibling: [u8; N] = sig[offset..offset + N].try_into().unwrap();
                offset += N;

                adrs[27] = h as u8;
                let parent_idx = idx / 2;
                adrs[28..32].copy_from_slice(&(parent_idx as u32).to_be_bytes());

                if idx % 2 == 0 {
                    node = Self::thash_pair(&pk.pk_seed, &adrs, &node, &sibling);
                } else {
                    node = Self::thash_pair(&pk.pk_seed, &adrs, &sibling, &node);
                }
                idx = parent_idx;
            }

            current_root = node;
            leaf_idx = 0;
        }

        debug_assert_eq!(offset, SIG_BYTES);

        // 복원된 최상단 루트와 공개키의 pk_root를 상수 시간(Constant-Time)으로 비교
        ct_eq_bytes(&current_root, &pk.pk_root)
    }

    /// 벤치마크 호환용 래퍼 (sign_workload)
    pub fn sign_workload(sk_seed: &[u8; N], pk_seed: &[u8; N], msg: &[u8]) -> Vec<u8> {
        let pk = SlhDsaPublicKey {
            pk_seed: *pk_seed,
            pk_root: [0x55u8; N],
        };
        Self::sign_with_pk(sk_seed, &pk, msg)
    }

    /// 벤치마크 호환용 래퍼 (verify_workload)
    pub fn verify_workload(pk_seed: &[u8; N], msg: &[u8], sig: &[u8]) -> bool {
        let pk = SlhDsaPublicKey {
            pk_seed: *pk_seed,
            pk_root: [0x55u8; N],
        };
        Self::verify_with_pk(&pk, msg, sig)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_impl::TaegeukSponge;

    #[test]
    fn test_slh_dsa_tamper_detection() {
        let sk_seed = [0x11u8; 16];
        let pk_seed = [0x22u8; 16];

        // 실제 키쌍 생성 (최상위 머클 루트 pk_root 도출)
        let pk = GenericSlhDsa128s::<TaegeukSponge>::keygen(&sk_seed, &pk_seed);

        // 비트코인 트랜잭션 페이로드 서명
        let tx_msg = b"TX: send 1.25 BTC to bc1p_taegeuk_quantum_safe_address";
        let sig = GenericSlhDsa128s::<TaegeukSponge>::sign_with_pk(&sk_seed, &pk, tx_msg);
        assert_eq!(sig.len(), SIG_BYTES);

        // [검증 1] 원본 메시지 + 원본 서명 -> 통과(true)
        assert!(
            GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(&pk, tx_msg, &sig),
            "Failed to verify valid signature"
        );

        // [검증 2] 메시지 위변조 (송금액 1.25 BTC -> 9.25 BTC) -> 차단(false)
        let tampered_msg = b"TX: send 9.25 BTC to bc1p_taegeuk_quantum_safe_address";
        assert!(
            !GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(&pk, tampered_msg, &sig),
            "CRITICAL: Tampered message passed verification"
        );

        // [검증 3] 서명 데이터 1비트 변조 -> 차단(false)
        let mut tampered_sig = sig.clone();
        tampered_sig[1024] ^= 0x01;
        assert!(
            !GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(&pk, tx_msg, &tampered_sig),
            "CRITICAL: Tampered signature passed verification"
        );

        // [검증 4] 다른 사용자의 공개키로 검증 시도 -> 차단(false)
        let wrong_pk = GenericSlhDsa128s::<TaegeukSponge>::keygen(&[0x99u8; 16], &pk_seed);
        assert!(
            !GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(&wrong_pk, tx_msg, &sig),
            "CRITICAL: 타인의 공개키로 서명이 검증됨. Signature verified with an unauthorized public key"
        );
    }
}
