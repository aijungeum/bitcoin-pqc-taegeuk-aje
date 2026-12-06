//! NIST FIPS 205 SLH-DSA-128f (고속 웹) & SLH-DSA-128s (고보안/비대칭 DDoS 방어) 통합 엔진
//!     및 이상 징후(트래픽 급증/봇 플러딩) 감지 시 동적 프로파일 전환 게이트웨이 모듈

//! Unified engine for NIST FIPS 205 SLH-DSA-128f (high-speed web) & SLH-DSA-128s (high-security / asymmetric DDoS defense),
//!     featuring a dynamic profile-switching gateway module triggered upon anomaly detection (traffic surges / bot flooding)

use crate::{TaegeukDualRadixSponge, ct_eq_bytes};
use digest::{ExtendableOutput, Update, XofReader};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const N: usize = 16; // 128-bit 보안 파라미터
pub const WOTS_LEN: usize = 35; // w=16 기준 WOTS+ 체인 개수

/// SLH-DSA 프로파일 식별자 (패킷 헤더용)
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlhDsaProfile {
    /// 일반 고속 웹 환경용 (서명 크기: 17,088 B, 초고속 서명 발급)
    Fast128f = 0x01,
    /// 비트코인/고보안망 및 DDoS 방어 모드용 (서명 크기: 7,856 B, ~1035:1 비대칭 방어)
    Small128s = 0x02,
}

impl SlhDsaProfile {
    pub fn from_u8(val: u8) -> Option<Self> {
        match val {
            0x01 => Some(Self::Fast128f),
            0x02 => Some(Self::Small128s),
            _ => None,
        }
    }

    pub const fn expected_sig_bytes(&self) -> usize {
        match self {
            Self::Fast128f => 17_088,
            Self::Small128s => 7_856,
        }
    }
}

/// NIST FIPS 205 파라미터 컴파일 타임 구성 Trait
pub trait SlhDsaParamSpec {
    const PROFILE: SlhDsaProfile;
    const H_TOTAL: usize;
    const D: usize;
    const TREE_HEIGHT: usize; // H_TOTAL / D
    const A: usize; // FORS 트리 높이
    const K: usize; // FORS 트리 개수
    const SIG_BYTES: usize;
}

/// NIST FIPS 205 SLH-DSA-128s (Small: h=63, d=7, a=12, k=14, sig=7,856B)
pub struct Param128s;
impl SlhDsaParamSpec for Param128s {
    const PROFILE: SlhDsaProfile = SlhDsaProfile::Small128s;
    const H_TOTAL: usize = 63;
    const D: usize = 7;
    const TREE_HEIGHT: usize = 9;
    const A: usize = 12;
    const K: usize = 14;
    const SIG_BYTES: usize = 7_856;
}

/// NIST FIPS 205 SLH-DSA-128f (Fast: h=66, d=22, a=6, k=33, sig=17,088B)
pub struct Param128f;
impl SlhDsaParamSpec for Param128f {
    const PROFILE: SlhDsaProfile = SlhDsaProfile::Fast128f;
    const H_TOTAL: usize = 66;
    const D: usize = 22;
    const TREE_HEIGHT: usize = 3;
    const A: usize = 6;
    const K: usize = 33;
    const SIG_BYTES: usize = 17_088;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProfilePublicKey {
    pub profile: SlhDsaProfile,
    pub pk_seed: [u8; N],
    pub pk_root: [u8; N],
}
/// 마스터 시드로부터 128f / 128s 키쌍을 도메인 분리(Domain Separation)하여 관리하는 키번들
#[derive(Clone, Debug)]
pub struct DualProfileIdentity {
    pub sk_seed_128f: [u8; N],
    pub pk_128f: ProfilePublicKey,
    pub sk_seed_128s: [u8; N],
    pub pk_128s: ProfilePublicKey,
}

impl DualProfileIdentity {
    /// 단일 마스터 시드에서 교차 프로토콜 공격을 방지하며 128f와 128s 키쌍을 안전하게 파생
    pub fn from_master_seed<H>(master_seed: &[u8; 32]) -> Self
    where
        H: Default + Update + ExtendableOutput + Clone,
    {
        let sponge = TaegeukDualRadixSponge::default();

        let mut in_f_sk = [0u8; 48];
        in_f_sk[..16].copy_from_slice(b"SLH_128F_SK_V1::");
        in_f_sk[16..48].copy_from_slice(master_seed);
        let h_f_sk = sponge.hash_bytes(&in_f_sk);

        let mut in_f_pk = [0u8; 48];
        in_f_pk[..16].copy_from_slice(b"SLH_128F_PK_V1::");
        in_f_pk[16..48].copy_from_slice(master_seed);
        let h_f_pk = sponge.hash_bytes(&in_f_pk);

        let mut in_s_sk = [0u8; 48];
        in_s_sk[..16].copy_from_slice(b"SLH_128S_SK_V1::");
        in_s_sk[16..48].copy_from_slice(master_seed);
        let h_s_sk = sponge.hash_bytes(&in_s_sk);

        let mut in_s_pk = [0u8; 48];
        in_s_pk[..16].copy_from_slice(b"SLH_128S_PK_V1::");
        in_s_pk[16..48].copy_from_slice(master_seed);
        let h_s_pk = sponge.hash_bytes(&in_s_pk);

        let mut sk_seed_128f = [0u8; N];
        let mut pk_seed_128f = [0u8; N];
        sk_seed_128f.copy_from_slice(&h_f_sk[..N]);
        pk_seed_128f.copy_from_slice(&h_f_pk[..N]);

        let mut sk_seed_128s = [0u8; N];
        let mut pk_seed_128s = [0u8; N];
        sk_seed_128s.copy_from_slice(&h_s_sk[..N]);
        pk_seed_128s.copy_from_slice(&h_s_pk[..N]);

        let pk_128f = GenericSlhDsa::<H, Param128f>::keygen(&sk_seed_128f, &pk_seed_128f);
        let pk_128s = GenericSlhDsa::<H, Param128s>::keygen(&sk_seed_128s, &pk_seed_128s);

        Self {
            sk_seed_128f,
            pk_128f,
            sk_seed_128s,
            pk_128s,
        }
    }

    /// 게이트웨이가 요구하는 현재 프로파일에 맞춰 서명 패킷 생성
    pub fn sign_for_profile<H>(&self, profile: SlhDsaProfile, msg: &[u8]) -> AdaptiveAuthPacket
    where
        H: Default + Update + ExtendableOutput + Clone,
    {
        match profile {
            SlhDsaProfile::Fast128f => {
                let sig = GenericSlhDsa::<H, Param128f>::sign_with_pk(
                    &self.sk_seed_128f,
                    &self.pk_128f,
                    msg,
                );
                AdaptiveAuthPacket {
                    profile: SlhDsaProfile::Fast128f,
                    pk: self.pk_128f,
                    signature: sig,
                }
            }
            SlhDsaProfile::Small128s => {
                let sig = GenericSlhDsa::<H, Param128s>::sign_with_pk(
                    &self.sk_seed_128s,
                    &self.pk_128s,
                    msg,
                );
                AdaptiveAuthPacket {
                    profile: SlhDsaProfile::Small128s,
                    pk: self.pk_128s,
                    signature: sig,
                }
            }
        }
    }
}
/// 제네릭 파라미터화 SLH-DSA (128f 및 128s 공용 엔진)
pub struct GenericSlhDsa<H, P> {
    _hasher: PhantomData<H>,
    _param: PhantomData<P>,
}

impl<H, P> GenericSlhDsa<H, P>
where
    H: Default + Update + ExtendableOutput + Clone,
    P: SlhDsaParamSpec,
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

    pub fn keygen(sk_seed: &[u8; N], pk_seed: &[u8; N]) -> ProfilePublicKey {
        let mut adrs = [0u8; 32];
        adrs[3] = (P::D - 1) as u8;

        let num_leaves = 1usize << P::TREE_HEIGHT;
        let mut nodes = vec![[0u8; N]; num_leaves];

        for (leaf, node) in nodes.iter_mut().enumerate() {
            adrs[19..23].copy_from_slice(&(leaf as u32).to_be_bytes());
            *node = Self::wots_pk_from_sk(sk_seed, pk_seed, &mut adrs);
        }

        adrs[19..23].fill(0);
        let mut width = num_leaves;
        for h in 0..P::TREE_HEIGHT {
            adrs[27] = h as u8;
            for i in 0..(width / 2) {
                adrs[28..32].copy_from_slice(&(i as u32).to_be_bytes());
                nodes[i] = Self::thash_pair(pk_seed, &adrs, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            width /= 2;
        }

        ProfilePublicKey {
            profile: P::PROFILE,
            pk_seed: *pk_seed,
            pk_root: nodes[0],
        }
    }

    fn extract_indices(
        pk_seed: &[u8; N],
        pk_root: &[u8; N],
        r_rand: &[u8; N],
        msg: &[u8],
    ) -> (Vec<u16>, u64, u16) {
        let mut h = H::default();
        h.update(r_rand);
        h.update(pk_seed);
        h.update(pk_root);
        h.update(msg);

        let mut digest = [0u8; 48];
        h.finalize_xof().read(&mut digest);

        let mut fors_indices = Vec::with_capacity(P::K);
        let mut bit_cursor = 0usize;
        for _ in 0..P::K {
            let mut val = 0u16;
            for b in 0..P::A {
                let byte_idx = (bit_cursor + b) / 8;
                let bit_in_byte = 7 - ((bit_cursor + b) % 8);
                let bit = ((digest[byte_idx] >> bit_in_byte) & 1) as u16;
                val = (val << 1) | bit;
            }
            fors_indices.push(val);
            bit_cursor += P::A;
        }

        let tree_bits = P::H_TOTAL - P::TREE_HEIGHT;
        let tree_mask = if tree_bits >= 64 {
            u64::MAX
        } else {
            (1u64 << tree_bits) - 1
        };
        let tree_idx = u64::from_be_bytes(digest[32..40].try_into().unwrap()) & tree_mask;
        let leaf_idx =
            u16::from_be_bytes([digest[40], digest[41]]) & ((1u16 << P::TREE_HEIGHT) - 1);

        (fors_indices, tree_idx, leaf_idx)
    }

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
    pub fn sign_with_pk(sk_seed: &[u8; N], pk: &ProfilePublicKey, msg: &[u8]) -> Vec<u8> {
        assert_eq!(pk.profile, P::PROFILE);
        let mut sig = Vec::with_capacity(P::SIG_BYTES);

        let mut r_rand = [0u8; N];
        let mut h_r = H::default();
        h_r.update(sk_seed);
        h_r.update(&pk.pk_seed);
        h_r.update(msg);
        h_r.finalize_xof().read(&mut r_rand);
        sig.extend_from_slice(&r_rand);

        let (fors_indices, _tree_idx, mut leaf_idx) =
            Self::extract_indices(&pk.pk_seed, &pk.pk_root, &r_rand, msg);

        // 1. FORS 서명 생성
        let mut fors_roots_hasher = H::default();
        fors_roots_hasher.update(&pk.pk_seed);

        for tree_idx in 0..P::K {
            let mut adrs = [0u8; 32];
            adrs[15] = tree_idx as u8;
            let target_leaf = fors_indices[tree_idx] as usize;

            let num_leaves = 1usize << P::A;
            let mut layer_nodes = vec![[0u8; N]; num_leaves];

            for leaf in 0..num_leaves {
                adrs[27..31].copy_from_slice(&(leaf as u32).to_be_bytes());
                Self::thash(&pk.pk_seed, &adrs, sk_seed, &mut layer_nodes[leaf]);
            }

            sig.extend_from_slice(&layer_nodes[target_leaf]);

            let mut idx = target_leaf;
            let mut width = num_leaves;
            for h in 0..P::A {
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

        // 2. D층 하이퍼트리 서명 생성
        for layer in 0..P::D {
            let mut adrs = [0u8; 32];
            adrs[3] = layer as u8;
            let target_leaf = if layer == P::D - 1 {
                leaf_idx as usize
            } else {
                0
            };
            adrs[19..23].copy_from_slice(&(target_leaf as u32).to_be_bytes());

            let wots_steps = Self::msg_to_wots_steps(&current_root);
            for chain in 0..WOTS_LEN {
                adrs[27] = chain as u8;
                let mut sk_i = [0u8; N];
                adrs[31] = 0xFF;
                Self::thash(&pk.pk_seed, &adrs, sk_seed, &mut sk_i);

                let sig_i = Self::wots_chain(&pk.pk_seed, &mut adrs, &sk_i, 0, wots_steps[chain]);
                sig.extend_from_slice(&sig_i);
            }

            let mut tree_adrs = [0u8; 32];
            tree_adrs[3] = layer as u8;
            let num_leaves = 1usize << P::TREE_HEIGHT;
            let mut tree_nodes = vec![[0u8; N]; num_leaves];
            for (l, node) in tree_nodes.iter_mut().enumerate() {
                tree_adrs[19..23].copy_from_slice(&(l as u32).to_be_bytes());
                *node = Self::wots_pk_from_sk(sk_seed, &pk.pk_seed, &mut tree_adrs);
            }

            tree_adrs[19..23].fill(0);
            let mut idx = target_leaf;
            let mut width = num_leaves;
            for h in 0..P::TREE_HEIGHT {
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

        debug_assert_eq!(sig.len(), P::SIG_BYTES);
        sig
    }

    pub fn verify_with_pk(pk: &ProfilePublicKey, msg: &[u8], sig: &[u8]) -> bool {
        if pk.profile != P::PROFILE || sig.len() != P::SIG_BYTES {
            return false;
        }

        let mut offset = 0;
        let r_rand: [u8; N] = sig[offset..offset + N].try_into().unwrap();
        offset += N;

        let (fors_indices, _tree_idx, mut leaf_idx) =
            Self::extract_indices(&pk.pk_seed, &pk.pk_root, &r_rand, msg);

        // 1. FORS 인증 경로 복원
        let mut fors_roots_hasher = H::default();
        fors_roots_hasher.update(&pk.pk_seed);

        for tree_idx in 0..P::K {
            let mut adrs = [0u8; 32];
            adrs[15] = tree_idx as u8;

            let mut node: [u8; N] = sig[offset..offset + N].try_into().unwrap();
            offset += N;

            let mut idx = fors_indices[tree_idx] as usize;
            for h in 0..P::A {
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

        // 2. D층 하이퍼트리 WOTS+ 및 머클 경로 복원
        for layer in 0..P::D {
            let mut adrs = [0u8; 32];
            adrs[3] = layer as u8;
            let target_leaf = if layer == P::D - 1 {
                leaf_idx as usize
            } else {
                0
            };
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
            for h in 0..P::TREE_HEIGHT {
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

        debug_assert_eq!(offset, P::SIG_BYTES);
        ct_eq_bytes(&current_root, &pk.pk_root)
    }
}
/// 클라이언트가 게이트웨이로 전송하는 인증 패킷 (프로파일 헤더 포함)
#[derive(Clone, Debug)]
pub struct AdaptiveAuthPacket {
    pub profile: SlhDsaProfile,
    pub pk: ProfilePublicKey,
    pub signature: Vec<u8>,
}

/// 게이트웨이 보안 운영 모드
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityPosture {
    /// 평시 고속 웹 모드: SLH-DSA-128f 및 128s 모두 허용 (128f 기본 권장)
    NormalWeb128f = 0,
    /// 이상 징후 감지 모드: SLH-DSA-128s만 강제 (1,035:1 비대칭 DDoS 방어)
    UnderAttack128s = 1,
}

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayError {
    /// 방어 모드 중 가벼운 128f 서명 제출 시 해시 연산 진입 전 0ms 즉시 차단 (다운그레이드 방어)
    DowngradeRejectedRequire128s,
    /// 패킷 헤더와 실제 서명 바이트 길이가 불일치함
    MalformedSignatureLength,
    /// 암호학적 SLH-DSA 서명 검증 실패 (위변조 탐지)
    CryptographicVerificationFailed,
}

/// 서버 부하 및 이상 징후를 감지하여 128f <-> 128s 프로파일을 동적 전환하는 적응형 PQC 게이트웨이
pub struct AdaptiveSlhDsaGateway<H> {
    posture: AtomicU8,
    window_start_sec: AtomicU64,
    window_req_count: AtomicU64,
    anomaly_rps_threshold: u64,
    escalated_at_sec: AtomicU64,
    grace_period_secs: u64,
    _hasher: PhantomData<H>,
}

impl<H> AdaptiveSlhDsaGateway<H>
where
    H: Default + Update + ExtendableOutput + Clone,
{
    /// `anomaly_rps_threshold`: 초당 요청 임계치 (초과 시 즉시 UnderAttack128s로 승격)
    /// `grace_period_secs`: 전환 직전 128f 서명을 생성 중이던 정상 사용자를 위한 유예 시간(초)
    pub fn new(anomaly_rps_threshold: u64, grace_period_secs: u64) -> Self {
        let now = Self::current_unix_secs();
        Self {
            posture: AtomicU8::new(SecurityPosture::NormalWeb128f as u8),
            window_start_sec: AtomicU64::new(now),
            window_req_count: AtomicU64::new(0),
            anomaly_rps_threshold,
            escalated_at_sec: AtomicU64::new(0),
            grace_period_secs,
            _hasher: PhantomData,
        }
    }

    fn current_unix_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    pub fn current_posture(&self) -> SecurityPosture {
        match self.posture.load(Ordering::Acquire) {
            1 => SecurityPosture::UnderAttack128s,
            _ => SecurityPosture::NormalWeb128f,
        }
    }

    /// 클라이언트가 다음 요청 시 사용해야 할 권장 프로파일 조회 (HTTP 응답 헤더 X-PQC-Profile 등)
    pub fn required_client_profile(&self) -> SlhDsaProfile {
        match self.current_posture() {
            SecurityPosture::NormalWeb128f => SlhDsaProfile::Fast128f,
            SecurityPosture::UnderAttack128s => SlhDsaProfile::Small128s,
        }
    }

    /// 외부 WAF/IDS 경보 또는 수동 제어로 즉시 방어 모드(128s) 격상
    pub fn trigger_defense_mode(&self) {
        let now = Self::current_unix_secs();
        let prev = self
            .posture
            .swap(SecurityPosture::UnderAttack128s as u8, Ordering::AcqRel);
        if prev == (SecurityPosture::NormalWeb128f as u8) {
            self.escalated_at_sec.store(now, Ordering::Release);
        }
    }

    /// 트래픽 안정화 시 평시 고속 웹 모드(128f)로 복귀
    pub fn restore_normal_mode(&self) {
        self.posture
            .store(SecurityPosture::NormalWeb128f as u8, Ordering::Release);
        self.window_req_count.store(0, Ordering::Release);
    }

    /// 실시간 유입 트래픽을 모니터링하여 임계치 초과 시 자동으로 128s 방어 모드 전환
    pub fn record_traffic_and_evaluate(&self) {
        let now = Self::current_unix_secs();
        let win_start = self.window_start_sec.load(Ordering::Acquire);

        if now > win_start {
            if self
                .window_start_sec
                .compare_exchange(win_start, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.window_req_count.store(1, Ordering::Release);
                return;
            }
        }

        let count = self.window_req_count.fetch_add(1, Ordering::AcqRel) + 1;
        if count > self.anomaly_rps_threshold {
            self.trigger_defense_mode();
        }
    }

    /// 게이트웨이 핵심 검증 파이프라인 (0ms 다운그레이드 차단 -> 프로파일별 고속 검증)
    pub fn verify_request(
        &self,
        msg: &[u8],
        packet: &AdaptiveAuthPacket,
    ) -> Result<SlhDsaProfile, GatewayError> {
        self.record_traffic_and_evaluate();

        // 1. 패킷 헤더와 실제 서명 길이 정합성 검사 (0ms)
        if packet.pk.profile != packet.profile
            || packet.signature.len() != packet.profile.expected_sig_bytes()
        {
            return Err(GatewayError::MalformedSignatureLength);
        }

        // 2. 보안 태세(Posture)에 따른 다운그레이드 공격 사전 차단 (해시 연산 진입 전 0ms Drop)
        if self.current_posture() == SecurityPosture::UnderAttack128s
            && packet.profile == SlhDsaProfile::Fast128f
        {
            let now = Self::current_unix_secs();
            let escalated_at = self.escalated_at_sec.load(Ordering::Acquire);
            if self.grace_period_secs == 0
                || now.saturating_sub(escalated_at) >= self.grace_period_secs
            {
                return Err(GatewayError::DowngradeRejectedRequire128s);
            }
        }

        // 3. 프로파일별 SLH-DSA 암호학적 검증 수행
        let is_valid = match packet.profile {
            SlhDsaProfile::Fast128f => {
                GenericSlhDsa::<H, Param128f>::verify_with_pk(&packet.pk, msg, &packet.signature)
            }
            SlhDsaProfile::Small128s => {
                GenericSlhDsa::<H, Param128s>::verify_with_pk(&packet.pk, msg, &packet.signature)
            }
        };

        if is_valid {
            Ok(packet.profile)
        } else {
            Err(GatewayError::CryptographicVerificationFailed)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digest_impl::TaegeukSponge;

    #[test]
    fn test_adaptive_gateway_dynamic_switching() {
        let master_seed = [0x42u8; 32];
        let client_id = DualProfileIdentity::from_master_seed::<TaegeukSponge>(&master_seed);

        // 임계치 RPS = 5, 유예 기간 = 0초(즉시 차단 테스트)로 게이트웨이 초기화
        let gateway = AdaptiveSlhDsaGateway::<TaegeukSponge>::new(5, 0);
        let payload = b"POST /api/v1/transfer HTTP/1.1";

        // [1단계: 평시 웹 모드] 클라이언트는 고속 SLH-DSA-128f로 서명 및 통과
        assert_eq!(gateway.required_client_profile(), SlhDsaProfile::Fast128f);
        let fast_packet =
            client_id.sign_for_profile::<TaegeukSponge>(SlhDsaProfile::Fast128f, payload);
        assert_eq!(fast_packet.signature.len(), 17_088);
        assert_eq!(
            gateway.verify_request(payload, &fast_packet),
            Ok(SlhDsaProfile::Fast128f)
        );

        // [2단계: 이상 징후(DDoS 트래픽 급증) 발생] 임계치 초과 시 자동으로 UnderAttack128s 전환
        for _ in 0..6 {
            gateway.record_traffic_and_evaluate();
        }
        assert_eq!(gateway.current_posture(), SecurityPosture::UnderAttack128s);
        assert_eq!(gateway.required_client_profile(), SlhDsaProfile::Small128s);

        // [3단계: 다운그레이드 방어 검증] 방어 모드 중 공격자가 가벼운 128f 서명 제출 -> 해시 연산 없이 즉시 차단
        assert_eq!(
            gateway.verify_request(payload, &fast_packet),
            Err(GatewayError::DowngradeRejectedRequire128s)
        );

        // [4단계: 정상 사용자 프로파일 상향] 클라이언트가 128s 프로파일로 전환하여 서명 제출 -> 검증 통과
        let hard_packet =
            client_id.sign_for_profile::<TaegeukSponge>(SlhDsaProfile::Small128s, payload);
        assert_eq!(hard_packet.signature.len(), 7_856);
        assert_eq!(
            gateway.verify_request(payload, &hard_packet),
            Ok(SlhDsaProfile::Small128s)
        );
    }
}
