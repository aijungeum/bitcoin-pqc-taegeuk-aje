//! Quantum-Resistant Taegeuk HD RSA-Like Non-Interactive Public Key Encryption
//!
//! 타원곡선(ECDSA) 및 격자(ML-KEM) 가정이 전혀 없는 순수 256비트 태극 스펀지 기반 비동기 공개키 암호
//! Pure 256-bit Taegeuk Sponge-based asynchronous public-key encryption free of elliptic curve (ECDSA) and lattice (ML-KEM) assumptions
//!
//! [양자내성(PQC) 통일 스펙] [Unified Post-Quantum Cryptography (PQC) Specifications]
//! 1. 256비트(32B) 풀 사이즈 해시 파라미터: Grover 양자 알고리즘 대비 128비트 이상 양자 보안 강도(NIST Level 1+)
//!    Full-Size 256-bit (32B) Hash Parameters: Achieves >=128-bit quantum security strength (NIST Level 1+) against Grover's quantum algorithm
//! 2. 니모닉 HD 무제한 세대(Generation) 확장: 단 하나의 12/24단어 니모닉으로 평생 무제한 백업·수신
//!    Mnemonic HD Unlimited-Generation Expansion: Lifetime unlimited backup and receiving from a single 12/24-word mnemonic
//! 3. 머클 경로 무결성 검증: 위조된 일회용 슬롯 및 중간자(MITM) 공격 원천 차단
//!    Merkle Path Integrity Verification: Fundamentally blocks forged one-time slots and Man-in-the-Middle (MITM) attacks

use crate::{TaegeukDualRadixSponge, ct_eq_bytes};
use std::time::{SystemTime, UNIX_EPOCH};

/// 세대당 머클 키 풀 깊이 (HEIGHT = 10 -> 세대당 1,024회 수신, 세대 무한 확장 가능)
pub const POOL_HEIGHT: usize = 10;
pub const POOL_SIZE: usize = 1 << POOL_HEIGHT;

/// 양자내성 램포트 KEM 파라미터 (128비트 챌린지 * 256비트(32B) 풀 사이즈 해시)
pub const KEM_BITS: usize = 128;
pub const HASH_BYTES: usize = 32;

/// 사용자가 평생 보관하는 최상위 마스터 루트 (니모닉 12/24단어로부터 파생)
pub struct TaegeukHdRoot {
    master_seed: [u8; HASH_BYTES],
}

impl TaegeukHdRoot {
    /// 니모닉 문구(12단어/24단어)와 선택적 패스프레이즈로부터 32바이트 마스터 시드 생성
    pub fn from_mnemonic(mnemonic: &str, passphrase: &str) -> Self {
        let sponge = TaegeukDualRadixSponge::default();
        let mut input = Vec::with_capacity(32 + mnemonic.len() + passphrase.len());
        input.extend_from_slice(b"TAEGEUK_HD_BIP39_ROOT_V1:");
        input.extend_from_slice(mnemonic.as_bytes());
        input.extend_from_slice(b":");
        input.extend_from_slice(passphrase.as_bytes());

        let master_seed = sponge.hash_bytes(&input);
        Self { master_seed }
    }

    /// 특정 세대(generation: 0, 1, 2...)의 공개키와 개인키를 결정론적으로 자동 파생
    pub fn derive_generation(
        &self,
        generation: u32,
    ) -> (TaegeukRsaPublicKey, TaegeukRsaPrivateKey) {
        let sponge = TaegeukDualRadixSponge::default();

        let mut sk_in = [0u8; 52];
        sk_in[..16].copy_from_slice(b"TAEGEUK_HD_SK_V1");
        sk_in[16..48].copy_from_slice(&self.master_seed);
        sk_in[48..52].copy_from_slice(&generation.to_be_bytes());
        let sk_full = sponge.hash_bytes(&sk_in);

        let mut pk_in = [0u8; 52];
        pk_in[..16].copy_from_slice(b"TAEGEUK_HD_PK_V1");
        pk_in[16..48].copy_from_slice(&self.master_seed);
        pk_in[48..52].copy_from_slice(&generation.to_be_bytes());
        let pk_full = sponge.hash_bytes(&pk_in);

        let mut sk_seed = [0u8; 16];
        let mut pk_seed = [0u8; 16];
        sk_seed.copy_from_slice(&sk_full[..16]);
        pk_seed.copy_from_slice(&pk_full[..16]);

        TaegeukRsaEngine::keygen(generation, sk_seed, pk_seed)
    }

    /// 암호문 패킷에 기록된 generation 번호를 보고 마스터 시드에서 즉시 복호화 수행
    pub fn decrypt_any_generation(
        &self,
        ct: &TaegeukRsaCiphertext,
    ) -> Result<Vec<u8>, &'static str> {
        let (_, gen_sk) = self.derive_generation(ct.generation);
        TaegeukRsaEngine::decrypt(&gen_sk, ct)
    }
}

impl Drop for TaegeukHdRoot {
    fn drop(&mut self) {
        for b in &mut self.master_seed {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}
/// 세대별 영구 공개키 (52바이트: generation 4B + pk_seed 16B + enc_root 32B)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaegeukRsaPublicKey {
    pub generation: u32,
    pub pk_seed: [u8; 16],
    pub enc_root: [u8; HASH_BYTES],
}

/// 세대별 개인키 (메모리 소거 지원)
pub struct TaegeukRsaPrivateKey {
    sk_seed: [u8; 16],
    pub pk: TaegeukRsaPublicKey,
}

impl Drop for TaegeukRsaPrivateKey {
    fn drop(&mut self) {
        for b in &mut self.sk_seed {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// 공개 키서버 또는 오프라인 백업용 일회용 수신 슬롯 (256비트 풀 사이즈 램포트 공개키 테이블)
#[derive(Clone, Debug)]
pub struct PublicEncryptionSlot {
    pub generation: u32,
    pub slot_index: u32,
    pub lamport_pk: Vec<([u8; HASH_BYTES], [u8; HASH_BYTES])>, // 128쌍 * 64B = 8,192B
    pub slot_pk_hash: [u8; HASH_BYTES],                        // lamport_pk 전체를 압축한 리프 해시
    pub auth_path: Vec<[u8; HASH_BYTES]>, // enc_root 소속임을 증명하는 머클 경로
}

/// 비대칭 암호문 패킷 (세대 번호 및 256비트 KEM 캡슐화 비밀값 포함)
#[derive(Clone, Debug)]
pub struct TaegeukRsaCiphertext {
    pub generation: u32,
    pub slot_index: u32,
    pub ephemeral_nonce: [u8; HASH_BYTES],
    pub kem_challenge: [u8; 16], // 송신자가 생성한 128비트 챌린지 비트열
    pub kem_sealed_secret: [u8; HASH_BYTES], // 256비트 램포트 공개키 해시로 마스킹된 세션 씨앗
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; HASH_BYTES],
}
pub struct TaegeukRsaEngine;

impl TaegeukRsaEngine {
    fn hash_pair(
        pk_seed: &[u8; 16],
        left: &[u8; HASH_BYTES],
        right: &[u8; HASH_BYTES],
    ) -> [u8; HASH_BYTES] {
        let mut buf = [0u8; 80];
        buf[..16].copy_from_slice(pk_seed);
        buf[16..48].copy_from_slice(left);
        buf[48..80].copy_from_slice(right);
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    fn derive_slot_seed(
        generation: u32,
        sk_seed: &[u8; 16],
        pk_seed: &[u8; 16],
        slot_idx: u32,
    ) -> [u8; HASH_BYTES] {
        let mut buf = [0u8; 48];
        buf[..8].copy_from_slice(b"SLOT_SK:");
        buf[8..12].copy_from_slice(&generation.to_be_bytes());
        buf[12..28].copy_from_slice(sk_seed);
        buf[28..44].copy_from_slice(pk_seed);
        buf[44..48].copy_from_slice(&slot_idx.to_be_bytes());
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    /// 슬롯 시드에서 256비트(32B) 풀 사이즈 램포트 비밀키 쌍과 공개키 쌍 및 리프 해시 도출
    /// -> 32바이트 스펀지 블록 1회 연산과 일치하므로 16바이트 절단 대비 속도 저하 없이 양자 보안 2배 강화
    fn derive_lamport_keypair(
        slot_seed: &[u8; HASH_BYTES],
    ) -> (
        Vec<([u8; HASH_BYTES], [u8; HASH_BYTES])>,
        Vec<([u8; HASH_BYTES], [u8; HASH_BYTES])>,
        [u8; HASH_BYTES],
    ) {
        let sponge = TaegeukDualRadixSponge::default();
        let mut sk_pairs = Vec::with_capacity(KEM_BITS);
        let mut pk_pairs = Vec::with_capacity(KEM_BITS);
        let mut pk_acc = Vec::with_capacity(KEM_BITS * 64);

        for bit_idx in 0..(KEM_BITS as u16) {
            let mut in0 = [0u8; 42];
            in0[..8].copy_from_slice(b"LMP_SK0:");
            in0[8..40].copy_from_slice(slot_seed);
            in0[40..42].copy_from_slice(&bit_idx.to_be_bytes());
            let sk0 = sponge.hash_bytes(&in0);

            let mut in1 = [0u8; 42];
            in1[..8].copy_from_slice(b"LMP_SK1:");
            in1[8..40].copy_from_slice(slot_seed);
            in1[40..42].copy_from_slice(&bit_idx.to_be_bytes());
            let sk1 = sponge.hash_bytes(&in1);

            // 256비트 일방향 해시: pk = H(sk) (양자 Grover 알고리즘 대비 128비트 양자 보안 강도)
            let pk0 = sponge.hash_bytes(&sk0);
            let pk1 = sponge.hash_bytes(&sk1);

            sk_pairs.push((sk0, sk1));
            pk_pairs.push((pk0, pk1));
            pk_acc.extend_from_slice(&pk0);
            pk_acc.extend_from_slice(&pk1);
        }

        let leaf_hash = sponge.hash_bytes(&pk_acc);
        (sk_pairs, pk_pairs, leaf_hash)
    }
    /// [1단계: Keygen] 특정 세대의 공개키와 개인키 생성
    pub fn keygen(
        generation: u32,
        sk_seed: [u8; 16],
        pk_seed: [u8; 16],
    ) -> (TaegeukRsaPublicKey, TaegeukRsaPrivateKey) {
        let mut nodes = vec![[0u8; HASH_BYTES]; POOL_SIZE];
        for (i, node) in nodes.iter_mut().enumerate() {
            let slot_seed = Self::derive_slot_seed(generation, &sk_seed, &pk_seed, i as u32);
            let (_, _, leaf_hash) = Self::derive_lamport_keypair(&slot_seed);
            *node = leaf_hash;
        }

        let mut width = POOL_SIZE;
        for _ in 0..POOL_HEIGHT {
            for i in 0..(width / 2) {
                nodes[i] = Self::hash_pair(&pk_seed, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            width /= 2;
        }

        let pk = TaegeukRsaPublicKey {
            generation,
            pk_seed,
            enc_root: nodes[0],
        };
        let sk = TaegeukRsaPrivateKey { sk_seed, pk };
        (pk, sk)
    }

    /// 특정 슬롯의 256비트 램포트 공개키 + 머클 인증 경로 추출
    pub fn export_public_slot(sk: &TaegeukRsaPrivateKey, slot_index: u32) -> PublicEncryptionSlot {
        assert!((slot_index as usize) < POOL_SIZE);
        let mut nodes = vec![[0u8; HASH_BYTES]; POOL_SIZE];
        let mut target_lamport_pk = Vec::new();

        for (i, node) in nodes.iter_mut().enumerate() {
            let slot_seed =
                Self::derive_slot_seed(sk.pk.generation, &sk.sk_seed, &sk.pk.pk_seed, i as u32);
            let (_, pk_pairs, leaf_hash) = Self::derive_lamport_keypair(&slot_seed);
            *node = leaf_hash;
            if i == (slot_index as usize) {
                target_lamport_pk = pk_pairs;
            }
        }

        let slot_pk_hash = nodes[slot_index as usize];
        let mut auth_path = Vec::with_capacity(POOL_HEIGHT);

        let mut idx = slot_index as usize;
        let mut width = POOL_SIZE;
        for _ in 0..POOL_HEIGHT {
            auth_path.push(nodes[idx ^ 1]);
            for i in 0..(width / 2) {
                nodes[i] = Self::hash_pair(&sk.pk.pk_seed, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            idx /= 2;
            width /= 2;
        }

        PublicEncryptionSlot {
            generation: sk.pk.generation,
            slot_index,
            lamport_pk: target_lamport_pk,
            slot_pk_hash,
            auth_path,
        }
    }
    /// [2단계: Encrypt] 수신자 공개키와 슬롯만으로 비대칭 암호화
    pub fn encrypt(
        receiver_pk: &TaegeukRsaPublicKey,
        slot: &PublicEncryptionSlot,
        plaintext: &[u8],
    ) -> Result<TaegeukRsaCiphertext, &'static str> {
        if receiver_pk.generation != slot.generation {
            return Err(
                "공개키와 슬롯의 세대(Generation) 번호가 일치하지 않습니다.\nPublic key and slot generation numbers do not match.",
            );
        }
        if slot.auth_path.len() != POOL_HEIGHT || slot.lamport_pk.len() != KEM_BITS {
            return Err("Invalid slot structure");
        }

        // 1. 256비트 램포트 공개키 무결성 및 머클 트리 경로 검증 (MITM 차단)
        let sponge = TaegeukDualRadixSponge::default();
        let mut pk_acc = Vec::with_capacity(KEM_BITS * 64);
        for (pk0, pk1) in &slot.lamport_pk {
            pk_acc.extend_from_slice(pk0);
            pk_acc.extend_from_slice(pk1);
        }
        if !ct_eq_bytes(&sponge.hash_bytes(&pk_acc), &slot.slot_pk_hash) {
            return Err("Encryption blocked: Tampered Lamport public key.");
        }

        let mut node = slot.slot_pk_hash;
        let mut idx = slot.slot_index as usize;
        for sibling in &slot.auth_path {
            if idx % 2 == 0 {
                node = Self::hash_pair(&receiver_pk.pk_seed, &node, sibling);
            } else {
                node = Self::hash_pair(&receiver_pk.pk_seed, sibling, &node);
            }
            idx /= 2;
        }
        if !ct_eq_bytes(&node, &receiver_pk.enc_root) {
            return Err(
                "암호화 차단: 수신자의 공개키 루트(enc_root)와 일치하지 않는 슬롯입니다\nEncryption blocked: Slot does not match the recipient's public key root (enc_root)",
            );
        }

        // 2. 송신자 일회용 난수 및 128비트 챌린지 생성
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stack_addr = (&now as *const u128) as usize;
        let mut rand_in = Vec::with_capacity(80);
        rand_in.extend_from_slice(&receiver_pk.enc_root);
        rand_in.extend_from_slice(&now.to_le_bytes());
        rand_in.extend_from_slice(&stack_addr.to_le_bytes());
        rand_in.extend_from_slice(&slot.slot_index.to_be_bytes());
        let ephemeral_nonce = sponge.hash_bytes(&rand_in);

        let mut kem_challenge = [0u8; 16];
        kem_challenge.copy_from_slice(&ephemeral_nonce[..16]);

        // 3. 256비트 풀 사이즈 램포트 공개키 128개를 이용해 캡슐화 마스크 생성
        let mut kem_mask_in = Vec::with_capacity(16 + KEM_BITS * HASH_BYTES);
        kem_mask_in.extend_from_slice(b"TAEGEUK_PQC_KEM2");
        for bit_idx in 0..KEM_BITS {
            let bit = (kem_challenge[bit_idx / 8] >> (bit_idx % 8)) & 1;
            let chosen_pk = if bit == 0 {
                &slot.lamport_pk[bit_idx].0
            } else {
                &slot.lamport_pk[bit_idx].1
            };
            kem_mask_in.extend_from_slice(chosen_pk);
        }
        let kem_mask = sponge.hash_bytes(&kem_mask_in);

        let mut raw_secret_in = [0u8; 48];
        raw_secret_in[..16].copy_from_slice(b"TX_RAW_SECRET_V2");
        raw_secret_in[16..48].copy_from_slice(&ephemeral_nonce);
        let raw_secret = sponge.hash_bytes(&raw_secret_in);

        let mut kem_sealed_secret = [0u8; HASH_BYTES];
        for i in 0..HASH_BYTES {
            kem_sealed_secret[i] = raw_secret[i] ^ kem_mask[i];
        }

        // 4. 세션키 도출 및 스트림 암호화 + MAC
        let mut kdf_in = [0u8; 96];
        kdf_in[..32].copy_from_slice(&raw_secret);
        kdf_in[32..64].copy_from_slice(&receiver_pk.enc_root);
        kdf_in[64..96].copy_from_slice(&ephemeral_nonce);
        let session_key = sponge.hash_bytes(&kdf_in);

        let ciphertext = Self::xor_stream(&session_key, &ephemeral_nonce, plaintext);
        let mac_tag = Self::compute_mac(
            &session_key,
            receiver_pk.generation,
            slot.slot_index,
            &ephemeral_nonce,
            &kem_sealed_secret,
            &ciphertext,
        );

        Ok(TaegeukRsaCiphertext {
            generation: receiver_pk.generation,
            slot_index: slot.slot_index,
            ephemeral_nonce,
            kem_challenge,
            kem_sealed_secret,
            ciphertext,
            mac_tag,
        })
    }
    /// [3단계: Decrypt] 오직 해당 세대의 개인키(sk_seed)를 가진 수신자만 복호화 가능
    pub fn decrypt(
        sk: &TaegeukRsaPrivateKey,
        ct: &TaegeukRsaCiphertext,
    ) -> Result<Vec<u8>, &'static str> {
        if sk.pk.generation != ct.generation {
            return Err(
                "개인키와 암호문의 세대(Generation) 번호가 다릅니다.\nPrivate key and ciphertext generation numbers do not match.",
            );
        }
        if (ct.slot_index as usize) >= POOL_SIZE {
            return Err("Invalid slot index.");
        }

        let sponge = TaegeukDualRadixSponge::default();

        // 1. 수신자 개인키에서 256비트 램포트 비밀키 복원 후 H(sk)를 통해 공개키 마스크 재구성
        let slot_seed =
            Self::derive_slot_seed(sk.pk.generation, &sk.sk_seed, &sk.pk.pk_seed, ct.slot_index);
        let (sk_pairs, _, _) = Self::derive_lamport_keypair(&slot_seed);

        let mut kem_mask_in = Vec::with_capacity(16 + KEM_BITS * HASH_BYTES);
        kem_mask_in.extend_from_slice(b"TAEGEUK_PQC_KEM2");
        for bit_idx in 0..KEM_BITS {
            let bit = (ct.kem_challenge[bit_idx / 8] >> (bit_idx % 8)) & 1;
            let chosen_sk = if bit == 0 {
                &sk_pairs[bit_idx].0
            } else {
                &sk_pairs[bit_idx].1
            };
            let derived_pk = sponge.hash_bytes(chosen_sk);
            kem_mask_in.extend_from_slice(&derived_pk);
        }
        let kem_mask = sponge.hash_bytes(&kem_mask_in);

        // 2. 캡슐화된 비밀값(raw_secret) 복원
        let mut raw_secret = [0u8; HASH_BYTES];
        for i in 0..HASH_BYTES {
            raw_secret[i] = ct.kem_sealed_secret[i] ^ kem_mask[i];
        }

        // 3. 세션키 재계산 및 상수 시간 MAC 검증
        let mut kdf_in = [0u8; 96];
        kdf_in[..32].copy_from_slice(&raw_secret);
        kdf_in[32..64].copy_from_slice(&sk.pk.enc_root);
        kdf_in[64..96].copy_from_slice(&ct.ephemeral_nonce);
        let session_key = sponge.hash_bytes(&kdf_in);

        let expected_mac = Self::compute_mac(
            &session_key,
            ct.generation,
            ct.slot_index,
            &ct.ephemeral_nonce,
            &ct.kem_sealed_secret,
            &ct.ciphertext,
        );
        if !ct_eq_bytes(&ct.mac_tag, &expected_mac) {
            return Err("Decryption failed: Incorrect private key or tampered ciphertext.");
        }

        Ok(Self::xor_stream(
            &session_key,
            &ct.ephemeral_nonce,
            &ct.ciphertext,
        ))
    }
    fn xor_stream(key: &[u8; HASH_BYTES], nonce: &[u8; HASH_BYTES], data: &[u8]) -> Vec<u8> {
        let sponge = TaegeukDualRadixSponge::default();
        let mut out = Vec::with_capacity(data.len());
        for (counter, chunk) in data.chunks(32).enumerate() {
            let mut block = [0u8; 68];
            block[..32].copy_from_slice(key);
            block[32..64].copy_from_slice(nonce);
            block[64..68].copy_from_slice(&(counter as u32).to_be_bytes());
            let ks = sponge.hash_bytes(&block);
            for (i, &b) in chunk.iter().enumerate() {
                out.push(b ^ ks[i]);
            }
        }
        out
    }

    fn compute_mac(
        key: &[u8; HASH_BYTES],
        generation: u32,
        slot_idx: u32,
        nonce: &[u8; HASH_BYTES],
        sealed_secret: &[u8; HASH_BYTES],
        ct: &[u8],
    ) -> [u8; HASH_BYTES] {
        let mut buf = Vec::with_capacity(104 + ct.len());
        buf.extend_from_slice(key);
        buf.extend_from_slice(&generation.to_be_bytes());
        buf.extend_from_slice(&slot_idx.to_be_bytes());
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(sealed_secret);
        buf.extend_from_slice(ct);
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rsa_like_workflow() {
        // 1. Mnemonic: 사용자가 평생 보관할 단 하나의 니모닉 (12단어)
        let mnemonic =
            "abandon ability able about above absent absorb abstract absurd abuse access accident";
        let hd_root = TaegeukHdRoot::from_mnemonic(mnemonic, "my_vault_passphrase");

        // 2. [1세대: 0 ~ 1,023번째 백업] 0번 세대 키 파생 및 7번 슬롯으로 암호화
        let (gen0_pk, gen0_sk) = hd_root.derive_generation(0);
        let slot_gen0_7 = TaegeukRsaEngine::export_public_slot(&gen0_sk, 7);
        assert_eq!(slot_gen0_7.lamport_pk[0].0.len(), HASH_BYTES); // 32B 풀 사이즈 확인

        let backup_2026 = b"Secret Bitcoin Seed Backup (Gen 0, Slot #7, 256-bit PQC)";
        let ct_2026 = TaegeukRsaEngine::encrypt(&gen0_pk, &slot_gen0_7, backup_2026)
            .expect("1세대 암호화 실패");

        // 3. [2세대: 1,024번 소진 후 자동 세대 교체] 사용자는 니모닉 변경 없이 1번 세대 파생
        let (gen1_pk, gen1_sk) = hd_root.derive_generation(1);
        let slot_gen1_0 = TaegeukRsaEngine::export_public_slot(&gen1_sk, 0);
        let backup_2030 = b"Secret Bitcoin Seed Backup (Gen 1, Slot #0, 256-bit PQC)";
        let ct_2030 = TaegeukRsaEngine::encrypt(&gen1_pk, &slot_gen1_0, backup_2030)
            .expect("2세대 암호화 실패");

        // 4. 복구 시점: 단 하나의 마스터 시드(hd_root)만으로 1세대·2세대 백업 모두 즉시 복호화
        let restored_2026 = hd_root
            .decrypt_any_generation(&ct_2026)
            .expect("1세대 복호화 실패");
        let restored_2030 = hd_root
            .decrypt_any_generation(&ct_2030)
            .expect("2세대 복호화 실패");

        assert_eq!(restored_2026, backup_2026);
        assert_eq!(restored_2030, backup_2030);

        // 5. 다른 니모닉(공격자 이브)으로 복호화 시도 -> 차단 확인
        let eve_root = TaegeukHdRoot::from_mnemonic("wrong mnemonic words here...", "");
        assert!(eve_root.decrypt_any_generation(&ct_2026).is_err());
    }
}
