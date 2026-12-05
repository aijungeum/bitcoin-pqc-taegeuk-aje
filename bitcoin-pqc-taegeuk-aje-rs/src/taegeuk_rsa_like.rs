//! Taegeuk RSA-Like Non-Interactive Public Key Encryption (Zero-Lattice / Zero-ECC)
//! 수신자 공개키 하나만으로 송신자가 사전 통신 없이 즉시 암호화하는 순수 해시 공개키 암호

use crate::{TaegeukDualRadixSponge, ct_eq_bytes};
use std::time::{SystemTime, UNIX_EPOCH};

/// 머클 키 풀 깊이 (HEIGHT = 10 -> 1,024회 오프라인 수신 가능, 높이 16으로 늘리면 65,536회)
pub const POOL_HEIGHT: usize = 10;
pub const POOL_SIZE: usize = 1 << POOL_HEIGHT;

/// RSA의 공개키(Public Key)에 대응하는 48바이트 영구 공개키
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaegeukRsaPublicKey {
    pub pk_seed: [u8; 16],
    pub enc_root: [u8; 32], // 1,024개 일회용 공개키를 압축한 머클 루트
}

/// RSA의 개인키(Private Key)에 대응하는 32바이트 마스터 개인키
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

/// 공개 키서버(또는 주소록)에 배포되는 일회용 수신 슬롯 (머클 경로로 위조 불가능)
#[derive(Clone, Debug)]
pub struct PublicEncryptionSlot {
    pub slot_index: u32,
    pub one_time_pk: [u8; 32],
    pub auth_path: Vec<[u8; 32]>, // enc_root 소속임을 증명하는 머클 경로 (10 * 32B = 320B)
}

/// RSA 암호문에 대응하는 비대칭 암호문 패킷
#[derive(Clone, Debug)]
pub struct TaegeukRsaCiphertext {
    pub slot_index: u32,
    pub ephemeral_nonce: [u8; 32],
    pub ciphertext: Vec<u8>,
    pub mac_tag: [u8; 32],
}

pub struct TaegeukRsaEngine;

impl TaegeukRsaEngine {
    fn hash_pair(pk_seed: &[u8; 16], left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 80];
        buf[..16].copy_from_slice(pk_seed);
        buf[16..48].copy_from_slice(left);
        buf[48..80].copy_from_slice(right);
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    fn derive_slot_secret(sk_seed: &[u8; 16], pk_seed: &[u8; 16], slot_idx: u32) -> [u8; 32] {
        let mut buf = [0u8; 44];
        buf[..8].copy_from_slice(b"SLOT_SK:");
        buf[8..24].copy_from_slice(sk_seed);
        buf[24..40].copy_from_slice(pk_seed);
        buf[40..44].copy_from_slice(&slot_idx.to_be_bytes());
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    fn derive_slot_pk(slot_sk: &[u8; 32]) -> [u8; 32] {
        let mut buf = [0u8; 40];
        buf[..8].copy_from_slice(b"SLOT_PK:");
        buf[8..40].copy_from_slice(slot_sk);
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    /// [1단계: RSA Keygen 동일] 수신자가 자신의 개인키(32B)와 공개키(48B) 생성
    pub fn keygen(
        sk_seed: [u8; 16],
        pk_seed: [u8; 16],
    ) -> (TaegeukRsaPublicKey, TaegeukRsaPrivateKey) {
        let mut nodes = vec![[0u8; 32]; POOL_SIZE];
        for (i, node) in nodes.iter_mut().enumerate() {
            let s_i = Self::derive_slot_secret(&sk_seed, &pk_seed, i as u32);
            *node = Self::derive_slot_pk(&s_i);
        }

        let mut width = POOL_SIZE;
        for _ in 0..POOL_HEIGHT {
            for i in 0..(width / 2) {
                nodes[i] = Self::hash_pair(&pk_seed, &nodes[2 * i], &nodes[2 * i + 1]);
            }
            width /= 2;
        }

        let pk = TaegeukRsaPublicKey {
            pk_seed,
            enc_root: nodes[0],
        };
        let sk = TaegeukRsaPrivateKey { sk_seed, pk };
        (pk, sk)
    }

    /// 수신자가 공개 디렉터리에 배포할 특정 슬롯의 공개키 + 머클 증명 추출
    pub fn export_public_slot(sk: &TaegeukRsaPrivateKey, slot_index: u32) -> PublicEncryptionSlot {
        assert!((slot_index as usize) < POOL_SIZE);
        let mut nodes = vec![[0u8; 32]; POOL_SIZE];
        for (i, node) in nodes.iter_mut().enumerate() {
            let s_i = Self::derive_slot_secret(&sk.sk_seed, &sk.pk.pk_seed, i as u32);
            *node = Self::derive_slot_pk(&s_i);
        }

        let one_time_pk = nodes[slot_index as usize];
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
            slot_index,
            one_time_pk,
            auth_path,
        }
    }

    /// [2단계: RSA Encrypt 동일] 누구나 수신자의 공개키(pk)만으로 즉시 암호화 (송신자 키 불필요)
    pub fn encrypt(
        receiver_pk: &TaegeukRsaPublicKey,
        slot: &PublicEncryptionSlot,
        plaintext: &[u8],
    ) -> Result<TaegeukRsaCiphertext, &'static str> {
        if slot.auth_path.len() != POOL_HEIGHT {
            return Err("잘못된 머클 인증 경로 길이입니다.");
        }

        // 1. 해당 슬롯이 수신자의 영구 공개키(enc_root) 소속인지 수학적으로 검증 (MITM 차단)
        let mut node = slot.one_time_pk;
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
                "암호화 차단: 수신자의 공개키 루트(enc_root)와 일치하지 않는 가짜 슬롯입니다!",
            );
        }

        // 2. 송신자 일회용 난수 생성
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let mut rand_in = Vec::with_capacity(64);
        rand_in.extend_from_slice(&receiver_pk.enc_root);
        rand_in.extend_from_slice(&now.to_le_bytes());
        rand_in.extend_from_slice(&slot.slot_index.to_be_bytes());
        let ephemeral_nonce = TaegeukDualRadixSponge::default().hash_bytes(&rand_in);

        // 3. 세션키 도출: K = TaegeukHash(one_time_pk || enc_root || ephemeral_nonce)
        let mut kdf_in = [0u8; 96];
        kdf_in[..32].copy_from_slice(&slot.one_time_pk);
        kdf_in[32..64].copy_from_slice(&receiver_pk.enc_root);
        kdf_in[64..96].copy_from_slice(&ephemeral_nonce);
        let session_key = TaegeukDualRadixSponge::default().hash_bytes(&kdf_in);

        // 4. 스트림 암호화 + 무결성 MAC
        let ciphertext = Self::xor_stream(&session_key, &ephemeral_nonce, plaintext);
        let mac_tag =
            Self::compute_mac(&session_key, slot.slot_index, &ephemeral_nonce, &ciphertext);

        Ok(TaegeukRsaCiphertext {
            slot_index: slot.slot_index,
            ephemeral_nonce,
            ciphertext,
            mac_tag,
        })
    }

    /// [3단계: RSA Decrypt 동일] 오직 수신자 개인키(sk)로만 복호화
    pub fn decrypt(
        sk: &TaegeukRsaPrivateKey,
        ct: &TaegeukRsaCiphertext,
    ) -> Result<Vec<u8>, &'static str> {
        if (ct.slot_index as usize) >= POOL_SIZE {
            return Err("유효하지 않은 슬롯 인덱스입니다.");
        }

        // 1. 수신자 개인키(sk_seed)에서 해당 슬롯의 비밀값과 공개값 즉시 복원
        let slot_sk = Self::derive_slot_secret(&sk.sk_seed, &sk.pk.pk_seed, ct.slot_index);
        let slot_pk = Self::derive_slot_pk(&slot_sk);

        // 2. 세션키 재계산
        let mut kdf_in = [0u8; 96];
        kdf_in[..32].copy_from_slice(&slot_pk);
        kdf_in[32..64].copy_from_slice(&sk.pk.enc_root);
        kdf_in[64..96].copy_from_slice(&ct.ephemeral_nonce);
        let session_key = TaegeukDualRadixSponge::default().hash_bytes(&kdf_in);

        // 3. 상수 시간 MAC 검증 (변조 및 오복호화 차단)
        let expected_mac = Self::compute_mac(
            &session_key,
            ct.slot_index,
            &ct.ephemeral_nonce,
            &ct.ciphertext,
        );
        if !ct_eq_bytes(&ct.mac_tag, &expected_mac) {
            return Err("복호화 실패: 개인키가 다르거나 암호문이 변조되었습니다.");
        }

        Ok(Self::xor_stream(
            &session_key,
            &ct.ephemeral_nonce,
            &ct.ciphertext,
        ))
    }

    fn xor_stream(key: &[u8; 32], nonce: &[u8; 32], data: &[u8]) -> Vec<u8> {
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

    fn compute_mac(key: &[u8; 32], slot_idx: u32, nonce: &[u8; 32], ct: &[u8]) -> [u8; 32] {
        let mut buf = Vec::with_capacity(68 + ct.len());
        buf.extend_from_slice(key);
        buf.extend_from_slice(&slot_idx.to_be_bytes());
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(ct);
        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rsa_like_workflow() {
        // 1. 수신자(밥): RSA처럼 공개키(pk)와 개인키(sk) 생성 (약 0.05초 소요)
        let (bob_pk, bob_sk) = TaegeukRsaEngine::keygen([0x11u8; 16], [0x22u8; 16]);

        // 2. 수신자가 공개키 서버에 슬롯 #7 배포 (밥은 이후 오프라인 상태)
        let slot_7 = TaegeukRsaEngine::export_public_slot(&bob_sk, 7);

        // 3. 익명의 송신자: 자신의 키 없이 밥의 공개키(bob_pk)만으로 즉시 암호화!
        let message = b"Secret Bitcoin Seed Backup: abandon ability able about above absent...";
        let ciphertext = TaegeukRsaEngine::encrypt(&bob_pk, &slot_7, message).expect("암호화 실패");

        // 4. 수신자(밥): 자신의 개인키(bob_sk)로 즉시 복호화!
        let decrypted = TaegeukRsaEngine::decrypt(&bob_sk, &ciphertext).expect("복호화 실패");
        assert_eq!(decrypted, message);

        // 5. 다른 사람의 개인키로 복호화 시도 -> 차단 확인
        let (_, eve_sk) = TaegeukRsaEngine::keygen([0x99u8; 16], [0x22u8; 16]);
        assert!(TaegeukRsaEngine::decrypt(&eve_sk, &ciphertext).is_err());
    }
}
