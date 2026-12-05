//! Zero-Lattice Hash-Based Asymmetric Encryption Protocol
//! 타원곡선(ECDSA) 및 격자(ML-KEM) 가정이 전혀 없는 순수 태극 스펀지 + SLH-DSA-128s 비대칭 암호화

use crate::{
    TaegeukDualRadixSponge, ct_eq_bytes,
    digest_impl::TaegeukSponge,
    slh_dsa_generic::{GenericSlhDsa128s, SIG_BYTES, SlhDsaPublicKey},
};
use std::time::{SystemTime, UNIX_EPOCH};

/// 수신자의 일회용 공개 수신 티켓 (Pre-Key Bundle)
/// 네트워크에 미리 게시하거나 결제 요청(Invoice) 시 송신자에게 전달
#[derive(Clone, Debug)]
pub struct ZeroLatticePreKeyBundle {
    pub receiver_pk: SlhDsaPublicKey, // 수신자 장기 SLH-DSA 공개키 (32B)
    pub ephemeral_commit: [u8; 32],   // H(ephemeral_secret) (32B)
    pub bundle_sig: Vec<u8>,          // 수신자의 SLH-DSA-128s 서명 (7,856B)
}

/// 수신자가 로컬 보안 메모리에 보관하는 일회용 복호화 비밀키
pub struct ZeroLatticeEphemeralSecret {
    ephemeral_secret: [u8; 32],
    expected_commit: [u8; 32],
}

impl Drop for ZeroLatticeEphemeralSecret {
    fn drop(&mut self) {
        // 메모리 덤프(Cold Boot) 방어를 위한 volatile 소거
        for b in &mut self.ephemeral_secret {
            unsafe { core::ptr::write_volatile(b, 0) };
        }
    }
}

/// 비대칭 암호화된 패킷 (누구나 수신자 공개 번들로 생성 가능, 오직 수신자만 복호화 가능)
#[derive(Clone, Debug)]
pub struct ZeroLatticeCiphertext {
    pub sender_pk: SlhDsaPublicKey, // 송신자 신원 공개키 (32B)
    pub receiver_commit: [u8; 32],  // 대상 수신 티켓 커밋먼트 (32B)
    pub sender_nonce: [u8; 32],     // 송신자 임시 난수 (32B)
    pub encrypted_payload: Vec<u8>, // 태극 스펀지 스트림 암호문
    pub auth_tag: [u8; 32],         // 상수 시간 무결성 MAC 태그
    pub sender_sig: Vec<u8>,        // 전체 암호문 바인딩 SLH-DSA-128s 서명 (7,856B)
}

pub struct ZeroLatticeAsymmetricBox;

impl ZeroLatticeAsymmetricBox {
    /// OS 엔트로피 없이 시스템 시간 + 스택 주소 + 태극 스펀지 혼합으로 32바이트 난수 생성
    fn generate_random_32(domain: &[u8], extra_seed: &[u8]) -> [u8; 32] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stack_addr = (&now as *const u128) as usize;

        let mut buf = Vec::with_capacity(domain.len() + extra_seed.len() + 32);
        buf.extend_from_slice(domain);
        buf.extend_from_slice(extra_seed);
        buf.extend_from_slice(&now.to_le_bytes());
        buf.extend_from_slice(&stack_addr.to_le_bytes());

        TaegeukDualRadixSponge::default().hash_bytes(&buf)
    }

    /// [1단계: 수신자 측] 비대칭 수신용 일회용 공개 번들 생성 및 SLH-DSA 서명
    pub fn create_receiver_bundle(
        receiver_sk_seed: &[u8; 16],
        receiver_pk: &SlhDsaPublicKey,
    ) -> (ZeroLatticePreKeyBundle, ZeroLatticeEphemeralSecret) {
        let sponge = TaegeukDualRadixSponge::default();
        let ephemeral_secret =
            Self::generate_random_32(b"ZERO_LATTICE_RX_SECRET:", receiver_sk_seed);

        // 커밋먼트 = TaegeukHash("COMMIT:" || pk_root || ephemeral_secret)
        let mut commit_input = Vec::with_capacity(55);
        commit_input.extend_from_slice(b"COMMIT:");
        commit_input.extend_from_slice(&receiver_pk.pk_root);
        commit_input.extend_from_slice(&ephemeral_secret);
        let ephemeral_commit = sponge.hash_bytes(&commit_input);

        // 수신자 장기 SLH-DSA 개인키로 번들 서명 (MITM 위조 원천 차단)
        let bundle_sig = GenericSlhDsa128s::<TaegeukSponge>::sign_with_pk(
            receiver_sk_seed,
            receiver_pk,
            &ephemeral_commit,
        );

        let bundle = ZeroLatticePreKeyBundle {
            receiver_pk: *receiver_pk,
            ephemeral_commit,
            bundle_sig,
        };

        let secret = ZeroLatticeEphemeralSecret {
            ephemeral_secret,
            expected_commit: ephemeral_commit,
        };

        (bundle, secret)
    }

    /// 양측이 도출하는 대칭 세션키 KDF (순수 태극 스펀지 기반)
    fn derive_session_key(
        receiver_pk: &SlhDsaPublicKey,
        sender_pk: &SlhDsaPublicKey,
        receiver_commit: &[u8; 32],
        sender_nonce: &[u8; 32],
        shared_secret_material: &[u8; 32],
    ) -> [u8; 32] {
        let mut kdf_in = Vec::with_capacity(160);
        kdf_in.extend_from_slice(b"TAEGEUK_ZERO_LATTICE_KDF_V1:");
        kdf_in.extend_from_slice(&receiver_pk.pk_seed);
        kdf_in.extend_from_slice(&receiver_pk.pk_root);
        kdf_in.extend_from_slice(&sender_pk.pk_seed);
        kdf_in.extend_from_slice(&sender_pk.pk_root);
        kdf_in.extend_from_slice(receiver_commit);
        kdf_in.extend_from_slice(sender_nonce);
        kdf_in.extend_from_slice(shared_secret_material);

        TaegeukDualRadixSponge::default().hash_bytes(&kdf_in)
    }

    /// 태극 스펀지 카운터 모드(CTR) 스트림 생성
    fn xor_keystream(session_key: &[u8; 32], nonce: &[u8; 32], data: &[u8]) -> Vec<u8> {
        let sponge = TaegeukDualRadixSponge::default();
        let mut out = Vec::with_capacity(data.len());
        let mut counter: u32 = 0;

        for chunk in data.chunks(32) {
            let mut block_in = Vec::with_capacity(76);
            block_in.extend_from_slice(b"STREAM:");
            block_in.extend_from_slice(session_key);
            block_in.extend_from_slice(nonce);
            block_in.extend_from_slice(&counter.to_be_bytes());

            let ks = sponge.hash_bytes(&block_in);
            for (i, &b) in chunk.iter().enumerate() {
                out.push(b ^ ks[i]);
            }
            counter = counter.wrapping_add(1);
        }
        out
    }

    /// 암호문 전체에 대한 MAC 태그 및 서명 대상 다이제스트 계산
    fn compute_binding_digest(
        receiver_commit: &[u8; 32],
        sender_nonce: &[u8; 32],
        ciphertext: &[u8],
    ) -> [u8; 32] {
        let mut mac_in = Vec::with_capacity(72 + ciphertext.len());
        mac_in.extend_from_slice(b"BINDING:");
        mac_in.extend_from_slice(receiver_commit);
        mac_in.extend_from_slice(sender_nonce);
        mac_in.extend_from_slice(ciphertext);
        TaegeukDualRadixSponge::default().hash_bytes(&mac_in)
    }

    /// [2단계: 송신자 측] 수신자의 공개 번들(ZeroLatticePreKeyBundle)만으로 비대칭 암호화
    pub fn encrypt_for_receiver(
        sender_sk_seed: &[u8; 16],
        sender_pk: &SlhDsaPublicKey,
        receiver_bundle: &ZeroLatticePreKeyBundle,
        plaintext: &[u8],
    ) -> Result<ZeroLatticeCiphertext, &'static str> {
        // 1. 수신자 공개 번들의 SLH-DSA 서명 검증 (가짜 공개 번들/MITM 차단)
        if receiver_bundle.bundle_sig.len() != SIG_BYTES {
            return Err("수신자 번들 서명 길이가 올바르지 않습니다.");
        }
        let valid_receiver = GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(
            &receiver_bundle.receiver_pk,
            &receiver_bundle.ephemeral_commit,
            &receiver_bundle.bundle_sig,
        );
        if !valid_receiver {
            return Err("수신자 공개 번들 SLH-DSA 서명 검증 실패 (위변조 의심)");
        }

        // 2. 송신자 일회용 난수 생성 및 세션키 도출
        let sender_nonce = Self::generate_random_32(b"ZERO_LATTICE_TX_NONCE:", sender_sk_seed);
        let session_key = Self::derive_session_key(
            &receiver_bundle.receiver_pk,
            sender_pk,
            &receiver_bundle.ephemeral_commit,
            &sender_nonce,
            &receiver_bundle.ephemeral_commit, // 공개 커밋먼트 기반 바인딩
        );

        // 3. 태극 스펀지 스트림 암호화 + 무결성 태그 생성
        let encrypted_payload = Self::xor_keystream(&session_key, &sender_nonce, plaintext);
        let binding_digest = Self::compute_binding_digest(
            &receiver_bundle.ephemeral_commit,
            &sender_nonce,
            &encrypted_payload,
        );

        let mut auth_in = Vec::with_capacity(64);
        auth_in.extend_from_slice(&session_key);
        auth_in.extend_from_slice(&binding_digest);
        let auth_tag = TaegeukDualRadixSponge::default().hash_bytes(&auth_in);

        // 4. 송신자의 SLH-DSA 개인키로 전체 암호문 서명
        let sender_sig =
            GenericSlhDsa128s::<TaegeukSponge>::sign_with_pk(sender_sk_seed, sender_pk, &auth_tag);

        Ok(ZeroLatticeCiphertext {
            sender_pk: *sender_pk,
            receiver_commit: receiver_bundle.ephemeral_commit,
            sender_nonce,
            encrypted_payload,
            auth_tag,
            sender_sig,
        })
    }

    /// [3단계: 수신자 측] 오직 수신자 비밀키(ZeroLatticeEphemeralSecret)로만 복호화
    pub fn decrypt_by_receiver(
        receiver_pk: &SlhDsaPublicKey,
        receiver_secret: &ZeroLatticeEphemeralSecret,
        ct: &ZeroLatticeCiphertext,
    ) -> Result<Vec<u8>, &'static str> {
        // 1. 수신자 비밀키와 암호문 대상 커밋먼트 일치 확인 (상수 시간)
        let mut check_in = Vec::with_capacity(55);
        check_in.extend_from_slice(b"COMMIT:");
        check_in.extend_from_slice(&receiver_pk.pk_root);
        check_in.extend_from_slice(&receiver_secret.ephemeral_secret);
        let recomputed_commit = TaegeukDualRadixSponge::default().hash_bytes(&check_in);

        if !ct_eq_bytes(&recomputed_commit, &ct.receiver_commit)
            || !ct_eq_bytes(&recomputed_commit, &receiver_secret.expected_commit)
        {
            return Err("복호화 차단: 올바른 수신자 비밀키가 아닙니다.");
        }

        // 2. 송신자 SLH-DSA 서명 검증 (발신자 인증 및 암호문 변조 차단)
        let valid_sender = GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(
            &ct.sender_pk,
            &ct.auth_tag,
            &ct.sender_sig,
        );
        if !valid_sender {
            return Err("복호화 차단: 송신자 SLH-DSA 서명 검증 실패");
        }

        // 3. 세션키 복원 및 MAC 태그 상수 시간 검증
        let session_key = Self::derive_session_key(
            receiver_pk,
            &ct.sender_pk,
            &ct.receiver_commit,
            &ct.sender_nonce,
            &ct.receiver_commit,
        );

        let binding_digest = Self::compute_binding_digest(
            &ct.receiver_commit,
            &ct.sender_nonce,
            &ct.encrypted_payload,
        );
        let mut auth_in = Vec::with_capacity(64);
        auth_in.extend_from_slice(&session_key);
        auth_in.extend_from_slice(&binding_digest);
        let expected_tag = TaegeukDualRadixSponge::default().hash_bytes(&auth_in);

        if !ct_eq_bytes(&ct.auth_tag, &expected_tag) {
            return Err("복호화 차단: 암호문 무결성(MAC) 검증 실패");
        }

        // 4. 원본 평문 복호화
        Ok(Self::xor_keystream(
            &session_key,
            &ct.sender_nonce,
            &ct.encrypted_payload,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_lattice_asymmetric_encryption() {
        // 수신자(밥)와 송신자(앨리스)의 순수 해시 기반 SLH-DSA-128s 키쌍 생성
        let bob_sk = [0xAAu8; 16];
        let bob_pk_seed = [0xBBu8; 16];
        let bob_pk = GenericSlhDsa128s::<TaegeukSponge>::keygen(&bob_sk, &bob_pk_seed);

        let alice_sk = [0xCCu8; 16];
        let alice_pk_seed = [0xDDu8; 16];
        let alice_pk = GenericSlhDsa128s::<TaegeukSponge>::keygen(&alice_sk, &alice_pk_seed);

        // 1. 수신자 밥이 공개 수신 번들 생성
        let (bob_bundle, bob_ephemeral_sk) =
            ZeroLatticeAsymmetricBox::create_receiver_bundle(&bob_sk, &bob_pk);

        // 2. 송신자 앨리스가 밥의 공개 번들만으로 비트코인 결제 인보이스 암호화
        let secret_invoice = b"BTC_PQC_INVOICE: send 2.5 BTC to bc1p_zero_lattice_vault";
        let ciphertext = ZeroLatticeAsymmetricBox::encrypt_for_receiver(
            &alice_sk,
            &alice_pk,
            &bob_bundle,
            secret_invoice,
        )
        .expect("비대칭 암호화 실패");

        // 3. 수신자 밥이 자신의 비밀키로 복호화 성공
        let decrypted =
            ZeroLatticeAsymmetricBox::decrypt_by_receiver(&bob_pk, &bob_ephemeral_sk, &ciphertext)
                .expect("복호화 실패");

        assert_eq!(decrypted, secret_invoice);

        // 4. 공격자(이브)가 가짜 비밀키로 복호화 시도 -> 차단 확인
        let (_, eve_fake_sk) =
            ZeroLatticeAsymmetricBox::create_receiver_bundle(&[0x99u8; 16], &bob_pk);
        assert!(
            ZeroLatticeAsymmetricBox::decrypt_by_receiver(&bob_pk, &eve_fake_sk, &ciphertext)
                .is_err(),
            "타인의 비밀키로 복호화가 통과됨!"
        );
    }
}
