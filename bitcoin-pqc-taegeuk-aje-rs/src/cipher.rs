//! TaegeukDualRadixSponge 기반 AEAD 스트림 암·복호화 및 AI정음 인코딩 모듈

use crate::{AiJungEumCodec, TaegeukDualRadixSponge, ct_eq_bytes};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct DualRadixCipher {
    hasher: TaegeukDualRadixSponge,
    master_key: [u8; 32],
}

impl DualRadixCipher {
    pub fn new(password: &str) -> Self {
        let hasher = TaegeukDualRadixSponge::default();
        let mut seed = Vec::with_capacity(11 + password.len());
        seed.extend_from_slice(b"KEY_DERIVE:");
        seed.extend_from_slice(password.as_bytes());
        let master_key = hasher.hash_bytes(&seed);
        Self { hasher, master_key }
    }

    /// 외부 rand 크레이트 없이 시스템 엔트로피와 스펀지 해시를 결합해 16바이트 난스(Nonce) 생성
    fn generate_nonce(&self) -> [u8; 16] {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let stack_addr = (&now as *const u128) as usize;

        let mut entropy = Vec::with_capacity(64);
        entropy.extend_from_slice(&self.master_key);
        entropy.extend_from_slice(&now.to_le_bytes());
        entropy.extend_from_slice(&stack_addr.to_le_bytes());

        let full_hash = self.hasher.hash_bytes(&entropy);
        let mut nonce = [0u8; 16];
        if let Some(first_half) = full_hash.get(..16) {
            nonce.copy_from_slice(first_half);
        }
        nonce
    }

    fn generate_keystream(&self, nonce: &[u8; 16], length: usize) -> Vec<u8> {
        let mut stream = Vec::with_capacity(length + 32);
        let mut counter: u32 = 0;

        while stream.len() < length {
            let mut block_input = Vec::with_capacity(52);
            block_input.extend_from_slice(&self.master_key);
            block_input.extend_from_slice(nonce);
            block_input.extend_from_slice(&counter.to_be_bytes());

            let block = self.hasher.hash_bytes(&block_input);
            stream.extend_from_slice(&block);
            counter = counter.wrapping_add(1);
        }
        stream.truncate(length);
        stream
    }

    fn compute_mac(&self, nonce: &[u8; 16], ciphertext: &[u8]) -> [u8; 16] {
        let mut auth_input = Vec::with_capacity(53 + ciphertext.len());
        auth_input.extend_from_slice(&self.master_key);
        auth_input.extend_from_slice(b"AUTH:");
        auth_input.extend_from_slice(nonce);
        auth_input.extend_from_slice(ciphertext);

        let mac_full = self.hasher.hash_bytes(&auth_input);
        let mut tag = [0u8; 16];
        if let Some(first_half) = mac_full.get(..16) {
            tag.copy_from_slice(first_half);
        }
        tag
    }

    /// 평문 -> 암호화(Nonce + 암호문 + MAC 태그) -> AI정음(16^4) + Base27(3^3) 문자열 인코딩
    pub fn encrypt_to_aje(&self, plaintext: &str) -> String {
        let pt_bytes = plaintext.as_bytes();
        let nonce = self.generate_nonce();

        let keystream = self.generate_keystream(&nonce, pt_bytes.len());
        let ciphertext: Vec<u8> = pt_bytes
            .iter()
            .zip(keystream.iter())
            .map(|(&p, &k)| p ^ k)
            .collect();

        let auth_tag = self.compute_mac(&nonce, &ciphertext);

        let mut packet = Vec::with_capacity(34 + ciphertext.len());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&ciphertext);
        packet.extend_from_slice(&auth_tag);

        // 2바이트(u16) 단위 정렬을 위한 패딩 플래그 추가
        if packet.len() % 2 == 1 {
            packet.push(0x01);
        } else {
            packet.extend_from_slice(&[0x00, 0x00]);
        }

        let mut aje_encoded = String::with_capacity(packet.len() * 2 + 4);
        for chunk in packet.chunks_exact(2) {
            if let [hi, lo] = *chunk {
                let word = u16::from_be_bytes([hi, lo]);
                aje_encoded.push(AiJungEumCodec::encode_u16(word));
            }
        }

        let parity_char = AiJungEumCodec::encode_base27((pt_bytes.len() % 27) as u8);
        aje_encoded.push(parity_char);
        aje_encoded
    }

    /// AI정음 암호문 디코딩 -> 상수 시간 MAC 검증 -> 원본 평문 복호화
    pub fn decrypt_from_aje(&self, aje_ciphertext: &str) -> Result<String, &'static str> {
        let mut chars: Vec<char> = aje_ciphertext.chars().collect();
        let parity_char = chars.pop().ok_or("Err: Empty Ciphertext.")?;
        let _parity = AiJungEumCodec::decode_base27(parity_char)?;

        let mut packet = Vec::with_capacity(chars.len() * 2);
        for ch in chars {
            let word = AiJungEumCodec::decode_u16(ch)?;
            packet.extend_from_slice(&word.to_be_bytes());
        }

        // 패딩 제거
        match packet.last().copied() {
            Some(0x01) => {
                packet.pop();
            }
            Some(0x00) => {
                packet.pop();
                packet.pop();
            }
            _ => return Err("Err: Corrupted ciphertext padding"),
        }

        if packet.len() < 32 {
            return Err("Invalid ciphertext packet length");
        }

        let (nonce_slice, rest) = packet.split_at(16);
        let (ciphertext, tag_slice) = rest.split_at(rest.len() - 16);

        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(nonce_slice);

        let expected_tag = self.compute_mac(&nonce, ciphertext);
        if !ct_eq_bytes(tag_slice, &expected_tag) {
            return Err("Decryption blocked: Incorrect password or tampered data");
        }

        let keystream = self.generate_keystream(&nonce, ciphertext.len());
        let pt_bytes: Vec<u8> = ciphertext
            .iter()
            .zip(keystream.iter())
            .map(|(&c, &k)| c ^ k)
            .collect();

        String::from_utf8(pt_bytes).map_err(|_| "Err: UTF-8 decoding")
    }
}

/// main.rs 최상단에서 호출할 암·복호화 데모 함수
pub fn run_cipher_example() {
    let plaintext = "hello";
    let password = "my_secret_password_2026";
    let wrong_password = "wrong_password_1234";

    println!("=========================================================================");
    println!(" [0] Taegeuk Dual-Radix Sponge & AI정음 암·복호화 예제 (src/cipher.rs)");
    println!("=========================================================================");
    println!("  > 원본 plaintext     : '{plaintext}'");
    println!("  > 설정 password : '{password}'\n");

    let cipher = DualRadixCipher::new(password);
    let encrypted_aje = cipher.encrypt_to_aje(plaintext);
    println!("  [Complete Encryption]");
    println!("  > AiJungEum encrypted : {encrypted_aje}");
    println!(
        "  > 표현 길이     : {}글자 (Nonce + 암호문 + 무결성 태그 포함)\n",
        encrypted_aje.chars().count()
    );

    match cipher.decrypt_from_aje(&encrypted_aje) {
        Ok(decrypted) => {
            println!("  [SUCCESS Decryption. 올바른 비밀번호로 복호화 성공]");
            println!(
                "  > Decrypted Result   : '{decrypted}' (Matches Original: {})\n",
                plaintext == decrypted
            );
        }
        Err(e) => println!("  > Err: {e}\n"),
    }

    println!("  [wrong password('{wrong_password}')로 복호화 시도]");
    let wrong_cipher = DualRadixCipher::new(wrong_password);
    match wrong_cipher.decrypt_from_aje(&encrypted_aje) {
        Ok(_) => println!("  > Warning: Incorrect password bypassed verification"),
        Err(e) => println!("  > [SUCCESS] Constant-time security block succeeded: {e}\n"),
    }
}
