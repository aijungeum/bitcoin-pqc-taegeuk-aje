//! TaegeukDualRadixSponge 기반 AEAD 스트림 암·복호화 및 AI정음 인코딩 모듈
///
///   cargo run test test_dualradixcipher en <plain>  <password>
///   cargo run test test_dualradixcipher de <cipher> <password>
///
use crate::{AiJungEumCodec, TaegeukDualRadixSponge, ct_eq_bytes};
use std::env;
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

        full_hash
            .get(..16)
            .expect("TaegeukDualRadixSponge::hash_bytes must output at least 16 bytes")
            .try_into()
            .expect("slice length is guaranteed to be 16 bytes")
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
        let pt_len: u32 = pt_bytes
            .len()
            .try_into()
            .expect("plaintext length must fit in u32");

        let nonce = self.generate_nonce();

        let keystream = self.generate_keystream(&nonce, pt_bytes.len());
        let ciphertext: Vec<u8> = pt_bytes
            .iter()
            .zip(keystream.iter())
            .map(|(&p, &k)| p ^ k)
            .collect();

        let auth_tag = self.compute_mac(&nonce, &ciphertext);

        // 4B 길이 헤더 + 16B nonce + ciphertext + auth_tag + 최대 1B 정렬 패딩
        let mut packet =
            Vec::with_capacity(4 + nonce.len() + ciphertext.len() + auth_tag.len() + 1);
        packet.extend_from_slice(&pt_len.to_be_bytes());
        packet.extend_from_slice(&nonce);
        packet.extend_from_slice(&ciphertext);
        packet.extend_from_slice(&auth_tag);

        // chunks_exact(2)가 모든 바이트를 누락 없이 처리하도록 홀수일 때만 1바이트 패딩
        if packet.len() % 2 == 1 {
            packet.push(0x00);
        }

        let mut aje_encoded = String::with_capacity((packet.len() / 2) * 3 + 4);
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
        let expected_parity = AiJungEumCodec::decode_base27(parity_char)?;

        let mut packet = Vec::with_capacity(chars.len() * 2);
        for ch in chars {
            let word = AiJungEumCodec::decode_u16(ch)?;
            packet.extend_from_slice(&word.to_be_bytes());
        }

        // 1. 앞 4바이트 길이 헤더 추출 (최소 헤더 4B + Nonce 16B + Tag 16B = 36B)
        if packet.len() < 36 {
            return Err("Invalid ciphertext packet length");
        }
        let pt_len = u32::from_be_bytes(packet[0..4].try_into().unwrap()) as usize;

        // 2. 패리티 문자와 길이 헤더 교차 검증
        if (pt_len % 27) as u8 != expected_parity {
            return Err("Err: Parity mismatch or corrupted ciphertext");
        }

        // 3. 고정 오프셋 슬라이싱 (끝 0~1바이트 정렬 패딩은 자동 제외)
        let ct_start = 4 + 16;
        let tag_start = ct_start + pt_len;
        let tag_end = tag_start + 16;

        if packet.len() < tag_end {
            return Err("Err: Truncated ciphertext packet");
        }

        let nonce: [u8; 16] = packet[4..ct_start].try_into().unwrap();
        let ciphertext = &packet[ct_start..tag_start];
        let tag_slice = &packet[tag_start..tag_end];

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dualradixcipher() {
        // 터미널에서 넘긴 INPUT_VAL 읽기
        let val = env::var("INPUT_VAL").expect("INPUT_VAL 환경 변수가 필요합니다");
        println!("입력받은 값: {}", val);
        assert_eq!(val, "100");
    }
}

/// matching(test_dualradixcipher) -> true
pub fn run_cli() -> bool {
    let args: Vec<String> = env::args().collect();

    // 형식: <prog> test test_dualradixcipher <en|de> <data> <password>
    if args.len() < 6 {
        return false;
    }
    if args[1] != "test" || args[2] != "test_dualradixcipher" {
        return false;
    }

    let mode = args[3].as_str();
    let data = &args[4];
    let password = &args[5];

    let cipher = DualRadixCipher::new(password);

    match mode {
        "en" => {
            // 평문 그대로 사용 (앞뒤 공백도 보존)
            let ciphertext = cipher.encrypt_to_aje(data);
            println!("{ciphertext}");
        }
        "de" => {
            // 터미널 복사 시 붙는 trailing newline/공백을 안전하게 제거
            let trimmed = data.trim();
            match cipher.decrypt_from_aje(trimmed) {
                Ok(plain) => println!("{plain}"),
                Err(e) => {
                    eprintln!("Err: {e}");
                    std::process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown mode '{other}'. Use 'en' or 'de'.");
            eprintln!("Usage:");
            eprintln!("  cargo run test test_dualradixcipher en <plain>  <password>");
            eprintln!("  cargo run test test_dualradixcipher de <cipher> <password>");
            std::process::exit(2);
        }
    }

    true
}
