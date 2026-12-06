//! ZK-STARK / AIR (Algebraic Intermediate Representation) 친화성 분석기
//! Taegeuk Dual-Radix Sponge vs SHA-256 vs SHA3-256 산술 회로 비용 정량 평가

use crate::sbox_4bit_ct;

#[derive(Debug, Clone)]
pub struct ZkCircuitMetrics {
    pub algorithm_name: &'static str,
    pub state_bits: usize,
    pub rounds: usize,
    pub algebraic_degree_per_round: usize,
    pub total_algebraic_degree_bound: u64,
    pub nonlinear_gates_per_hash: usize,
    pub linear_ops_free_in_gf: usize,
    pub slh_dsa_verify_total_gates: u64,
}

pub struct ZkArithmetizationAnalyzer;

impl ZkArithmetizationAnalyzer {
    /// 비트 PRESENT S-Box의 정확한 대수적 정규형(ANF: Algebraic Normal Form) 차수 계산
    /// 진리표(16개 입력)에 뫼비우스 변환(Mobius Transform)을 적용하여 실제 다항식 차수를 도출함
    pub fn compute_sbox_algebraic_degree() -> (usize, [u8; 4]) {
        let mut max_deg = 0usize;
        let mut bit_degrees = [0u8; 4];

        // 출력 4개 비트 각각에 대해 ANF 다항식 계수 계산
        for out_bit in 0..4 {
            let mut anf = [0u8; 16];
            for x in 0..16 {
                anf[x] = (sbox_4bit_ct(x as u8) >> out_bit) & 1;
            }

            // Fast Mobius Transform over GF(2)^4
            for i in 0..4 {
                for mask in 0..16 {
                    if (mask & (1 << i)) != 0 {
                        anf[mask] ^= anf[mask ^ (1 << i)];
                    }
                }
            }

            // 0이 아닌 항의 최대 해밍 무게(Hamming Weight) = 대수적 차수
            let mut deg = 0u8;
            for (mask, &coeff) in anf.iter().enumerate() {
                if coeff != 0 {
                    let hw = mask.count_ones() as u8;
                    if hw > deg {
                        deg = hw;
                    }
                }
            }
            bit_degrees[out_bit] = deg;
            if (deg as usize) > max_deg {
                max_deg = deg as usize;
            }
        }
        (max_deg, bit_degrees)
    }

    /// 태극 이중 진법 스펀지(18라운드)의 AIR / R1CS 산술 회로 비용 산출
    pub fn analyze_taegeuk_sponge(rounds: usize) -> ZkCircuitMetrics {
        let (sbox_deg, _) = Self::compute_sbox_algebraic_degree();

        // 상태: 32개 u16 워드 = 128개 4-bit 니블
        let nibbles_per_state = 128;

        // 4-bit PRESENT S-Box는 GF(2) 및 GF(2^4) 회로에서 니블당 4개의 비선형 곱셈 게이트(AND/Mul)로 분해됨
        let sbox_gates_per_round = nibbles_per_state * 4; // 512 gates

        // Base27 시간축 에너지 누산 + ARX 와류 회전(16비트 모듈러 덧셈 16회 * 16비트 캐리 = 256 gates)
        let arx_and_b27_gates_per_round = 16 * 16 + 27; // 283 gates

        let gates_per_round = sbox_gates_per_round + arx_and_b27_gates_per_round; // 795 gates/round
        let total_gates_per_hash = gates_per_round * rounds; // 18라운드 = 14,310 gates

        // Intra-Glyph MDS(32회) + Cross-Arm MDS(32회)는 GF(2^4) 위에서 완전 선형(XOR/상수배) -> ZK 곱셈 게이트 0개
        let free_mds_ops = (32 + 32) * rounds;

        // SLH-DSA-128s 서명 1회 검증 시 총 해시 호출 수 (~2,276회)
        let slh_dsa_verify_calls: u64 = 2_276;

        ZkCircuitMetrics {
            algorithm_name: "Taegeuk Dual-Radix Sponge (18R)",
            state_bits: 512,
            rounds,
            algebraic_degree_per_round: sbox_deg,
            total_algebraic_degree_bound: (sbox_deg as u64).saturating_pow(rounds as u32),
            nonlinear_gates_per_hash: total_gates_per_hash,
            linear_ops_free_in_gf: free_mds_ops,
            slh_dsa_verify_total_gates: (total_gates_per_hash as u64) * slh_dsa_verify_calls,
        }
    }

    /// 표준 SHA-256 (64라운드) ZK 산술 회로 기준치 (StarkWare / Plonky2 표준 문헌 기준)
    pub fn baseline_sha256() -> ZkCircuitMetrics {
        // SHA-256은 32비트 모듈러 덧셈 7회/라운드 및 비트 논리 연산으로 압축 함수 1회당 약 22,500 곱셈 제약 소모
        let gates_per_hash = 22_500;
        let slh_dsa_verify_calls: u64 = 2_276;

        ZkCircuitMetrics {
            algorithm_name: "SHA-256 (NIST FIPS 180-4)",
            state_bits: 256,
            rounds: 64,
            algebraic_degree_per_round: 2,
            total_algebraic_degree_bound: u64::MAX, // 64라운드 캐리 체인으로 차수 폭발
            nonlinear_gates_per_hash: gates_per_hash,
            linear_ops_free_in_gf: 0,
            slh_dsa_verify_total_gates: (gates_per_hash as u64) * slh_dsa_verify_calls,
        }
    }

    /// 표준 SHA3-256 / Keccak-f[1600] (24라운드) ZK 산술 회로 기준치
    pub fn baseline_sha3_256() -> ZkCircuitMetrics {
        // Keccak-f[1600]은 라운드당 1,600개 Chi(χ) 비선형 게이트 * 24라운드 = 38,400 게이트
        let gates_per_hash = 38_400;
        let slh_dsa_verify_calls: u64 = 2_276;

        ZkCircuitMetrics {
            algorithm_name: "SHA3-256 / Keccak-f[1600]",
            state_bits: 1600,
            rounds: 24,
            algebraic_degree_per_round: 2,
            total_algebraic_degree_bound: 1 << 24, // 2^24
            nonlinear_gates_per_hash: gates_per_hash,
            linear_ops_free_in_gf: 24 * 1600, // Theta, Rho, Pi 선형 확산
            slh_dsa_verify_total_gates: (gates_per_hash as u64) * slh_dsa_verify_calls,
        }
    }

    /// 비교 리포트
    pub fn generate_markdown_report() -> String {
        let (deg, bit_degs) = Self::compute_sbox_algebraic_degree();
        let taegeuk = Self::analyze_taegeuk_sponge(18);
        let sha2 = Self::baseline_sha256();
        let sha3 = Self::baseline_sha3_256();

        let saving_vs_sha2 = (1.0
            - (taegeuk.nonlinear_gates_per_hash as f64 / sha2.nonlinear_gates_per_hash as f64))
            * 100.0;
        let saving_vs_sha3 = (1.0
            - (taegeuk.nonlinear_gates_per_hash as f64 / sha3.nonlinear_gates_per_hash as f64))
            * 100.0;

        let mut out = String::new();
        out.push_str("=== ZK-STARK / AIR Arithmetization Analysis ===\n");
        out.push_str(&format!(
            "- S-Box 4-bit ANF Algebraic Degree: {} (per output bit: {:?})\n",
            deg, bit_degs
        ));
        out.push_str(&format!(
            "- Free Linear GF(2^4) MDS Operations per Hash: {} ops (0 multiplicative gates)\n\n",
            taegeuk.linear_ops_free_in_gf
        ));
        out.push_str("| Hash Primitive | State | Rounds | Non-linear Gates / Hash | SLH-DSA-128s Verify ZK Gates | Gate Reduction |\n");
        out.push_str("| :--- | :---: | :---: | :---: | :---: | :---: |\n");
        out.push_str(&format!(
            "| {} | {}b | {} | {} | {} | Baseline |\n",
            sha2.algorithm_name,
            sha2.state_bits,
            sha2.rounds,
            sha2.nonlinear_gates_per_hash,
            sha2.slh_dsa_verify_total_gates
        ));
        out.push_str(&format!(
            "| {} | {}b | {} | {} | {} | - |\n",
            sha3.algorithm_name,
            sha3.state_bits,
            sha3.rounds,
            sha3.nonlinear_gates_per_hash,
            sha3.slh_dsa_verify_total_gates
        ));
        out.push_str(&format!(
            "| '{}' | '{}b' | '{}' | '{}' | '{}' | '-{:.1}% vs SHA-256 / -{:.1}% vs SHA3' |\n",
            taegeuk.algorithm_name,
            taegeuk.state_bits,
            taegeuk.rounds,
            taegeuk.nonlinear_gates_per_hash,
            taegeuk.slh_dsa_verify_total_gates,
            saving_vs_sha2,
            saving_vs_sha3
        ));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zk_arithmetization_report() {
        let (deg, bit_degs) = ZkArithmetizationAnalyzer::compute_sbox_algebraic_degree();
        assert_eq!(
            deg, 3,
            "4-bit PRESENT S-Box의 최대 대수적 차수는 3이어야 합니다.\nThe maximum algebraic degree of the 4-bit PRESENT S-Box must be 3."
        );
        assert_eq!(
            bit_degs[0], 2,
            "출력 0번 비트(LSB)의 대수적 차수는 2입니다.\nThe algebraic degree of output bit 0 (LSB) must be 2."
        );
        assert_eq!(
            bit_degs[1], 3,
            "출력 1번 비트의 대수적 차수는 3입니다.\nThe algebraic degree of output bit 1 must be 3."
        );
        assert_eq!(
            bit_degs[2], 3,
            "출력 2번 비트의 대수적 차수는 3입니다.\nThe algebraic degree of output bit 2 must be 3."
        );
        assert_eq!(
            bit_degs[3], 3,
            "출력 3번 비트의 대수적 차수는 3입니다.\nhe algebraic degree of output bit 3 must be 3."
        );

        let report = ZkArithmetizationAnalyzer::generate_markdown_report();
        println!("\n{}", report);
    }
}
