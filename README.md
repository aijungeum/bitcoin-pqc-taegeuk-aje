비트코인 양자내성 전환을 위한 비대칭 방어형 512비트 상수 시간 스펀지 해시(Taegeuk Dual-Radix Sponge) 연구.  
Asymmetric-Defense 512-Bit Constant-Time Sponge Hash (Taegeuk Dual-Radix Sponge) for Post-Quantum Bitcoin Transition.  

• Author: KYG (aijungeum@gmail.com)  
• Affiliation: AiJungEum Research (https://aijungeum.com)  
• Repository: https://github.com/aijungeum/bitcoin-pqc-taegeuk-aje  
• Date: December 4, 2026  

비트코인 양자내성 암호(SLH-DSA-128s)를 위한 상수 시간 512비트 이중 진법 스펀지 해시로, 9배의 안전 마진, 12.37ms의 빠른 검증 속도, 그리고 940:1 비율의 비대칭 스팸 방어 기능을 제공합니다.  
Constant-time 512-bit dual-radix sponge hash for Bitcoin PQC (SLH-DSA-128s), featuring a 9x security margin, 12.37ms verification, and 940:1 asymmetric spam defense.  
<br>

cargo run --release  
     Prior Research: taegeuk-dual-radix-aje  
     https://github.com/aijungeum/taegeuk-dual-radix-aje  
<br>

cargo bench --bench slh_dsa_bench  
     논문 5.2장  
     NIST 양자내성 전자서명 표준인 SLH-DSA-128s (FIPS 205)의 내부 해시 엔진을 교체해가며 실제 서명 생성(Sign) 및 검증(Verify) 소요 시간을 정밀 측정.  
     서명 생성(11.64 s) 대 검증(12.37 ms)의 940:1 비대칭 스팸 방어 구조와 풀노드 검증 실용성을 실측 데이터로 입증.   

     Section 5.2 of the Paper  
     Precisely measures actual signature generation (Sign) and verification (Verify) latencies by swapping the underlying hash engine of the NIST post-quantum digital signature standard SLH-DSA-128s (FIPS 205).  
     Empirically demonstrates the 940:1 asymmetric spam-deterrence profile (11.64 s Sign vs. 12.37 ms Verify) and practical full-node verification performance.  
<br>

cargo test test_zk_arithmetization_report -- --nocapture  
     논문 5.3장  
     태극 스펀지를 ZK-STARK(영지식 증명) 회로로 변환할 때 필요한 연산 게이트 수와 대수적 차수(Algebraic Degree)를 수학적으로 계산·검증.  
     온체인 서명 크기를 압축하는 ZK-STARK 집계(Aggregation) 시 기존 표준 해시보다 회로 비용이 훨씬 저렴함을 입증.  

     Section 5.3 of the Paper.  
     Mathematically computes and verifies the multiplicative gate count and Algebraic Degree required when arithmetizing the Taegeuk Sponge into a ZK-STARK (Zero-Knowledge Proof) circuit.  
     Demonstrates substantially lower circuit costs compared to legacy standard hashes during ZK-STARK signature aggregation to compress on-chain signature footprints.  



