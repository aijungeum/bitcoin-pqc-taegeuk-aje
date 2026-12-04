비트코인 양자내성 전환 연구  
Bitcoin Post-Quantum Cryptography (PQC) Transition Research  

cargo run --release  
     Prior Research: taegeuk-dual-radix-aje  
     https://github.com/aijungeum/taegeuk-dual-radix-aje  

cargo bench --bench slh_dsa_bench  
     논문 5.2장  
     NIST 양자내성 전자서명 표준인 SLH-DSA-128s (FIPS 205)의 내부 해시 엔진을 교체해가며 실제 서명 생성(Sign) 및 검증(Verify) 소요 시간을 정밀 측정.  
     서명 생성(11.64 s) 대 검증(12.37 ms)의 940:1 비대칭 스팸 방어 구조와 풀노드 검증 실용성을 실측 데이터로 입증.   

     Section 5.2 of the Paper  
     Precisely measures actual signature generation (Sign) and verification (Verify) latencies by swapping the underlying hash engine of the NIST post-quantum digital signature standard SLH-DSA-128s (FIPS 205).  
     Empirically demonstrates the 940:1 asymmetric spam-deterrence profile (11.64 s Sign vs. 12.37 ms Verify) and practical full-node verification performance.  

cargo test test_zk_arithmetization_report -- --nocapture  
     논문 5.3장  
     태극 스펀지를 ZK-STARK(영지식 증명) 회로로 변환할 때 필요한 연산 게이트 수와 대수적 차수(Algebraic Degree)를 수학적으로 계산·검증.  
     온체인 서명 크기를 압축하는 ZK-STARK 집계(Aggregation) 시 기존 표준 해시보다 회로 비용이 훨씬 저렴함을 입증.  

     Section 5.3 of the Paper.  
     Mathematically computes and verifies the multiplicative gate count and Algebraic Degree required when arithmetizing the Taegeuk Sponge into a ZK-STARK (Zero-Knowledge Proof) circuit.  
     Demonstrates substantially lower circuit costs compared to legacy standard hashes during ZK-STARK signature aggregation to compress on-chain signature footprints.  



