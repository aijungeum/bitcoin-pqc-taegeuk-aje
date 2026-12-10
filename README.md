bitcoin-pqc-taegeuk-aje

비트코인 양자내성 전환을 위한 비대칭 방어형 512비트 상수 시간 스펀지 해시(Taegeuk Dual-Radix Sponge) 연구.  
Asymmetric-Defense 512-Bit Constant-Time Sponge Hash (Taegeuk Dual-Radix Sponge) for Post-Quantum Bitcoin Transition.  

• Author: KYG (aijungeum@gmail.com)  
• Affiliation: AiJungEum Research (https://aijungeum.com)  
• Repository: https://github.com/aijungeum/bitcoin-pqc-taegeuk-aje  
• Date: December 4, 2026  

• Papers: [한국어 논문](./PAPER_BITCOIN_PQC_TAEGEUK_KO.md) | [English Paper](./PAPER_BITCOIN_PQC_TAEGEUK_EN.md)  

비트코인 양자내성 암호(SLH-DSA-128s)를 위한 상수 시간 512비트 이중 진법 스펀지 해시로, 9배의 안전 마진, 11.70ms의 빠른 검증 속도, 그리고 1035:1 비율의 비대칭 스팸 방어 기능을 제공합니다.  
Constant-time 512-bit dual-radix sponge hash for Bitcoin PQC (SLH-DSA-128s), featuring a 9x security margin, 11.70ms verification, and 1035:1 asymmetric spam defense.  
<br>



# BITCOIN-PQC-TAEGEUK-AJE  

## 1. 아키텍처 핵심 원리: 대칭 해시에서 양자내성 전자서명으로  
* 양자내성 기반 확보: `Taegeuk Dual-Radix Sponge Hash`는 512비트 상태 공간을 갖춘 대칭형 암호화 해시 함수로서, 쇼어(Shor) 알고리즘에 무력한 타원곡선 암호(ECDSA/Schnorr)와 달리 양자 컴퓨팅 환경에서도 원천적인 양자내성(Post-Quantum Security)을 만족합니다.  

* 전자서명 기능 구현: 대칭형 해시 함수 단독으로는 공개키 기반의 제3자 검증(전자서명)을 수행할 수 없으므로, 이를 NIST 표준 무상태 해시 기반 전자서명인 SLH-DSA-128s (FIPS 205)의 내부 해시 프리미티브로 통합하여 비트코인 트랜잭션 서명 및 검증 기능을 완성했습니다.  

---  

## 2. 생성-검증 비대칭 비용 구조 (1035:1)  
본 아키텍처는 서명 생성과 검증 사이에 의도적인 비대칭 연산 비용을 설계하여 사용자 편의성과 네트워크 방어력을 동시에 달성합니다.  

| 구분 | 소요 시간 | 실무 및 보안적 의미 |  
| :--- | :---: | :--- |  
| 서명 생성 (Sign) | 12.11 s (약 12초) | 비트코인 블록 생성 주기(10분) 대비 2% 미만으로 일반 개인 사용자 체감 영향 없음 |  
| 서명 검증 (Verify) | 11.70 ms (0.012초) | 전 세계 풀노드 및 지갑에서 즉각적인 블록·트랜잭션 검증 가능 |  
| 비대칭 방어 비율 | 1035 : 1 | 공격자가 1만 건의 유효 스팸 트랜잭션 생성 시 단일 코어 기준 약 32시간 소요 |  

---

## 3. AI 기반 탈취 및 교란 공격 3중 방어 메커니즘  

### ① AI 무차별 대입 및 양자 가속 공격 비용 48배 증폭  
* 태극 스펀지는 기존 표준 해시 대비 48배(검증 기준)의 고밀도 연산 구조를 갖습니다.  
* AI 클러스터가 그로버(Grover) 양자 알고리즘이나 대규모 GPU 전수 조사를 통해 충돌쌍 또는 개인키 역산을 시도할 때, 소모되는 전력량과 클라우드 컴퓨팅 비용을 그대로 48배 증폭시켜 경제적 공격 유인을 차단합니다.  

### ② 딥러닝 기반 부채널(Side-Channel) 패턴 학습 원천 차단  
* 상수 시간(Constant-Time) SWAR 연산: 하드웨어 지갑(콜드월렛) 서명 중 발생하는 미세 전력 파형(DPA/CPA)이나 시간차(Timing)를 AI가 학습해 개인키를 복원하는 공격을 막기 위해, 비밀 데이터에 의존하는 메모리 룩업 테이블과 조건 분기(`if/else`)를 100% 제거했습니다. 어떤 키를 입력해도 매 라운드 동일한 CPU 클럭과 전력 패턴을 유지하므로 AI가 학습할 특징(Feature) 자체가 존재하지 않습니다(정보 누출 0).  

* 콜드 부트(Cold Boot) 및 메모리 포렌식 방어: 연산 직후 `core::ptr::write_volatile`로 RAM의 민감 데이터를 즉시 `0`으로 덮어써, 기기 물리 탈취 후 AI 포렌식 분석을 통한 키 복구 시도를 차단합니다.  


### ③ AI 에이전트의 대량 스팸 및 레이스 공격(Race Attack) 억제  
* "전쟁에서 승리하려면 유리한 고지에 먼저 서야 한다"는 비대칭 전략에 따라, 방어자(풀노드)가 공격자(AI 에이전트)보다 1035배 유리한 연산 위치를 점합니다.  

* AI 봇이 사용자의 출금 트랜잭션을 감지하고 0.001초 만에 수수료를 높인 탈취 트랜잭션을 위조하거나 네트워크 마비용 스팸(1만 건)을 살포하려 해도 약 32시간의 순수 연산 비용이 강제되는 반면, 풀노드는 이를 단 11.70 ms 만에 검증·폐기할 수 있습니다.  




## Security & AI-Threat Defense Architecture  

### 1. Bridging Symmetric Hashing to Post-Quantum Signatures  
* Establishing a Post-Quantum Foundation: The Taegeuk Dual-Radix Sponge Hash is a symmetric cryptographic hash function featuring a 512-bit state space. Unlike elliptic curve cryptography (ECDSA/Schnorr), which is vulnerable to Shor's algorithm, it inherently guarantees post-quantum security against quantum adversaries.  
* Digital Signature Implementation: Since a symmetric hash function alone cannot provide public-key-based third-party verification, the proposed primitive is integrated as the internal hash engine of SLH-DSA-128s (FIPS 205)—the NIST standard stateless hash-based signature scheme—enabling complete Bitcoin transaction signing and verification.  

### 2. Intentional Asymmetric Cost Ratio (1035:1)  
* User Signing (~12.11 s): Negligible impact on individual users given Bitcoin’s 10-minute (600 s) block interval (< 2% of confirmation time).  
* Node Verification (~11.70 ms): Fast enough for lightweight validation across global Bitcoin full nodes.  
* Anti-Spam Deterrence:** Generating 10,000 valid spam transactions forces an attacker to expend ~32 hours** of single-core compute time.  

### 3. Defense Against AI-Driven Attacks  
1. 48× Compute Amplification Against Brute-Force & Quantum Search: High computational density (48× vs. standard hashes) directly multiplies the GPU/ASIC energy and cloud costs required for AI-driven key searches or Grover's algorithm.  
2. Zero-Leakage Defense Against AI Side-Channel Learning: Eliminating all secret-dependent memory lookups and branches via constant-time SWAR ensures uniform CPU clock and power traces, preventing deep-learning models (DPA/CPA) from extracting key features. Immediate `write_volatile` memory zeroization further blocks cold-boot forensic recovery.  
3. Asymmetric Advantage Against AI Race & Flooding Attacks: Defenders hold a `1035:1 computational advantage`, neutralizing automated AI mempool flooding and fee-sniping race attacks before they can propagate.  
<br><br> 


cargo run --release  
     Prior Research: taegeuk-dual-radix-aje  
     https://github.com/aijungeum/taegeuk-dual-radix-aje  
<br>

cargo bench --bench slh_dsa_bench  
     논문 5.2장  
     NIST 양자내성 전자서명 표준인 SLH-DSA-128s (FIPS 205)의 내부 해시 엔진을 교체해가며 실제 서명 생성(Sign) 및 검증(Verify) 소요 시간을 정밀 측정.  
     서명 생성(12.11 s) 대 검증(11.70 ms)의 1035:1 비대칭 스팸 방어 구조와 풀노드 검증 실용성을 실측 데이터로 입증.   

     Section 5.2 of the Paper  
     Precisely measures actual signature generation (Sign) and verification (Verify) latencies by swapping the underlying hash engine of the NIST post-quantum digital signature standard SLH-DSA-128s (FIPS 205).  
     Empirically demonstrates the 1035:1 asymmetric spam-deterrence profile (12.11 s Sign vs. 11.70 ms Verify) and practical full-node verification performance.  
<br>

cargo test test_zk_arithmetization_report -- --nocapture  
     논문 5.3장  
     태극 스펀지를 ZK-STARK(영지식 증명) 회로로 변환할 때 필요한 연산 게이트 수와 대수적 차수(Algebraic Degree)를 수학적으로 계산·검증.  
     온체인 서명 크기를 압축하는 ZK-STARK 집계(Aggregation) 시 기존 표준 해시보다 회로 비용이 훨씬 저렴함을 입증.  

     Section 5.3 of the Paper.  
     Mathematically computes and verifies the multiplicative gate count and Algebraic Degree required when arithmetizing the Taegeuk Sponge into a ZK-STARK (Zero-Knowledge Proof) circuit.  
     Demonstrates substantially lower circuit costs compared to legacy standard hashes during ZK-STARK signature aggregation to compress on-chain signature footprints.  
<br><br>



## ⚡ Quick Run & Verification

```bash
# 1. Core Demo 
cargo run --release

# 2. Asymmetric Defense Benchmark: 1035:1 Sign/Verify (Replaces RSA / ECDSA)
cargo bench --bench slh_dsa_bench

# 3. ZK-STARK Arithmetization Gate Reduction Report (-36.4% vs SHA-256)
cargo test test_zk_arithmetization_report -- --nocapture

# 4. Post-Quantum Digital Signature & Tamper Detection (Replaces RSA-PSS / ECDSA)
cargo test --release test_slh_dsa_tamper_detection -- --nocapture

# 5. 양방향 상호 인증 보안 채널. Bidirectional Mutually Authenticated Secure Channel (Replaces mTLS / Authenticated ECIES)
cargo test --release test_zero_lattice_asymmetric_encryption -- --nocapture

# 6. 초고속 단방향 공개키 암호화. High-Speed Unidirectional Public-Key Encryption & RSA-like Workflow (Replaces RSA-OAEP / ECIES)
cargo test --release test_rsa_like_workflow -- --nocapture
 
# 7. Adaptive PQC Gateway: NormalWeb128f (SLH-DSA-128f) -> Defense Mode On -> SLH-DSA-128s
# 평시 고속 웹 환경(SLH-DSA-128f)에서 이상 징후(DDoS 트래픽 급증) 감지 시 SLH-DSA-128s 방어 모드로 동적 전환 및 0ms 다운그레이드 차단 검증 
cargo test --release test_adaptive_gateway_dynamic_switching -- --nocapture 
```
<br>

| 구분 | Unidirectional PKE (단방향) | Bidirectional Secure Channel (양방향) |  
| :--- | :--- | :--- |  
| Test Target | test_zero_lattice_asymmetric_encryption | test_rsa_like_workflow |  
| Communication | 일방향 (송신자 → 수신자, 오프라인 가능) | 양방향 (실시간 세션 연결 필수) |  
| Replaced Legacy | RSA-OAEP / ECIES (공개키 직접 암호화) | RSA 기반 TLS / mTLS (핸드셰이크 및 세션 암호화) |  
| Bitcoin | 콜드월렛 백업, 비대면 트랜잭션 페이로드 전송 | 풀노드 간 P2P 암호화 통신(BIP-324), HW 지갑 연결 |  
| RSA | 파일·키 캡슐화(KEM/DEM), 비동기 보안 메시징 | 웹(HTTPS), API 서버 간 상호 인증 보안 통신 |  


## License
Source code is licensed under the MIT License.




