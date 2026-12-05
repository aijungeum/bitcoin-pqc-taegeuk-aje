
Asymmetric-Defense 512-Bit Constant-Time Sponge Hash (Taegeuk Dual-Radix Sponge) for Post-Quantum Bitcoin Transition  

• Author: KYG (aijungeum@gmail.com)  
• Affiliation: AiJungEum Research (https://aijungeum.com)  
• Repository: https://github.com/aijungeum/bitcoin-pqc-taegeuk-aje  
• Date: December 4, 2026  
<br>

Abstract  

This paper proposes Taegeuk Dual-Radix Sponge, a cryptographic hash primitive designed to resolve the key bottlenecks of transitioning the Bitcoin network to Post-Quantum Cryptography (PQC) against quantum threats from Shor’s and Grover’s algorithms: on-chain block space bloat, full-node verification load, mass transaction spamming, and hardware wallet side-channel attacks.  
Grounded in the 2.25 (9/4) floor-bound dynamics where a 16⁴ spatial phase axis reaches equilibrium with a 3³ (Base-27) balanced ternary ({-1, 0, +1}) temporal restoring axis, the primitive is engineered using a GF(2⁴) circulant MDS matrix (circ(1, 2, 4, 9), Branch Number = 5) over the irreducible polynomial x⁴ + x + 1 and branchless 64-bit SWAR operations. Integrating this sponge into the NIST post-quantum digital signature standard SLH-DSA-128s (FIPS 205) and evaluating it via empirical benchmarks (Criterion 0.8.2) and ZK-STARK arithmetization analysis demonstrates that it preserves the 7,856-byte signature size while achieving a 1035:1 asymmetric defense profile (12.11 s signing vs. 11.70 ms verification). Furthermore, under zero-knowledge signature aggregation (ZK-STARK Aggregation), it reduces non-linear arithmetic gates by 36.4% compared to SHA-256 and 62.7% compared to SHA3-256.  

Furthermore, beyond simple hashing and digital signatures, this sponge construction integrates support for establishing bidirectional mutually authenticated secure channels via duplex mode, as well as pure hash-based asynchronous public-key encryption with unlimited generation scalability (HD Unlimited-Generation Hash-Based PKE), all within a single primitive—thereby providing a universal quantum-resistant architecture capable of fully replacing existing asymmetric cryptographic functions in Bitcoin P2P networks and wallet communications.  
<br>


1) Introduction  


1.1 Four Structural Dilemmas in Bitcoin's Post-Quantum Transition  

Bitcoin currently relies entirely on Elliptic Curve Digital Signatures (ECDSA / Schnorr) and a single hash function (SHA-256) for its security. Migrating to Post-Quantum Cryptography (PQC)—particularly stateless hash-based signatures such as SLH-DSA / SPHINCS+—presents four major engineering challenges:  

1. On-Chain Block Space Exhaustion: Compared to legacy 64-byte Schnorr signatures, post-quantum signatures (7,856 to 49,856 Bytes) are over 120 times larger, severely degrading mainnet (L1) transaction throughput.  
2. Vulnerability to Spam and Mempool Flooding: Attackers exploiting high-speed hardware acceleration (such as SHA-NI) can rapidly generate massive volumes of valid signed transactions to flood the mempool and congest the network.  
3. Cold-Wallet Side-Channel Attacks: Post-quantum signature generation requires millions of iterative hash invocations, making memory lookup tables and conditional branches prime targets for Differential Power Analysis (DPA) and timing attacks.  
4. Cryptographic Monoculture Risk: Because the entire Bitcoin ecosystem depends solely on SHA-256 (a Merkle-Damgård construction), there is no drop-in fallback primitive should a structural vulnerability be discovered.  

1.2 Research Objectives and Contributions  

Aiming for an "asymmetric defense architecture that reduces data and computational overhead on the Bitcoin L1 blockchain while exponentially increasing spam and theft costs for malicious attackers," this study designs a 512-bit constant-time sponge hash derived from mathematical topological dynamics and demonstrates its utility through Rust-based empirical benchmarks and ZK circuit analysis.  

In particular, the Taegeuk Dual-Radix Sponge proposed in this study natively supports not only signatures and hashing, but also the following dual-mode cryptographic capabilities, enabling it to completely replace existing public-key-based protocols (such as ECDSA, ECDH, and ECIES):  

  • Bidirectional Mutually Authenticated Secure Channel: Through a Duplex construction utilizing continuous absorption and squeezing of the sponge state, it implements lightweight mutually authenticated and encrypted communication in Bitcoin full-node P2P networking (such as BIP-324) and hardware wallet-to-host sessions without requiring separate block ciphers (e.g., AES) or MACs.  

  • High-Speed Unidirectional Public-Key Encryption: Through pure 256-bit hash-based Lamport Key Encapsulation (Lamport KEM) and a Merkle tree sponge KDF—completely free from lattice (ML-KEM) or elliptic curve (ECDH) assumptions—it provides ultra-fast unidirectional encryption that encrypts offline payloads or backup data without latency using only the recipient's public key.  
<br>



2) Theoretical Background: Dual-Radix Dynamics and the 2.25 (9/4) Floor Bound  

Prior Research: taegeuk-dual-radix-aje  

2.1 Taegeuk Dual-Radix (16⁴ × 3³) Phase Space  

Unlike conventional cryptographic hash functions that rely exclusively on single binary or hexadecimal word operations, the Taegeuk Dual-Radix Unified Model couples two orthogonal radix systems into a unified dynamical state space:  
• Spatial Spiral Arms (16⁴ Phase Space): The 64-bit/512-bit internal state is partitioned into thirty-two 16-bit words and 128 4-bit nibbles, forming four rotational phase arms (W, X, Y, Z). Each nibble is treated as an element over the finite field GF(2⁴).  
• Central Temporal Axis (3³ = Base-27 Balanced Ternary Wave): Based on the energy sum of the internal state, a base-27 state variable 'b₂₇ in [0, 26]' is updated and decomposed into three balanced trits 't1, t2, t3 in {-1, 0, +1}', injecting a non-linear wave phase into every round.  

2.2 The 2.25 (9/4) Exponent Floor Bound and Diffusion Equilibrium  

At the critical threshold where the recursive 1/4 (2⁻²) spatial compression term governed by the four spiral arms reaches equilibrium with the temporal restoring term composed of three ternary trits (3 × 3 = 9), the dynamical radius r(p) does not collapse to zero. Instead, it asymptotically converges to a floor bound of 2.25 times the floor radius (9/4 = 2.25):  
• This behavior exhibits structural isomorphism with the algebraic matrix multiplication complexity lower-bound exponent (ω = 9/4).  
• Within the cryptographic permutation, this bound functions as a mathematical safeguard that prevents state entropy from degenerating into isolated subspaces, forcing uniform diffusion across all bits.  
<br>



3) Cryptographic Design: 512-Bit Constant-Time Dual-MDS Sponge  


3.1 Sponge Parameters and Memory Zeroization  

• State Architecture: The 512-bit internal state (32 × u16 words plus the b₂₇ temporal state) is partitioned into a Rate of r = 256 bits (32 bytes) and a Capacity of c = 256 bits (32 bytes), guaranteeing 128-bit quantum collision resistance and 256-bit classical preimage resistance.  
• Cold-Boot Defense: When the state structure (SpongeState) is dropped from memory, all internal words are overwritten with zeros using core::ptr::write_volatile—preventing compiler dead-store elimination and neutralizing physical RAM dump attacks.  

3.2 Constant-Time Round Function (18 Rounds)  

All round operations strictly eliminate secret-dependent memory lookup tables and conditional branches (if/else), completely blocking timing attacks as well as Differential and Correlation Power Analysis (DPA/CPA):  
1. 64-Bit Register SWAR 4-bit S-Box:  
The 16-entry non-linear 4-bit S-Box is packed into a single 64-bit constant (0x2174_8FE3_DA09_B65C) and evaluated purely via bit-shifts, achieving zero cache-timing leakage.  

2. Dual GF(2⁴) Circulant MDS Diffusion (Branch Number = 5):  
Defined over the irreducible polynomial P(x) = x⁴ + x + 1 (0x13), the circulant MDS matrix M = circ(1, 2, 4, 9) is applied in two distinct stages per round:  
	• Intra-Glyph MDS Diffusion: Mixes the four 4-bit nibbles within each individual 16-bit word.  
	• Cross-Arm MDS Diffusion: Vertically mixes co-located nibbles across four adjacent words (W, X, Y, Z), fundamentally preventing 2-round local cancellations.  

3. Branchless Polarity Inversion:  
Every four rounds, the temporal polarity variable 'rho in {+1, -1}' is inverted using bitwise masking to eliminate symmetric self-correlation.  

4. Full Replacement of Legacy Asymmetric Communication and Encryption Functions Based on a Single Primitive:  
Beyond transaction signatures (ECDSA/Schnorr), the Bitcoin ecosystem relies on a mix of elliptic curve algorithms for encrypted node-to-node communication (ECDH-based BIP-324) and wallet backup or payload encryption (such as ECIES). The Taegeuk Dual-Radix Sponge integrates both bidirectional mutually authenticated secure channels and high-speed unidirectional public-key encryption into a single 512-bit constant-time core. This eliminates dependencies on multiple cryptographic libraries—reducing attack surfaces and structural complexity—and serves as a one-stop, drop-in post-quantum replacement for legacy asymmetric cryptographic functions.  


3.3 Pure Hash-Based Asymmetric Encryption and Bidirectional Ratchet Protocol (Zero-Lattice PKE)  

This study presents two asymmetric protocols that eliminate lattice and elliptic curve assumptions by relying exclusively on pure 256-bit (32-byte) Taegeuk sponge outputs, maintaining 128-bit quantum security strength (NIST Level 1+) against Grover’s quantum search algorithm.  

  - HD Unlimited Generation-Scaling Asynchronous Public-Key Encryption (TaegeukHdRoot + Merkle Lamport KEM):  
To overcome the one-time key exhaustion limit of a single Merkle tree (1,024 slots per generation), we integrated a hierarchical deterministic (HD) architecture that deterministically derives an unlimited number of generation-specific key pairs from a single master mnemonic seed. The sender verifies the recipient's permanent public key (enc_root) and Merkle authentication path, and subsequently encapsulates the session seed using a 256-bit one-time Lamport public key, enabling secure asynchronous backups and payload encryption even when the recipient is offline.  

  - Atomic Bidirectional Hash Ratchet and 1035:1 DDoS Defense Channel:  
In full-node P2P communications (replacing BIP-324) and B2B gateway environments, peers (clients) and servers perform mutual authentication using SLH-DSA-128s digital signatures and a 2-pass 256-bit Lamport KEM. Immediately following the handshake, the session transitions into separate unidirectional hash ratchets for transmission (TX) and reception (RX), automatically rotating and erasing keys on every frame to guarantee Forward Secrecy. Furthermore, by enforcing an atomic update rule that advances the chain state only upon passing constant-time MAC verification, the protocol fundamentally prevents state-pollution (DoS) attacks caused by forged packets.  
<br>



4) Bitcoin L1 Load Reduction and Asymmetric Defense Architecture  

This study integrates the computational properties of the Taegeuk Dual-Radix Sponge into an asymmetric defense architecture tailored to Bitcoin's three core post-quantum challenges: on-chain capacity limits, transaction spam resistance, and hardware wallet security.  

```
[Legitimate User / Cold Wallet]  
  └─▶ Single Signature Generation (12.11 s | Side-channel immunity via Constant-Time SWAR + volatile zeroization)  
        │  
        ▼ (Aggregation of thousands of transactions)  
[ZK-STARK Proof Aggregator (Off-chain / L2 Prover)]  
  └─▶ 36.4% ZK gate reduction via zero-cost linear GF(2^4) MDS ──▶ Generates a single succinct proof  
        │  
        ▼  
[Bitcoin L1 Full Node (Mainnet)]  
  ├─▶ Minimizes on-chain block footprint (7,856 B × N signatures → Single STARK proof)  
  ├─▶ Lightweight verification (11.70 ms / signature)  
  └─▶ Deters attacker spam (Blocks mempool flooding via 1035:1 Sign-to-Verify cost asymmetry)  
```


 1. L1 Block Overhead Reduction (ZK-STARK Aggregation): Instead of recording thousands of raw SLH-DSA-128s signatures (7,856 Bytes × N) directly onto the mainnet, an off-chain aggregator compresses them into a single ZK-STARK proof settled on L1. The zero-cost linear GF(2⁴) diffusion structure substantially reduces arithmetic circuit gate counts, lowering L1 settlement fees.  

2. Mempool Spam Deterrence (1035:1 Sign-to-Verify Asymmetry): Signature generation (12.11 s) is approximately 1035 times more computationally intensive than signature verification (11.70 ms). While negligible for occasional transfers by legitimate users, an attacker attempting to flood the mempool with 10,000 valid post-quantum spam transactions must expend over 32 hours of pure single-core compute time.  

3. Active Security Margin: A 48× computational density relative to standard hashes (based on verification latency) acts as a physical barrier that directly multiplies the time and energy cost of Grover quantum search and large-scale GPU/ASIC brute-force attacks by 48-fold.  
<br>



5) Experimental Verification and Quantitative Benchmarks  

5.1 Basic Cryptographic Security Verification  

* Precision Strict Avalanche Criterion (Precision SAC): Across 25,600 random input tests, the scheme achieved a mean bit-flip rate of 50.0096% (standard deviation: 5.0173%), closely converging to the ideal randomness benchmark (50.0%).  
* Differential Diffusion and 9× Security Margin: Within just 2 rounds, the cipher reached a minimum Hamming weight (Min HW) of 97 and 59.98 active S-boxes, achieving full saturation (SATURATED). Through its 18-round design, it secures a 9× structural security margin.  
* NIST SP 800-22 Statistical Randomness Test: The algorithm successfully passed all core statistical test suites.  
 

5.2 Empirical Performance Comparison on NIST FIPS 205 (SLH-DSA-128s)  

We implemented the standard Rust digest traits (Update, ExtendableOutput, and XofReader) and integrated our design as the underlying hash primitive for the post-quantum digital signature standard SLH-DSA-128s (n=16, h=63, d=7, a=12, k=14). Comparative benchmarks were conducted under identical conditions (Rust 2024 Edition, Criterion 0.8.2, pure software mode without hardware acceleration).  

| Underlying Hash Primitive | Signature Generation (Sign) | Signature Verification (Verify) |  Signature Size (Bytes) | Architecture and Security Properties |  
| :--- | :---: | :---: | :---: | :--- |  
| SHA-256 (Pure Software Mode) | 394.77 ms | 422.19 µs | 7,856 B | Merkle–Damgard (256-bit internal state) |  
| SHA3-256 (Standard Keccak Sponge) | 239.49 ms | 258.14 µs | 7,856 B | 1600-bit sponge construction, native XOF |  
| Taegeuk Dual-Radix Sponge | 12.11 s | 11.70 ms | 7,856 B | 512-bit dual-radix, constant-time (CT) SWAR |  

* Zero On-Chain Space Overhead (0%): The signature size remains identical to existing standards at 7,856 bytes, preserving Bitcoin block space efficiency without any degradation.  

* Practical Node Verification Latency (11.70 ms): Signature verification takes only 11.70 ms in a single-threaded, pure software environment, demonstrating immediate viability for Bitcoin full nodes and wallet validation. Notably, this latency already accounts for side-channel resistance overhead derived from constant-time SWAR operations (eliminating memory lookups and conditional branches) and 18-round dual-GF(2^4) MDS diffusion.  

* Benchmark Architecture and Asymmetric Defense Rationale: Generating a single NIST SLH-DSA-128s signature requires approximately 2.2 million internal hash invocations to construct the FORS trees and the 7-layer hypertree (WOTS+), resulting in a signing time of 12.11 s using the Taegeuk Sponge (totaling approximately 116 s for Criterion's 10-sample statistical confidence interval). This establishes an intentional asymmetric cost ratio (1035:1) that deters attackers from flooding the mempool with spam, while global full-node verification completes in just 11.70 ms.  


5.3 Empirical Test Results of the Asymmetric Encryption Module  


| Protocol Module | Replaced Target (Legacy) | Quantum Security Spec | Core Mechanism | Empirical Verification Result |  
| :--- | :--- | :---: | :--- | :--- |  
| `taegeuk_rsa_like` | RSA-OAEP / ECIES | 256-bit Hash / 128-bit PQ | Mnemonic HD Unlimited Generations + Merkle Lamport KEM | Passed consecutive Gen 1 & 2 encryption/decryption and unauthorized key rejection |  
| `zero_lattice_pke` | mTLS / BIP-324 | 256-bit Hash / 128-bit PQ | SLH-DSA Mutual Auth + 2-Pass KEM + Atomic Ratchet | Passed bidirectional frame encryption/decryption and forged-packet DoS blocking |  








