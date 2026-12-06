use bitcoin_pqc_taegeuk_aje::{
    digest_impl::TaegeukSponge,
    slh_dsa_generic::{GenericSlhDsa128s, SIG_BYTES, Sha3_256Xof, SoftSha256Xof},
};
use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;
use std::io::{Write, stdout};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::thread;
use std::time::{Duration, Instant};

struct ProgressSpinner {
    running: Arc<AtomicBool>,
    iter_count: Arc<AtomicUsize>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ProgressSpinner {
    fn start(label: &'static str, initial_delay_ms: u64) -> Self {
        let running = Arc::new(AtomicBool::new(true));
        let iter_count = Arc::new(AtomicUsize::new(0));

        let r_clone = Arc::clone(&running);
        let c_clone = Arc::clone(&iter_count);

        let handle = thread::spawn(move || {
            const FRAMES: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
            // Criterion의 초기 로그 출력과 겹치지 않도록 짧은 대기 후 새 줄에서 시작
            if initial_delay_ms > 0 {
                thread::sleep(Duration::from_millis(initial_delay_ms));
                if !r_clone.load(Ordering::Relaxed) {
                    return;
                }
                println!();
            }

            let start = Instant::now();
            let mut idx = 0usize;

            while r_clone.load(Ordering::Relaxed) {
                let done = c_clone.load(Ordering::Relaxed);
                let elapsed = start.elapsed().as_secs_f32();
                print!(
                    "\r  {} {} | Iter #{} done | {:.1}s elapsed      ",
                    FRAMES[idx % FRAMES.len()],
                    label,
                    done,
                    elapsed
                );
                let _ = stdout().flush();
                idx += 1;
                thread::sleep(Duration::from_millis(120));
            }

            // 종료 시 스피너 줄 정리
            print!("\r{}\r", " ".repeat(75));
            let _ = stdout().flush();
        });

        Self {
            running,
            iter_count,
            handle: Some(handle),
        }
    }

    fn tick(&self) {
        self.iter_count.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for ProgressSpinner {
    fn drop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn bench_slh_dsa_comparison(c: &mut Criterion) {
    let sk_seed = [0x11u8; 16];
    let pk_seed = [0x22u8; 16];
    let msg = b"Bitcoin Post-Quantum Transaction Payload (BIP-PQC Draft 2026)";

    println!("\n=========================================================================");
    println!(" [준비] SLH-DSA-128s (FIPS 205) 실제 키쌍(pk_root) 및 기준 서명 생성 중...");
    println!(" [Setup] Generating SLH-DSA-128s keypairs (pk_root) & baseline signatures...");
    println!("=========================================================================");

    // 1. 각 해시 엔진별 실제 공개키(pk_seed + pk_root) 도출
    let pk_sha2 = GenericSlhDsa128s::<SoftSha256Xof>::keygen(&sk_seed, &pk_seed);
    let pk_sha3 = GenericSlhDsa128s::<Sha3_256Xof>::keygen(&sk_seed, &pk_seed);
    let pk_taegeuk = {
        let spinner = ProgressSpinner::start("Taegeuk Keygen (pk_root)", 0);
        let pk = GenericSlhDsa128s::<TaegeukSponge>::keygen(&sk_seed, &pk_seed);
        spinner.tick();
        pk
    };

    // 2. 기준 서명 벡터 생성
    let sig_sha2 = GenericSlhDsa128s::<SoftSha256Xof>::sign_with_pk(&sk_seed, &pk_sha2, msg);
    let sig_sha3 = GenericSlhDsa128s::<Sha3_256Xof>::sign_with_pk(&sk_seed, &pk_sha3, msg);
    let sig_taegeuk = {
        let spinner = ProgressSpinner::start("Taegeuk Baseline Sign", 0);
        let s = GenericSlhDsa128s::<TaegeukSponge>::sign_with_pk(&sk_seed, &pk_taegeuk, msg);
        spinner.tick();
        s
    };

    // 3. 서명 크기 및 실제 암호학적 검증(위변조 무결성) 사전 확인
    assert_eq!(sig_sha2.len(), SIG_BYTES);
    assert_eq!(sig_sha3.len(), SIG_BYTES);
    assert_eq!(sig_taegeuk.len(), SIG_BYTES);

    assert!(
        GenericSlhDsa128s::<SoftSha256Xof>::verify_with_pk(&pk_sha2, msg, &sig_sha2),
        "Failed to verify SHA-256 baseline signature"
    );
    assert!(
        GenericSlhDsa128s::<Sha3_256Xof>::verify_with_pk(&pk_sha3, msg, &sig_sha3),
        "Failed to verify SHA3-256 baseline signature"
    );
    assert!(
        GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(&pk_taegeuk, msg, &sig_taegeuk),
        "Taegeuk 기준 서명 검증 실패\nFailed to verify Taegeuk baseline signature"
    );

    println!(
        "  ✓ 모든 기준 서명 크기({SIG_BYTES} Bytes) 및 암호학적 검증 통과 완료(All signatures verified)\n  ✓ All baseline signature sizes ({SIG_BYTES} bytes) and cryptographic verifications passed\n"
    );

    let mut group = c.benchmark_group("SLH-DSA-128s (NIST FIPS 205)");
    group.sample_size(10);
    // 웜업 시간을 줄여 불필요한 대기 단축 (기본 3초 -> 1초)
    group.warm_up_time(Duration::from_secs(1));

    group.bench_function("1. Sign - SHA-256 (Pure Software)", |b| {
        b.iter(|| {
            GenericSlhDsa128s::<SoftSha256Xof>::sign_with_pk(
                black_box(&sk_seed),
                black_box(&pk_sha2),
                black_box(msg),
            )
        })
    });

    group.bench_function("2. Sign - SHA3-256 (Keccak Standard)", |b| {
        b.iter(|| {
            GenericSlhDsa128s::<Sha3_256Xof>::sign_with_pk(
                black_box(&sk_seed),
                black_box(&pk_sha3),
                black_box(msg),
            )
        })
    });

    println!(
        "\n\n[안내 / Info]
        \n3. Sign - Taegeuk'은 Criterion 통계 신뢰구간 산출을 위해 SLH-DSA-128s 서명을 총 11회(회당 약 220만 번 해시 호출) 연속 실행하므로 약 116초(2분)가 소요됩니다.
        \n3. Sign - Taegeuk' executes 11 full SLH-DSA-128s signatures—~2.2M hash calls each to compute Criterion statistical confidence intervals, taking ~116s total.\n"
    );

    group.measurement_time(Duration::from_secs(125));
    {
        let spinner = ProgressSpinner::start("3. Sign - Taegeuk Dual-Radix Sponge", 300);
        group.bench_function("3. Sign - Taegeuk Dual-Radix Sponge", |b| {
            b.iter(|| {
                let res = GenericSlhDsa128s::<TaegeukSponge>::sign_with_pk(
                    black_box(&sk_seed),
                    black_box(&pk_taegeuk),
                    black_box(msg),
                );
                spinner.tick();
                res
            })
        });
    }

    // Verify는 빠르므로 목표 측정 시간을 기본값(5초)으로 복구
    group.measurement_time(Duration::from_secs(5));

    group.bench_function("4. Verify - SHA-256 (Pure Software)", |b| {
        b.iter(|| {
            let valid = GenericSlhDsa128s::<SoftSha256Xof>::verify_with_pk(
                black_box(&pk_sha2),
                black_box(msg),
                black_box(&sig_sha2),
            );
            assert!(valid);
            valid
        })
    });

    group.bench_function("5. Verify - SHA3-256 (Keccak Standard)", |b| {
        b.iter(|| {
            let valid = GenericSlhDsa128s::<Sha3_256Xof>::verify_with_pk(
                black_box(&pk_sha3),
                black_box(msg),
                black_box(&sig_sha3),
            );
            assert!(valid);
            valid
        })
    });

    group.bench_function("6. Verify - Taegeuk Dual-Radix Sponge", |b| {
        b.iter(|| {
            let valid = GenericSlhDsa128s::<TaegeukSponge>::verify_with_pk(
                black_box(&pk_taegeuk),
                black_box(msg),
                black_box(&sig_taegeuk),
            );
            assert!(valid);
            valid
        })
    });

    group.finish();
}

criterion_group!(benches, bench_slh_dsa_comparison);
criterion_main!(benches);
