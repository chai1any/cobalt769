//! Single-operation latencies. Construction and result validation are outside
//! the clock, except for randomness that is part of the public KEM operation.
use cobalt769::{N, decaps, encaps, hazmat::ring_mul, keygen};
use std::{hint::black_box, time::Instant};

/// Times one call and keeps its result.
fn sample<T>(times: &mut Vec<u64>, op: impl FnOnce() -> T) -> T {
    let t = Instant::now();
    let result = black_box(op());
    times.push(t.elapsed().as_nanos() as u64);
    result
}
/// Prints the median and 95th percentile in microseconds.
fn report(name: &str, mut ns: Vec<u64>) {
    ns.sort_unstable();
    let n = ns.len();
    let median = (ns[(n - 1) / 2] + ns[n / 2]) as f64 / 2000.;
    println!(
        "{name:10} n={n} median_us={median:.4} p95_us={:.3}",
        ns[(95 * n).div_ceil(100) - 1] as f64 / 1000.
    );
}
fn main() {
    let (mut mul, mut kg, mut enc, mut dec) = (vec![], vec![], vec![], vec![]);
    let a = std::array::from_fn(|i| (i * 71 % 769) as i32);
    let b = std::array::from_fn(|i| (i % 3) as i32 - 1);
    for i in 0..105 {
        let (pk, sk) = sample(&mut kg, || keygen().unwrap());
        for _ in 0..10 {
            let prod = sample(&mut mul, || ring_mul(black_box(&a), black_box(&b)));
            let expected = a[0] * b[0] + (1..N).map(|j| a[j] * b[N - j]).sum::<i32>();
            assert_eq!(prod[0], expected);
            let (ct, ss) = sample(&mut enc, || encaps(black_box(&pk)).unwrap());
            let shared = sample(&mut dec, || decaps(black_box(&sk), black_box(&ct)));
            assert_eq!(ss, shared);
        }
        if i == 4 {
            mul.clear();
            kg.clear();
            enc.clear();
            dec.clear();
        }
    }
    report("NTT", mul);
    report("KeyGen", kg);
    report("Encaps", enc);
    report("Decaps", dec);
}
