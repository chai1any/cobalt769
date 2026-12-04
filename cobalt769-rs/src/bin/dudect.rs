//! Balanced, shuffled first-order Welch test of decapsulation: valid
//! ciphertexts against one-bit mutations, under one expanded key. Both classes
//! read the same input buffer, and the message, class, ciphertext and expected
//! key are prepared before timing.
//!
//! This is a smoke test of one class pair on one build, not a proof. The
//! process exits with status 1 when |t| reaches the usual threshold of 4.5.
use cobalt769::{CT_BYTES, Ciphertext, decaps, encaps, keygen};
use std::{hint::black_box, process::ExitCode, time::Instant};

/// Largest |t| reported as a pass.
const THRESHOLD: f64 = 4.5;

/// Running mean and variance of one class.
#[derive(Default)]
struct Stats {
    n: u64,
    mean: f64,
    m2: f64,
}
impl Stats {
    fn add(&mut self, x: f64) {
        self.n += 1;
        let delta = x - self.mean;
        self.mean += delta / self.n as f64;
        self.m2 += delta * (x - self.mean);
    }
    fn variance_of_mean(&self) -> f64 {
        self.m2 / ((self.n - 1) * self.n) as f64
    }
}
/// A uniform word from the operating system.
fn random() -> u64 {
    let mut bytes = [0; 8];
    getrandom::getrandom(&mut bytes).unwrap();
    u64::from_le_bytes(bytes)
}

fn main() -> ExitCode {
    let (pk, sk) = keygen().unwrap();
    // Every pair uses one fresh valid ciphertext and its one-bit mutation.
    // Individually shuffle all observations so the second class has no
    // systematic cache advantage associated with immediate pair reuse.
    let mut observations = Vec::with_capacity(20_000);
    for _ in 0..10_000 {
        let (ct, ss) = encaps(&pk).unwrap();
        let mut mutated = *ct.as_bytes();
        let bit = random() as usize % ((CT_BYTES - 1) * 8);
        mutated[bit / 8] ^= 1 << (bit % 8);
        let mutated = Ciphertext::from_bytes(mutated);
        let rejected = decaps(&sk, &mutated);
        assert_ne!(rejected, ss);
        observations.push((ct, ss, true));
        observations.push((mutated, rejected, false));
    }
    for i in (1..observations.len()).rev() {
        observations.swap(i, (random() % (i + 1) as u64) as usize);
    }
    let mut stats = [Stats::default(), Stats::default()];
    let mut input = Ciphertext::from_bytes([0; CT_BYTES]);
    for (ct, expected, valid) in &observations {
        input.clone_from(ct);
        black_box(&mut input);
        let start = Instant::now();
        let result = black_box(decaps(black_box(&sk), black_box(&input)));
        let ns = start.elapsed().as_nanos();
        assert_eq!(result, *expected);
        stats[*valid as usize].add(ns as f64);
    }
    let [invalid, valid] = stats;
    let t = (valid.mean - invalid.mean)
        / (valid.variance_of_mean() + invalid.variance_of_mean()).sqrt();
    let pass = t.abs() < THRESHOLD;
    println!(
        "valid={} invalid={} valid_mean_ns={:.3} invalid_mean_ns={:.3} |t|={:.12} {}",
        valid.n,
        invalid.n,
        valid.mean,
        invalid.mean,
        t.abs(),
        if pass { "PASS" } else { "FAIL" }
    );
    if pass {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
