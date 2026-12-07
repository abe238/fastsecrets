//! T22: a dudect-style timing test of the pinned ml-kem decapsulation, with one fixed key.
//!
//! Two comparisons, each a Welch's t-test between two classes of input measured in random
//! interleaved order:
//!   (a) one fixed valid ciphertext against fresh random valid ciphertexts;
//!   (b) fresh valid ciphertexts against fresh mutated ones (one bit flipped), which take the
//!       implicit-rejection path.
//! As dudect does, the test runs on the raw measurements and on 100 cropped sets (each keeps
//! the measurements below one percentile, p = 1 - 0.5^(10 (k+1) / 100)), and the largest |t|
//! is the result. |t| < 4.5 over at least 1,000,000 kept measurements reads as no detected
//! dependence on the input. Only `std::time::Instant` is used, so the harness runs on Linux too.
//!
//! The constants below were fixed before the recorded run and must not be changed after
//! seeing a result. `--control` runs a deliberately leaky compare that must fail, to show the
//! harness can see a leak at all.
//!
//! Usage: timing [--control] [--measurements N] [--deadline-secs S]
//! Exit: 0 below the threshold, 1 at or above it, 2 bad usage, 3 deadline passed (no verdict).

#![allow(deprecated)]

use ml_kem::ml_kem_768::{Ciphertext, DecapsulationKey, EncapsulationKey};
use ml_kem::{Decapsulate, FromSeed, MlKem768, Seed, B32};
use std::hint::black_box;
use std::process::exit;
use std::time::{Duration, Instant};

const MEASUREMENTS: usize = 1_000_000;
const WARMUP: usize = 10_000;
const BATCH: usize = 10_000;
const CROPS: usize = 100;
const THRESHOLD: f64 = 4.5;
const CONTROL_MEASUREMENTS: usize = 100_000;
const DEFAULT_DEADLINE_SECS: u64 = 3600;

fn random_bytes(buf: &mut [u8]) {
    getrandom::fill(buf).expect("system random");
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    random_bytes(&mut b);
    b
}

/// Online mean and variance (Welford), one per class.
#[derive(Default, Clone, Copy)]
struct Moments {
    n: f64,
    mean: f64,
    m2: f64,
}

impl Moments {
    fn push(&mut self, x: f64) {
        self.n += 1.0;
        let d = x - self.mean;
        self.mean += d / self.n;
        self.m2 += d * (x - self.mean);
    }
    fn var(&self) -> f64 {
        if self.n > 1.0 { self.m2 / (self.n - 1.0) } else { 0.0 }
    }
}

fn welch_t(a: &Moments, b: &Moments) -> f64 {
    let se = (a.var() / a.n + b.var() / b.n).sqrt();
    if se == 0.0 { 0.0 } else { (a.mean - b.mean) / se }
}

struct Verdict {
    max_abs_t: f64,
    raw_t: f64,
    worst_crop: Option<usize>,
    counts: [usize; 2],
}

/// Welch's t on the raw set and on each dudect crop; returns the largest |t|.
fn analyze(samples: &[(u8, u64)]) -> Verdict {
    let mut sorted: Vec<u64> = samples.iter().map(|s| s.1).collect();
    sorted.sort_unstable();
    let cut = |k: usize| {
        let p = 1.0 - 0.5f64.powf(10.0 * (k as f64 + 1.0) / CROPS as f64);
        sorted[((p * sorted.len() as f64) as usize).min(sorted.len() - 1)]
    };
    let cuts: Vec<u64> = (0..CROPS).map(cut).collect();

    let mut raw = [Moments::default(); 2];
    let mut cropped = vec![[Moments::default(); 2]; CROPS];
    for &(class, ns) in samples {
        let c = class as usize;
        raw[c].push(ns as f64);
        for (k, limit) in cuts.iter().enumerate() {
            if ns < *limit {
                cropped[k][c].push(ns as f64);
            }
        }
    }
    let raw_t = welch_t(&raw[0], &raw[1]);
    let mut v = Verdict { max_abs_t: raw_t.abs(), raw_t, worst_crop: None, counts: [raw[0].n as usize, raw[1].n as usize] };
    for (k, m) in cropped.iter().enumerate() {
        if m[0].n < 2.0 || m[1].n < 2.0 {
            continue;
        }
        let t = welch_t(&m[0], &m[1]).abs();
        if t > v.max_abs_t {
            v.max_abs_t = t;
            v.worst_crop = Some(k);
        }
    }
    v
}

/// Collects `WARMUP + kept` measurements in batches. Each batch first builds all its inputs
/// (one copy per measurement, so no class is served from a warmer cache line), then times
/// only `op` on each, in the random class order.
fn collect<I>(
    kept: usize,
    deadline: Instant,
    mut make: impl FnMut(u8) -> I,
    mut op: impl FnMut(&I),
) -> Result<Vec<(u8, u64)>, usize> {
    let total = WARMUP + kept;
    let mut out = Vec::with_capacity(total);
    let mut classes = vec![0u8; BATCH];
    while out.len() < total {
        if Instant::now() > deadline {
            return Err(out.len());
        }
        let n = BATCH.min(total - out.len());
        random_bytes(&mut classes[..n]);
        let inputs: Vec<(u8, I)> = classes[..n].iter().map(|c| (c & 1, make(c & 1))).collect();
        for (class, input) in &inputs {
            let t0 = Instant::now();
            op(black_box(input));
            let dt = t0.elapsed();
            out.push((*class, dt.as_nanos() as u64));
        }
    }
    out.drain(..WARMUP);
    Ok(out)
}

fn report(name: &str, v: &Verdict) -> bool {
    let pass = v.max_abs_t < THRESHOLD;
    let crop = v.worst_crop.map_or("raw".to_string(), |k| format!("crop {k}"));
    println!(
        "{name}: class0 {} class1 {} | raw t = {:.3} | max |t| = {:.3} ({crop}) | {}",
        v.counts[0],
        v.counts[1],
        v.raw_t,
        v.max_abs_t,
        if pass { "below threshold" } else { "AT OR ABOVE THRESHOLD" }
    );
    pass
}

#[inline(never)]
fn leaky_eq(a: &[u8], b: &[u8]) -> bool {
    for i in 0..a.len() {
        if a[i] != b[i] {
            return false;
        }
    }
    true
}

fn usage() -> ! {
    eprintln!("usage: timing [--control] [--measurements N] [--deadline-secs S]");
    exit(2)
}

fn main() {
    let mut control = false;
    let mut kept = None;
    let mut deadline_secs = DEFAULT_DEADLINE_SECS;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--control" => control = true,
            "--measurements" => kept = Some(args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())),
            "--deadline-secs" => deadline_secs = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    let kept: usize = kept.unwrap_or(if control { CONTROL_MEASUREMENTS } else { MEASUREMENTS });
    if kept < 2 * CROPS {
        usage();
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(deadline_secs);

    println!("build profile: {}", if cfg!(debug_assertions) { "debug (results not meaningful)" } else { "release" });
    println!(
        "measurements kept per comparison: {kept} (warm-up discarded: {WARMUP}, batch: {BATCH}, crops: {CROPS})"
    );
    println!("threshold: max |t| < {THRESHOLD} (dudect reading, needs at least {MEASUREMENTS} measurements)");
    if kept < MEASUREMENTS && !control {
        println!("SHORT RUN: below {MEASUREMENTS} measurements, not a dudect reading");
    }

    // One fixed key for the whole run. It is random and never printed or saved.
    let seed = Seed::from(random::<64>());
    let (dk, ek): (DecapsulationKey, EncapsulationKey) = MlKem768::from_seed(&seed);
    let fresh = || ek.encapsulate_deterministic(&B32::from(random::<32>())).0;
    let fixed: Ciphertext = fresh();

    let mut results: Vec<(&str, Result<Verdict, usize>)> = Vec::new();
    if control {
        println!("mode: positive control (early-exit byte compare, must be detected)");
        let r = collect(kept, deadline, |c| if c == 0 { fixed } else { fresh() }, |ct: &Ciphertext| {
            black_box(leaky_eq(black_box(ct.as_slice()), black_box(fixed.as_slice())));
        });
        results.push(("control: fixed vs random, leaky compare", r.map(|s| analyze(&s))));
    } else {
        println!("mode: ml-kem 0.3.4 ML-KEM-768 decapsulation");
        let decap = |ct: &Ciphertext| {
            black_box(dk.decapsulate(black_box(ct)));
        };
        let r = collect(kept, deadline, |c| if c == 0 { fixed } else { fresh() }, decap);
        results.push(("(a) fixed valid vs random valid", r.map(|s| analyze(&s))));
        let r = collect(
            kept,
            deadline,
            |c| {
                let mut ct = fresh();
                if c == 1 {
                    let r = u32::from_le_bytes(random::<4>()) as usize;
                    let i = (r >> 3) % ct.len();
                    ct[i] ^= 1 << (r & 7);
                }
                ct
            },
            decap,
        );
        results.push(("(b) valid vs mutated (implicit rejection)", r.map(|s| analyze(&s))));
    }

    let mut all_pass = true;
    for (name, r) in &results {
        match r {
            Ok(v) => all_pass &= report(name, v),
            Err(done) => {
                println!("{name}: DEADLINE PASSED after {done} measurements, no verdict");
                println!("elapsed: {:.1} s", started.elapsed().as_secs_f64());
                exit(3);
            }
        }
    }
    println!("elapsed: {:.1} s", started.elapsed().as_secs_f64());
    if control {
        // The control passes when the leak is seen.
        println!("control verdict: {}", if all_pass { "LEAK NOT SEEN (harness is blind)" } else { "leak seen, harness works" });
        exit(if all_pass { 1 } else { 0 });
    }
    println!("verdict: {}", if all_pass { "PASS" } else { "FAIL" });
    exit(if all_pass { 0 } else { 1 });
}
