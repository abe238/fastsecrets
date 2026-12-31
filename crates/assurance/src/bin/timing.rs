//! T22: a dudect-style timing test of the ML-KEM-768 decapsulation the reader uses
//! (`src/pq/mlkem.rs`, the same file, compiled in here), with one fixed key. `--crate`
//! measures the pinned ml-kem crate instead, which the reader used up to 1.0.1.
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
//! The recorded test measures with the processor's data-independent-timing mode (DIT) on for
//! the measuring thread where the machine has it, as the core runs its secret-key work
//! (`src/pq/timing.rs`, the same file, compiled in here). The bit is read back before and
//! after every batch, and the output says whether the mode was on. `--no-timing-mode` runs
//! the recorded test with it off, for comparison. The control runs with it off.
//!
//! `--diag repro|arms` is a diagnosis of comparison (a), not a T22 reading: see `run_diag`.
//!
//! Usage: timing [--crate] [--control | --diag repro|arms | --no-timing-mode] [--measurements N] [--deadline-secs S]
//! Exit: 0 below the threshold, 1 at or above it, 2 bad usage, 3 deadline passed (no verdict),
//! 4 timing mode not as required. A `--diag` run that completes exits 0.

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

// The core's own switch, so T22 measures with the mode exactly as the core sets it, on
// every system the core sets it on.
#[path = "../../../../src/pq/timing.rs"]
mod timing;

#[path = "../../../../src/pq/mlkem.rs"]
mod own;

/// The fixed key, in the code under test: the reader's own, or the crate (`--crate`).
enum Key {
    Own(Box<own::DecapKey>),
    Crate(DecapsulationKey),
}

impl Key {
    /// The key pair of a random seed, never printed or saved. The crate makes the
    /// ciphertexts either way.
    fn new(use_crate: bool) -> (Key, EncapsulationKey) {
        let seed = random::<64>();
        let (dk, ek) = MlKem768::from_seed(&Seed::from(seed));
        (if use_crate { Key::Crate(dk) } else { Key::Own(own::DecapKey::from_seed(&seed)) }, ek)
    }

    fn decap(&self, ct: &Ciphertext) {
        match self {
            Key::Own(k) => {
                black_box(k.decaps(black_box(&ct.0)));
            }
            Key::Crate(k) => {
                black_box(k.decapsulate(black_box(ct)));
            }
        }
    }

    fn name(&self) -> &'static str {
        match self {
            Key::Own(_) => "fastsecrets src/pq/mlkem.rs",
            Key::Crate(_) => "ml-kem 0.3.4",
        }
    }
}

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
/// only `op` on each, in the random class order. With `mode_on`, the timing mode is switched
/// on for each batch where the machine has it; either way the bit is read back before and
/// after each batch, outside the timed loop, as `collect_diag` does.
fn collect<I>(
    kept: usize,
    deadline: Instant,
    mode_on: bool,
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
        let want = mode_on && timing::available();
        let before = timing::is_on();
        let guard = mode_on.then(timing::Guard::enter);
        if timing::is_on() != want {
            mode_fail(want, "before the batch");
        }
        for (class, input) in &inputs {
            let t0 = Instant::now();
            op(black_box(input));
            let dt = t0.elapsed();
            out.push((*class, dt.as_nanos() as u64));
        }
        // Checked again at the end, so a bit that changed during the batch (system code
        // may switch it for its own work) cannot pass unseen.
        if timing::is_on() != want {
            mode_fail(want, "at the end of the batch");
        }
        drop(guard);
        if timing::is_on() != before {
            mode_fail(before, "after the batch, once the guard is gone");
        }
    }
    out.drain(..WARMUP);
    Ok(out)
}

fn mode_fail(want: bool, when: &str) -> ! {
    let (got, need) = if want { ("off", "on") } else { ("on", "off") };
    println!("timing mode (DIT): reads back {got} {when}, must be {need}; run stopped");
    exit(4)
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
    eprintln!("usage: timing [--crate] [--control | --diag repro|arms | --no-timing-mode] [--measurements N] [--deadline-secs S]");
    exit(2)
}

fn main() {
    let mut control = false;
    let mut kept = None;
    let mut deadline_secs = DEFAULT_DEADLINE_SECS;
    let mut diag: Option<String> = None;
    let mut no_mode = false;
    let mut use_crate = false;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--control" => control = true,
            "--no-timing-mode" => no_mode = true,
            "--crate" => use_crate = true,
            "--diag" => diag = Some(args.next().filter(|v| v == "repro" || v == "arms").unwrap_or_else(|| usage())),
            "--measurements" => kept = Some(args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage())),
            "--deadline-secs" => deadline_secs = args.next().and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()),
            _ => usage(),
        }
    }
    // `--no-timing-mode` belongs to the recorded test alone: the control always runs with the
    // mode off, and the diagnosis sets it per arm.
    if (control as u8 + diag.is_some() as u8 + no_mode as u8) > 1 {
        usage();
    }
    let kept: usize = kept.unwrap_or(if control { CONTROL_MEASUREMENTS } else { MEASUREMENTS });
    if kept < 2 * CROPS {
        usage();
    }
    let started = Instant::now();
    let deadline = started + Duration::from_secs(deadline_secs);
    if let Some(name) = diag {
        run_diag(&name, use_crate, kept, started, deadline);
    }

    println!("build profile: {}", if cfg!(debug_assertions) { "debug (results not meaningful)" } else { "release" });
    println!(
        "measurements kept per comparison: {kept} (warm-up discarded: {WARMUP}, batch: {BATCH}, crops: {CROPS})"
    );
    println!("threshold: max |t| < {THRESHOLD} (dudect reading, needs at least {MEASUREMENTS} measurements)");
    if kept < MEASUREMENTS && !control {
        println!("SHORT RUN: below {MEASUREMENTS} measurements, not a dudect reading");
    }
    let mode_on = !control && !no_mode;
    println!(
        "timing mode (DIT): {}",
        match (timing::available(), mode_on) {
            (false, _) => "not available on this machine, measured without it",
            (true, true) => "on for the measuring thread, read back before and after every batch",
            (true, false) if control => "off for the positive control, read back before and after every batch",
            (true, false) => "off (--no-timing-mode), read back before and after every batch",
        }
    );

    // One fixed key for the whole run.
    let (dk, ek) = Key::new(use_crate);
    let fresh = || ek.encapsulate_deterministic(&B32::from(random::<32>())).0;
    let fixed: Ciphertext = fresh();

    let mut results: Vec<(&str, Result<Verdict, usize>)> = Vec::new();
    if control {
        println!("mode: positive control (early-exit byte compare, must be detected)");
        let r = collect(kept, deadline, false, |c| if c == 0 { fixed } else { fresh() }, |ct: &Ciphertext| {
            black_box(leaky_eq(black_box(ct.as_slice()), black_box(fixed.as_slice())));
        });
        results.push(("control: fixed vs random, leaky compare", r.map(|s| analyze(&s))));
    } else {
        println!("mode: ML-KEM-768 decapsulation, {}", dk.name());
        let decap = |ct: &Ciphertext| dk.decap(ct);
        let r = collect(kept, deadline, mode_on, |c| if c == 0 { fixed } else { fresh() }, decap);
        results.push(("(a) fixed valid vs random valid", r.map(|s| analyze(&s))));
        let r = collect(
            kept,
            deadline,
            mode_on,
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

// Diagnosis modes (`--diag`). They exist to tell apart two causes of the comparison (a)
// failure: a time that depends on the ciphertext's bytes, or a processor that treats a
// repeated computation differently from a new one. Everything above runs unchanged without
// `--diag`; nothing below is reached then.

/// Apple's data-independent-timing mode (DIT), a per-thread processor state bit. Built from
/// Apple's "Writing ARM64 code for Apple platforms", section "Enable DIT for constant-time
/// cryptographic operations":
/// https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms#Enable-DIT-for-constant-time-cryptographic-operations
#[cfg(all(target_arch = "aarch64", target_os = "macos"))]
mod dit {
    use std::arch::asm;
    use std::ffi::{c_char, c_int, c_void, CStr};

    // Declared here rather than through the libc crate, so the harness gains no dependency.
    extern "C" {
        fn sysctlbyname(
            name: *const c_char,
            oldp: *mut c_void,
            oldlenp: *mut usize,
            newp: *mut c_void,
            newlen: usize,
        ) -> c_int;
    }

    fn sysctl_flag(name: &CStr) -> bool {
        let mut v: c_int = 0;
        let mut len = std::mem::size_of::<c_int>();
        let rc = unsafe {
            sysctlbyname(name.as_ptr(), (&mut v as *mut c_int).cast(), &mut len, std::ptr::null_mut(), 0)
        };
        rc == 0 && v != 0
    }

    /// The documentation asks for this check before the bit is touched.
    pub fn available() -> bool {
        sysctl_flag(c"hw.optional.arm.FEAT_DIT")
    }

    /// Picks the barrier the documentation names: `sb` where the chip has it, else
    /// `dsb nsh` followed by `isb sy`.
    pub fn sb_available() -> bool {
        sysctl_flag(c"hw.optional.arm.FEAT_SB")
    }

    /// The bit as the processor reports it now (bit 24 of the DIT register, per the
    /// documentation). Not marked pure, so the compiler cannot reuse an earlier reading.
    pub fn read() -> bool {
        let v: u64;
        unsafe { asm!("mrs {v}, dit", v = out(reg) v, options(nostack, preserves_flags)) };
        (v >> 24) & 1 == 1
    }

    pub fn enable(sb: bool) {
        unsafe {
            asm!("msr dit, #1", options(nostack, preserves_flags));
            // The documentation asks for a speculation barrier after switching DIT on, so the
            // instructions that follow already run under the new state.
            if sb {
                asm!("sb", options(nostack, preserves_flags));
            } else {
                asm!("dsb nsh", "isb sy", options(nostack, preserves_flags));
            }
        }
    }

    pub fn disable() {
        unsafe { asm!("msr dit, #0", options(nostack, preserves_flags)) };
    }
}

/// Everywhere else the timing mode is "not available"; `enable` is never reached because
/// no arm asks for it there.
#[cfg(not(all(target_arch = "aarch64", target_os = "macos")))]
mod dit {
    pub fn available() -> bool {
        false
    }
    pub fn sb_available() -> bool {
        false
    }
    pub fn read() -> bool {
        false
    }
    pub fn enable(_sb: bool) {
        unreachable!("the timing mode is not available on this machine")
    }
    pub fn disable() {}
}

#[derive(Clone, Copy)]
enum Inputs {
    FixedVsRandom,
    FixedVsFixed,
    RandomVsRandom,
}

struct Arm {
    name: &'static str,
    inputs: Inputs,
    dit: bool,
}

impl Arm {
    fn classes(&self) -> (&'static str, &'static str) {
        match self.inputs {
            Inputs::FixedVsRandom => ("a copy of A", "a fresh random valid ciphertext"),
            Inputs::FixedVsFixed => ("a copy of A", "a copy of B"),
            Inputs::RandomVsRandom => ("a fresh random valid ciphertext", "a fresh random valid ciphertext"),
        }
    }
}

/// Marks the first measurement of a batch, which has no predecessor.
const NO_PREV: u8 = 2;
/// The crops the predecessor split is shown for.
const SPLIT_CROPS: [usize; 3] = [2, 10, 50];

/// One arm's kept measurements. `samples` has exactly the shape `analyze` takes, so the
/// verdict line needs no copy of its own; `prev` runs alongside it.
struct ArmData {
    samples: Vec<(u8, u64)>,
    prev: Vec<u8>,
}

fn dit_fail(msg: &str) -> ! {
    println!("timing mode: {msg}; run stopped");
    exit(4)
}

/// Like `collect`, timing the same operation the same way, with three differences: batches
/// go to the arms in turn so every arm sees the same stretch of machine time, each
/// measurement also records the class just before it in its batch, and the timing mode is
/// switched and checked around each batch (outside the timed loop).
fn collect_diag<I>(
    arms: &[Arm],
    kept: usize,
    deadline: Instant,
    dit_available: bool,
    sb: bool,
    mut make: impl FnMut(&Arm, u8) -> I,
    mut op: impl FnMut(&I),
) -> Result<Vec<ArmData>, usize> {
    let total = WARMUP + kept;
    // Full capacity up front, so no large reallocation lands between timed operations.
    let mut data: Vec<ArmData> = arms
        .iter()
        .map(|_| ArmData { samples: Vec::with_capacity(total), prev: Vec::with_capacity(total) })
        .collect();
    let mut classes = vec![0u8; BATCH];
    let mut measured = 0usize;
    loop {
        let mut any = false;
        for (arm, d) in arms.iter().zip(data.iter_mut()) {
            if d.samples.len() >= total {
                continue;
            }
            any = true;
            if Instant::now() > deadline {
                return Err(measured);
            }
            let n = BATCH.min(total - d.samples.len());
            random_bytes(&mut classes[..n]);
            let inputs: Vec<(u8, I)> = classes[..n].iter().map(|c| (c & 1, make(arm, c & 1))).collect();
            if dit_available {
                if arm.dit {
                    dit::enable(sb);
                    if !dit::read() {
                        dit_fail(&format!("arm {}: set, but reads back clear before the batch", arm.name));
                    }
                } else if dit::read() {
                    dit_fail(&format!("arm {}: reads back set before the batch, must be clear", arm.name));
                }
            }
            let mut prev = NO_PREV;
            for (class, input) in &inputs {
                let t0 = Instant::now();
                op(black_box(input));
                let dt = t0.elapsed();
                d.samples.push((*class, dt.as_nanos() as u64));
                d.prev.push(prev);
                prev = *class;
            }
            // Checked again at the end, so a bit that changed during the batch (system code
            // may switch it for its own work) cannot pass unseen.
            if dit_available {
                if arm.dit {
                    if !dit::read() {
                        dit_fail(&format!("arm {}: reads back clear at the end of the batch", arm.name));
                    }
                    dit::disable();
                    if dit::read() {
                        dit_fail(&format!("arm {}: cleared, but reads back set after the batch", arm.name));
                    }
                } else if dit::read() {
                    dit_fail(&format!("arm {}: reads back set at the end of the batch, must be clear", arm.name));
                }
            }
            measured += n;
        }
        if !any {
            break;
        }
    }
    for d in &mut data {
        d.samples.drain(..WARMUP);
        d.prev.drain(..WARMUP);
    }
    Ok(data)
}

fn mean_str(m: &Moments) -> String {
    if m.n < 1.0 { "-".to_string() } else { format!("{:.2}", m.mean) }
}

fn t_str(a: &Moments, b: &Moments) -> String {
    if a.n < 2.0 || b.n < 2.0 { "-".to_string() } else { format!("{:.3}", welch_t(a, b)) }
}

fn report_diag(arm: &Arm, d: &ArmData) {
    let (c0, c1) = arm.classes();
    println!();
    println!(
        "== arm {} (class 0: {c0}; class 1: {c1}; timing mode {})",
        arm.name,
        if arm.dit { "on" } else { "off" }
    );
    let v = analyze(&d.samples);
    report(&format!("arm {}", arm.name), &v);

    // One sorted copy for this arm: the time in the high bits and the class in the low bit,
    // so the times come out in the order `analyze` sorts them, and each class's percentiles
    // can be read off in the same pass.
    let mut keys: Vec<u64> = d.samples.iter().map(|&(c, ns)| (ns << 1) | c as u64).collect();
    keys.sort_unstable();
    let len = keys.len();
    // The same cut as `analyze`, which the table check below confirms.
    let cuts: Vec<u64> = (0..CROPS)
        .map(|k| {
            let p = 1.0 - 0.5f64.powf(10.0 * (k as f64 + 1.0) / CROPS as f64);
            keys[((p * len as f64) as usize).min(len - 1)] >> 1
        })
        .collect();

    let mut counts = [0usize; 2];
    for &(c, _) in &d.samples {
        counts[c as usize] += 1;
    }
    const LEVELS: [(&str, f64); 10] = [
        ("min", 0.0),
        ("p1", 0.01),
        ("p5", 0.05),
        ("p10", 0.10),
        ("p25", 0.25),
        ("p50", 0.50),
        ("p75", 0.75),
        ("p90", 0.90),
        ("p99", 0.99),
        ("max", 1.0),
    ];
    let index = |c: usize, p: f64| ((p * counts[c] as f64) as usize).min(counts[c].saturating_sub(1));
    let mut pos = [0usize; 2];
    let mut next = [0usize; 2];
    let mut pct = [[0u64; LEVELS.len()]; 2];
    for &key in &keys {
        let c = (key & 1) as usize;
        while next[c] < LEVELS.len() && index(c, LEVELS[next[c]].1) == pos[c] {
            pct[c][next[c]] = key >> 1;
            next[c] += 1;
        }
        pos[c] += 1;
    }
    drop(keys);

    let mut raw = [Moments::default(); 2];
    let mut cropped = vec![[Moments::default(); 2]; CROPS];
    let mut split = [[[Moments::default(); 1 + SPLIT_CROPS.len()]; 2]; 2];
    let mut no_prev = 0usize;
    for (&(class, ns), &p) in d.samples.iter().zip(&d.prev) {
        let c = class as usize;
        let x = ns as f64;
        raw[c].push(x);
        // The cuts never decrease with k, so every crop from the first one above ns keeps it.
        let first = cuts.partition_point(|&cut| cut <= ns);
        for m in &mut cropped[first..] {
            m[c].push(x);
        }
        if p == NO_PREV {
            no_prev += 1;
            continue;
        }
        let s = &mut split[c][p as usize];
        s[0].push(x);
        for (j, &k) in SPLIT_CROPS.iter().enumerate() {
            if ns < cuts[k] {
                s[j + 1].push(x);
            }
        }
    }

    println!("signed t per crop (Welch, class 0 minus class 1; crop k keeps times strictly below its cut):");
    println!("{:>4} {:>9} {:>9} {:>9} {:>11} {:>11} {:>8}", "crop", "cut_ns", "n0", "n1", "mean0_ns", "mean1_ns", "t");
    println!(
        "{:>4} {:>9} {:>9} {:>9} {:>11} {:>11} {:>8}",
        "raw",
        "-",
        raw[0].n as usize,
        raw[1].n as usize,
        mean_str(&raw[0]),
        mean_str(&raw[1]),
        t_str(&raw[0], &raw[1])
    );
    let mut max_abs = welch_t(&raw[0], &raw[1]).abs();
    let mut worst = None;
    for (k, m) in cropped.iter().enumerate() {
        println!(
            "{:>4} {:>9} {:>9} {:>9} {:>11} {:>11} {:>8}",
            k,
            cuts[k],
            m[0].n as usize,
            m[1].n as usize,
            mean_str(&m[0]),
            mean_str(&m[1]),
            t_str(&m[0], &m[1])
        );
        if m[0].n >= 2.0 && m[1].n >= 2.0 && welch_t(&m[0], &m[1]).abs() > max_abs {
            max_abs = welch_t(&m[0], &m[1]).abs();
            worst = Some(k);
        }
    }
    // The cut is computed twice (here and in `analyze`); a drift between the two shows here.
    let agrees = max_abs == v.max_abs_t && worst == v.worst_crop;
    println!(
        "table check: largest |t| in the table = {max_abs:.3} ({}), {}",
        worst.map_or("raw".to_string(), |k| format!("crop {k}")),
        if agrees { "same as the line above" } else { "DIFFERS FROM THE LINE ABOVE" }
    );

    println!("times per class (ns):");
    print!("{:>5} {:>9}", "class", "n");
    for (name, _) in LEVELS {
        print!(" {name:>9}");
    }
    println!();
    for c in 0..2 {
        print!("{c:>5} {:>9}", counts[c]);
        for j in 0..LEVELS.len() {
            if counts[c] == 0 {
                print!(" {:>9}", "-");
            } else {
                print!(" {:>9}", pct[c][j]);
            }
        }
        println!();
    }

    println!("split by the class measured just before (prev), means in ns:");
    print!("{:>5} {:>4} {:>9} {:>11}", "class", "prev", "n_raw", "mean_raw");
    for k in SPLIT_CROPS {
        print!(" {:>9} {:>11}", format!("n_crop{k}"), format!("mean_crop{k}"));
    }
    println!();
    for c in 0..2 {
        for p in 0..2 {
            let s = &split[c][p];
            print!("{c:>5} {p:>4} {:>9} {:>11}", s[0].n as usize, mean_str(&s[0]));
            for m in &s[1..] {
                print!(" {:>9} {:>11}", m.n as usize, mean_str(m));
            }
            println!();
        }
    }
    println!("no predecessor (first of a batch): {no_prev}");
    println!("signed t by prev (Welch, prev 0 minus prev 1, within each class):");
    print!("{:>5} {:>8}", "class", "t_raw");
    for k in SPLIT_CROPS {
        print!(" {:>9}", format!("t_crop{k}"));
    }
    println!();
    for c in 0..2 {
        print!("{c:>5} {:>8}", t_str(&split[c][0][0], &split[c][1][0]));
        for j in 1..=SPLIT_CROPS.len() {
            print!(" {:>9}", t_str(&split[c][0][j], &split[c][1][j]));
        }
        println!();
    }
}

/// `--diag repro` measures arm FR alone, the recorded comparison (a) under the diagnosis
/// collector. `--diag arms` adds FF (two fixed ciphertexts, so both classes repeat equally),
/// RR (a null control) and, where the machine has it, FR with the timing mode on.
fn run_diag(name: &str, use_crate: bool, kept: usize, started: Instant, deadline: Instant) -> ! {
    println!("DIAGNOSTIC RUN, not a T22 reading");
    println!("diagnosis: {name}");
    println!("build profile: {}", if cfg!(debug_assertions) { "debug (results not meaningful)" } else { "release" });
    println!(
        "measurements kept per arm: {kept} (warm-up discarded per arm: {WARMUP}, batch: {BATCH}, crops: {CROPS})"
    );
    println!("threshold, for the verdict-style line only: {THRESHOLD}");
    println!("signed t everywhere: Welch's t of class 0 minus class 1, positive means class 0 took longer");

    let dit_available = dit::available();
    let sb = dit_available && dit::sb_available();
    println!("timing mode (DIT): {}", if dit_available { "feature available" } else { "not available on this machine" });
    if dit_available {
        println!(
            "timing mode (DIT) on the measuring thread before measuring: {}",
            if dit::read() { "set" } else { "clear" }
        );
        println!("speculation barrier after switching it on: {}", if sb { "sb" } else { "dsb nsh, isb sy" });
    }

    let mut arms = vec![Arm { name: "FR", inputs: Inputs::FixedVsRandom, dit: false }];
    if name == "arms" {
        arms.push(Arm { name: "FF", inputs: Inputs::FixedVsFixed, dit: false });
        arms.push(Arm { name: "RR", inputs: Inputs::RandomVsRandom, dit: false });
        if dit_available {
            arms.push(Arm { name: "FR+dit", inputs: Inputs::FixedVsRandom, dit: true });
        } else {
            println!("arm FR+dit: not available on this machine");
        }
    }
    for arm in &arms {
        let (c0, c1) = arm.classes();
        println!(
            "arm {}: class 0 = {c0}, class 1 = {c1}, timing mode {}",
            arm.name,
            if arm.dit { "on" } else { "off" }
        );
    }
    println!("batches go to the arms in turn, in the order listed");

    // One fixed key for the whole run, and fixed ciphertexts A (and B for `arms`). All
    // random, never printed or saved.
    let (dk, ek) = Key::new(use_crate);
    let fresh = || ek.encapsulate_deterministic(&B32::from(random::<32>())).0;
    let a: Ciphertext = fresh();
    let b: Option<Ciphertext> = if name == "arms" { Some(fresh()) } else { None };

    let make = |arm: &Arm, c: u8| match (arm.inputs, c) {
        (Inputs::FixedVsRandom | Inputs::FixedVsFixed, 0) => a,
        (Inputs::FixedVsRandom, _) => fresh(),
        (Inputs::FixedVsFixed, _) => b.expect("B is drawn for the arms diagnosis"),
        (Inputs::RandomVsRandom, _) => fresh(),
    };
    println!("code under test: {}", dk.name());
    let decap = |ct: &Ciphertext| dk.decap(ct);
    match collect_diag(&arms, kept, deadline, dit_available, sb, make, decap) {
        Err(done) => {
            println!("DEADLINE PASSED after {done} measurements (all arms together), no diagnosis");
            println!("elapsed: {:.1} s", started.elapsed().as_secs_f64());
            exit(3);
        }
        Ok(data) => {
            for (arm, d) in arms.iter().zip(&data) {
                report_diag(arm, d);
            }
        }
    }
    println!();
    println!("elapsed: {:.1} s", started.elapsed().as_secs_f64());
    exit(0)
}
