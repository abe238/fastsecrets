//! Plan T16: the chip read, timed against the released 0.6.0. An ignored test, made from the
//! spike's `bench.py` (docs/pqc/spike-chip-read in the plan): every read is a fresh process,
//! the key file reaches it over a pipe on standard input (`/dev/stdin`), the rows are
//! interleaved, and the clock runs from just before the spawn to the child's exit. It times
//! the binaries of two install prefixes (tests/harness/speed-prefix.sh) and a 0.6.0 binary,
//! never the one cargo builds for this test.
//!
//! The gate: a post-quantum chip read is at most 4 ms slower at p50 than a 0.6.0 chip read
//! with the released 0.6.0 binary, on the same Mac in the same run. The cells that gate: back
//! to back, `__CF_USER_TEXT_ENCODING` set, fast chip reads on (plan 5.9's helper that stays
//! running, the default: no off marker), which is row 4 (the default build) and row 8 (the
//! on-demand build) against row 1. After rest, rows 4 and 8 are recorded, and a gap above 4 ms
//! goes to the owner. The per-read rows 3 and 7 (the off marker, as `chip-helper off` leaves
//! it) are recorded only, as is every other cell. Gate lines are printed and written, never
//! asserted, and a busy Mac never fails a run.
//!
//! "Default build" in this file is the prelinked build (feature `prelink-frameworks`, the
//! Cargo default through 0.6.0; speed-prefix.sh with no flag). The on-demand build
//! (`--no-default-features`) is the Cargo default since 1.0.0 and the build the release ships.
//!
//! Option on: no off marker in the row's state folder (the default). Off: the marker
//! `chip-helper.off`, written at setup (never the command); after the checked reads an off
//! row must have no `run` folder and no helper.
//!
//!   row  binary            key                    option  variable
//!    1   0.6.0 baseline    classic chip key       n/a     set
//!    2   0.6.0 baseline    classic chip key       n/a     missing
//!    3   default build     post-quantum chip key  off     set
//!    4   default build     post-quantum chip key  on      set
//!    5   default build     post-quantum chip key  off     missing
//!    6   default build     post-quantum chip key  on      missing
//!    7   on-demand build   post-quantum chip key  off     set
//!    8   on-demand build   post-quantum chip key  on      set
//!    9   on-demand build   post-quantum chip key  off     missing
//!   10   on-demand build   post-quantum chip key  on      missing
//!   11   0.6.0 baseline    post-quantum file key  n/a     set
//!   12   default build     post-quantum file key  n/a     set
//!   13   on-demand build   post-quantum file key  n/a     set
//!
//! Back to back: all 13 rows, FASTSECRETS_SPEED_N reads per row (default 306, rounded up to
//! a multiple of six) in six rounds; a row's slice of one round is one block, and the row
//! order is shuffled anew each round (seed SEED + 1), so no row always follows the same row
//! (a unit test checks it for this seed). After rest: rows 1 3 4 7 8 11 12 13,
//! FASTSECRETS_SPEED_REST_N rounds (default 156, rounded up to a multiple of six) of one
//! read per row, each read after FASTSECRETS_SPEED_REST_MS of rest (default 2000), the row
//! order shuffled anew each round (`bench.py --idle --shuffle`), the rounds grouped in six
//! blocks. One read per row per round keeps the helpers of rows 4 and
//! 8 far from their 10-minute idle exit. About 45 minutes at the defaults. Each row keeps its
//! own state folder (its scope index) between reads.
//!
//! A row gives no verdict when fewer of its reads succeeded than the plan's minimum (300
//! back to back, 150 after rest; the defaults, 306 and 156, leave room for 1%), when more
//! than 1% of its reads failed (up to 1% are left out of the numbers and named on the gate
//! line: 0.6.0 has a rare `/dev/stdin` failure under load), when its phase was busy (load
//! average above 9), when an "on" row was not served, or when the run is not valid (a
//! helper left, a store at a default path, or a baseline whose hash changed during the run).
//!
//! Test mode: this file built with the feature `insecure-test-keys-never-ship`. The prefixes
//! must be the test-keys builds, the key comes from the test-keys helper (software keys, no
//! chip key), rows 1 and 2 are skipped (a 0.6.0 chip read needs a real chip key; the 0.6.0
//! chip path is proved without timing instead), and every result says "test keys: no number
//! counts". From the repository, S an empty scratch folder, every command through the
//! machine's build wrapper if it has one:
//!
//!   tests/harness/speed-prefix.sh $S/default --test-keys
//!   tests/harness/speed-prefix.sh $S/ondemand --no-default-features --test-keys
//!   mkdir $S/src-0.6.0 && git archive v0.6.0 | tar -x -C $S/src-0.6.0
//!   (cd $S/src-0.6.0 && MACOSX_DEPLOYMENT_TARGET=14.0 CARGO_TARGET_DIR=$S/target-0.6.0 \
//!     cargo build --release --locked --target aarch64-apple-darwin)
//!   FASTSECRETS_SPEED_PREFIX_DEFAULT=$S/default FASTSECRETS_SPEED_PREFIX_ONDEMAND=$S/ondemand \
//!   FASTSECRETS_SPEED_BASELINE=$S/target-0.6.0/aarch64-apple-darwin/release/fastsecrets \
//!   FASTSECRETS_SPEED_OUT=$S/out FASTSECRETS_SPEED_N=24 FASTSECRETS_SPEED_REST_N=6 \
//!   FASTSECRETS_SPEED_REST_MS=200 CARGO_TARGET_DIR=target/test-keys \
//!     cargo test --locked --features insecure-test-keys-never-ship --test chip_speed -- --ignored --nocapture
//!
//! The break-it hook, test-keys build only: FASTSECRETS_SPEED_BREAK=kill-row-4-helper kills
//! row 4's helper in the middle of its first block; the row must come out "not served".
//!
//! Real mode: built without the feature. IT MAKES 2 SECURE ENCLAVE KEYS PER RUN: one key
//! request (`FSC1\x02`) to the default prefix's helper makes a P-256 and an ML-KEM-768 key,
//! and the 0.6.0 classic chip key of rows 1 and 2 reuses that P-256 key. Run it only with the
//! machine owner's say-so: FASTSECRETS_SPEED_REAL_CHIP=the-owner-said-yes stands for that
//! say-so and is set only with it. The keys have no user-presence flag (no prompt), their
//! wrapped forms live only in this process's memory and in pipes to its children, nothing of
//! them is written to disk and no keychain item is made; a chip key without its wrapped form
//! can never be used again. The baseline is the released 0.6.0 tarball's `bin/fastsecrets`,
//! its hash checked against the release's SHA256SUMS (RELEASE-CHECKLIST.md). Real mode
//! refuses FASTSECRETS_SPEED_N below 306, FASTSECRETS_SPEED_REST_N below 156 (the plan's
//! 300 and 150 successful reads, with room for 1% failed: a rerun costs 2 more keys) and
//! FASTSECRETS_SPEED_REST_MS below 2000. On AC power, with `caffeinate -i` so the Mac does
//! not sleep in the 45 minutes:
//!
//!   tests/harness/speed-prefix.sh $S/default
//!   tests/harness/speed-prefix.sh $S/ondemand --no-default-features
//!   FASTSECRETS_SPEED_REAL_CHIP=the-owner-said-yes \
//!   FASTSECRETS_SPEED_PREFIX_DEFAULT=$S/default FASTSECRETS_SPEED_PREFIX_ONDEMAND=$S/ondemand \
//!   FASTSECRETS_SPEED_BASELINE=$S/0.6.0/fastsecrets-aarch64-apple-darwin/bin/fastsecrets \
//!   FASTSECRETS_SPEED_OUT=$S/out \
//!     /usr/bin/caffeinate -i cargo test --locked --test chip_speed -- --ignored --nocapture
//!
//! The four paths must be absolute; the prefixes and the baseline are used by their
//! canonical paths. Before anything starts, each new binary and helper is read for its test
//! marker (`FASTSECRETS-TEST-KEYS-BUILD`, `FASTSECRETS-CHIP-TEST-KEYS-BUILD`,
//! scripts/package.sh): test mode refuses a file without its marker, real mode a file with
//! one. The 0.6.0 baseline may hold neither, in either mode.
//!
//! Everything that needs no chip key runs before the one key request, so a real run that
//! fails there has made no key: the inputs and the mode check, the output folder (written
//! to), the machine lines and the baseline's hash, the run root, the 0.6.0 tag rule against
//! the Go fixture, a 0.6.0 chip store between two software keys, the file key's store with
//! its probes and the checked reads of rows 11 to 13, and in test mode the 0.6.0 run that
//! must stop at its Secure Enclave key load. After the key request: the stores of rows 1 to
//! 10, their checked reads (rows 1 and 2 first) and the warm-up of the "on" rows.
//!
//! Every process the harness starts (reads, warm-ups, checks, probes, of a binary or a
//! helper) gets an environment built from nothing: PATH=/usr/bin:/bin, HOME under the run
//! root (one `mkdtemp` folder under /tmp, `fst16.*`), that binary's store, key and state
//! names (the key is /dev/stdin), `__CF_USER_TEXT_ENCODING` in the "set" rows only (copied
//! from this process's environment as it was at exec, never printed or written; missing
//! there, the run fails), and FASTSECRETS_TRACE=1 in the served proof reads only.
//!
//! Output: FASTSECRETS_SPEED_OUT gets results.txt and raw.csv, with no host name, user name,
//! home path or absolute scratch path in either (paths are written `<run>/...`; a hit is
//! replaced by `<redacted>`, and results.txt says so). raw.csv is written as the reads are
//! taken and flushed every block, so a run that stops keeps what it measured; results.txt
//! says "not finished" until the end of the run writes it.
//!
//! The helpers of the "on" rows are ended when their last phase ends, and by a drop guard
//! when the test fails. Ctrl-C skips the guard: a helper can then stay for up to its
//! 10-minute idle exit, and the run folder `/tmp/fst16.*` stays.
#![cfg(target_os = "macos")]

mod chip_common;
use chip_common::served::wait_gone;
use chip_common::{parse_made, s};

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::ffi::{CStr, OsString};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use age_core::format::{FileKey, Stanza};
use age_core::secrecy::ExposeSecret;
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use base64::Engine;
use chacha20poly1305::{aead::AeadInOut, ChaCha20Poly1305, KeyInit};
use p256::elliptic_curve::sec1::ToSec1Point;
use zeroize::Zeroizing;

const NAME: &str = "T16_DUMMY";
const VALUE: &[u8] = b"made-up-speed-value";
const PLAIN: &[u8] = b"T16_DUMMY=made-up-speed-value\n";
const SCOPE: &str = "t16.env.age";
const MARK_BIN: &[u8] = b"FASTSECRETS-TEST-KEYS-BUILD";
const MARK_HELPER: &[u8] = b"FASTSECRETS-CHIP-TEST-KEYS-BUILD";
const OWNER_SAID_YES: &str = "the-owner-said-yes";
const CF_VAR: &str = "__CF_USER_TEXT_ENCODING";
/// The after-rest row order's seed, as `bench.py`'s.
const SEED: u64 = 20_261_207;
/// What a pipe takes before anyone reads it: the key is written before the spawn.
const PIPE_SAFE: usize = 16 * 1024;

const P256TAG: &str = "p256tag";
const P256TAG_LABEL: &[u8] = b"age-encryption.org/p256tag";
const KEM_SUITE: &[u8] = b"KEM\x00\x10";
const HPKE_SUITE: &[u8] = b"HPKE\x00\x10\x00\x01\x00\x03";

// ---- this process's own variable, as it was at exec ------------------------------------

/// `__CF_USER_TEXT_ENCODING` from the environment this test program was started with.
/// CoreFoundation, which loads at launch with the reader's library, adds the variable before
/// `main` when it is missing (src/main.rs), so `std::env` cannot tell; dyld hands every
/// initializer the array from exec.
static CF_AT_EXEC: OnceLock<Option<Vec<u8>>> = OnceLock::new();

extern "C" fn record_cf_at_exec(_argc: c_int, _argv: *const *const c_char, envp: *const *const c_char) {
    let mut found = None;
    if !envp.is_null() {
        // SAFETY: envp is the null-terminated array of NUL-terminated strings from exec.
        unsafe {
            let mut p = envp;
            while !(*p).is_null() {
                if let Some(v) = CStr::from_ptr(*p).to_bytes().strip_prefix(b"__CF_USER_TEXT_ENCODING=") {
                    found = Some(v.to_vec());
                }
                p = p.add(1);
            }
        }
    }
    let _ = CF_AT_EXEC.set(found);
}

#[used]
#[link_section = "__DATA,__mod_init_func"]
static RECORD_CF_AT_EXEC: extern "C" fn(c_int, *const *const c_char, *const *const c_char) = record_cf_at_exec;

// ---- the rows ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Bin {
    Base,
    Default,
    OnDemand,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Key {
    Classic,
    PqChip,
    PqFile,
}

#[derive(Clone, Copy)]
struct Row {
    n: u8,
    bin: Bin,
    key: Key,
    /// The option of plan 5.9; None for a row it does not apply to.
    on: Option<bool>,
    var: bool,
}

const fn r(n: u8, bin: Bin, key: Key, on: Option<bool>, var: bool) -> Row {
    Row { n, bin, key, on, var }
}

const ROWS: [Row; 13] = [
    r(1, Bin::Base, Key::Classic, None, true),
    r(2, Bin::Base, Key::Classic, None, false),
    r(3, Bin::Default, Key::PqChip, Some(false), true),
    r(4, Bin::Default, Key::PqChip, Some(true), true),
    r(5, Bin::Default, Key::PqChip, Some(false), false),
    r(6, Bin::Default, Key::PqChip, Some(true), false),
    r(7, Bin::OnDemand, Key::PqChip, Some(false), true),
    r(8, Bin::OnDemand, Key::PqChip, Some(true), true),
    r(9, Bin::OnDemand, Key::PqChip, Some(false), false),
    r(10, Bin::OnDemand, Key::PqChip, Some(true), false),
    r(11, Bin::Base, Key::PqFile, None, true),
    r(12, Bin::Default, Key::PqFile, None, true),
    r(13, Bin::OnDemand, Key::PqFile, None, true),
];
const REST_ROWS: [u8; 8] = [1, 3, 4, 7, 8, 11, 12, 13];
const PHASES: [&str; 2] = ["back to back", "after rest"];
const CSV_PHASES: [&str; 2] = ["back-to-back", "after-rest"];
/// The plan's minimum of successful reads per row, per phase.
const MIN_N: [usize; 2] = [300, 150];
/// The reads taken per row by default, per phase: the minimum with room for 1% failed reads.
/// Real mode refuses fewer.
const DEFAULT_N: [u64; 2] = [306, 156];

fn row(n: u8) -> &'static Row {
    &ROWS[usize::from(n) - 1]
}

fn on(r: &Row) -> bool {
    r.on == Some(true)
}

fn in_phase(r: &Row, phase: usize) -> bool {
    phase == 0 || REST_ROWS.contains(&r.n)
}

/// The last phase a row is in: its helper is ended when that phase ends.
fn last_phase(r: &Row) -> usize {
    if REST_ROWS.contains(&r.n) {
        1
    } else {
        0
    }
}

fn bin_label(b: Bin) -> &'static str {
    match b {
        Bin::Base => "0.6.0 baseline",
        Bin::Default => "default build",
        Bin::OnDemand => "on-demand build",
    }
}

fn key_label(k: Key) -> &'static str {
    match k {
        Key::Classic => "classic chip key",
        Key::PqChip => "post-quantum chip key",
        Key::PqFile => "post-quantum file key",
    }
}

/// The store, key and state names each reader reads (src/lib.rs `Config::from_env`, and
/// v0.6.0's). The rest of what either reads (PWD, the agent shell variables, XDG_STATE_HOME
/// for 0.6.0 when its state name is unset, SECRETS_FAST_AGE, the audit and trace names) is
/// left unset.
fn names(b: Bin) -> [&'static str; 3] {
    match b {
        Bin::Base => ["SECRETS_DIR", "AGE_KEY", "SECRETS_STATE_DIR"],
        Bin::Default | Bin::OnDemand => ["FASTSECRETS_DIR", "FASTSECRETS_KEY", "FASTSECRETS_STATE_DIR"],
    }
}

// ---- inputs ---------------------------------------------------------------------------

fn need(var: &str) -> OsString {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| panic!("{var} is not set: see the header of tests/chip_speed.rs"))
}

/// A required path input: absolute, or the run is refused.
fn need_abs(var: &str) -> PathBuf {
    let p = PathBuf::from(need(var));
    assert!(p.is_absolute(), "{var} is not an absolute path");
    p
}

/// A required path input that must exist, by its canonical path (links resolved).
fn need_canon(var: &str) -> PathBuf {
    std::fs::canonicalize(need_abs(var)).unwrap_or_else(|_| panic!("{var}: nothing at the path given"))
}

fn number(var: &str, default: u64, zero_ok: bool) -> u64 {
    match std::env::var(var) {
        Err(_) => default,
        Ok(v) => v
            .parse::<u64>()
            .ok()
            .filter(|&n| zero_ok || n > 0)
            .unwrap_or_else(|| panic!("{var} is not a {} whole number", if zero_ok { "" } else { "positive" })),
    }
}

/// Up to the next multiple of six (the six rounds, or the six blocks).
fn round6(n: usize) -> usize {
    n.div_ceil(6) * 6
}

/// One install prefix: the binary, the one version folder and its helper, the build info.
struct Prefix {
    bin: PathBuf,
    helper: PathBuf,
    version: String,
    info: String,
    path: PathBuf,
}

fn load_prefix(var: &str) -> Prefix {
    let path = need_canon(var);
    let bin = path.join("bin/fastsecrets");
    let m = std::fs::symlink_metadata(&bin).unwrap_or_else(|_| panic!("{var}: no bin/fastsecrets in the prefix"));
    assert!(m.file_type().is_file(), "{var}: bin/fastsecrets is not a file (a copy, never a link)");
    let lib = path.join("libexec/fastsecrets");
    let versions: Vec<String> = std::fs::read_dir(&lib)
        .unwrap_or_else(|_| panic!("{var}: no libexec/fastsecrets in the prefix"))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(versions.len(), 1, "{var}: libexec/fastsecrets must hold exactly one version folder");
    let version = versions[0].clone();
    let helper = lib.join(&version).join("_fastsecrets-chip");
    assert!(helper.is_file(), "{var}: no _fastsecrets-chip in libexec/fastsecrets/{version}");
    let info = std::fs::read_to_string(path.join("build-info.txt"))
        .unwrap_or_else(|_| panic!("{var}: no build-info.txt (tests/harness/speed-prefix.sh writes it)"));
    Prefix { bin, helper, version, info, path }
}

fn holds(path: &Path, mark: &[u8]) -> bool {
    let b = std::fs::read(path).unwrap_or_else(|_| panic!("cannot read {}", path.display()));
    b.windows(mark.len()).any(|w| w == mark)
}

// ---- processes ------------------------------------------------------------------------

type Env = Vec<(&'static str, OsString)>;

/// A system tool, with nothing in its environment but PATH.
fn tool(prog: &str) -> Command {
    let mut c = Command::new(prog);
    c.env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::null()).stderr(Stdio::null());
    c
}

fn tool_out(prog: &str, args: &[&str]) -> String {
    let o = tool(prog).args(args).output().unwrap_or_else(|_| panic!("{prog} did not run"));
    s(&o.stdout).split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Pids of `_fastsecrets-chip serve RUN` processes for this `run` folder, as
/// chip_common::served::pids_for finds them, with a cleared environment.
fn helper_pids(run: &Path) -> Vec<i32> {
    let pattern = format!("serve {}", run.display()).replace('.', "\\.");
    let o = tool("/usr/bin/pgrep").args(["-f", &pattern]).output().expect("pgrep");
    s(&o.stdout).lines().filter_map(|l| l.trim().parse().ok()).collect()
}

fn command_line(pid: i32) -> String {
    let o = tool("/bin/ps").args(["-o", "command=", "-p", &pid.to_string()]).output().expect("ps");
    s(&o.stdout).trim().to_string()
}

/// Kills every helper of this `run` folder (only a process whose command line still holds
/// the path) and waits, bounded, until none is left: chip_common's `kill_for`.
fn kill_for(run: &Path) {
    let want = run.display().to_string();
    for _ in 0..3 {
        for pid in helper_pids(run) {
            if command_line(pid).contains(&want) {
                // SAFETY: a process checked just above.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        for _ in 0..200 {
            if helper_pids(run).is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn code(st: std::process::ExitStatus) -> i32 {
    st.code().unwrap_or_else(|| 128 + st.signal().unwrap_or(0))
}

/// The key file in a pipe, written and closed before the child exists (bench.py lines 77
/// to 99): the child's read never waits on this process.
fn key_pipe(key: &[u8]) -> Stdio {
    let (r, mut w) = std::io::pipe().expect("pipe");
    w.write_all(key).expect("the key file fits the pipe");
    drop(w);
    Stdio::from(r)
}

fn get_command(prog: &Path, env: &Env, cwd: &Path) -> Command {
    let mut c = Command::new(prog);
    c.args(["get", NAME]).env_clear().current_dir(cwd);
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

/// One timed read: the clock from just before the spawn to the child's exit, standard
/// output and error to /dev/null. The time in ms and the exit status (-1: no start).
fn timed(prog: &Path, env: &Env, cwd: &Path, key: &[u8]) -> (f64, i32) {
    let mut c = get_command(prog, env, cwd);
    c.stdin(key_pipe(key)).stdout(Stdio::null()).stderr(Stdio::null());
    let t0 = Instant::now();
    let st = match c.spawn() {
        Ok(mut child) => child.wait().expect("wait"),
        Err(_) => return (t0.elapsed().as_secs_f64() * 1000.0, -1),
    };
    (t0.elapsed().as_secs_f64() * 1000.0, code(st))
}

/// One untimed read with standard output and error captured (compared in memory, never
/// printed).
fn checked(prog: &Path, env: &Env, cwd: &Path, key: &[u8]) -> Output {
    let mut c = get_command(prog, env, cwd);
    c.stdin(key_pipe(key)).stdout(Stdio::piped()).stderr(Stdio::piped());
    c.output().expect("start a checked read")
}

/// Standard error for the terminal, never with the value in it.
fn shown(err: &[u8]) -> String {
    let t = s(err);
    if t.contains(std::str::from_utf8(VALUE).unwrap()) {
        "[withheld]".to_string()
    } else {
        t.trim().to_string()
    }
}

// ---- the run root and the isolation guard ------------------------------------------------

/// A fresh folder under /tmp with a short name (a socket path must fit `sun_path`).
fn mkdtemp_tmp() -> PathBuf {
    let mut t = *b"/tmp/fst16.XXXXXX\0";
    // SAFETY: a writable NUL-terminated template.
    let p = unsafe { libc::mkdtemp(t.as_mut_ptr().cast()) };
    assert!(!p.is_null(), "mkdtemp under /tmp failed");
    PathBuf::from(std::str::from_utf8(&t[..t.len() - 1]).unwrap())
}

/// The user's own name and home folder, from the password database (never from HOME).
fn me() -> (String, String) {
    // SAFETY: getpwuid returns a pointer into static storage or null; read at once.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if pw.is_null() {
            return (String::new(), String::new());
        }
        let name = CStr::from_ptr((*pw).pw_name).to_string_lossy().into_owned();
        let dir = CStr::from_ptr((*pw).pw_dir).to_string_lossy().into_owned();
        (name, dir)
    }
}

fn hostname() -> String {
    let mut b = [0u8; 256];
    // SAFETY: a valid buffer and its length.
    unsafe { libc::gethostname(b.as_mut_ptr().cast(), b.len()) };
    CStr::from_bytes_until_nul(&b).map(|c| c.to_string_lossy().into_owned()).unwrap_or_default()
}

/// Every environment the harness builds: each value that is a path lies under the run
/// root, but /dev/stdin and the two PATH entries; the real home folder is in none.
fn guard_env(env: &Env, root: &Path, real_home: &str) {
    let root = root.as_os_str().as_bytes();
    for (k, v) in env {
        let b = v.as_bytes();
        assert!(real_home.len() < 2 || !b.windows(real_home.len()).any(|w| w == real_home.as_bytes()), "{k}: the real home folder in a built environment");
        if *k == "PATH" {
            assert_eq!(b, b"/usr/bin:/bin", "PATH");
            continue;
        }
        if b.starts_with(b"/") {
            let under = b.starts_with(root) && b.get(root.len()) == Some(&b'/');
            assert!(b == b"/dev/stdin" || under, "{k}: a path outside the run root");
        }
    }
}

struct Run {
    root: PathBuf,
    home: PathBuf,
    cf: OsString,
    progs: [PathBuf; 3],
    real_home: String,
}

impl Run {
    fn dir(&self, n: u8) -> PathBuf {
        self.root.join(format!("r{n}"))
    }
    fn store_dir(&self, n: u8) -> PathBuf {
        self.dir(n).join("dir")
    }
    fn state(&self, n: u8) -> PathBuf {
        self.dir(n).join("state")
    }
    fn run_dir(&self, n: u8) -> PathBuf {
        self.state(n).join("run")
    }
    fn prog(&self, b: Bin) -> &Path {
        match b {
            Bin::Base => &self.progs[0],
            Bin::Default => &self.progs[1],
            Bin::OnDemand => &self.progs[2],
        }
    }
    /// The environment of a read of row `r`: with FASTSECRETS_TRACE=1 when `trace`, without
    /// the store name when `store` is false. Checked by the isolation guard every time.
    fn env(&self, r: &Row, trace: bool, store: bool) -> Env {
        let [d, k, st] = names(r.bin);
        let mut e: Env = vec![("PATH", "/usr/bin:/bin".into()), ("HOME", self.home.clone().into())];
        if store {
            e.push((d, self.store_dir(r.n).into()));
        }
        e.push((k, "/dev/stdin".into()));
        e.push((st, self.state(r.n).into()));
        if r.var {
            e.push((CF_VAR, self.cf.clone()));
        }
        if trace {
            e.push(("FASTSECRETS_TRACE", "1".into()));
        }
        guard_env(&e, &self.root, &self.real_home);
        e
    }
    /// The environment of a request straight to a helper.
    fn helper_env(&self) -> Env {
        let e: Env = vec![("PATH", "/usr/bin:/bin".into()), ("HOME", self.home.clone().into())];
        guard_env(&e, &self.root, &self.real_home);
        e
    }
    /// A path for results.txt: `<run>/...`.
    fn shown(&self, t: &str) -> String {
        let root = self.root.display().to_string();
        t.replace(&format!("/private{root}"), "<run>").replace(&root, "<run>")
    }
}

/// Ends every helper of the "on" rows and removes the run root, on any exit but a signal.
struct Guard {
    root: PathBuf,
    runs: Vec<PathBuf>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        for r in &self.runs {
            kill_for(r);
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

// ---- the helper that stays running (rows 4, 6, 8, 10) -----------------------------------

/// What one "on" row saw, per phase.
#[derive(Default)]
struct Served {
    pid: Option<i32>,
    fallback_blocks: [u32; 2],
    changes: [u32; 2],
    proofs: Vec<String>,
    proofs_failed: [u32; 2],
}

impl Served {
    fn clean(&self) -> bool {
        self.fallback_blocks == [0, 0] && self.changes == [0, 0] && self.proofs_failed == [0, 0]
    }
    fn label(&self) -> String {
        if self.clean() {
            "served".into()
        } else {
            format!(
                "not served: does not count ({} blocks with a fallback, {} helper changes, {} positive proofs failed)",
                self.fallback_blocks.iter().sum::<u32>(),
                self.changes.iter().sum::<u32>(),
                self.proofs_failed.iter().sum::<u32>()
            )
        }
    }
}

fn sock_of(run: &Run, n: u8, version: &str) -> PathBuf {
    run.run_dir(n).join(format!("chip-{version}.sock"))
}

fn is_socket(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// Waits (bounded, 5 s) until a helper of this `run` folder is alive and has handled a whole
/// empty, so declined, request (chip_common's `wait_serving`).
fn wait_serving(run_dir: &Path, sock: &Path) -> bool {
    for _ in 0..500 {
        if is_socket(sock) {
            if let Ok(mut c) = UnixStream::connect(sock) {
                let _ = c.set_read_timeout(Some(Duration::from_secs(4)));
                let _ = c.shutdown(Shutdown::Write);
                let mut out = Vec::new();
                if c.read_to_end(&mut out).is_ok() && out.is_empty() && !helper_pids(run_dir).is_empty() {
                    return true;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Ends the helper of a `run` folder with the exit request (kind 8), then `kill_for` as the
/// backstop. True when none is left.
fn end_helper(run_dir: &Path, sock: &Path) -> bool {
    let pids = helper_pids(run_dir);
    if is_socket(sock) {
        if let Ok(mut c) = UnixStream::connect(sock) {
            let _ = c.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = c.write_all(b"FSC1\x08");
            let _ = c.shutdown(Shutdown::Write);
            let mut out = Vec::new();
            let _ = c.read_to_end(&mut out);
        }
    }
    for pid in pids {
        wait_gone(pid, Duration::from_secs(2));
    }
    kill_for(run_dir);
    helper_pids(run_dir).is_empty()
}

/// The positive proof: one untimed traced read whose trace shows `served: read`
/// (src/chipread.rs) and no helper start (`chip helper start`, src/chip_macos.rs).
fn served_proof(run: &Run, r: &Row, key: &[u8]) -> Result<(), String> {
    let o = checked(run.prog(r.bin), &run.env(r, true, true), &run.root, key);
    if o.status.code() != Some(0) {
        return Err(format!("exit {}", code(o.status)));
    }
    if o.stdout != VALUE {
        return Err("other bytes".into());
    }
    let err = s(&o.stderr);
    let trace = |p: &str| err.lines().any(|l| l.starts_with("trace: ") && l.ends_with(&format!("] {p}")));
    match (trace("served: read"), trace("chip helper start")) {
        (true, false) => Ok(()),
        (served, started) => Err(format!("served: read {served}, helper start {started}")),
    }
}

/// The checks at a block boundary: the same single helper, and no `last-fallback`.
fn check_block(run: &Run, n: u8, sv: &mut Served, phase: usize) {
    let now = helper_pids(&run.run_dir(n));
    if now.len() != 1 || Some(now[0]) != sv.pid {
        sv.changes[phase] += 1;
        sv.pid = (now.len() == 1).then(|| now[0]);
    }
    let lf = run.run_dir(n).join("last-fallback");
    if std::fs::symlink_metadata(&lf).is_ok() {
        sv.fallback_blocks[phase] += 1;
        let _ = std::fs::remove_file(&lf);
    }
}

fn proofs(run: &Run, sv: &mut BTreeMap<u8, Served>, keys: &Keys, phase: usize, when: &str) {
    for (&n, s) in sv.iter_mut() {
        if !in_phase(row(n), phase) {
            continue;
        }
        let what = match served_proof(run, row(n), keys.get(Key::PqChip)) {
            Ok(()) => "served: read, no helper start".to_string(),
            Err(why) => {
                s.proofs_failed[phase] += 1;
                format!("FAILED ({why})")
            }
        };
        println!("row {n}: positive proof, {when} the phase {}: {what}", PHASES[phase]);
        s.proofs.push(format!("row {n}, {when} the phase {}: {what}", PHASES[phase]));
    }
}

// The break-it hook exists only in the test-keys build.
#[cfg(feature = "insecure-test-keys-never-ship")]
fn break_hook() -> bool {
    std::env::var("FASTSECRETS_SPEED_BREAK").as_deref() == Ok("kill-row-4-helper")
}
#[cfg(not(feature = "insecure-test-keys-never-ship"))]
fn break_hook() -> bool {
    false
}

// ---- keys and stores, in memory -----------------------------------------------------------

struct Keys {
    classic: Zeroizing<Vec<u8>>,
    pq_chip: Zeroizing<Vec<u8>>,
    pq_file: Zeroizing<Vec<u8>>,
}

impl Keys {
    fn get(&self, k: Key) -> &[u8] {
        match k {
            Key::Classic => &self.classic,
            Key::PqChip => &self.pq_chip,
            Key::PqFile => &self.pq_file,
        }
    }
}

/// The request straight to the default prefix's helper, `FSC1\x02`: the one key request.
fn request_key(run: &Run, helper: &Path) -> Zeroizing<Vec<u8>> {
    let mut c = Command::new(helper);
    c.env_clear().current_dir(&run.root).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    for (k, v) in run.helper_env() {
        c.env(k, v);
    }
    let mut c = c.spawn().expect("start the helper");
    c.stdin.take().unwrap().write_all(b"FSC1\x02").expect("the key request");
    let mut out = Zeroizing::new(Vec::new());
    c.stdout.take().unwrap().read_to_end(&mut out).expect("the helper's answer");
    let st = c.wait().expect("wait for the helper");
    assert_eq!(st.code(), Some(0), "the key request: the helper failed");
    out
}

/// 0.6.0's key file for its classic chip key, made from a P-256 blob and its public key (the
/// P-256 half of the key the helper made), as the spike's `bench.py` builds it (`ident`):
/// the plugin's form of the blob.
fn classic_identity(blob: &[u8], public: &[u8]) -> Zeroizing<Vec<u8>> {
    let x963: [u8; 65] = public.try_into().expect("a 65-byte P-256 public key");
    let pub33 = fastsecrets::p256tag::compress(&x963).expect("an uncompressed point");
    let recipient = fastsecrets::bech32::encode("age1tag", &pub33);
    let lower = Zeroizing::new(fastsecrets::bech32::encode("age-plugin-se-", blob));
    let line = Zeroizing::new(lower.to_ascii_uppercase());
    let mut t = Zeroizing::new(Vec::new());
    t.extend_from_slice(format!("# created: plan T16 harness\n# access control: none\n# public key: {recipient}\n").as_bytes());
    t.extend_from_slice(line.as_bytes());
    t.push(b'\n');
    t
}

/// A software P-256 key, made in memory.
fn soft_key() -> p256::SecretKey {
    loop {
        let mut b = Zeroizing::new([0u8; 32]);
        fastsecrets::util::random_bytes(&mut b[..]);
        if let Ok(k) = p256::SecretKey::from_slice(&b[..]) {
            return k;
        }
    }
}

fn x963_of(k: &p256::SecretKey) -> [u8; 65] {
    k.public_key().to_sec1_point(false).as_bytes().try_into().unwrap()
}

fn ecdh(sk: &p256::SecretKey, peer: &p256::PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = (peer.to_projective() * *sk.to_nonzero_scalar()).to_affine().to_sec1_point(false);
    Zeroizing::new(shared.x().unwrap().as_slice().try_into().unwrap())
}

/// 0.6.0's tag rule for `p256tag` (v0.6.0 src/p256tag.rs `stanza_tag`, lines 130 and 131):
/// `HKDF-Extract(salt = label, ikm = share || SHA256(pub33)[0..4])[0..4]`.
fn tag_v1(share: &[u8], pub33: &[u8; 33]) -> [u8; 4] {
    let rh = fastsecrets::util::sha256(pub33);
    let mut ikm = share.to_vec();
    ikm.extend_from_slice(&rh[..4]);
    let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(P256TAG_LABEL), &ikm);
    prk[..4].try_into().unwrap()
}

/// The HPKE base-mode key and nonce for DHKEM(P-256), as `p256tag::unwrap_body` derives them
/// on the reader's side.
fn hpke_key(dh: &[u8; 32], share: &[u8; 65], pk: &[u8; 65], info: &[u8]) -> (Zeroizing<[u8; 32]>, [u8; 12]) {
    use fastsecrets::p256tag::{labeled_expand, labeled_extract};
    let eae = labeled_extract(KEM_SUITE, b"", b"eae_prk", dh);
    let mut ctx = share.to_vec();
    ctx.extend_from_slice(pk);
    let mut shared = Zeroizing::new([0u8; 32]);
    labeled_expand(KEM_SUITE, &eae, b"shared_secret", &ctx, &mut shared[..]);
    let psk_id_hash = labeled_extract(HPKE_SUITE, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE, b"", b"info_hash", info);
    let mut ks = vec![0u8];
    ks.extend_from_slice(&psk_id_hash[..]);
    ks.extend_from_slice(&info_hash[..]);
    let secret = labeled_extract(HPKE_SUITE, &shared[..], b"secret", b"");
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    labeled_expand(HPKE_SUITE, &secret, b"key", &ks, &mut key[..]);
    labeled_expand(HPKE_SUITE, &secret, b"base_nonce", &ks, &mut nonce);
    (key, nonce)
}

/// A classic chip recipient as 0.6.0 reads it: one `p256tag` entry, the sender side of
/// `p256tag::unwrap_body`. The age crate cannot write one here (`age::tag` needs a feature
/// the repository does not turn on).
struct P256Tag {
    x963: [u8; 65],
    pub33: [u8; 33],
}

impl P256Tag {
    fn new(x963: &[u8]) -> P256Tag {
        let x963: [u8; 65] = x963.try_into().expect("a 65-byte P-256 public key");
        P256Tag { x963, pub33: fastsecrets::p256tag::compress(&x963).expect("an uncompressed point") }
    }
}

impl age::Recipient for P256Tag {
    fn wrap_file_key(&self, file_key: &FileKey) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let e = soft_key();
        let share = x963_of(&e);
        let peer = p256::PublicKey::from_sec1_bytes(&self.x963).expect("a point on P-256");
        let dh = ecdh(&e, &peer);
        let (key, nonce) = hpke_key(&dh, &share, &self.x963, P256TAG_LABEL);
        let mut body = Zeroizing::new(file_key.expose_secret().to_vec());
        let mac = ChaCha20Poly1305::new((&*key).into())
            .encrypt_inout_detached((&nonce).into(), b"", (&mut body[..]).into())
            .expect("seal");
        let mut out = body.to_vec();
        out.extend_from_slice(&mac[..]);
        let args = vec![B64.encode(tag_v1(&share, &self.pub33)), B64.encode(share)];
        Ok((vec![Stanza { tag: P256TAG.into(), args, body: out }], HashSet::new()))
    }
}

/// The software key's side of a `p256tag` entry: only an entry whose tag is this key's
/// opens, through `p256tag::unwrap_body`.
struct SoftTag {
    sk: p256::SecretKey,
    x963: [u8; 65],
    pub33: [u8; 33],
    opened: Cell<usize>,
}

impl SoftTag {
    fn new(sk: &p256::SecretKey) -> SoftTag {
        let x963 = x963_of(sk);
        SoftTag { sk: sk.clone(), x963, pub33: fastsecrets::p256tag::compress(&x963).unwrap(), opened: Cell::new(0) }
    }
}

impl age::Identity for SoftTag {
    fn unwrap_stanza(&self, st: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        if st.tag != P256TAG || st.args.len() != 2 {
            return None;
        }
        let tag = B64.decode(&st.args[0]).ok()?;
        let share = B64.decode(&st.args[1]).ok()?;
        if tag[..] != tag_v1(&share, &self.pub33) {
            return None;
        }
        let peer = p256::PublicKey::from_sec1_bytes(&share).ok()?;
        let dh = ecdh(&self.sk, &peer);
        let fk = fastsecrets::p256tag::unwrap_body(&dh, &share, &self.x963, &st.body, P256TAG_LABEL)?;
        self.opened.set(self.opened.get() + 1);
        Some(Ok(FileKey::init_with_mut(|k| k.copy_from_slice(&fk[..]))))
    }
}

/// Opens a 0.6.0 chip store with the software key's entry alone, through the age crate (which
/// checks the header's MAC and the payload): the plain text, and how many entries opened.
fn open_soft_entry(file: &[u8], soft: &p256::SecretKey) -> Result<Zeroizing<Vec<u8>>, String> {
    let id = SoftTag::new(soft);
    let d = age::Decryptor::new_buffered(file).map_err(|_| "the header does not parse")?;
    let mut r = d.decrypt(std::iter::once(&id as &dyn age::Identity)).map_err(|_| "no entry opened, or the MAC failed")?;
    let mut out = Zeroizing::new(Vec::new());
    r.read_to_end(&mut out).map_err(|_| "the payload did not open")?;
    if id.opened.get() != 1 {
        return Err(format!("{} entries opened", id.opened.get()));
    }
    Ok(out)
}

/// 0.6.0's tag rule against Go age 1.3.2: the tag of tests/fixtures/p256tag-go-age-1.3.2.age,
/// recomputed from its share and its `.recipient`.
fn prove_fixture_tag() -> Result<(), String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let file = std::fs::read(dir.join("p256tag-go-age-1.3.2.age")).map_err(|_| "no fixture")?;
    let rec = std::fs::read_to_string(dir.join("p256tag-go-age-1.3.2.recipient")).map_err(|_| "no .recipient")?;
    let (hrp, p) = fastsecrets::bech32::decode(rec.trim()).ok_or("the .recipient does not decode")?;
    let pub33: [u8; 33] = p.try_into().map_err(|_| "not a 33-byte point")?;
    if hrp != "age1tag" {
        return Err("not an age1tag recipient".into());
    }
    let line = file.split(|&b| b == b'\n').find(|l| l.starts_with(b"-> p256tag ")).ok_or("no p256tag entry")?;
    let parts: Vec<&str> = std::str::from_utf8(line).map_err(|_| "not text")?.split(' ').collect();
    let (tag, share) = match parts[..] {
        [_, _, t, sh] => (B64.decode(t).map_err(|_| "tag")?, B64.decode(sh).map_err(|_| "share")?),
        _ => return Err("not two arguments".into()),
    };
    if tag[..] == tag_v1(&share, &pub33) {
        Ok(())
    } else {
        Err("the recomputed tag differs from the file's".into())
    }
}

fn encrypt(recipients: &[&dyn age::Recipient], plain: &[u8]) -> Vec<u8> {
    let enc = age::Encryptor::with_recipients(recipients.iter().copied()).expect("compatible recipients");
    let mut out = Vec::new();
    let mut w = enc.wrap_output(&mut out).expect("wrap");
    w.write_all(plain).expect("write");
    w.finish().expect("finish");
    out
}

// ---- numbers -------------------------------------------------------------------------------

/// Nearest rank, as bench.py lines 66 to 68: `int(p / 100 * n + 0.999999) - 1`, at least 0.
fn pct(sorted: &[f64], p: f64) -> f64 {
    let i = (p / 100.0 * sorted.len() as f64 + 0.999_999) as usize;
    sorted[i.saturating_sub(1).min(sorted.len() - 1)]
}

struct Stats {
    n: usize,
    p50: f64,
    p5: f64,
    p95: f64,
    p99: f64,
    mean: f64,
}

fn stats(ms: &[f64]) -> Option<Stats> {
    if ms.is_empty() {
        return None;
    }
    let mut v = ms.to_vec();
    v.sort_by(f64::total_cmp);
    Some(Stats {
        n: v.len(),
        p50: pct(&v, 50.0),
        p5: pct(&v, 5.0),
        p95: pct(&v, 95.0),
        p99: pct(&v, 99.0),
        mean: v.iter().sum::<f64>() / v.len() as f64,
    })
}

/// A row's p50 in ms, and how many failed reads were left out of it.
#[derive(Clone, Debug)]
struct P50 {
    ms: f64,
    left_out: u32,
}

/// A gate input: a row's p50, or why the row gives no verdict.
type Input = Result<P50, String>;

fn failed_reads(n: u32) -> String {
    format!("{n} failed read{}", if n == 1 { "" } else { "s" })
}

/// What a row gives the gate. No verdict for a reason in `not_valid` (skipped, busy, not
/// served, a run that is not valid), when more than 1% of the reads taken failed, or when
/// fewer reads succeeded than `min`, the plan's minimum (the defaults take 306 and 156, so
/// a rare failed read still leaves the minimum). Otherwise the p50 of the reads that
/// succeeded, the failed ones (at most 1%) left out.
fn judge(ms: &[f64], fails: u32, min: usize, not_valid: Option<String>) -> Input {
    if let Some(why) = not_valid {
        return Err(why);
    }
    let taken = ms.len() + fails as usize;
    if fails as usize * 100 > taken {
        return Err(format!("{} of {taken}, above 1%", failed_reads(fails)));
    }
    if ms.len() < min {
        return Err("n below the plan's minimum".into());
    }
    stats(ms).map(|st| P50 { ms: st.p50, left_out: fails }).ok_or_else(|| "no reads".into())
}

/// Whole microseconds, so a gap of exactly the limit is at the limit.
fn us(ms: f64) -> i64 {
    (ms * 1000.0).round() as i64
}

/// The failed reads left out of the rows of a gate line, if any: ` (row 1: 2 failed reads
/// left out)`.
fn left_out(rows: &[(u8, &P50)]) -> String {
    let parts: Vec<String> =
        rows.iter().filter(|(_, p)| p.left_out > 0).map(|(n, p)| format!("row {n}: {} left out", failed_reads(p.left_out))).collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join("; "))
    }
}

/// `p50(a) - p50(b)` against `limit` ms: `within` when at most the limit, `above` past it.
fn gap_line(what: &str, a: (u8, &Input), b: (u8, &Input), limit: f64, within: &str, above: &str) -> String {
    match (a.1, b.1) {
        (Err(why), _) => format!("{what}: row {} is not valid ({why}): no verdict", a.0),
        (_, Err(why)) => format!("{what}: row {} is not valid ({why}): no verdict", b.0),
        (Ok(x), Ok(y)) => {
            let gap = us(x.ms) - us(y.ms);
            let verdict = if gap <= us(limit) { within } else { above };
            let note = left_out(&[(a.0, x), (b.0, y)]);
            format!("{what}: row {} p50 minus row {} p50 = {:.2} ms (limit {limit:.1} ms): {verdict}{note}", a.0, b.0, gap as f64 / 1000.0)
        }
    }
}

/// `p50(a)` under `limit` ms.
fn under_line(what: &str, a: (u8, &Input), limit: f64) -> String {
    match a.1 {
        Err(why) => format!("{what}: row {} is not valid ({why}): no verdict", a.0),
        Ok(x) => {
            let verdict = if us(x.ms) < us(limit) { "meets" } else { "does not meet" };
            format!("{what}: row {} p50 = {:.2} ms (under {limit:.0} ms): {verdict}{}", a.0, x.ms, left_out(&[(a.0, x)]))
        }
    }
}

/// Every gate line. `inputs(phase, row)` gives a row's input; `test_mode` puts "no baseline
/// in test mode" in place of the chip lines (rows 1 and 2 are not timed there).
fn gate_lines(inputs: &dyn Fn(usize, u8) -> Input, test_mode: bool) -> Vec<String> {
    let mut out = Vec::new();
    let chip = [
        ("gate, chip, back to back, default build", 0, 4u8, "meets", "does not meet"),
        ("gate, chip, back to back, on-demand build", 0, 8, "meets", "does not meet"),
        ("after rest, chip, default build (recorded)", 1, 4, "within 4.0 ms", "goes to the owner"),
        ("after rest, chip, on-demand build (recorded)", 1, 8, "within 4.0 ms", "goes to the owner"),
        ("back to back, chip, per-read, default build (recorded only)", 0, 3, "within 4.0 ms", "above 4.0 ms"),
        ("back to back, chip, per-read, on-demand build (recorded only)", 0, 7, "within 4.0 ms", "above 4.0 ms"),
        ("after rest, chip, per-read, default build (recorded only)", 1, 3, "within 4.0 ms", "above 4.0 ms"),
        ("after rest, chip, per-read, on-demand build (recorded only)", 1, 7, "within 4.0 ms", "above 4.0 ms"),
    ];
    for (what, phase, a, within, above) in chip {
        if test_mode {
            out.push(format!("{what}: row {a} against row 1: no baseline in test mode"));
        } else {
            out.push(gap_line(what, (a, &inputs(phase, a)), (1, &inputs(phase, 1)), 4.0, within, above));
        }
    }
    out.push(gap_line("gate, file key, back to back", (12, &inputs(0, 12)), (11, &inputs(0, 11)), 1.0, "meets", "does not meet"));
    out.push(under_line("gate, file key, back to back", (12, &inputs(0, 12)), 10.0));
    out
}

/// A small fixed-seed generator for the row orders (xorshift64): back to back from seed
/// SEED + 1 (`b2b_orders`), after rest from seed SEED.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
    }
}

/// The back-to-back row order of each of the six rounds (indexes into ROWS), each round
/// shuffled anew from the round before.
fn b2b_orders() -> Vec<Vec<usize>> {
    let mut rng = Rng(SEED + 1);
    let mut order: Vec<usize> = (0..ROWS.len()).collect();
    (0..6)
        .map(|_| {
            rng.shuffle(&mut order);
            order.clone()
        })
        .collect()
}

fn load1() -> f64 {
    let mut l = [0f64; 3];
    // SAFETY: a valid buffer of 3.
    unsafe { libc::getloadavg(l.as_mut_ptr(), 3) };
    l[0]
}

/// `text` with `w` replaced by `<redacted>` where it is a whole word (a user or host name
/// inside another word, as "lab" in "label", is not one), and whether it was there.
fn redact_word(text: &str, w: &str) -> (String, bool) {
    if w.len() < 3 {
        return (text.to_string(), false);
    }
    let edge = |c: Option<char>| c.is_none_or(|c| !c.is_ascii_alphanumeric());
    let (mut out, mut last, mut hit) = (String::new(), 0, false);
    for (i, _) in text.match_indices(w) {
        if edge(text[..i].chars().next_back()) && edge(text[i + w.len()..].chars().next()) {
            out.push_str(&text[last..i]);
            out.push_str("<redacted>");
            last = i + w.len();
            hit = true;
        }
    }
    out.push_str(&text[last..]);
    (out, hit)
}

/// `text` with each path that starts with `start` replaced, to its end (a space, a quote, a
/// bracket or a comma), by `<redacted>`, and whether there was one.
fn redact_path(text: &str, start: &str) -> (String, bool) {
    if start.len() < 2 {
        return (text.to_string(), false);
    }
    let (mut out, mut rest, mut hit) = (String::new(), text, false);
    while let Some(i) = rest.find(start) {
        out.push_str(&rest[..i]);
        out.push_str("<redacted>");
        let tail = &rest[i..];
        let end = tail.find(|c: char| c.is_whitespace() || "'\"(),".contains(c)).unwrap_or(tail.len());
        rest = &tail[end..];
        hit = true;
    }
    out.push_str(rest);
    (out, hit)
}

// ---- the harness ------------------------------------------------------------------------

#[derive(Default)]
struct Cell2 {
    ms: Vec<f64>,
    fails: u32,
}

impl Cell2 {
    fn taken(&self) -> usize {
        self.ms.len() + self.fails as usize
    }
}

/// raw.csv, written as the reads are taken. A failed write is noted, never fatal: the
/// numbers are still in memory for results.txt.
struct RawCsv {
    w: std::io::BufWriter<std::fs::File>,
    failed: bool,
}

impl RawCsv {
    fn line(&mut self, l: &str) {
        if writeln!(self.w, "{l}").is_err() {
            self.failed = true;
        }
    }
    fn flush(&mut self) {
        if self.w.flush().is_err() {
            self.failed = true;
        }
    }
}

fn hash_of(p: &Path) -> String {
    std::fs::read(p).map(|b| fastsecrets::util::hex(&fastsecrets::util::sha256(&b))).unwrap_or_else(|_| "cannot be read".into())
}

#[test]
#[ignore = "times chip reads for minutes, and in real mode makes 2 Secure Enclave keys: see the header"]
fn chip_read_speed() {
    let test_mode = cfg!(feature = "insecure-test-keys-never-ship");
    let mode = if test_mode { "test keys" } else { "real chip" };
    println!("chip_speed: mode {mode}");

    // Inputs: each one required, every path absolute; the prefixes and the baseline are used
    // by their canonical paths from here on. A missing or wrong one fails the run here.
    let pd = load_prefix("FASTSECRETS_SPEED_PREFIX_DEFAULT");
    let po = load_prefix("FASTSECRETS_SPEED_PREFIX_ONDEMAND");
    let base = need_canon("FASTSECRETS_SPEED_BASELINE");
    assert!(base.is_file(), "FASTSECRETS_SPEED_BASELINE: not a file");
    let out_given = need_abs("FASTSECRETS_SPEED_OUT");
    if !test_mode {
        assert_eq!(
            std::env::var("FASTSECRETS_SPEED_REAL_CHIP").as_deref(),
            Ok(OWNER_SAID_YES),
            "real mode makes 2 Secure Enclave keys: it runs only with FASTSECRETS_SPEED_REAL_CHIP={OWNER_SAID_YES}, set only with the machine owner's say-so"
        );
    }
    let n_in = number("FASTSECRETS_SPEED_N", DEFAULT_N[0], false);
    let rest_n_in = number("FASTSECRETS_SPEED_REST_N", DEFAULT_N[1], false);
    let rest_ms = number("FASTSECRETS_SPEED_REST_MS", 2000, true);
    if !test_mode {
        assert!(
            n_in >= DEFAULT_N[0] && rest_n_in >= DEFAULT_N[1] && rest_ms >= 2000,
            "real mode: FASTSECRETS_SPEED_N {n_in} (at least 306), FASTSECRETS_SPEED_REST_N {rest_n_in} (at least 156), FASTSECRETS_SPEED_REST_MS {rest_ms} (at least 2000): below the plan with room for 1% failed reads, refused before anything starts"
        );
    }
    let n = round6(n_in as usize);
    let rest_n = round6(rest_n_in as usize);
    assert_eq!(pd.version, po.version, "the two prefixes hold different version folders");
    let version = pd.version.clone();

    // The mode check, before anything starts.
    for (what, path, mark) in [
        ("the default prefix's binary", &pd.bin, MARK_BIN),
        ("the default prefix's helper", &pd.helper, MARK_HELPER),
        ("the on-demand prefix's binary", &po.bin, MARK_BIN),
        ("the on-demand prefix's helper", &po.helper, MARK_HELPER),
    ] {
        let has = holds(path, mark);
        if test_mode {
            assert!(has, "test mode: {what} lacks its test marker {}: refused before anything starts", s(mark));
        } else {
            assert!(!has, "real mode: {what} holds the test marker {}: refused before anything starts", s(mark));
        }
    }
    for mark in [MARK_BIN, MARK_HELPER] {
        assert!(!holds(&base, mark), "the baseline holds the test marker {}: it is not a 0.6.0 release binary", s(mark));
    }
    println!("mode check: every file as {mode} needs it");

    // The variable, from this process's environment at exec.
    let cf = CF_AT_EXEC.get().cloned().flatten().filter(|v| !v.is_empty()).map(OsString::from_vec).unwrap_or_else(|| {
        panic!("{CF_VAR} is not in this test's environment: the rows marked set copy it from there (start the run from a login shell)")
    });

    // The output folder, written to now, so a run never fails at its end for want of it:
    // results.txt says "not finished" until the end, raw.csv gets each read as it is taken.
    std::fs::create_dir_all(&out_given).unwrap_or_else(|_| panic!("FASTSECRETS_SPEED_OUT: cannot make the folder"));
    let out = std::fs::canonicalize(&out_given).expect("FASTSECRETS_SPEED_OUT: its canonical path");
    std::fs::write(
        out.join("results.txt"),
        "fastsecrets chip-read timing, plan T16: started, not finished (a run that stops early leaves this line; raw.csv holds what it measured)\n",
    )
    .unwrap_or_else(|_| panic!("FASTSECRETS_SPEED_OUT: cannot write results.txt there"));
    let csv_file = std::fs::File::create(out.join("raw.csv")).unwrap_or_else(|_| panic!("FASTSECRETS_SPEED_OUT: cannot write raw.csv there"));
    let mut raw = RawCsv { w: std::io::BufWriter::new(csv_file), failed: false };
    raw.line("row,phase,round,read,ms,exit");
    raw.flush();
    assert!(!raw.failed, "FASTSECRETS_SPEED_OUT: cannot write raw.csv there");
    println!("output: results.txt and raw.csv written to in FASTSECRETS_SPEED_OUT");

    // The machine and the baseline, taken now.
    let machine = format!("{}, {}", tool_out("/usr/sbin/sysctl", &["-n", "hw.model"]), tool_out("/usr/sbin/sysctl", &["-n", "machdep.cpu.brand_string"]));
    let macos = tool_out("/usr/bin/sw_vers", &[]);
    let base_hash = hash_of(&base);

    // The run root, and the guard that ends the helpers and removes it. Folder r0 is for the
    // test-mode 0.6.0 probe, rN for row N.
    let root = mkdtemp_tmp();
    let on_rows: Vec<u8> = ROWS.iter().filter(|r| on(r)).map(|r| r.n).collect();
    let off_rows: Vec<u8> = ROWS.iter().filter(|r| r.on == Some(false)).map(|r| r.n).collect();
    let (user, real_home) = me();
    let run = Run {
        home: root.join("home"),
        cf,
        progs: [base.clone(), pd.bin.clone(), po.bin.clone()],
        real_home,
        root: root.clone(),
    };
    // Every row's run folder: an off row that started a helper against its marker is ended too.
    let _guard = Guard { root: root.clone(), runs: ROWS.iter().map(|r| run.run_dir(r.n)).collect() };
    std::fs::create_dir(&run.home).unwrap();
    let probe = Row { n: 0, ..*row(1) };
    for r in ROWS.iter().chain([&probe]) {
        std::fs::create_dir_all(run.store_dir(r.n).join("store")).unwrap();
        std::fs::write(run.store_dir(r.n).join("format"), "1\n").unwrap(); // plan D9
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(run.state(r.n)).unwrap();
        if r.on == Some(false) {
            // As `chip-helper off` leaves it: the off marker, never the command. An "on" row
            // has none, the default.
            std::fs::write(run.state(r.n).join("chip-helper.off"), b"").unwrap();
        }
    }
    // The isolation guard on every environment, before the first start.
    for r in ROWS.iter().chain([&probe]) {
        for (trace, store) in [(false, true), (true, true), (false, false)] {
            run.env(r, trace, store);
        }
    }
    run.helper_env();
    let load_run = load1();

    // What needs no chip key runs before the key request, so a failure here makes no key.
    let mut proof_lines = Vec::new();
    prove_fixture_tag().unwrap_or_else(|why| panic!("0.6.0's tag rule against tests/fixtures/p256tag-go-age-1.3.2.age: {why}"));
    proof_lines.push("the tag of tests/fixtures/p256tag-go-age-1.3.2.age, recomputed from its share and its .recipient with the harness's tag rule: equal".to_string());
    let (stand_in, other) = (soft_key(), soft_key());
    let two_soft = encrypt(&[&P256Tag::new(&x963_of(&stand_in)), &P256Tag::new(&x963_of(&other))], PLAIN);
    match open_soft_entry(&two_soft, &other) {
        Ok(p) if p[..] == *PLAIN => proof_lines.push("a 0.6.0 chip store written as rows 1 and 2's, to two software keys: its second entry opens with p256tag::unwrap_body and that key's scalar, and the age crate reads the file with that file key: ok".to_string()),
        Ok(_) => panic!("0.6.0 chip store: the software entry opened to other bytes"),
        Err(why) => panic!("0.6.0 chip store: the software entry: {why}"),
    }

    // The file key: its store (rows 11 to 13), the reads with the store name removed, and the
    // checked reads of rows 11 to 13.
    let (file_key, file_rec) = fastsecrets::pq::generate_key();
    let (_, recovery) = fastsecrets::pq::generate_key();
    let pq_file = Zeroizing::new(file_key.as_bytes().to_vec());
    drop(file_key);
    assert!(pq_file.len() <= PIPE_SAFE, "the post-quantum file key file is larger than a pipe takes unread");
    let r_file: age::pq::Recipient = file_rec.parse().expect("the file key's recipient");
    let r_rec: age::pq::Recipient = recovery.parse().expect("the recovery recipient");
    let file_store = encrypt(&[&r_file, &r_rec], PLAIN);
    for r in ROWS.iter().filter(|r| r.key == Key::PqFile) {
        std::fs::write(run.store_dir(r.n).join("store").join(SCOPE), &file_store).unwrap();
    }
    for n in [11u8, 12, 13] {
        let r = row(n);
        let o = checked(run.prog(r.bin), &run.env(r, false, false), &run.root, &pq_file);
        assert!(o.status.code() != Some(0) && o.stdout.is_empty(), "the {} read a store with its store name removed", bin_label(r.bin));
    }
    let defaults = [run.home.join(".fastsecrets"), run.home.join(".config/fastsecrets")];
    let no_default_store = || defaults.iter().all(|p| std::fs::symlink_metadata(p).is_err());
    assert!(no_default_store(), "a store at a default path under the temp HOME");
    println!("isolation: no binary reads a store without its store name");
    for n in [11u8, 12, 13] {
        let o = checked(run.prog(row(n).bin), &run.env(row(n), false, true), &run.root, &pq_file);
        assert_eq!(o.status.code(), Some(0), "row {n}: the checked read failed: {}", shown(&o.stderr));
        assert!(o.stdout == VALUE, "row {n}: the checked read gave other bytes");
    }
    println!("checked reads: rows 11 to 13 read the temp value");

    // Test mode: 0.6.0 with a classic identity must get as far as its Secure Enclave key load.
    // The blob is a software key's x963 private form (the public point, then the scalar), the
    // test-keys helper's layout; the store, to its public key, is in the probe folder r0.
    if test_mode {
        let sk = soft_key();
        let public = x963_of(&sk);
        let mut blob = Zeroizing::new(public.to_vec());
        blob.extend_from_slice(&sk.to_bytes()[..]);
        let ident = classic_identity(&blob, &public);
        let store = encrypt(&[&P256Tag::new(&public), &P256Tag::new(&x963_of(&soft_key()))], PLAIN);
        std::fs::write(run.store_dir(probe.n).join("store").join(SCOPE), &store).unwrap();
        let o = checked(run.prog(Bin::Base), &run.env(&probe, false, true), &run.root, &ident);
        let err = s(&o.stderr);
        let line = err.lines().find(|l| l.contains("Secure Enclave key load or public key check failed"));
        assert!(o.status.code() == Some(1) && o.stdout.is_empty(), "the baseline with the classic identity: exit {}, {} bytes out", code(o.status), o.stdout.len());
        let line = line.unwrap_or_else(|| panic!("the baseline with the classic identity did not stop at the Secure Enclave key load: {}", shown(&o.stderr)));
        proof_lines.push(format!(
            "0.6.0 with a classic identity whose blob has the test-keys helper's layout (a software key, made in memory) stops at the Secure Enclave key load (v0.6.0 src/p256tag.rs line 339: the key file parsed, the store was found and both p256tag entries passed 0.6.0's prepass): {}",
            run.shown(line)
        ));
    }
    for l in &proof_lines {
        println!("proof: {l}");
    }

    // The one key request. After it, only what needs the key.
    let answer = request_key(&run, &pd.helper);
    let made = parse_made(&answer, if test_mode { 2 } else { 1 });
    drop(answer);
    let count_line = if test_mode {
        "1 key request, to the test-keys helper: 2 software test keys, 0 Secure Enclave keys".to_string()
    } else {
        "1 key request: 2 Secure Enclave keys".to_string()
    };
    println!("{count_line}");

    // Keys and stores of rows 1 to 10, in memory; only the stores (a dummy value) go to disk.
    let keys = Keys {
        classic: classic_identity(&made.p256_blob, &made.p256_public),
        pq_chip: Zeroizing::new(made.key_file().as_bytes().to_vec()),
        pq_file,
    };
    for k in [Key::Classic, Key::PqChip] {
        assert!(keys.get(k).len() <= PIPE_SAFE, "the {} file is larger than a pipe takes unread", key_label(k));
    }
    let r_chip: age::tagpq::Recipient = made.recipient().parse().expect("the chip recipient");
    let soft = soft_key();
    let new_chip_store = encrypt(&[&r_chip, &r_rec], PLAIN);
    let old_chip_store = encrypt(&[&P256Tag::new(&made.p256_public), &P256Tag::new(&x963_of(&soft))], PLAIN);
    // The bytes rows 1 and 2 read: their software entry opens, as the probe's did.
    assert!(open_soft_entry(&old_chip_store, &soft).is_ok_and(|p| p[..] == *PLAIN), "0.6.0 chip store: the software entry does not open");
    for r in ROWS.iter().filter(|r| r.key != Key::PqFile) {
        let bytes = if r.key == Key::Classic { &old_chip_store } else { &new_chip_store };
        std::fs::write(run.store_dir(r.n).join("store").join(SCOPE), bytes).unwrap();
    }

    // The checked reads of rows 1 to 10, before any timing, rows 1 and 2 first.
    let skipped = |r: &Row| test_mode && r.key == Key::Classic;
    let skip_why = "skipped in test mode: a 0.6.0 chip read needs a real chip key (the 0.6.0 chip path is proved above)";
    for r in ROWS.iter().filter(|r| r.key != Key::PqFile) {
        if skipped(r) {
            println!("row {}: {skip_why}", r.n);
            continue;
        }
        let o = checked(run.prog(r.bin), &run.env(r, false, true), &run.root, keys.get(r.key));
        assert_eq!(o.status.code(), Some(0), "row {}: the checked read failed: {}", r.n, shown(&o.stderr));
        assert!(o.stdout == VALUE, "row {}: the checked read gave other bytes", r.n);
    }
    println!("checked reads: rows 1 to 10 read the temp value");
    // The off rows read per-read: their marker made the read start no helper and no `run`.
    for &n in &off_rows {
        assert!(std::fs::symlink_metadata(run.run_dir(n)).is_err(), "row {n}: the off marker is there, and a run folder was made");
        assert!(helper_pids(&run.run_dir(n)).is_empty(), "row {n}: the off marker is there, and a helper runs");
    }
    println!("off rows {off_rows:?}: no run folder and no helper after their checked reads");

    // The "on" rows: until the helper serves, 5 more reads, no `last-fallback`.
    let mut served: BTreeMap<u8, Served> = BTreeMap::new();
    for &n in &on_rows {
        let r = row(n);
        let sock = sock_of(&run, n, &version);
        assert!(wait_serving(&run.run_dir(n), &sock), "row {n}: no helper serves after the first read");
        for _ in 0..5 {
            let _ = checked(run.prog(r.bin), &run.env(r, false, true), &run.root, keys.get(r.key));
        }
        let _ = std::fs::remove_file(run.run_dir(n).join("last-fallback"));
        served.insert(n, Served::default());
    }

    let mut cells: Vec<Vec<Cell2>> = (0..2).map(|_| (0..13).map(|_| Cell2::default()).collect()).collect();
    let mut loads = [(0.0, 0.0); 2];
    let broke = break_hook();

    // Back to back: six rounds, each row one block per round, the row order shuffled anew
    // each round (a rotation would keep each row's predecessor).
    proofs(&run, &mut served, &keys, 0, "before");
    for (&n, sv) in served.iter_mut() {
        let p = helper_pids(&run.run_dir(n));
        sv.pid = (p.len() == 1).then(|| p[0]);
    }
    let per = n / 6;
    loads[0].0 = load1();
    for (round, order) in b2b_orders().iter().enumerate() {
        for &j in order {
            let r = &ROWS[j];
            if skipped(r) {
                continue;
            }
            for i in 0..per {
                if broke && r.n == 4 && round == 0 && i == per / 2 {
                    kill_for(&run.run_dir(4));
                    println!("break-it hook: row 4's helper killed in the middle of its first block");
                }
                let (ms, st) = timed(run.prog(r.bin), &run.env(r, false, true), &run.root, keys.get(r.key));
                raw.line(&format!("{},{},{round},{},{ms:.3},{st}", r.n, CSV_PHASES[0], round * per + i));
                let c = &mut cells[0][usize::from(r.n) - 1];
                if st == 0 {
                    c.ms.push(ms);
                } else {
                    c.fails += 1;
                }
            }
            raw.flush();
            if let Some(sv) = served.get_mut(&r.n) {
                check_block(&run, r.n, sv, 0);
            }
        }
    }
    loads[0].1 = load1();
    proofs(&run, &mut served, &keys, 0, "after");
    let mut helpers_left = Vec::new();
    for &n in &on_rows {
        if last_phase(row(n)) == 0 && !end_helper(&run.run_dir(n), &sock_of(&run, n, &version)) {
            helpers_left.push(n);
        }
    }
    println!("back to back: done");

    // After rest: one read per row per round, the order shuffled each round, six blocks.
    let mut order: Vec<u8> = REST_ROWS.iter().copied().filter(|&n| !skipped(row(n))).collect();
    for &n in &REST_ROWS {
        if skipped(row(n)) {
            println!("row {n}, after rest: {skip_why}");
        }
    }
    proofs(&run, &mut served, &keys, 1, "before");
    for (&n, sv) in served.iter_mut() {
        let p = helper_pids(&run.run_dir(n));
        sv.pid = (p.len() == 1).then(|| p[0]);
    }
    let mut rng = Rng(SEED);
    let block = rest_n / 6;
    loads[1].0 = load1();
    for round in 0..rest_n {
        rng.shuffle(&mut order);
        for &rn in &order {
            let r = row(rn);
            std::thread::sleep(Duration::from_millis(rest_ms));
            let (ms, st) = timed(run.prog(r.bin), &run.env(r, false, true), &run.root, keys.get(r.key));
            raw.line(&format!("{rn},{},{round},{round},{ms:.3},{st}", CSV_PHASES[1]));
            let c = &mut cells[1][usize::from(rn) - 1];
            if st == 0 {
                c.ms.push(ms);
            } else {
                c.fails += 1;
            }
        }
        raw.flush();
        if (round + 1) % block == 0 {
            for (&n, sv) in served.iter_mut() {
                if in_phase(row(n), 1) {
                    check_block(&run, n, sv, 1);
                }
            }
        }
    }
    loads[1].1 = load1();
    proofs(&run, &mut served, &keys, 1, "after");
    for &n in &on_rows {
        if last_phase(row(n)) == 1 && !end_helper(&run.run_dir(n), &sock_of(&run, n, &version)) {
            helpers_left.push(n);
        }
    }
    println!("after rest: done");
    let load_end = load1();
    raw.flush();

    // What makes the whole run not valid. Written to results.txt; the test fails after that.
    let mut run_invalid = Vec::new();
    if !helpers_left.is_empty() {
        run_invalid.push(format!("a helper of rows {helpers_left:?} was left running"));
    }
    if !no_default_store() {
        run_invalid.push("a store at a default path under the temp HOME".to_string());
    }
    let base_hash_end = hash_of(&base);
    if base_hash_end != base_hash {
        run_invalid.push("the baseline's hash changed during the run".to_string());
    }

    // The results.
    let busy = [loads[0].0 > 9.0 || loads[0].1 > 9.0, loads[1].0 > 9.0 || loads[1].1 > 9.0];
    let input = |phase: usize, rn: u8| -> Input {
        let r = row(rn);
        let c = &cells[phase][usize::from(rn) - 1];
        let not_valid = if skipped(r) {
            Some("skipped in test mode".to_string())
        } else if !run_invalid.is_empty() {
            Some("the run is not valid".to_string())
        } else if busy[phase] {
            Some("busy: does not count".to_string())
        } else if served.get(&rn).is_some_and(|sv| !sv.clean()) {
            Some("not served".to_string())
        } else {
            None
        };
        judge(&c.ms, c.fails, MIN_N[phase], not_valid)
    };
    let mut gates = gate_lines(&input, test_mode);
    for g in gates.iter_mut() {
        if test_mode {
            g.push_str(" [test keys: no number counts]");
        }
    }

    let mut t = String::new();
    let mut w = |l: &str| {
        t.push_str(l);
        t.push('\n');
    };
    w("fastsecrets chip-read timing, plan T16 (tests/chip_speed.rs)");
    w("");
    w(&format!("mode: {mode}{}", if test_mode { ": no number counts (the test-keys builds, software keys, no chip key)" } else { "" }));
    if run_invalid.is_empty() {
        w("run: valid");
    } else {
        w(&format!("run: NOT VALID: {} (no gate line gives a verdict)", run_invalid.join("; ")));
    }
    if broke {
        w("break-it hook: row 4's helper was killed in the middle of its first block, on purpose");
    }
    w(&format!("machine: {machine}"));
    w(&format!("macOS: {macos}"));
    w(&format!("{CF_VAR}: present in the harness's environment; given to rows 1 3 4 7 8 11 12 13 (set), left out of rows 2 5 6 9 10 (missing); its value is never written"));
    w(&format!("keys: {count_line}"));
    w("store: one secret in one scope file per row (<run>/rN/dir/store/t16.env.age), two entries each:");
    w("  rows 3 to 10: the post-quantum chip key, then an age1pq1 recovery recipient (the age crate)");
    w("  rows 11 to 13: the post-quantum file key, then the same age1pq1 recovery recipient; the same file bytes in each");
    w("  rows 1 and 2: two p256tag entries (0.6.0's tag rule, written by the harness): the classic chip key (the P-256 half of the key above), then a throwaway software P-256 key made in memory, which stands in for the classic recovery key");
    w("option: on is no off marker in the row's state folder (fast chip reads on, the default); off is the off marker chip-helper.off, written at setup; the off rows had no run folder and no helper after their checked reads");
    w(&format!("reads: a fresh process per read, the key file over a pipe on standard input; back to back {n} per row in six rounds, the row order shuffled each round (seed {}); after rest {rest_n} rounds of one read per row, {rest_ms} ms of rest before each, the row order shuffled each round (seed {SEED}), six blocks", SEED + 1));
    w("a row gives no verdict when fewer of its reads succeeded than the plan's minimum (300 back to back, 150 after rest; the defaults take 306 and 156), when more than 1% of its reads failed (up to 1% are left out of the numbers and named), when its phase is busy, when it was not served, or when the run is not valid");
    if raw.failed {
        w("raw.csv: a write failed; it is not complete (this file's numbers are)");
    }
    w("");
    w("load average, 1 minute (a phase whose start or end is above 9 is busy: does not count):");
    w(&format!("  run: start {load_run:.2}, end {load_end:.2}"));
    for p in 0..2 {
        w(&format!("  {}: start {:.2}, end {:.2}{}", PHASES[p], loads[p].0, loads[p].1, if busy[p] { ": busy: does not count" } else { "" }));
    }
    for p in 0..2 {
        w("");
        w(&format!("{} (ms)", PHASES[p]));
        w(&format!("{:>3}  {:<16} {:<22} {:<6} {:<8} {:>4} {:>4} {:>7} {:>7} {:>7} {:>7} {:>7}  labels", "row", "binary", "key", "option", "variable", "n", "fail", "p50", "p5", "p95", "p99", "mean"));
        for r in ROWS.iter().filter(|r| in_phase(r, p)) {
            let option = match r.on {
                None => "n/a",
                Some(true) => "on",
                Some(false) => "off",
            };
            let var = if r.var { "set" } else { "missing" };
            let head = format!("{:>3}  {:<16} {:<22} {:<6} {:<8}", r.n, bin_label(r.bin), key_label(r.key), option, var);
            if skipped(r) {
                w(&format!("{head} {skip_why}"));
                continue;
            }
            let c = &cells[p][usize::from(r.n) - 1];
            let mut labels = Vec::new();
            if test_mode {
                labels.push("test keys: no number counts".to_string());
            }
            if c.ms.len() < MIN_N[p] {
                labels.push("n below the plan's minimum".into());
            }
            if c.fails as usize * 100 > c.taken() {
                labels.push(format!("not valid: {} of {}, above 1%", failed_reads(c.fails), c.taken()));
            } else if c.fails > 0 {
                labels.push(format!("{} left out", failed_reads(c.fails)));
            }
            if busy[p] {
                labels.push("busy: does not count".into());
            }
            if let Some(sv) = served.get(&r.n) {
                labels.push(sv.label());
            }
            let nums = match stats(&c.ms) {
                Some(st) => format!("{:>4} {:>4} {:>7.2} {:>7.2} {:>7.2} {:>7.2} {:>7.2}", st.n, c.fails, st.p50, st.p5, st.p95, st.p99, st.mean),
                None => format!("{:>4} {:>4} {:>7} {:>7} {:>7} {:>7} {:>7}", 0, c.fails, "-", "-", "-", "-", "-"),
            };
            w(&format!("{head} {nums}  {}", labels.join("; ")));
        }
    }
    w("");
    w("gate lines (printed and written, never asserted):");
    for g in &gates {
        w(&format!("  {g}"));
    }
    w("");
    w("the helper that stays running (rows 4, 6, 8, 10; rows 4 and 8 back to back gate): \"served\" when at every block boundary the row's helper is the same single process (found by its run folder) and no last-fallback appeared, and every positive proof (a traced read before and after each phase: served: read, no helper start) passed");
    for (&n, sv) in &served {
        let phases: Vec<String> = (0..2)
            .filter(|&p| in_phase(row(n), p))
            .map(|p| format!("{}: {} blocks with a fallback, {} helper changes", PHASES[p], sv.fallback_blocks[p], sv.changes[p]))
            .collect();
        w(&format!("  row {n}: {}; {}", sv.label(), phases.join("; ")));
        for l in &sv.proofs {
            w(&format!("    {l}"));
        }
    }
    w("");
    w("the 0.6.0 chip path, proved without timing:");
    for l in &proof_lines {
        w(&format!("  {l}"));
    }
    w("");
    w("builds (labeled by their build-info.txt, never by version):");
    for (what, p) in [("default build", &pd), ("on-demand build", &po)] {
        w(&format!("  {what}, build-info.txt:"));
        for l in p.info.lines() {
            w(&format!("    {l}"));
        }
    }
    w(&format!("  0.6.0 baseline: sha256 {base_hash} at the start, {base_hash_end} at the end"));
    w("");
    w("not measured here:");
    w("  T16's cold reads, reads near the size limit and the Linux gates: tests/harness/bench.sh and W8's measured numbers");
    w("  a like-for-like on-demand 0.6.0 baseline: T16 compares against the released 0.6.0 binary, which is the default build");
    w("  retries inside a read (0.6.0 and the new reader retry a failed key exchange once after 30 ms and still exit 0) are not visible to timed reads; they can only make a read slower");

    // Nothing of the machine's owner or of its folders in results.txt: a hit is replaced by
    // `<redacted>` and named. raw.csv holds only row numbers, phase words and numbers.
    let host = hostname();
    let short = host.split('.').next().unwrap_or("").to_string();
    let mut redacted = Vec::new();
    for (what, p) in [
        ("the run root", root.display().to_string()),
        ("the output folder", out.display().to_string()),
        ("the output folder", out_given.display().to_string()),
        ("a prefix", pd.path.display().to_string()),
        ("a prefix", po.path.display().to_string()),
        ("the baseline's path", base.display().to_string()),
        ("the home folder", run.real_home.clone()),
        ("a home path", "/Users/".to_string()),
        ("a scratch path", "/private/".to_string()),
    ] {
        let (x, hit) = redact_path(&t, &p);
        if hit {
            t = x;
            redacted.push(what);
        }
    }
    for (what, word) in [("the user name", &user), ("the host name", &host), ("the host name", &short)] {
        let (x, hit) = redact_word(&t, word);
        if hit {
            t = x;
            redacted.push(what);
        }
    }
    if !redacted.is_empty() {
        redacted.dedup();
        t.push_str(&format!("\nredacted: {} replaced by <redacted> in this file\n", redacted.join(", ")));
        println!("WARNING: results.txt held {}: replaced by <redacted>", redacted.join(", "));
    }
    println!("\n{t}");
    std::fs::write(out.join("results.txt"), &t).expect("results.txt (its text is printed above)");
    println!("written: results.txt and raw.csv in FASTSECRETS_SPEED_OUT");
    assert!(run_invalid.is_empty(), "the run is not valid: {} (results.txt says so)", run_invalid.join("; "));
}

// ---- checks that run in every `cargo test` on a Mac ------------------------------------------

/// The gate arithmetic on made-up numbers: at the limit meets, a microsecond past it does
/// not; a row that is not valid gives no verdict; test mode has no chip baseline; failed
/// reads up to 1% are left out and named, past 1% the row gives no verdict; too few
/// successful reads give no verdict.
#[test]
fn gate_arithmetic_on_made_up_numbers() {
    let table = |p50: [(u8, Input); 7], rest: [(u8, Input); 5]| {
        move |phase: usize, row: u8| -> Input {
            let t: &[(u8, Input)] = if phase == 0 { &p50 } else { &rest };
            t.iter().find(|(n, _)| *n == row).map(|(_, i)| i.clone()).unwrap_or(Err("missing".into()))
        }
    };
    let p = |ms: f64| -> Input { Ok(P50 { ms, left_out: 0 }) };
    let ok = table(
        [(1, p(11.6)), (3, p(18.6)), (4, p(15.6)), (7, p(15.0)), (8, p(15.601)), (11, p(4.9)), (12, p(5.9))],
        [(1, p(21.28)), (3, p(25.0)), (4, p(25.28)), (7, p(26.0)), (8, p(25.30))],
    );
    let g = gate_lines(&ok, false);
    assert_eq!(g.len(), 10);
    assert_eq!(g[0], "gate, chip, back to back, default build: row 4 p50 minus row 1 p50 = 4.00 ms (limit 4.0 ms): meets");
    assert_eq!(g[1], "gate, chip, back to back, on-demand build: row 8 p50 minus row 1 p50 = 4.00 ms (limit 4.0 ms): does not meet");
    assert_eq!(g[2], "after rest, chip, default build (recorded): row 4 p50 minus row 1 p50 = 4.00 ms (limit 4.0 ms): within 4.0 ms");
    assert_eq!(g[3], "after rest, chip, on-demand build (recorded): row 8 p50 minus row 1 p50 = 4.02 ms (limit 4.0 ms): goes to the owner");
    assert_eq!(g[4], "back to back, chip, per-read, default build (recorded only): row 3 p50 minus row 1 p50 = 7.00 ms (limit 4.0 ms): above 4.0 ms");
    assert_eq!(g[5], "back to back, chip, per-read, on-demand build (recorded only): row 7 p50 minus row 1 p50 = 3.40 ms (limit 4.0 ms): within 4.0 ms");
    assert_eq!(g[6], "after rest, chip, per-read, default build (recorded only): row 3 p50 minus row 1 p50 = 3.72 ms (limit 4.0 ms): within 4.0 ms");
    assert_eq!(g[7], "after rest, chip, per-read, on-demand build (recorded only): row 7 p50 minus row 1 p50 = 4.72 ms (limit 4.0 ms): above 4.0 ms");
    assert_eq!(g[8], "gate, file key, back to back: row 12 p50 minus row 11 p50 = 1.00 ms (limit 1.0 ms): meets");
    assert_eq!(g[9], "gate, file key, back to back: row 12 p50 = 5.90 ms (under 10 ms): meets");

    let bad = table(
        [(1, Err("4 failed reads of 300, above 1%".into())), (3, p(16.0)), (4, p(14.4)), (7, p(17.0)), (8, Err("busy: does not count".into())), (11, p(4.0)), (12, p(10.0))],
        [(1, p(20.0)), (3, p(22.0)), (4, Err("not served".into())), (7, p(25.0)), (8, p(23.0))],
    );
    let g = gate_lines(&bad, false);
    assert_eq!(g[0], "gate, chip, back to back, default build: row 1 is not valid (4 failed reads of 300, above 1%): no verdict");
    assert_eq!(g[1], "gate, chip, back to back, on-demand build: row 8 is not valid (busy: does not count): no verdict");
    assert_eq!(g[2], "after rest, chip, default build (recorded): row 4 is not valid (not served): no verdict");
    assert!(g[3].ends_with("= 3.00 ms (limit 4.0 ms): within 4.0 ms"), "{}", g[3]);
    assert_eq!(g[4], "back to back, chip, per-read, default build (recorded only): row 1 is not valid (4 failed reads of 300, above 1%): no verdict");
    assert!(g[7].ends_with("= 5.00 ms (limit 4.0 ms): above 4.0 ms"), "{}", g[7]);
    assert!(g[8].ends_with("= 6.00 ms (limit 1.0 ms): does not meet"), "{}", g[8]);
    assert_eq!(g[9], "gate, file key, back to back: row 12 p50 = 10.00 ms (under 10 ms): does not meet");

    let g = gate_lines(&ok, true);
    for l in &g[..8] {
        assert!(l.ends_with("against row 1: no baseline in test mode"), "{l}");
    }
    assert!(g[8].ends_with(": meets") && g[9].ends_with(": meets"), "the file-key lines in test mode: {g:?}");

    // Both sides of the 1% line, at the default of 306 reads taken and the plan's minimum of
    // 300 successful reads.
    let reads = |n: usize| vec![1.0; n];
    let at = judge(&reads(303), 3, 300, None).expect("3 of 306 failed: under 1%, a verdict");
    assert_eq!((at.ms, at.left_out), (1.0, 3));
    assert_eq!(judge(&reads(302), 4, 300, None).unwrap_err(), "4 failed reads of 306, above 1%");
    assert_eq!(judge(&reads(300), 0, 300, None).expect("300 successful reads").left_out, 0);
    assert_eq!(judge(&reads(299), 1, 300, None).unwrap_err(), "n below the plan's minimum");
    assert_eq!(judge(&reads(299), 0, 300, None).unwrap_err(), "n below the plan's minimum");
    assert_eq!(judge(&reads(24), 0, 300, None).unwrap_err(), "n below the plan's minimum");
    assert_eq!(judge(&reads(300), 0, 300, Some("not served".into())).unwrap_err(), "not served");
    // Exactly 1% failed is a verdict (it needs a count of reads taken that is a multiple of
    // 100: real mode accepts FASTSECRETS_SPEED_REST_N=300 or FASTSECRETS_SPEED_N=600), and
    // the after-rest defaults on both sides of the 1% line.
    assert_eq!(judge(&reads(297), 3, 150, None).expect("3 of 300 failed: exactly 1%, a verdict").left_out, 3);
    assert_eq!(judge(&reads(594), 6, 300, None).expect("6 of 600 failed: exactly 1%, a verdict").left_out, 6);
    assert_eq!(judge(&reads(155), 1, 150, None).expect("1 of 156 failed: under 1%, a verdict").left_out, 1);
    assert_eq!(judge(&reads(154), 2, 150, None).unwrap_err(), "2 failed reads of 156, above 1%");
    let left = table(
        [(1, Ok(P50 { ms: 11.6, left_out: 3 })), (3, p(18.0)), (4, p(15.6)), (7, p(15.0)), (8, p(15.0)), (11, p(4.9)), (12, Ok(P50 { ms: 5.9, left_out: 1 }))],
        [(1, p(21.28)), (3, p(25.0)), (4, p(25.28)), (7, p(25.0)), (8, p(25.30))],
    );
    let g = gate_lines(&left, false);
    assert_eq!(g[0], "gate, chip, back to back, default build: row 4 p50 minus row 1 p50 = 4.00 ms (limit 4.0 ms): meets (row 1: 3 failed reads left out)");
    assert_eq!(g[8], "gate, file key, back to back: row 12 p50 minus row 11 p50 = 1.00 ms (limit 1.0 ms): meets (row 12: 1 failed read left out)");
    assert_eq!(g[9], "gate, file key, back to back: row 12 p50 = 5.90 ms (under 10 ms): meets (row 12: 1 failed read left out)");
}

/// The header's claim for this seed: in the six back-to-back rounds no row always follows
/// the same row (the first row of a round follows none), and each round holds every row
/// once.
#[test]
fn back_to_back_orders_vary_the_row_before() {
    let orders = b2b_orders();
    assert_eq!(orders.len(), 6);
    for o in &orders {
        let mut sorted = o.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, (0..ROWS.len()).collect::<Vec<_>>(), "a round is not every row once: {o:?}");
    }
    for row in 0..ROWS.len() {
        let before: HashSet<Option<usize>> =
            orders.iter().map(|o| o.iter().position(|&r| r == row).and_then(|i| i.checked_sub(1)).map(|i| o[i])).collect();
        assert!(before.len() > 1, "row {} has the same row before it in all six rounds: {orders:?}", ROWS[row].n);
    }
}

/// Nearest rank as bench.py computes it, and the counts rounded up to six.
#[test]
fn nearest_rank_and_counts() {
    let v: Vec<f64> = (1..=10).map(f64::from).collect();
    assert_eq!((pct(&v, 5.0), pct(&v, 50.0), pct(&v, 95.0), pct(&v, 99.0)), (1.0, 5.0, 10.0, 10.0));
    let v: Vec<f64> = (1..=300).map(f64::from).collect();
    assert_eq!((pct(&v, 5.0), pct(&v, 50.0), pct(&v, 95.0), pct(&v, 99.0)), (15.0, 150.0, 285.0, 297.0));
    assert_eq!(pct(&[7.0], 50.0), 7.0);
    let st = stats(&[3.0, 1.0, 2.0]).unwrap();
    assert_eq!((st.n, st.p50, st.mean), (3, 2.0, 2.0));
    assert_eq!([round6(1), round6(6), round6(24), round6(150), round6(300), round6(301)], [6, 6, 24, 150, 300, 306]);
}

/// The harness's `p256tag` entries: the Go fixture's tag recomputes, and a store written to
/// a classic chip key and a software key opens through the software key's entry alone, with
/// `p256tag::unwrap_body`.
#[test]
fn p256tag_entries_carry_0_6_0_tags_and_open_with_unwrap_body() {
    prove_fixture_tag().unwrap();
    let (chip, soft) = (soft_key(), soft_key());
    let file = encrypt(&[&P256Tag::new(&x963_of(&chip)), &P256Tag::new(&x963_of(&soft))], PLAIN);
    let header = s(&file[..file.windows(4).position(|w| w == b"\n---").unwrap()]);
    assert_eq!(header.lines().filter(|l| l.starts_with("-> p256tag ")).count(), 2, "two p256tag entries");
    assert!(open_soft_entry(&file, &soft).unwrap()[..] == *PLAIN);
    assert!(open_soft_entry(&file, &chip).unwrap()[..] == *PLAIN, "the first entry opens with its own key");
    assert!(open_soft_entry(&file, &soft_key()).is_err(), "another key opens nothing");
    // The redaction of results.txt: a name inside another word is not a name, and a path is
    // redacted to its end.
    assert_eq!(redact_word("row 3: label", "row"), ("<redacted> 3: label".to_string(), true));
    assert_eq!(redact_word("label", "lab"), ("label".to_string(), false));
    assert_eq!(redact_word("x lab y", "lab"), ("x <redacted> y".to_string(), true));
    assert_eq!(redact_path("at /tmp/x.1/r1 (made)", "/tmp/"), ("at <redacted> (made)".to_string(), true));
    assert_eq!(redact_path("<run>/r1", "/tmp/"), ("<run>/r1".to_string(), false));
}
