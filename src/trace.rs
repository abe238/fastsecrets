//! Opt-in phase timings: `FASTSECRETS_TRACE=1` prints, on stderr at exit, when each phase
//! ended (ms since the first mark) and which thread ran it. Phase names and times only:
//! never a NAME's value, a key, or an ECDH result.

use std::borrow::Cow;
use std::io::Write;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

static START: OnceLock<Option<Instant>> = OnceLock::new();
static MARKS: Mutex<Vec<(String, Cow<'static, str>, f64)>> = Mutex::new(Vec::new());

fn start() -> Option<Instant> {
    *START.get_or_init(|| (std::env::var_os("FASTSECRETS_TRACE").as_deref() == Some("1".as_ref())).then(Instant::now))
}

fn record(t0: Instant, phase: Cow<'static, str>) {
    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    let th = std::thread::current().name().unwrap_or("?").to_string();
    if let Ok(mut m) = MARKS.lock() {
        m.push((th, phase, ms));
    }
}

/// Records that `phase` just ended. A no-op unless tracing is on.
pub fn mark(phase: &'static str) {
    if let Some(t0) = start() {
        record(t0, Cow::Borrowed(phase));
    }
}

/// `mark` with a detail after the phase name, formatted only when tracing is on. The detail
/// is never a value or a key: an error's kind, say.
pub fn mark_with(phase: &'static str, detail: std::fmt::Arguments) {
    if let Some(t0) = start() {
        record(t0, Cow::Owned(format!("{phase}: {detail}")));
    }
}

/// Starts the clock: the first mark. Time before it (exec, dyld, framework load) and
/// after the last one (exit) is not in the trace; compare wall time against `--version`.
pub fn begin() {
    mark("begin");
}

/// Prints every mark: elapsed ms, ms since the same thread's previous mark, thread, phase.
pub fn flush() {
    if start().is_none() {
        return;
    }
    mark("end");
    let Ok(m) = MARKS.lock() else { return };
    let mut last: Vec<(&str, f64)> = Vec::new();
    for (th, phase, ms) in m.iter() {
        let prev = last.iter_mut().find(|(t, _)| *t == th.as_str());
        let delta = match prev {
            Some((_, p)) => {
                let d = ms - *p;
                *p = *ms;
                d
            }
            None => {
                last.push((th.as_str(), *ms));
                *ms
            }
        };
        // eprintln! panics (abort, with panic=abort) on a broken stderr: never let a trace fail a read.
        let _ = writeln!(std::io::stderr(), "trace: {ms:8.3} ms  +{delta:7.3}  [{th}] {phase}");
    }
}
