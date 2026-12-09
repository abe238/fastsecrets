//! A read with a post-quantum chip key: the identity the core is handed, its failure rules,
//! and the helper's request and answer formats. Platform-neutral, so its tests (with a
//! software P-256 key and a stand-in for the helper) run everywhere; the helper start and
//! the chip's P-256 step are in `chip_macos.rs`.
//!
//! Order of work for one file (plan 5.4, D21): the core checks the policy first; then the
//! entries with this Mac's tag that pass `share_point` (none: "not for this key", no
//! helper start); the helper is started with all of them (at most 4) in one request; while
//! it starts, the P-256 step for each; then its answer. Both public halves are checked
//! against the key file before any secret is used. Then join, open, hand the file key back.

use std::cell::Cell;
use std::path::Path;
use std::time::Duration;

use age::DecryptError;
use age_core::format::{FileKey, Stanza};
use zeroize::Zeroizing;

use crate::chip::{self, Entry, CT_PQ, MAX_ENTRIES_TRIED};
use crate::chipkey::{ChipKey, MAX_BLOB, MIN_BLOB, MLKEM_PUBLIC, P256_X963};
use crate::chipserve::{Reason, Served, ServedConn};
use crate::p256tag::{Ecdh, EcdhError};

/// The helper's file name in the binary's own version folder.
pub const HELPER_NAME: &str = "_fastsecrets-chip";
/// From the helper's start to its complete answer and exit.
pub const TIME_LIMIT: Duration = Duration::from_secs(5);
/// The pause before the one second try.
pub const RETRY_AFTER: Duration = Duration::from_millis(30);

pub const MAGIC: &[u8; 4] = b"FSC1";
pub const KIND_PROBE: u8 = 1;
pub const KIND_MAKE_KEY: u8 = 2;
pub const KIND_MLKEM: u8 = 4;
/// The build byte of a helper built for the chip, and of one built with test keys.
pub const BUILD_CHIP: u8 = 1;
pub const BUILD_TEST_KEYS: u8 = 2;

/// The build byte this binary accepts: test keys only with the test feature, chip keys only
/// without it.
pub const fn expected_build() -> u8 {
    if cfg!(feature = "insecure-test-keys-never-ship") {
        BUILD_TEST_KEYS
    } else {
        BUILD_CHIP
    }
}

/// Why a read with a chip key failed. A small fixed set: each becomes one fixed line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// No helper file in the binary's own version folder (an install by `cargo install`).
    NotInstalled,
    CannotStart,
    /// The helper exited with an error (its one line on standard error is discarded).
    ExitedWithError,
    /// Wrong length, wrong magic or kind: anything but the exact answer.
    Malformed,
    /// No complete answer and exit within `TIME_LIMIT`.
    Timeout,
    /// The helper is built for test keys and this binary for chip keys, or the reverse.
    WrongBuild,
    /// The key file's P-256 half is a software test key, which this build does not load.
    TestKey,
    /// The chip's P-256 step (load or key exchange) failed.
    P256Failed,
    /// The chip's P-256 key needs Touch ID or a passcode; the prompt is never shown.
    NeedsPrompt,
    /// A public half the chip reports is not the key file's.
    Disagree,
    /// An entry with this Mac's tag, for which the chip was asked, did not open.
    DidNotOpen,
}

impl Fault {
    /// Tried once more after `RETRY_AFTER`. Never after a timeout (a hung helper must cost
    /// one time limit), nor when the answer cannot change (not installed, the wrong build,
    /// a disagreeing key file, a test key, a key that needs a prompt).
    pub fn retried(self) -> bool {
        matches!(self, Fault::CannotStart | Fault::ExitedWithError | Fault::Malformed | Fault::P256Failed | Fault::DidNotOpen)
    }

    pub fn reason(self) -> &'static str {
        match self {
            Fault::NotInstalled => "the chip helper is not installed",
            Fault::CannotStart => "the chip helper could not be started",
            Fault::ExitedWithError => "the chip helper exited with an error",
            Fault::Malformed => "the chip helper gave a malformed answer",
            Fault::Timeout => "the chip helper did not answer within 5 seconds",
            Fault::WrongBuild => "the chip helper and this binary are built for different keys (chip or test)",
            Fault::TestKey => "the key file holds a software test key, which this build does not read",
            Fault::P256Failed => "the chip's P-256 step failed",
            Fault::NeedsPrompt => "the chip key cannot be used now: the Mac is locked, or the key needs a prompt (Touch ID or a passcode), which is never shown",
            Fault::Disagree => "the key file and the chip disagree",
            Fault::DidNotOpen => "an entry for this key did not open",
        }
    }
}

/// The one line a failed chip read gives (after "fastsecrets CMD: 'NAME': "). It names the
/// helper's path and never the store's contents.
pub fn message(f: Fault, scope: Option<&str>, helper: &Path) -> String {
    let at = scope.map(|s| format!(" at scope {s}")).unwrap_or_default();
    format!("not read: the chip key read stopped{at}: {} (helper: {})", f.reason(), helper.display())
}

/// The fault for a failed P-256 step: a key that needs a prompt is its own case.
pub fn p256_fault(e: EcdhError) -> Fault {
    match e {
        EcdhError::NeedsPrompt => Fault::NeedsPrompt,
        EcdhError::Failed(_) => Fault::P256Failed,
    }
}

/// The helper's answer to the ML-KEM step.
pub struct MlkemAnswer {
    pub build: u8,
    pub mlkem_public: Vec<u8>,
    pub secrets: Vec<Zeroizing<[u8; 32]>>,
}

/// The ML-KEM step request: the ML-KEM blob and 1 to 4 ciphertexts.
pub fn mlkem_request(mlkem_blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Vec<u8> {
    debug_assert!((1..=MAX_ENTRIES_TRIED).contains(&cts.len()));
    let mut r = Vec::with_capacity(8 + mlkem_blob.len() + cts.len() * CT_PQ);
    r.extend_from_slice(MAGIC);
    r.push(KIND_MLKEM);
    r.extend_from_slice(&(mlkem_blob.len() as u16).to_be_bytes());
    r.extend_from_slice(mlkem_blob);
    r.push(cts.len() as u8);
    for ct in cts {
        r.extend_from_slice(&ct[..]);
    }
    r
}

/// The exact length of an answer to the ML-KEM step for `count` ciphertexts.
pub fn mlkem_answer_len(count: usize) -> usize {
    6 + MLKEM_PUBLIC + 32 * count
}

/// Reads an answer to the ML-KEM step. Anything but the exact form is `Malformed`.
pub fn parse_mlkem_answer(a: &[u8], count: usize) -> Result<MlkemAnswer, Fault> {
    if a.len() != mlkem_answer_len(count) || &a[..4] != MAGIC || a[5] != KIND_MLKEM {
        return Err(Fault::Malformed);
    }
    let secrets = a[6 + MLKEM_PUBLIC..]
        .chunks_exact(32)
        .map(|c| {
            let mut s = Zeroizing::new([0u8; 32]);
            s.copy_from_slice(c);
            s
        })
        .collect();
    Ok(MlkemAnswer { build: a[4], mlkem_public: a[6..6 + MLKEM_PUBLIC].to_vec(), secrets })
}

/// What the helper says about this Mac (D19). `NotInstalled` is decided before any start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    Yes,
    OldMacOs,
    NoEnclave,
    NotInstalled,
}

impl Probe {
    /// The `_chip` line.
    pub fn line(self, helper: &Path) -> String {
        match self {
            Probe::Yes => "yes".into(),
            Probe::OldMacOs => "no: macOS older than 26".into(),
            Probe::NoEnclave => "no: no Secure Enclave".into(),
            Probe::NotInstalled => format!("no: no helper installed at {}", helper.display()),
        }
    }
}

pub fn probe_request() -> Vec<u8> {
    [&MAGIC[..], &[KIND_PROBE]].concat()
}

/// Reads an answer to "can this Mac hold a key". Anything but one of the three answers of
/// the expected build is a failure, never a "no".
pub fn parse_probe_answer(a: &[u8]) -> Result<Probe, Fault> {
    if a.len() != 7 || &a[..4] != MAGIC || a[5] != KIND_PROBE {
        return Err(Fault::Malformed);
    }
    if a[4] != expected_build() {
        return Err(Fault::WrongBuild);
    }
    match a[6] {
        0 => Ok(Probe::Yes),
        1 => Ok(Probe::OldMacOs),
        2 => Ok(Probe::NoEnclave),
        _ => Err(Fault::Malformed),
    }
}

/// A key the helper made (`key new`, W4): its two wrapped blobs and its two public halves.
/// The blobs open nothing without this Mac's chip; they are zeroized on drop all the same,
/// as every key blob is.
pub struct MadeKey {
    pub p256_blob: Zeroizing<Vec<u8>>,
    pub mlkem_blob: Zeroizing<Vec<u8>>,
    pub p256_x963: [u8; P256_X963],
    pub mlkem_public: Vec<u8>,
}

pub fn make_key_request() -> Vec<u8> {
    [&MAGIC[..], &[KIND_MAKE_KEY]].concat()
}

/// The longest answer to "make a key": both blobs at their largest.
pub const MAKE_KEY_ANSWER_MAX: usize = 6 + 2 + MAX_BLOB + 2 + MAX_BLOB + P256_X963 + MLKEM_PUBLIC;

/// Reads an answer to "make a key". Anything but the exact form of the expected build is a
/// failure: each length is checked before it is used, and the whole answer must be used up.
pub fn parse_make_key_answer(a: &[u8]) -> Result<MadeKey, Fault> {
    if a.len() < 6 || &a[..4] != MAGIC || a[5] != KIND_MAKE_KEY {
        return Err(Fault::Malformed);
    }
    if a[4] != expected_build() {
        return Err(Fault::WrongBuild);
    }
    let body = &a[6..];
    // A length-prefixed blob at `at`: its bytes and where the next field starts.
    let blob = |at: usize| -> Option<(&[u8], usize)> {
        let n = usize::from(u16::from_be_bytes([*body.get(at)?, *body.get(at + 1)?]));
        if !(MIN_BLOB..=MAX_BLOB).contains(&n) {
            return None;
        }
        Some((body.get(at + 2..at + 2 + n)?, at + 2 + n))
    };
    let (p256, at) = blob(0).ok_or(Fault::Malformed)?;
    let (mlkem, at) = blob(at).ok_or(Fault::Malformed)?;
    let rest = &body[at..];
    if rest.len() != P256_X963 + MLKEM_PUBLIC {
        return Err(Fault::Malformed);
    }
    let mut p256_x963 = [0u8; P256_X963];
    p256_x963.copy_from_slice(&rest[..P256_X963]);
    Ok(MadeKey {
        p256_blob: Zeroizing::new(p256.to_vec()),
        mlkem_blob: Zeroizing::new(mlkem.to_vec()),
        p256_x963,
        mlkem_public: rest[P256_X963..].to_vec(),
    })
}

/// A started helper. Dropping one that has not finished kills it and collects it.
pub trait Pending {
    /// Waits for the whole answer and the exit, within what is left of `TIME_LIMIT`.
    fn finish(self: Box<Self>) -> Result<MlkemAnswer, Fault>;
}

/// The two things a chip read needs from the system, and the helper that stays running when
/// the user turned it on.
pub trait Backend {
    /// Starts the helper with the ML-KEM step for `cts`. `NotInstalled` before any start.
    fn start(&self, mlkem_blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn Pending>, Fault>;
    /// Loads the key's P-256 half for the key exchange.
    fn p256(&self, blob: &[u8]) -> Result<Box<dyn Ecdh>, Fault>;
    /// The helper that stays running, only when the option is on (plan 5.9). Asked only by
    /// a read that would start a helper, so a file-key read and a file with no entry for
    /// this key never look at the marker.
    fn served(&self) -> Option<&dyn Served> {
        None
    }
}

/// The helper and the chip of this system.
#[cfg(target_os = "macos")]
pub type SystemBackend = crate::chip_macos::System;

/// Off a Mac there is no helper and no chip (a chip key file is refused before a read).
#[cfg(not(target_os = "macos"))]
pub struct SystemBackend;

#[cfg(not(target_os = "macos"))]
impl SystemBackend {
    pub fn new() -> SystemBackend {
        SystemBackend
    }
    pub fn with_state(_: &Path) -> SystemBackend {
        SystemBackend
    }
}

#[cfg(not(target_os = "macos"))]
impl Backend for SystemBackend {
    fn start(&self, _: &[u8], _: &[&[u8; CT_PQ]]) -> Result<Box<dyn Pending>, Fault> {
        Err(Fault::NotInstalled)
    }
    fn p256(&self, _: &[u8]) -> Result<Box<dyn Ecdh>, Fault> {
        Err(Fault::P256Failed)
    }
}

/// The helper's path: `<prefix>/libexec/fastsecrets/<version>/_fastsecrets-chip`, in this
/// binary's own version folder only, and always absolute. None when that folder cannot be
/// resolved (for example the binary's file was removed while it runs): the helper is then
/// "not installed", and nothing is looked up, least of all a path relative to the current
/// folder.
pub fn helper_path() -> Option<std::path::PathBuf> {
    let p = crate::handoff::libexec_dir().ok()?.join(HELPER_NAME);
    p.is_absolute().then_some(p)
}

/// The helper's path for a message: the path, or a fixed placeholder when there is none.
/// Text for a person only; never used as a path.
pub fn helper_shown() -> std::path::PathBuf {
    helper_path().unwrap_or_else(|| format!("<libexec>/fastsecrets/{}/{HELPER_NAME}", env!("CARGO_PKG_VERSION")).into())
}

/// The reader asks an identity whether a result that is not plain text was a chip failure.
pub trait Failure {
    fn failure(&self) -> Option<Fault>;
}

/// The identity a read with a chip key hands the core. It records its own failure: the
/// core's result type has no case for it, and needs none.
pub struct ChipIdentity<'k, B: Backend> {
    key: &'k ChipKey,
    backend: B,
    failed: Cell<Option<Fault>>,
    /// Set after the served path was not used once: every later file of this command goes
    /// per-read only, so a command pays the served budget at most once.
    served_off: Cell<bool>,
}

/// Where an attempt stopped. The served path decides from it whose fault a failure was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// The binary's own P-256 step (load, public half, key exchange).
    P256,
    /// The helper's answer did not come, or is not an answer.
    Answer,
    /// An answer that fails a check, or entries that do not open.
    Checks,
}

/// What the served path gave a file.
enum ServedRead {
    Opened(FileKey),
    /// Go per-read; the served path has done its part (recorded, socket handled).
    Fallback,
    /// A served answer whose entries did not open: the per-read result decides whether the
    /// helper lied (its socket is then removed) or the file is bad (left alone).
    Unopened(Box<dyn ServedConn>),
}

impl<'k, B: Backend> ChipIdentity<'k, B> {
    pub fn new(key: &'k ChipKey, backend: B) -> Self {
        ChipIdentity { key, backend, failed: Cell::new(None), served_off: Cell::new(false) }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// One helper start for every entry in `entries`.
    fn attempt(&self, entries: &[Entry]) -> Result<FileKey, Fault> {
        let cts: Vec<&[u8; CT_PQ]> = entries.iter().map(|e| &*e.ct_pq).collect();
        let pending = self.backend.start(self.key.mlkem_blob(), &cts)?;
        self.after_request(entries, move || pending.finish()).map_err(|(f, _)| f)
    }

    /// Everything after the ML-KEM request went out, the same for both ways to serve it: the
    /// P-256 step while the helper works, then its answer and every check.
    fn after_request(
        &self,
        entries: &[Entry],
        answer: impl FnOnce() -> Result<MlkemAnswer, Fault>,
    ) -> Result<FileKey, (Fault, Step)> {
        // The P-256 step while the helper starts. Its public half is checked before the key
        // exchange, so no secret of a key that is not the key file's is ever made.
        let p256 = self.backend.p256(self.key.p256_blob()).map_err(|f| (f, Step::P256))?;
        crate::trace::mark("P-256: key loaded");
        let ours = p256.public_x963().map_err(|e| (p256_fault(e), Step::P256))?;
        if ours != self.key.p256_x963() {
            return Err((Fault::Disagree, Step::P256));
        }
        crate::trace::mark("P-256: public half checked");
        let ss_t = p256_step(&*p256, entries).map_err(|f| (f, Step::P256))?;
        crate::trace::mark("P-256: exchange done");
        let answer = answer().map_err(|f| (f, Step::Answer))?;
        crate::trace::mark("ML-KEM: answer in");
        if answer.build != expected_build() {
            return Err((Fault::WrongBuild, Step::Checks));
        }
        // The helper's report of the ML-KEM public half, checked before its secrets are used.
        if answer.mlkem_public[..] != *self.key.mlkem_public() {
            return Err((Fault::Disagree, Step::Checks));
        }
        if answer.secrets.len() != entries.len() {
            return Err((Fault::Malformed, Step::Checks));
        }
        for ((e, ss_pq), ss_t) in entries.iter().zip(&answer.secrets).zip(&ss_t) {
            let joined = chip::join(ss_pq, ss_t, &e.point, &ours);
            if let Some(fk) = chip::open_entry(&joined, &e.body) {
                return Ok(FileKey::init_with_mut(|k| k.copy_from_slice(&fk[..])));
            }
        }
        // ML-KEM gives no error for a wrong ciphertext, so a helper that answers 32 wrong
        // bytes looks exactly like an entry for someone else; this is a failure of the read,
        // never "not for this key" (0.6.0 called it "not ours", but there the key exchange
        // ran inside the reader and could not answer wrongly without an error). It gives
        // nobody new power: whoever can put such a file into the store can already stop
        // every command with a classic file (plan 5.3 rule 3).
        Err((Fault::DidNotOpen, Step::Checks))
    }

    /// The served path for one file (plan 5.9, the W4c fallback table). Never a fault of
    /// the read: any failure here sends it the per-read way from its start, and nothing
    /// here counts toward the per-read retry budget.
    fn served(&self, entries: &[Entry]) -> ServedRead {
        if self.served_off.get() {
            return ServedRead::Fallback;
        }
        let Some(s) = self.backend.served() else { return ServedRead::Fallback };
        let cts: Vec<&[u8; CT_PQ]> = entries.iter().map(|e| &*e.ct_pq).collect();
        let mut conn = match s.connect(self.key.mlkem_blob(), &cts) {
            Ok(c) => c,
            Err(why) => {
                self.served_off.set(true);
                if let Some(w) = why {
                    s.record(w);
                }
                return ServedRead::Fallback;
            }
        };
        let why = Cell::new(Reason::Garbage);
        // The served answer goes through the same checks as a per-read one; only the fault
        // for a failed answer is a stand-in, never reported (the reason word is in `why`).
        let r = self.after_request(entries, || {
            conn.finish().map_err(|w| {
                why.set(w);
                Fault::Malformed
            })
        });
        self.served_off.set(r.is_err());
        let (reason, remove) = match r {
            Ok(fk) => {
                crate::trace::mark("served: read");
                return ServedRead::Opened(fk);
            }
            // Not the helper's fault: the per-read path meets the same fault and reports
            // it, as with the option off.
            Err((_, Step::P256)) => (Reason::P256, false),
            // Slow or declined: left alone. Garbage: removed.
            Err((_, Step::Answer)) => (why.get(), why.get() == Reason::Garbage),
            Err((Fault::DidNotOpen, Step::Checks)) => return ServedRead::Unopened(conn),
            Err((_, Step::Checks)) => (Reason::CheckFailed, true),
        };
        if remove {
            conn.remove_socket();
        }
        s.record(reason);
        ServedRead::Fallback
    }
}

impl<B: Backend> Failure for ChipIdentity<'_, B> {
    fn failure(&self) -> Option<Fault> {
        self.failed.get()
    }
}

impl<B: Backend> age::Identity for ChipIdentity<'_, B> {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
        self.unwrap_stanzas(std::slice::from_ref(stanza))
    }

    /// All of a file's entries in one call, so one helper start serves them all.
    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, DecryptError>> {
        if self.failed.get().is_some() {
            return Some(Err(DecryptError::DecryptionFailed));
        }
        let entries = chip::entries_for_us(stanzas, self.key.public());
        if entries.is_empty() {
            return None;
        }
        let unopened = match self.served(&entries) {
            ServedRead::Opened(fk) => return Some(Ok(fk)),
            ServedRead::Fallback => None,
            ServedRead::Unopened(conn) => Some(conn),
        };
        // The per-read path, unchanged, from its start. One budget per file, whatever
        // failed: at most two helper starts.
        let r = match self.attempt(&entries) {
            Err(f) if f.retried() => {
                std::thread::sleep(RETRY_AFTER);
                self.attempt(&entries)
            }
            r => r,
        };
        // A served answer that did not open what the per-read helper opened: the helper
        // lied, its socket goes. When the per-read path does not open it either, the file
        // is bad and the helper is left alone (nothing recorded: not the helper's doing).
        if let (Some(conn), Ok(_)) = (unopened, &r) {
            conn.remove_socket();
            if let Some(s) = self.backend.served() {
                s.record(Reason::CheckFailed);
            }
        }
        match r {
            Ok(fk) => Some(Ok(fk)),
            Err(f) => {
                self.failed.set(Some(f));
                Some(Err(DecryptError::DecryptionFailed))
            }
        }
    }
}

/// The P-256 step for each entry, and its shared secrets held, inside the timing guard (as
/// the joining and the opening are). `let _ = ...Guard::enter();` would drop the guard at
/// once, hence the lint.
#[deny(let_underscore_drop)]
fn p256_step(p256: &dyn Ecdh, entries: &[Entry]) -> Result<Vec<Zeroizing<[u8; 32]>>, Fault> {
    let _timing = crate::pq::timing::Guard::enter();
    entries.iter().map(|e| p256.ecdh(&e.point).map_err(p256_fault)).collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::chip::tests::{fixture, get, header, vectors};
    use crate::chipkey;
    use crate::p256tag::SoftEcdh;
    use std::cell::RefCell;
    use std::rc::Rc;

    /// What the stand-in helper does on each start.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum Act {
        Good,
        Fail(Fault),
        /// 32 wrong bytes per ciphertext, with the right public half and length.
        WrongSecrets,
        /// Another key's ML-KEM public half.
        OtherPublic,
        /// The other build byte.
        OtherBuild,
    }

    /// A stand-in for the helper and the chip, from the go-age-1.4.0 vector: it answers the
    /// vector's ML-KEM secret for its one entry's ciphertext. Records every start.
    pub(crate) struct Stand {
        pub acts: RefCell<Vec<Act>>,
        pub starts: Rc<RefCell<Vec<usize>>>,
        pub p256_loads: Rc<Cell<usize>>,
        /// Where the P-256 step answers "needs a prompt": never, at the load, or at the
        /// key exchange.
        pub prompt_at: Cell<PromptAt>,
        pub scalar: [u8; 32],
        pub ss_pq: [u8; 32],
        pub ct: Box<[u8; CT_PQ]>,
        pub mlkem_public: Vec<u8>,
        /// The helper that stays running: None while the option is off.
        pub served_act: Cell<Option<ServedAct>>,
        pub connects: Cell<usize>,
        pub removed: Rc<Cell<usize>>,
        pub recorded: RefCell<Vec<Reason>>,
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum PromptAt {
        Never,
        Load,
        Exchange,
        /// The load refuses a software test key (a build without the test feature).
        TestKey,
    }

    /// What the stand-in for the helper that stays running does on each connect.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub(crate) enum ServedAct {
        /// No connection: the reason to record (None: a start row).
        NotUsed(Option<Reason>),
        /// Connected; the answer fails with this reason.
        Fails(Reason),
        /// Connected; answers as the per-read stand-in would.
        Answers(Act),
    }

    struct StandConn {
        result: Option<Result<MlkemAnswer, Reason>>,
        removed: Rc<Cell<usize>>,
    }

    impl ServedConn for StandConn {
        fn finish(&mut self) -> Result<MlkemAnswer, Reason> {
            self.result.take().expect("finished once")
        }
        fn remove_socket(&self) {
            self.removed.set(self.removed.get() + 1);
        }
    }

    impl Served for Stand {
        fn connect(&self, _blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn ServedConn>, Option<Reason>> {
            self.connects.set(self.connects.get() + 1);
            let result = match self.served_act.get().expect("the option is on") {
                ServedAct::NotUsed(why) => return Err(why),
                ServedAct::Fails(why) => Err(why),
                ServedAct::Answers(act) => Ok(self.answer(act, cts)),
            };
            Ok(Box::new(StandConn { result: Some(result), removed: self.removed.clone() }))
        }
        fn record(&self, why: Reason) {
            self.recorded.borrow_mut().push(why);
        }
    }

    impl Stand {
        /// The answer for `act` (anything but a failure).
        fn answer(&self, act: Act, cts: &[&[u8; CT_PQ]]) -> MlkemAnswer {
            let secret = |ct: &[u8; CT_PQ]| -> [u8; 32] {
                // The vector's secret for its own ciphertext; anything else, as ML-KEM's
                // implicit rejection does, a pseudo-random value.
                if ct[..] == self.ct[..] { self.ss_pq } else { crate::util::sha256(&ct[..]) }
            };
            let mut build = expected_build();
            let mut public = self.mlkem_public.clone();
            let mut secrets: Vec<Zeroizing<[u8; 32]>> = cts.iter().map(|c| Zeroizing::new(secret(c))).collect();
            match act {
                Act::Good | Act::Fail(_) => {}
                Act::WrongSecrets => secrets.iter_mut().for_each(|s| s[0] ^= 1),
                Act::OtherPublic => public[100] ^= 1,
                Act::OtherBuild => build ^= BUILD_CHIP ^ BUILD_TEST_KEYS,
            }
            MlkemAnswer { build, mlkem_public: public, secrets }
        }
    }

    /// A P-256 key whose key exchange needs a prompt (its public half is the real one).
    struct Prompting(SoftEcdh);

    impl Ecdh for Prompting {
        fn public_x963(&self) -> Result<[u8; 65], EcdhError> {
            self.0.public_x963()
        }
        fn ecdh(&self, _: &[u8; 65]) -> Result<Zeroizing<[u8; 32]>, EcdhError> {
            Err(EcdhError::NeedsPrompt)
        }
    }

    struct Done(Result<MlkemAnswer, Fault>);

    impl Pending for Done {
        fn finish(self: Box<Self>) -> Result<MlkemAnswer, Fault> {
            self.0
        }
    }

    impl Backend for &Stand {
        fn start(&self, _blob: &[u8], cts: &[&[u8; CT_PQ]]) -> Result<Box<dyn Pending>, Fault> {
            let act = {
                let mut a = self.acts.borrow_mut();
                if a.len() > 1 { a.remove(0) } else { a[0] }
            };
            match act {
                Act::Fail(Fault::NotInstalled) => return Err(Fault::NotInstalled),
                Act::Fail(Fault::CannotStart) => {
                    self.starts.borrow_mut().push(cts.len());
                    return Err(Fault::CannotStart);
                }
                _ => {}
            }
            self.starts.borrow_mut().push(cts.len());
            match act {
                Act::Fail(f) => Ok(Box::new(Done(Err(f)))),
                a => Ok(Box::new(Done(Ok(self.answer(a, cts))))),
            }
        }

        fn p256(&self, _blob: &[u8]) -> Result<Box<dyn Ecdh>, Fault> {
            self.p256_loads.set(self.p256_loads.get() + 1);
            let soft = SoftEcdh(p256::SecretKey::from_slice(&self.scalar).unwrap());
            match self.prompt_at.get() {
                PromptAt::Never => Ok(Box::new(soft)),
                PromptAt::Load => Err(p256_fault(EcdhError::NeedsPrompt)),
                PromptAt::Exchange => Ok(Box::new(Prompting(soft))),
                PromptAt::TestKey => Err(Fault::TestKey),
            }
        }

        fn served(&self) -> Option<&dyn Served> {
            self.served_act.get().map(|_| *self as &dyn Served)
        }
    }

    fn hex32(s: &str) -> [u8; 32] {
        crate::util::unhex(s.as_bytes()).unwrap().try_into().unwrap()
    }

    /// The vector's recipient as a chip key (made-up blobs), the stand-in, and the file.
    pub(crate) fn setup(acts: Vec<Act>) -> (ChipKey, Stand, Vec<u8>) {
        let v = vectors("chip-vectors/go-age-1.4.0.txt");
        let file = fixture("chip-vectors/mlkem768p256tagv2-go-age-1.4.0.age");
        let r = crate::chip::tests::recipient_of(get(&v, "recipient"));
        let (text, _) =
            chipkey::render(&[1u8; 324], &[2u8; 1489], &r[..MLKEM_PUBLIC], &r[MLKEM_PUBLIC..], 0).unwrap();
        let key = chipkey::parse(text.as_bytes()).unwrap();
        let (stanzas, _, _) = header(&file);
        let e = &chip::entries_for_us(&stanzas, &r)[0];
        let stand = Stand {
            acts: RefCell::new(acts),
            starts: Rc::new(RefCell::new(Vec::new())),
            p256_loads: Rc::new(Cell::new(0)),
            prompt_at: Cell::new(PromptAt::Never),
            scalar: hex32(get(&v, "p256_scalar")),
            ss_pq: hex32(get(&v, "ss_pq")),
            ct: e.ct_pq.clone(),
            mlkem_public: r[..MLKEM_PUBLIC].to_vec(),
            served_act: Cell::new(None),
            connects: Cell::new(0),
            removed: Rc::new(Cell::new(0)),
            recorded: RefCell::new(Vec::new()),
        };
        (key, stand, file)
    }

    fn open(key: &ChipKey, stand: &Stand, file: &[u8]) -> (crate::pq::Opened, Option<Fault>) {
        let id = ChipIdentity::new(key, stand);
        let o = crate::pq::decrypt(file, &[&id as &dyn age::Identity]);
        (o, id.failure())
    }

    #[test]
    fn a_good_read_is_one_start_with_the_p256_step() {
        let (key, stand, file) = setup(vec![Act::Good]);
        let (o, f) = open(&key, &stand, &file);
        assert!(matches!(&o, crate::pq::Opened::Plain(p) if p[..] == fixture("vector.plain")[..]), "{o:?}");
        assert_eq!(f, None);
        assert_eq!(*stand.starts.borrow(), vec![1]);
        assert_eq!(stand.p256_loads.get(), 1);
    }

    /// Each failure rule of contract item 4: how many starts, and the recorded fault. The
    /// core sees an error, never "not for this key".
    #[test]
    fn each_failure_rule() {
        let rows: Vec<(&str, Vec<Act>, Option<Fault>, usize)> = vec![
            ("not installed: no start, no P-256 load, no retry", vec![Act::Fail(Fault::NotInstalled)], Some(Fault::NotInstalled), 0),
            ("cannot start twice", vec![Act::Fail(Fault::CannotStart)], Some(Fault::CannotStart), 2),
            ("exits with an error twice", vec![Act::Fail(Fault::ExitedWithError)], Some(Fault::ExitedWithError), 2),
            ("malformed twice", vec![Act::Fail(Fault::Malformed)], Some(Fault::Malformed), 2),
            ("timeout: no second try", vec![Act::Fail(Fault::Timeout)], Some(Fault::Timeout), 1),
            ("32 wrong bytes twice: did not open", vec![Act::WrongSecrets], Some(Fault::DidNotOpen), 2),
            ("another ML-KEM public half: disagree, no retry", vec![Act::OtherPublic], Some(Fault::Disagree), 1),
            ("the other build: no retry", vec![Act::OtherBuild], Some(Fault::WrongBuild), 1),
            ("fails once, then opens", vec![Act::Fail(Fault::ExitedWithError), Act::Good], None, 2),
            ("wrong bytes once, then opens", vec![Act::WrongSecrets, Act::Good], None, 2),
            ("timeout, then would open: still a failure", vec![Act::Fail(Fault::Timeout), Act::Good], Some(Fault::Timeout), 1),
        ];
        for (what, acts, want, starts) in rows {
            let (key, stand, file) = setup(acts);
            let (o, f) = open(&key, &stand, &file);
            assert_eq!(f, want, "{what}");
            assert_eq!(stand.starts.borrow().len(), starts, "{what}");
            match want {
                None => assert!(matches!(o, crate::pq::Opened::Plain(_)), "{what}: {o:?}"),
                Some(_) => assert!(matches!(o, crate::pq::Opened::Error(_)), "{what}: {o:?}"),
            }
            if want == Some(Fault::NotInstalled) {
                assert_eq!(stand.p256_loads.get(), 0, "{what}: the P-256 key was loaded");
            }
        }
    }

    /// A chip key that needs a prompt (Touch ID or a passcode), found at the load or at the
    /// key exchange: `NeedsPrompt`, one start, no second try, and the core sees an error,
    /// never "not for this key".
    #[test]
    fn a_key_that_needs_a_prompt_is_not_retried() {
        for at in [PromptAt::Load, PromptAt::Exchange] {
            let (key, stand, file) = setup(vec![Act::Good]);
            stand.prompt_at.set(at);
            let (o, f) = open(&key, &stand, &file);
            assert_eq!(f, Some(Fault::NeedsPrompt), "{at:?}");
            assert_eq!(stand.starts.borrow().len(), 1, "{at:?}: one start");
            assert_eq!(stand.p256_loads.get(), 1, "{at:?}: one P-256 load");
            assert!(matches!(o, crate::pq::Opened::Error(_)), "{at:?}: {o:?}");
        }
        assert!(!Fault::NeedsPrompt.retried());
        assert_eq!(p256_fault(EcdhError::Failed("x".into())), Fault::P256Failed);
    }

    /// The P-256 public half is checked before the key exchange: a key file whose P-256
    /// half is another key's disagrees, with no retry.
    #[test]
    fn a_p256_half_that_is_not_the_key_files_disagrees() {
        let (key, mut stand, file) = setup(vec![Act::Good]);
        stand.scalar[31] ^= 1;
        let (o, f) = open(&key, &stand, &file);
        assert_eq!(f, Some(Fault::Disagree));
        assert_eq!(stand.starts.borrow().len(), 1);
        assert!(matches!(o, crate::pq::Opened::Error(_)));
    }

    /// No entry with our tag: no start, "not for this key". Four entries with our tag: one
    /// start with all four, and the last one opens. A fifth is not tried.
    #[test]
    fn one_start_for_up_to_four_entries() {
        let (key, stand, file) = setup(vec![Act::Good]);
        let other = crate::pq::generate_key().1.parse::<age::pq::Recipient>().unwrap();
        let (o, f) = open(&key, &stand, &crate::testutil::encrypt(&other, b"A=1\n"));
        assert!(matches!(o, crate::pq::Opened::NotForThisKey) && f.is_none());
        assert!(stand.starts.borrow().is_empty() && stand.p256_loads.get() == 0);

        let (stanzas, _, _) = header(&file);
        let real = stanzas.iter().find(|s| s.tag == chip::ENTRY_TYPE).unwrap();
        let r = key.public();
        // Entries with our tag whose ciphertext is another (so the stand-in answers a
        // pseudo-random secret and they do not open), then the real one.
        let decoy = |i: u8| {
            let mut share = base64::Engine::decode(&base64::engine::general_purpose::STANDARD_NO_PAD, &real.args[1]).unwrap();
            share[i as usize] ^= 1;
            let t = chip::tag(&share, r);
            Stanza {
                tag: chip::ENTRY_TYPE.into(),
                args: vec![
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, t),
                    base64::Engine::encode(&base64::engine::general_purpose::STANDARD_NO_PAD, &share),
                ],
                body: real.body.clone(),
            }
        };
        let copy = Stanza { tag: real.tag.clone(), args: real.args.clone(), body: real.body.clone() };
        let id = ChipIdentity::new(&key, &stand);
        let fourth_opens = vec![decoy(1), decoy(2), decoy(3), Stanza { tag: copy.tag.clone(), args: copy.args.clone(), body: copy.body.clone() }];
        assert!(matches!(age::Identity::unwrap_stanzas(&id, &fourth_opens), Some(Ok(_))));
        assert_eq!(*stand.starts.borrow(), vec![4]);
        // The fifth-entry rule: the real entry after four others with our tag is not tried.
        let fifth = vec![decoy(1), decoy(2), decoy(3), decoy(4), copy];
        let id = ChipIdentity::new(&key, &stand);
        assert!(matches!(age::Identity::unwrap_stanzas(&id, &fifth), Some(Err(_))));
        assert_eq!(id.failure(), Some(Fault::DidNotOpen));
        assert_eq!(*stand.starts.borrow(), vec![4, 4, 4]);
    }

    /// One file through an identity with the option on (`served`) or off (None): the
    /// result's kind, the recorded fault, the per-read starts.
    fn open_with(served: Option<ServedAct>, acts: Vec<Act>, prompt: PromptAt) -> (Stand, &'static str, Option<Fault>, usize) {
        let (key, stand, file) = setup(acts);
        stand.served_act.set(served);
        stand.prompt_at.set(prompt);
        let (o, f) = open(&key, &stand, &file);
        let kind = match o {
            crate::pq::Opened::Plain(p) => {
                assert_eq!(p[..], fixture("vector.plain")[..]);
                "plain"
            }
            crate::pq::Opened::Error(_) => "error",
            _ => "other",
        };
        let starts = stand.starts.borrow().len();
        (stand, kind, f, starts)
    }

    /// A served read: the right bytes, no per-read start, nothing recorded or removed.
    #[test]
    fn a_served_read_starts_no_per_read_helper() {
        let (stand, kind, f, starts) = open_with(Some(ServedAct::Answers(Act::Good)), vec![Act::Good], PromptAt::Never);
        assert_eq!((kind, f, starts), ("plain", None, 0));
        assert_eq!(stand.connects.get(), 1);
        assert_eq!(stand.p256_loads.get(), 1);
        assert!(stand.recorded.borrow().is_empty() && stand.removed.get() == 0);
    }

    /// Every row of the fallback table the read decides (the system side decides the
    /// connect rows and handles their socket): the reason recorded, whether the socket is
    /// removed, and a result exactly as with the option off: the same kind, the same fault,
    /// the same per-read starts (a served failure never counts toward the per-read retry).
    #[test]
    fn each_served_fallback_row_reads_exactly_as_off() {
        use Reason::*;
        let good = vec![Act::Good];
        let rows: Vec<(&str, ServedAct, Vec<Act>, PromptAt, Option<Reason>, usize)> = vec![
            ("a start row: nothing recorded", ServedAct::NotUsed(None), good.clone(), PromptAt::Never, None, 0),
            ("stale", ServedAct::NotUsed(Some(Stale)), good.clone(), PromptAt::Never, Some(Stale), 0),
            ("refused while running", ServedAct::NotUsed(Some(RefusedWhileRunning)), good.clone(), PromptAt::Never, Some(RefusedWhileRunning), 0),
            ("peer", ServedAct::NotUsed(Some(Peer)), good.clone(), PromptAt::Never, Some(Peer), 0),
            ("path too long", ServedAct::NotUsed(Some(PathTooLong)), good.clone(), PromptAt::Never, Some(PathTooLong), 0),
            ("folder", ServedAct::NotUsed(Some(Folder)), good.clone(), PromptAt::Never, Some(Folder), 0),
            ("slow: left alone", ServedAct::Fails(Slow), good.clone(), PromptAt::Never, Some(Slow), 0),
            ("declined: left alone", ServedAct::Fails(Declined), good.clone(), PromptAt::Never, Some(Declined), 0),
            ("garbage: removed", ServedAct::Fails(Garbage), good.clone(), PromptAt::Never, Some(Garbage), 1),
            ("wrong secrets, per-read opens: the helper lied", ServedAct::Answers(Act::WrongSecrets), good.clone(), PromptAt::Never, Some(CheckFailed), 1),
            ("another public half", ServedAct::Answers(Act::OtherPublic), good.clone(), PromptAt::Never, Some(CheckFailed), 1),
            ("the other build", ServedAct::Answers(Act::OtherBuild), good.clone(), PromptAt::Never, Some(CheckFailed), 1),
            ("a bad file: fails as off, the helper left alone", ServedAct::Answers(Act::WrongSecrets), vec![Act::WrongSecrets], PromptAt::Never, None, 0),
            ("slow, then the per-read retry", ServedAct::Fails(Slow), vec![Act::Fail(Fault::ExitedWithError), Act::Good], PromptAt::Never, Some(Slow), 0),
            ("slow, then a per-read timeout", ServedAct::Fails(Slow), vec![Act::Fail(Fault::Timeout)], PromptAt::Never, Some(Slow), 0),
            ("p256: needs a prompt at the load", ServedAct::Answers(Act::Good), good.clone(), PromptAt::Load, Some(P256), 0),
            ("p256: needs a prompt at the exchange", ServedAct::Answers(Act::Good), good.clone(), PromptAt::Exchange, Some(P256), 0),
            ("p256: a test key", ServedAct::Answers(Act::Good), good.clone(), PromptAt::TestKey, Some(P256), 0),
        ];
        for (what, served, acts, prompt, reason, removed) in rows {
            let off = open_with(None, acts.clone(), prompt);
            let on = open_with(Some(served), acts, prompt);
            assert_eq!((on.1, on.2, on.3), (off.1, off.2, off.3), "{what}: not as with the option off");
            assert_eq!(*on.0.recorded.borrow(), reason.into_iter().collect::<Vec<_>>(), "{what}");
            assert_eq!(on.0.removed.get(), removed, "{what}");
            assert_eq!(on.0.connects.get(), 1, "{what}");
            assert_eq!(off.0.connects.get(), 0, "{what}: the served path was entered with the option off");
        }
    }

    /// The P-256 half of "disagree" is the binary's own step: `p256`, the socket stays, and
    /// the result is as with the option off.
    #[test]
    fn a_p256_half_that_disagrees_is_not_the_helpers_fault() {
        let run = |served| {
            let (key, mut stand, file) = setup(vec![Act::Good]);
            stand.scalar[31] ^= 1;
            stand.served_act.set(served);
            let (o, f) = open(&key, &stand, &file);
            assert!(matches!(o, crate::pq::Opened::Error(_)));
            let starts = stand.starts.borrow().len();
            let recorded = stand.recorded.borrow().clone();
            (f, starts, recorded, stand.removed.get())
        };
        assert_eq!(run(None), (Some(Fault::Disagree), 1, vec![], 0));
        assert_eq!(run(Some(ServedAct::Answers(Act::Good))), (Some(Fault::Disagree), 1, vec![Reason::P256], 0));
    }

    /// After one served failure the rest of the command reads per-read only (one served
    /// cost per command); after a served read the next file is served again.
    #[test]
    fn one_served_failure_per_command() {
        let (key, stand, file) = setup(vec![Act::Good]);
        let (stanzas, _, _) = header(&file);
        stand.served_act.set(Some(ServedAct::Fails(Reason::Slow)));
        let id = ChipIdentity::new(&key, &stand);
        for _ in 0..3 {
            assert!(matches!(age::Identity::unwrap_stanzas(&id, &stanzas), Some(Ok(_))));
        }
        assert_eq!((stand.connects.get(), stand.starts.borrow().len()), (1, 3));
        assert_eq!(*stand.recorded.borrow(), vec![Reason::Slow]);

        let (key, stand, file) = setup(vec![Act::Good]);
        let (stanzas, _, _) = header(&file);
        stand.served_act.set(Some(ServedAct::Answers(Act::Good)));
        let id = ChipIdentity::new(&key, &stand);
        for _ in 0..3 {
            assert!(matches!(age::Identity::unwrap_stanzas(&id, &stanzas), Some(Ok(_))));
        }
        assert_eq!((stand.connects.get(), stand.starts.borrow().len()), (3, 0));
        // A first read that started a helper: the rest of the command per-read too.
        stand.served_act.set(Some(ServedAct::NotUsed(None)));
        let id = ChipIdentity::new(&key, &stand);
        for _ in 0..2 {
            assert!(matches!(age::Identity::unwrap_stanzas(&id, &stanzas), Some(Ok(_))));
        }
        assert_eq!((stand.connects.get(), stand.starts.borrow().len()), (4, 2));
    }

    /// No entry with our tag: the served path is not entered (no marker look, no connect).
    #[test]
    fn no_entry_for_us_never_reaches_the_served_path() {
        let (key, stand, _) = setup(vec![Act::Good]);
        stand.served_act.set(Some(ServedAct::Answers(Act::Good)));
        let other = crate::pq::generate_key().1.parse::<age::pq::Recipient>().unwrap();
        let (o, _) = open(&key, &stand, &crate::testutil::encrypt(&other, b"A=1\n"));
        assert!(matches!(o, crate::pq::Opened::NotForThisKey));
        assert_eq!(stand.connects.get(), 0);
    }

    #[test]
    fn answers_are_read_exactly() {
        let mut a = Vec::new();
        a.extend_from_slice(MAGIC);
        a.extend_from_slice(&[expected_build(), KIND_MLKEM]);
        a.extend_from_slice(&[7u8; MLKEM_PUBLIC]);
        a.extend_from_slice(&[9u8; 64]);
        let ok = parse_mlkem_answer(&a, 2).unwrap();
        assert!(ok.secrets.len() == 2 && ok.secrets[1][0] == 9 && ok.mlkem_public == vec![7u8; MLKEM_PUBLIC]);
        assert_eq!(parse_mlkem_answer(&a, 1).err(), Some(Fault::Malformed), "one secret too many");
        assert_eq!(parse_mlkem_answer(&a[..a.len() - 1], 2).err(), Some(Fault::Malformed), "short");
        let mut m = a.clone();
        m[0] = b'X';
        assert_eq!(parse_mlkem_answer(&m, 2).err(), Some(Fault::Malformed), "magic");
        let mut k = a.clone();
        k[5] = KIND_PROBE;
        assert_eq!(parse_mlkem_answer(&k, 2).err(), Some(Fault::Malformed), "kind");
        let p = |b: u8, v: u8| [&MAGIC[..], &[b, KIND_PROBE, v]].concat();
        let me = expected_build();
        let other = me ^ BUILD_CHIP ^ BUILD_TEST_KEYS;
        assert_eq!(parse_probe_answer(&p(me, 0)), Ok(Probe::Yes));
        assert_eq!(parse_probe_answer(&p(me, 1)), Ok(Probe::OldMacOs));
        assert_eq!(parse_probe_answer(&p(me, 2)), Ok(Probe::NoEnclave));
        assert_eq!(parse_probe_answer(&p(me, 3)), Err(Fault::Malformed));
        assert_eq!(parse_probe_answer(&p(other, 0)), Err(Fault::WrongBuild), "a helper of the other build is refused");
        assert_eq!(parse_probe_answer(&p(me, 0)[..6]), Err(Fault::Malformed));
        let req = mlkem_request(&[5u8; 40], &[&[1u8; CT_PQ], &[2u8; CT_PQ]]);
        assert_eq!(req.len(), 4 + 1 + 2 + 40 + 1 + 2 * CT_PQ);
        assert_eq!(&req[..7], &[b'F', b'S', b'C', b'1', KIND_MLKEM, 0, 40]);
        assert_eq!(req[47], 2);
    }

    /// "Make a key": the exact layout of the expected build, and nothing else. Every cut of
    /// a good answer, and one byte more, is malformed (and none of it panics).
    #[test]
    fn the_make_key_answer_is_read_exactly() {
        let answer = |build: u8, n: usize, m: usize| {
            let mut a = [&MAGIC[..], &[build, KIND_MAKE_KEY]].concat();
            for (len, fill) in [(n, 1u8), (m, 2u8)] {
                a.extend_from_slice(&(len as u16).to_be_bytes());
                a.extend(std::iter::repeat_n(fill, len));
            }
            a.extend_from_slice(&[4u8; P256_X963]);
            a.extend_from_slice(&[5u8; MLKEM_PUBLIC]);
            a
        };
        let me = expected_build();
        assert_eq!(make_key_request(), b"FSC1\x02");
        let a = answer(me, 97, 64);
        let k = parse_make_key_answer(&a).unwrap();
        assert!(k.p256_blob.len() == 97 && k.p256_blob.iter().all(|&b| b == 1), "the P-256 blob");
        assert!(k.mlkem_blob.len() == 64 && k.mlkem_blob.iter().all(|&b| b == 2), "the ML-KEM blob");
        assert!(k.p256_x963 == [4u8; P256_X963] && k.mlkem_public == vec![5u8; MLKEM_PUBLIC], "the public halves");
        for cut in 0..a.len() {
            assert_eq!(parse_make_key_answer(&a[..cut]).err(), Some(Fault::Malformed), "cut at {cut}");
        }
        assert_eq!(parse_make_key_answer(&[&a[..], &[0]].concat()).err(), Some(Fault::Malformed), "one byte more");
        let other = me ^ BUILD_CHIP ^ BUILD_TEST_KEYS;
        assert_eq!(parse_make_key_answer(&answer(other, 97, 64)).err(), Some(Fault::WrongBuild), "the other build");
        for (n, m) in [(MIN_BLOB - 1, 64), (97, MAX_BLOB + 1), (0, 64)] {
            assert_eq!(parse_make_key_answer(&answer(me, n, m)).err(), Some(Fault::Malformed), "blobs of {n} and {m} bytes");
        }
        for (n, m) in [(MIN_BLOB, MAX_BLOB), (MAX_BLOB, MIN_BLOB)] {
            assert!(parse_make_key_answer(&answer(me, n, m)).is_ok(), "blobs of {n} and {m} bytes");
        }
        assert_eq!(answer(me, MAX_BLOB, MAX_BLOB).len(), MAKE_KEY_ANSWER_MAX);
        let mut kind = a.clone();
        kind[5] = KIND_PROBE;
        assert_eq!(parse_make_key_answer(&kind).err(), Some(Fault::Malformed), "kind");
    }

    #[test]
    fn the_p256_step_takes_the_timing_guard() {
        use p256::elliptic_curve::sec1::ToSec1Point;
        let soft = SoftEcdh(p256::SecretKey::from_slice(&[0x11; 32]).unwrap());
        let point: [u8; 65] = soft.0.public_key().to_sec1_point(false).as_bytes().try_into().unwrap();
        let e = || Entry { ct_pq: Box::new([0u8; CT_PQ]), point, body: [0u8; 32] };
        let n = crate::pq::timing::entered();
        assert_eq!(p256_step(&soft, &[e(), e()]).map(|v| v.len()), Ok(2));
        assert_eq!(crate::pq::timing::entered(), n + 1);
    }
}
