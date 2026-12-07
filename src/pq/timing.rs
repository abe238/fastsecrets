//! The processor's data-independent-timing mode (DIT) around secret-key work.
//!
//! DIT is a per-thread processor state bit on arm64. With it on, the processor runs the
//! instructions Arm lists as data-independent-time in a time that does not depend on their
//! data. Apple documents it for constant-time cryptographic code and switches it on inside
//! its own cryptographic libraries; the post-quantum code here is Rust, so it switches the
//! mode on itself. In both T22 diagnosis runs on an Apple M5 (`crates/assurance/results/`),
//! one fixed ciphertext against random ones showed a timing difference in the ML-KEM
//! decapsulation with the mode off and none with it on; the runs did not pin down why.
//!
//! Sources (read for this file; nothing below is from memory):
//! - Apple, "Writing ARM64 code for Apple platforms", section "Enable DIT for constant-time
//!   cryptographic operations":
//!   https://developer.apple.com/documentation/xcode/writing-arm64-code-for-apple-platforms#Enable-DIT-for-constant-time-cryptographic-operations
//!   The `hw.optional.arm.FEAT_DIT` and `hw.optional.arm.FEAT_SB` checks, bit 24, the
//!   speculation barrier after switching on (`sb`, else `dsb nsh` then `isb sy`), and
//!   "restore the previous value instead of unconditionally turning it off".
//! - Arm, "DIT, Data Independent Timing" (AArch64 registers, DDI 0601, 2026-09):
//!   https://developer.arm.com/documentation/ddi0601/2026-09/AArch64-Registers/DIT--Data-Independent-Timing
//!   The bit is bit 24; `MRS <Xt>, DIT` reads it and `MSR DIT, <Xt>` sets it from bit 24 of
//!   the register at every exception level, EL0 (a user program) included; any access is
//!   UNDEFINED where FEAT_DIT is not implemented, hence the check before every access.
//! - Linux: `Documentation/arch/arm64/elf_hwcaps.rst` (HWCAP_DIT: "Functionality implied by
//!   ID_AA64PFR0_EL1.DIT == 0b0001"; HWCAP_SB likewise for ID_AA64ISAR1_EL1.SB; a program
//!   must check the hwcap before using the feature), `arch/arm64/include/uapi/asm/hwcap.h`
//!   (HWCAP_DIT = 1 << 24, HWCAP_SB = 1 << 29) and `include/uapi/linux/auxvec.h`
//!   (AT_HWCAP = 16), all at https://github.com/torvalds/linux (master, read 2026-12-07).
//!
//! The register form of `MSR` is used on both systems (Apple's sample writes the immediate
//! form), because Arm's page states its effect at EL0 directly, and one instruction
//! sequence on both systems means the macOS tests cover the bytes Linux runs.
//!
//! This file is compiled into the reader, the core crate and the timing harness, so it
//! uses no `crate::` path and only the standard library.

use std::marker::PhantomData;

// Test builds only: how many guards this thread has made, so a unit test can prove that a
// function takes the guard even on a machine without the mode, where the bit cannot show it.
#[cfg(test)]
thread_local! {
    static ENTERED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Guards made on this thread so far (test builds only).
#[cfg(test)]
pub(crate) fn entered() -> u64 {
    ENTERED.with(|c| c.get())
}

/// Does this processor and system offer the mode. Detected once per process.
pub fn available() -> bool {
    imp::features().dit
}

/// The bit as the processor reports it now, read fresh each call; false where the mode
/// does not exist.
pub fn is_on() -> bool {
    // SAFETY: the instruction is only reached where the feature is present (Arm: any
    // access is UNDEFINED otherwise).
    available() && unsafe { imp::read() }
}

/// Holds the mode on for the current thread until dropped, then puts back what was there
/// before: it switches the mode off only if it was off when the guard was made, so nested
/// guards leave an outer one in force. Neither `Send` nor `Sync`: the bit belongs to one
/// thread. Drop guards in the reverse order they were made (scopes do this); dropping an
/// outer guard first switches the mode off under a live inner one.
#[must_use = "the mode is on only while the guard lives"]
pub struct Guard {
    switch_off: bool,
    _one_thread: PhantomData<*const ()>,
}

impl Guard {
    /// Switches the mode on for this thread where it exists; does nothing elsewhere.
    pub fn enter() -> Guard {
        #[cfg(test)]
        ENTERED.with(|c| c.set(c.get() + 1));
        let mut switch_off = false;
        let f = imp::features();
        // SAFETY: every instruction below runs only where the feature is present.
        if f.dit && !unsafe { imp::read() } {
            unsafe {
                imp::write(true);
                // Apple: a speculation barrier after switching on, so the instructions that
                // follow already run under the new state.
                if f.sb {
                    imp::sb();
                } else {
                    imp::dsb_isb();
                }
            }
            switch_off = true;
        }
        Guard { switch_off, _one_thread: PhantomData }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if self.switch_off {
            // SAFETY: `switch_off` is set only after the feature was found present.
            unsafe { imp::write(false) };
        }
    }
}

#[derive(Clone, Copy)]
struct Features {
    dit: bool,
    sb: bool,
}

#[cfg(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux")))]
mod imp {
    use super::Features;
    use std::arch::asm;
    use std::sync::OnceLock;

    pub(super) fn features() -> Features {
        static F: OnceLock<Features> = OnceLock::new();
        *F.get_or_init(detect)
    }

    #[cfg(target_os = "macos")]
    fn detect() -> Features {
        use std::ffi::{c_char, c_int, c_void, CStr};
        // Declared here rather than through the libc crate, so the core gains no dependency.
        extern "C" {
            fn sysctlbyname(
                name: *const c_char,
                oldp: *mut c_void,
                oldlenp: *mut usize,
                newp: *mut c_void,
                newlen: usize,
            ) -> c_int;
        }
        fn flag(name: &CStr) -> bool {
            let mut v: c_int = 0;
            let mut len = std::mem::size_of::<c_int>();
            // SAFETY: a NUL-terminated name, an int-sized output buffer and its length.
            let rc = unsafe {
                sysctlbyname(name.as_ptr(), (&mut v as *mut c_int).cast(), &mut len, std::ptr::null_mut(), 0)
            };
            rc == 0 && v != 0
        }
        Features { dit: flag(c"hw.optional.arm.FEAT_DIT"), sb: flag(c"hw.optional.arm.FEAT_SB") }
    }

    #[cfg(target_os = "linux")]
    fn detect() -> Features {
        use std::ffi::c_ulong;
        extern "C" {
            fn getauxval(kind: c_ulong) -> c_ulong;
        }
        const AT_HWCAP: c_ulong = 16;
        const HWCAP_DIT: c_ulong = 1 << 24;
        const HWCAP_SB: c_ulong = 1 << 29;
        // SAFETY: getauxval takes a plain integer and is handed no pointer of ours.
        let hw = unsafe { getauxval(AT_HWCAP) };
        Features { dit: hw & HWCAP_DIT != 0, sb: hw & HWCAP_SB != 0 }
    }

    // The target features let the assembler take these instructions on a generic arm64
    // build (an Apple build has them by default); callers check the hardware first.
    // No `nomem` and no `pure`: the compiler must neither move memory work across a
    // switch nor reuse an earlier reading.

    #[target_feature(enable = "dit")]
    pub(super) unsafe fn read() -> bool {
        let v: u64;
        asm!("mrs {v}, dit", v = out(reg) v, options(nostack, preserves_flags));
        (v >> 24) & 1 == 1
    }

    #[target_feature(enable = "dit")]
    pub(super) unsafe fn write(on: bool) {
        let v: u64 = (on as u64) << 24;
        asm!("msr dit, {v}", v = in(reg) v, options(nostack, preserves_flags));
    }

    #[target_feature(enable = "sb")]
    pub(super) unsafe fn sb() {
        asm!("sb", options(nostack, preserves_flags));
    }

    pub(super) unsafe fn dsb_isb() {
        asm!("dsb nsh", "isb sy", options(nostack, preserves_flags));
    }
}

/// Every other target (Intel and AMD have no such switch a program can set; other arm64
/// systems are not checked here): "not available", and the guard does nothing.
#[cfg(not(all(target_arch = "aarch64", any(target_os = "macos", target_os = "linux"))))]
mod imp {
    use super::Features;

    pub(super) fn features() -> Features {
        Features { dit: false, sb: false }
    }
    pub(super) unsafe fn read() -> bool {
        false
    }
    pub(super) unsafe fn write(_on: bool) {}
    pub(super) unsafe fn sb() {}
    pub(super) unsafe fn dsb_isb() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Puts the bit in a known state on this test thread, so the switch-on path is the one
    /// tested whatever the thread started with.
    fn force(on: bool) {
        if available() {
            unsafe { imp::write(on) };
            assert_eq!(is_on(), on);
        }
    }

    /// Prints which case ran, so a CI log shows whether the real path was tested.
    #[test]
    fn which_case_ran() {
        if available() {
            println!("timing mode (DIT): available here, the real switch was tested");
        } else {
            println!("timing mode (DIT): not available here, only the no-op path was tested");
        }
    }

    /// Every Apple silicon Mac has the mode, so a "no" here is a detection fault, and the
    /// tests above would pass on the no-op path without it.
    #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
    #[test]
    fn apple_silicon_has_the_mode() {
        assert!(available());
    }

    #[test]
    fn guard_switches_on_and_restores() {
        force(false);
        let n = entered();
        {
            let _g = Guard::enter();
            assert_eq!(entered(), n + 1, "the test counter sees each guard");
            assert_eq!(is_on(), available(), "on inside a guard where the mode exists");
            {
                let _inner = Guard::enter();
                assert_eq!(is_on(), available());
            }
            assert_eq!(is_on(), available(), "a nested guard leaves the outer one on");
        }
        assert!(!is_on(), "off again after the guard, as before it");
    }

    /// A guard made while the mode is already on leaves it on (Apple: restore, do not
    /// turn off unconditionally).
    #[test]
    fn guard_keeps_an_earlier_on() {
        if !available() {
            return;
        }
        force(true);
        drop(Guard::enter());
        assert!(is_on());
        force(false);
    }

    #[test]
    fn without_the_mode_nothing_changes() {
        if available() {
            return;
        }
        assert!(!is_on());
        let _g = Guard::enter();
        assert!(!is_on());
    }
}
