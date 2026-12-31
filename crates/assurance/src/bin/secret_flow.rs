//! Does any branch or memory address in the pinned ml-kem's ML-KEM-768 decapsulation
//! depend on a secret? Run under valgrind by `../../secret-flow.sh`, which reads the answer.
//!
//! The key's whole seed is marked as undefined memory (a client request to valgrind's
//! memcheck), then a key is made from it and one ciphertext is decapsulated. Memcheck
//! follows undefined bits through the arithmetic and reports each branch and each address
//! that depends on one. The matrix seed is public but comes out of the same hash, so
//! `sample_ntt` (its rejection sampling) reports, and must be the only one that does. `control`
//! adds an early-exit compare of the shared secret, which must be reported.
//!
//! x86-64 only (the request's instructions). The seed is a fixed, made-up one.

#[cfg(target_arch = "x86_64")]
fn main() {
    use ml_kem::{kem::Decapsulate, ml_kem_768::Ciphertext, FromSeed, MlKem768, Seed};
    use std::hint::black_box;

    /// Marks bytes undefined (1) or defined (2). Outside valgrind the instructions do nothing.
    fn mark(what: u64, bytes: &[u8]) {
        let request = [((b'M' as u64) << 24 | (b'C' as u64) << 16) + what, bytes.as_ptr() as u64, bytes.len() as u64, 0, 0, 0];
        // SAFETY: valgrind.h's sequence for amd64: four rotations of rdi that add up to none
        // and an exchange of rbx with itself; rax points to the request, rdx is the answer.
        unsafe {
            std::arch::asm!(
                "rol rdi, 3", "rol rdi, 13", "rol rdi, 61", "rol rdi, 51", "xchg rbx, rbx",
                in("rax") request.as_ptr(), inout("rdx") 0u64 => _, options(nostack)
            );
        }
    }

    #[inline(never)]
    fn leaky_control(a: &[u8], b: &[u8]) -> bool {
        for i in 0..a.len() {
            if a[i] != b[i] {
                return false;
            }
        }
        true
    }

    let control = std::env::args().nth(1).as_deref() == Some("control");
    let seed = Seed::from(std::array::from_fn::<u8, 64, _>(|i| i as u8 * 3 + 1));
    let ct = Ciphertext::from(std::array::from_fn::<u8, 1088, _>(|i| (i * 7) as u8));
    mark(1, &seed);
    let key = MlKem768::from_seed(black_box(&seed)).0;
    let shared = key.decapsulate(black_box(&ct));
    if control {
        black_box(leaky_control(&shared[..], &ct[..32]));
    }
    // The secret of a made-up key: printed so that the work above cannot be left out.
    mark(2, &shared[..]);
    println!("{:02x?}", &shared[..4]);
}

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    eprintln!("secret-flow: x86-64 only");
    std::process::exit(2);
}
