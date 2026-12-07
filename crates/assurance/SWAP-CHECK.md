# Swap check: can aws-lc-rs open an age post-quantum key?

Plan section 2.8 asks one question, in at most a day: can `aws-lc-rs`, through its
documented interface, build an ML-KEM-768 decapsulation key from the 64-byte seed form that
an age post-quantum key holds?

**Answer: no.** Checked on 2026-12-07 against `aws-lc-rs` 1.19.0 (with `aws-lc-sys` 0.47.0),
the version this crate's `Cargo.lock` resolves.

## What was checked

- `aws_lc_rs::kem::DecapsulationKey::new(alg, bytes)`: the only constructor from bytes. It
  takes exactly `alg.decapsulate_key_size()` bytes, which for `ML_KEM_768` is 2400, the
  expanded FIPS 203 form. Anything shorter is `KeyRejected::too_small()`. The test
  `aws_lc_refuses_the_seed_form` in `tests/cross_check.rs` shows a 64-byte seed is refused
  and the 2400-byte expanded key of the same seed is accepted. If a later `aws-lc-rs` takes
  the seed, that test goes red.
- `DecapsulationKey::generate(alg)`: random only, no seed argument.
- `DecapsulationKey::key_bytes()`: exports the 2400-byte form, not a seed.
- The `pkcs8`, `encoding` and `unstable` modules: nothing for ML-KEM keys. A search of the
  `aws-lc-rs` 1.19.0 source for "seed" finds only X25519 and TLS PRF uses.

## Near misses, recorded and not built

- The C library underneath has `EVP_PKEY_keygen_deterministic`, which builds a KEM key from
  a seed, and `EVP_PKEY_get_private_seed`. They are declared in
  `include/openssl/experimental/kem_deterministic_api.h` (marked experimental) and reachable
  from Rust only as raw `unsafe` bindings in `aws-lc-sys`. That is not the documented
  `aws-lc-rs` interface, and using it means writing and keeping our own unsafe wrapper.
- Expanding the seed to the 2400-byte form with `ml-kem` and handing that to `aws-lc-rs`
  works (the cross-check test does it), but the key generation then still runs in `ml-kem`,
  so it is not an independent second backend for the key.

## Consequence

Per plan 2.8: the second backend is not a 1.0.0 build variant. The answer to a flaw found
in `ml-kem` is a fixed pinned version in a small release, and `rekey` if keys are affected.
No X-Wing or HPKE code was written for this check.
