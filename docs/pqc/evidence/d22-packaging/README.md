# D22: one copy of the core, one published crate

Date: 2026-12-07. Evidence for `docs/pqc/plan-v4.md`: decision D22 and section 5.7.

## The question

`cargo install fastsecrets` installs the one crate that is published. crates.io refuses a
crate that depends on an unpublished one, so the core cannot be a path dependency of the
reader. Can the core's source live inside the main crate, and still be tested as a crate of
its own (for Windows, T18, and for the feature check, T5)?

## What was tried

A throwaway local copy of branch `claude/pqc-w2-core` (commit `36d977d`), never pushed:

- `crates/core/src/lib.rs` and `armor.rs` moved to `src/pq/mod.rs` and `src/pq/armor.rs`.
- `src/lib.rs` gained `pub mod pq;`.
- `crates/core/src/lib.rs` became the crate's own documentation (with the three doc tests
  that show classic key types do not compile) and three lines:

  ```rust
  #[path = "../../../src/pq/mod.rs"]
  mod pq;
  pub use pq::*;
  ```

- The one `include_str!` in the moved file got its new relative path.

The shared files use no `crate::` path, so they compile the same in both places.

## Result

| Command | Result |
|---|---|
| `cargo test -p fastsecrets-core --locked` | 5 unit tests, 9 integration tests, the feature tree test and 3 doc tests pass |
| `cargo test --locked --lib pq::` (the main crate) | the same 5 unit tests pass inside the reader |
| `cargo package --allow-dirty --locked --list` (the main crate) | 49 files, with `src/pq/mod.rs` and `src/pq/armor.rs`, and nothing under `crates/` |
| `cargo package --allow-dirty --locked` (the main crate) | packaged, and the verify build of the packed crate passes |

Nothing was published. `cargo package` builds the archive and compiles it; it does not
upload.

## What this does not show

- The reader using the core. In this copy the module is compiled in and unused; W2c makes
  the reader open files through it.
- The classic-type doc tests inside the main crate. They hold for the thin crate, whose
  `age` features are `armor` only. The main crate still has the default features until W2c.
- The two copies of the armor reader becoming one. `src/armor.rs` and `src/pq/armor.rs`
  differ only in their header comment; W2c removes the first.
- A Windows build of the thin crate with this layout (T18 runs in CI).
