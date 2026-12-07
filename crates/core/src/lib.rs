//! The post-quantum file operations of fastsecrets 1.0.0: the header policy (D3), the
//! recipients list (D4), encrypt with the header limit checked before writing (D14),
//! decrypt that checks the policy on the same bytes it opens (B4), and file keys.
//!
//! No classic key code is compiled in: the `age` crate is built with default features off.
//! A crate that names a classic key type does not build, while the post-quantum types do
//! (the control, so the two below fail for the right reason):
//!
//! ```
//! let _ = age::pq::Identity::generate();
//! let _: Option<age::tagpq::Recipient> = None;
//! ```
//!
//! ```compile_fail
//! let _ = age::x25519::Identity::generate();
//! ```
//!
//! ```compile_fail
//! let _: Option<age::tag::Recipient> = None;
//! ```
//!
//! (Both hold for `cargo test -p fastsecrets-core`. A build of the whole workspace unifies
//! the reader's `age` features into this crate, so there the policy check below, which
//! reads the header itself, is what refuses a classic file, not missing code.)

#[path = "../../../src/pq/mod.rs"]
mod pq;
pub use pq::*;
