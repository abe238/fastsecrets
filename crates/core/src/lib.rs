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
//! (Both hold for this crate and for the `fastsecrets` crate, which compiles the same
//! files with the same `age` features and carries the same three doc tests.)
//!
//! The timing guard stays on the thread that made it, because the processor bit it holds
//! belongs to that thread. It builds (the control), and it is neither `Send` nor `Sync`:
//!
//! ```
//! let _g = fastsecrets_core::timing::Guard::enter();
//! fn is_sized<T: Sized>() {}
//! is_sized::<fastsecrets_core::timing::Guard>();
//! ```
//!
//! ```compile_fail
//! fn is_send<T: Send>() {}
//! is_send::<fastsecrets_core::timing::Guard>();
//! ```
//!
//! ```compile_fail
//! fn is_sync<T: Sync>() {}
//! is_sync::<fastsecrets_core::timing::Guard>();
//! ```

#[path = "../../../src/pq/mod.rs"]
mod pq;
pub use pq::*;
