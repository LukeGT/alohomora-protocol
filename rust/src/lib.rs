//! The messages between an Alohomora host and phone, generated from `schema/`, and the one way to read them: [`load`].
//!
//! It does no cryptography. What is hashed, signed and encrypted is described in `schema/alohomora.proto`.

mod load;

pub use load::{load, LoadError, MAX_MESSAGE_BYTES};

#[allow(clippy::all, missing_docs)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/alohomora.rs"));
}
pub use generated::*;
