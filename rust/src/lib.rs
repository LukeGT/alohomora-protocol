//! The messages between an Alohomora host and phone, generated from `schema/`, and the one way to read them: [`load`].
//!
//! And the rule for backup passwords, [`backup_password_bits`].
//!
//! It does no cryptography. What is hashed, signed and encrypted is described in `schema/alohomora.proto`.

mod backup_password;
mod load;

pub use backup_password::{
    backup_password_bits, canonical_backup_password, is_typable, MAX_BACKUP_PASSWORD_BYTES, MIN_BACKUP_PASSWORD_BITS,
};
pub use load::{load, LoadError, MAX_MESSAGE_BYTES};

#[allow(clippy::all, missing_docs)]
mod generated {
    include!(concat!(env!("OUT_DIR"), "/alohomora.rs"));
}
pub use generated::*;
