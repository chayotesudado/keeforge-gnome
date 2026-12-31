//! The KeeForge vault engine and browser bridge, without any user interface.
pub mod bridge;
pub mod generator;
pub mod kdbx;
pub mod otp;
pub mod passkey;
pub mod refs;
pub mod sites;
pub mod store;
pub mod template;
pub mod vault;
pub mod xml;

pub use kdbx::{CompositeKey, Error};
pub use store::Store;
pub use vault::{EntryDraft, Uuid, Vault};
