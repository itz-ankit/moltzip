//! MoltZip engine: extract archives in place, truncating the archive behind
//! each committed batch so the disk only needs room for the output.

pub mod codec;
pub mod engine;
pub mod format;
pub mod journal;
pub mod platform;
mod rar;
pub mod restore;
pub mod sevenz;
mod spanned;
pub mod state;
pub mod storage;
pub mod stream;

pub use engine::{default_output, Extraction, NoSpace, Options, Plan, Stopped, Summary, human};
pub use format::PasswordNeeded;
