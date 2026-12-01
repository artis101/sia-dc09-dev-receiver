//! SIA DC-09 protocol toolkit: frame parsing and building, AES handling,
//! SIA DC-03 / Contact ID payload decoding, and the receiver, sender and
//! proxy used by the `sia-dc09-dev-receiver` command-line tool.
//!
//! This is a development and debugging aid, not a production alarm receiver.

#![forbid(unsafe_code)]

pub mod client;
pub mod codes;
pub mod crc;
pub mod crypto;
pub mod decode;
pub mod frame;
pub mod json;
pub mod log;
pub mod net;
pub mod payload;
pub mod proxy;
pub mod server;
pub mod stream;
pub mod timestamp;
