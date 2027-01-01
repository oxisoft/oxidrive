//! oxidrive daemon and command-line interface: background sync for desktops and headless servers.
//!
//! `oxidrived` owns the config, the indexes and the keys; `oxidrive` sends it one request
//! over a local socket ([`ipc`]) and prints the answer. Design: docs/client.md.

pub use oxisoft_drive_ffi::account;
pub mod backups;
pub mod cli;
pub mod config;
pub mod daemon;
pub mod feeds;
pub mod folder;
pub mod ipc;
pub mod logs;
pub mod pass;
pub mod pins;
pub mod running;
pub mod schedule;
pub mod secrets;
pub mod socket;
