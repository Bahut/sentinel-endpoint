//! Incident investigation and forensics (v0.7.0).
//!
//! Everything here is local and read-only with respect to the monitored system. State written by
//! this module lives in SENTINEL's own state directory with mode 0600/0700 and is bounded.
pub mod cases;
pub mod cli;
pub mod correlate;
pub mod evidence;
pub mod model;
pub mod netinv;
pub mod normalize;
pub mod process;
pub mod report;
pub mod store;
