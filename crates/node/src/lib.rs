//! The DeFi node's block loop: a snapshot imported into the store, raw blocks from a
//! directory or a local node's RPC, each block executed by the exec crate (through sae) on
//! the store, its write set applied, and every header root checked through the SAE root
//! mapping. A wrong root is a hard stop.

pub mod base;
pub mod db;
pub mod partial;
pub mod prefetch;
pub mod layers;
pub mod run;
pub mod source;
pub mod writes;
