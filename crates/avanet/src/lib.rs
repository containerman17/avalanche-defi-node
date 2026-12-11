//! avanet: Avalanche p2p transport for a non-validator peer.
//!
//! Transport only: TLS 1.3 with a throwaway staking certificate, the p2p
//! Handshake, peer lists, ping answers, reconnects, and the consensus
//! requests PullQuery, Get, GetAncestors plus AppGossip. It knows nothing
//! about validators, acceptance or proposers. Wire facts are taken from
//! avalanchego v1.15.3; the file:line notes point there.

pub mod bloom;
pub mod ids;
pub mod keys;
mod net;
pub mod proto;
pub mod tls;

pub use ids::{ChainId, Id, NodeId, FUJI_C_CHAIN, MAINNET_C_CHAIN};
pub use net::{fuji_bootstrappers, mainnet_bootstrappers, now_ns, Config, Event, Net, Rtt, Stats, PING_FREQUENCY, increase_delay, next_redial_delay};
