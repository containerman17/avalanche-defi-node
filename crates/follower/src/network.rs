//! The network a follower runs on, named by its C-Chain ID: the values that
//! differ between Fuji and mainnet (avalanchego v1.15.3).

use avanet::{Id, NodeId};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Fuji,
    Mainnet,
}

impl Network {
    /// The network of a C-Chain ID (`genesis/generate/checkpoints/main.go:28-30`).
    pub fn of_chain(chain: &Id) -> Option<Network> {
        if *chain == Id::parse(avanet::FUJI_C_CHAIN).unwrap() {
            Some(Network::Fuji)
        } else if *chain == Id::parse(avanet::MAINNET_C_CHAIN).unwrap() {
            Some(Network::Mainnet)
        } else {
            None
        }
    }

    pub fn c_chain(self) -> Id {
        Id::parse(match self {
            Network::Fuji => avanet::FUJI_C_CHAIN,
            Network::Mainnet => avanet::MAINNET_C_CHAIN,
        })
        .unwrap()
    }

    /// The `network` line of a pchain snapshot.
    pub fn pchain_name(self) -> &'static str {
        match self {
            Network::Fuji => pchain::FUJI.name,
            Network::Mainnet => pchain::MAINNET.name,
        }
    }

    /// The P snapshot built into `pchain`.
    pub fn snapshot(self) -> &'static [u8] {
        match self {
            Network::Fuji => pchain::fuji_snapshot(),
            Network::Mainnet => pchain::mainnet_snapshot(),
        }
    }

    pub fn bootstrappers(self) -> Vec<(NodeId, std::net::SocketAddr)> {
        match self {
            Network::Fuji => avanet::fuji_bootstrappers(),
            Network::Mainnet => avanet::mainnet_bootstrappers(),
        }
    }

    /// Granite activation (unix s) and the acp181 epoch duration (s)
    /// (`upgrade/upgrade.go:39-40` mainnet, `:64-65` Fuji).
    pub fn granite(self) -> (u64, i64) {
        match self {
            Network::Fuji => (crate::pvm::FUJI_GRANITE_TIME, crate::pvm::FUJI_GRANITE_EPOCH_S),
            Network::Mainnet => (crate::pvm::MAINNET_GRANITE_TIME, crate::pvm::MAINNET_GRANITE_EPOCH_S),
        }
    }

    /// The avanet settings; mainnet starts only with `allow_mainnet`.
    pub fn avanet_config(self, key_dir: PathBuf, peer_cache: PathBuf, allow_mainnet: bool) -> avanet::Config {
        match self {
            Network::Fuji => avanet::Config::fuji(key_dir, peer_cache),
            Network::Mainnet => {
                let mut c = avanet::Config::mainnet(key_dir, peer_cache);
                c.allow_mainnet = allow_mainnet;
                c
            }
        }
    }
}
