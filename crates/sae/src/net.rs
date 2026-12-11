//! The two networks: the executor config (coreth rules on the copied revm
//! executor) and the
//! endpoints. Upgrade times: avalanchego v1.15.3 upgrade/upgrade.go
//! (mainnet lines 36-41, Fuji 61-66).

use alloy_primitives::{B256, U256};
use exec::config::{Config, FeeConfig, PrecompileConfig, WARP};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Net {
    Mainnet,
    Fuji,
}

impl Net {
    pub fn parse(s: &str) -> Net {
        match s {
            "mainnet" => Net::Mainnet,
            "fuji" => Net::Fuji,
            _ => panic!("network {s}: mainnet or fuji"),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Net::Mainnet => "mainnet",
            Net::Fuji => "fuji",
        }
    }
    pub fn rpc(self) -> &'static str {
        match self {
            Net::Mainnet => "https://api.avax.network/ext/bc/C/rpc",
            Net::Fuji => "https://api.avax-test.network/ext/bc/C/rpc",
        }
    }
    pub fn dir(self) -> String {
        format!("defi-node-data/{}", self.name())
    }
    /// HeliconTime (Unix seconds).
    pub fn helicon(self) -> u64 {
        match self {
            Net::Mainnet => 1790089200,
            Net::Fuji => 1785250800,
        }
    }

    /// The executor config for SAE blocks: Cancun (ShanghaiTime = Durango,
    /// CancunTime = Etna, no Prague: vms/saevm/cchain/genesis.go:100-101),
    /// Granite precompiles, warp from Durango, predicate results at offset 0
    /// of header.Extra under Helicon (customtypes/extra.go:63).
    pub fn config(self) -> Config {
        let (chain_id, network_id, chain, durango, etna, fortuna, granite) = match self {
            Net::Mainnet => (43114, 1, "2q9e4r6Mu3U68nU1fYjgbR6JvwrRx36CohpAX5UQxse55x1Q5", 1709740800, 1734368400, 1744124400, 1763568000),
            Net::Fuji => (43113, 5, "yH8D7ThNJkxmtkuv2jgBa4P1Rn3Qpr4pPr7QYNfcdoS6k6HWp", 1707840000, 1732550400, 1741878000, 1761750000),
        };
        let raw = bs58::decode(chain).into_vec().expect("chain id");
        let blockchain_id = B256::from_slice(&raw[..32]);
        Config {
            chain_id,
            fee_config: FeeConfig {
                gas_limit: U256::from(15_000_000u64),
                target_block_rate: 2,
                min_base_fee: U256::from(1u64),
                target_gas: U256::from(15_000_000u64),
                base_fee_change_denominator: U256::from(36u64),
                min_block_gas_cost: U256::ZERO,
                max_block_gas_cost: U256::from(1_000_000u64),
                block_gas_cost_step: U256::from(200_000u64),
            },
            allow_fee_recipients: false,
            subnet_evm: 0,
            durango: Some(durango),
            etna: Some(etna),
            fortuna: Some(fortuna),
            granite: Some(granite),
            genesis_precompiles: vec![PrecompileConfig {
                key: "warpConfig",
                address: WARP,
                timestamp: durango,
                disable: false,
                admins: vec![],
                enabled: vec![],
                managers: vec![],
                initial_fee_config: None,
                initial_mint: vec![],
                initial_reward: None,
                quorum_numerator: 0,
                require_primary_network_signers: true,
            }],
            precompile_upgrades: vec![],
            state_upgrades: vec![],
            alloc: Default::default(),
            genesis_timestamp: 0,
            network_id,
            blockchain_id,
            subnet_id: B256::ZERO,
            extra_prefix: 0,
        }
    }
}
