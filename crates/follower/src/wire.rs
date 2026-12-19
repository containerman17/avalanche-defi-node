//! What the follower needs from the network: avanet's [`avanet::Net`], or a
//! script in tests.

use avanet::{ChainId, Id, Net, NodeId, Stats};
use std::time::Duration;

/// Sends return the write time (ns), 0 when the peer is not up (then no
/// Failed event follows).
pub trait Wire: Send + Sync {
    fn stop(&self) {}
    fn node_id(&self) -> NodeId;
    fn pull_query(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id, height: u64) -> u64;
    fn get(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id) -> u64;
    fn get_ancestors(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id) -> u64;
    fn put(&self, peer: NodeId, chain: ChainId, req: u32, container: &[u8]) -> u64;
    fn get_accepted_frontier(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration) -> u64;
    fn get_accepted(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, ids: &[Id]) -> u64;
    fn app_gossip(&self, peers: &[NodeId], chain: ChainId, bytes: &[u8]) -> Vec<(NodeId, u64)>;
    fn gossip_if(&self, peer: NodeId, chain: ChainId, bytes: &[u8], ready: &dyn Fn() -> bool) -> Option<u64> {
        if !self.is_up(&peer) || !ready() { return None; }
        Some(self.app_gossip(&[peer], chain, bytes).first().map_or(0, |(_, at)| *at))
    }
    fn want_peers(&self, ids: &[NodeId]);
    fn is_up(&self, peer: &NodeId) -> bool;
    fn stats(&self) -> Stats;
    /// the kernel's smoothed TCP round trip to `peer` (ns)
    fn rtt(&self, _peer: &NodeId) -> Option<u64> {
        None
    }
}

impl Wire for Net {
    fn stop(&self) { Net::stop(self) }
    fn node_id(&self) -> NodeId {
        self.node_id
    }
    fn pull_query(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id, height: u64) -> u64 {
        Net::pull_query(self, peer, chain, req, deadline, block, height)
    }
    fn get(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id) -> u64 {
        Net::get(self, peer, chain, req, deadline, block)
    }
    fn get_ancestors(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, block: Id) -> u64 {
        Net::get_ancestors(self, peer, chain, req, deadline, block)
    }
    fn put(&self, peer: NodeId, chain: ChainId, req: u32, container: &[u8]) -> u64 {
        Net::put(self, peer, chain, req, container)
    }
    fn get_accepted_frontier(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration) -> u64 {
        Net::get_accepted_frontier(self, peer, chain, req, deadline)
    }
    fn get_accepted(&self, peer: NodeId, chain: ChainId, req: u32, deadline: Duration, ids: &[Id]) -> u64 {
        Net::get_accepted(self, peer, chain, req, deadline, ids)
    }
    fn app_gossip(&self, peers: &[NodeId], chain: ChainId, bytes: &[u8]) -> Vec<(NodeId, u64)> {
        Net::app_gossip(self, peers, chain, bytes)
    }
    fn gossip_if(&self, peer: NodeId, chain: ChainId, bytes: &[u8], ready: &dyn Fn() -> bool) -> Option<u64> {
        Net::gossip_if(self, peer, chain, bytes, ready)
    }
    fn want_peers(&self, ids: &[NodeId]) {
        Net::want_peers(self, ids)
    }
    fn is_up(&self, peer: &NodeId) -> bool {
        Net::is_up(self, peer)
    }
    fn stats(&self) -> Stats {
        Net::stats(self)
    }
    fn rtt(&self, peer: &NodeId) -> Option<u64> {
        Net::rtt(self, peer).filter(|r| r.srtt_us > 0).map(|r| r.srtt_us as u64 * 1000)
    }
}
