//! Snowman consensus as avalanchego v1.15.3 implements it, for a node that
//! follows a linear chain and never proposes blocks. Pure: no network, no
//! clock, no threads, no randomness.
//!
//! - [`Snowman`]: `snow/consensus/snowman/topological.go` with the snowball
//!   tree (`snow/consensus/snowball/tree.go`) and snowflake instances.
//! - [`poll`]: the engine's poll set with early termination
//!   (`snow/consensus/snowman/poll`).
//! - [`bootstrapper`]: the bootstrapping polls (`snow/consensus/snowman/bootstrapper`).
//! - [`engine`]: the follower half of `snow/engine/snowman/engine.go`.

pub mod bag;
pub mod bootstrapper;
pub mod engine;
pub mod ids;
pub mod params;
pub mod poll;
pub mod snowflake;
pub mod topological;
pub mod tree;

pub use bag::Bag;
pub use ids::{Id, NodeId};
pub use poll::PollSet;
pub use params::{Parameters, DEFAULT_PARAMETERS};
pub use topological::{AddError, Decision, Snowman};
