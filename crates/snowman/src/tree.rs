//! The snowball tree, `snow/consensus/snowball/tree.go`, kept identical in
//! structure: a modified patricia tree of unary and binary snowflake nodes over
//! the 256 bits of the choice IDs.
//!
//! Go returns a replacement node from `RecordPoll` and the parents keep their
//! old pointer unless they finalize too (tree.go:436-443 and :545-551). Rust
//! owns the nodes, so `record_poll` returns the path to the replacement node
//! instead, and the root or a binary parent follows that path exactly where Go
//! uses the returned node.

use crate::bag::Bag;
use crate::ids::{equal_subset, first_difference_subset, Id, NUM_BITS};
use crate::params::Parameters;
use crate::snowflake::{single_termination_condition, BinarySnowflake, UnarySnowflake};

/// `snowball.NewTree` with `SnowflakeFactory`.
#[derive(Debug)]
pub struct Tree {
    node: Box<Node>,
    alpha_preference: usize,
    alpha_confidence: usize,
    beta: usize,
    should_reset: bool,
}

#[derive(Debug)]
enum Node {
    Unary(UnaryNode),
    Binary(BinaryNode),
}

#[derive(Debug)]
struct UnaryNode {
    preference: Id,
    decided_prefix: usize,
    common_prefix: usize,
    snow: UnarySnowflake,
    should_reset: bool,
    child: Option<Box<Node>>,
}

#[derive(Debug)]
struct BinaryNode {
    preferences: [Id; 2],
    bit: usize,
    snow: BinarySnowflake,
    should_reset: [bool; 2],
    children: [Option<Box<Node>>; 2],
}

/// Path from a node to the node Go's `RecordPoll` returned. `None` means the
/// node itself.
type Ret = Option<Vec<usize>>;

struct Ctx {
    alpha_preference: usize,
    alpha_confidence: usize,
    beta: usize,
}

impl Ctx {
    fn new_unary(&self) -> UnarySnowflake {
        UnarySnowflake::new(self.alpha_preference, single_termination_condition(self.alpha_confidence, self.beta))
    }
}

impl Tree {
    pub fn new(params: &Parameters, choice: Id) -> Tree {
        let ctx = Ctx { alpha_preference: params.alpha_preference, alpha_confidence: params.alpha_confidence, beta: params.beta };
        let node = Box::new(Node::Unary(UnaryNode {
            preference: choice,
            decided_prefix: 0,
            common_prefix: NUM_BITS,
            snow: ctx.new_unary(),
            should_reset: false,
            child: None,
        }));
        Tree { node, alpha_preference: ctx.alpha_preference, alpha_confidence: ctx.alpha_confidence, beta: ctx.beta, should_reset: false }
    }

    fn ctx(&self) -> Ctx {
        Ctx { alpha_preference: self.alpha_preference, alpha_confidence: self.alpha_confidence, beta: self.beta }
    }

    pub fn preference(&self) -> Id {
        self.node.preference()
    }

    pub fn finalized(&self) -> bool {
        self.node.finalized()
    }

    /// tree.go:59-65.
    pub fn add(&mut self, choice: Id) {
        let prefix = self.node.decided_prefix();
        if equal_subset(0, prefix, &self.preference(), &choice) {
            let ctx = self.ctx();
            let node = std::mem::replace(&mut self.node, placeholder());
            self.node = node.add(choice, &ctx);
        }
    }

    /// tree.go:67-87.
    pub fn record_poll(&mut self, votes: &Bag<Id>) -> bool {
        let decided_prefix = self.node.decided_prefix();
        let preference = self.preference();
        let filtered = votes.filter(|id| equal_subset(0, decided_prefix, &preference, id));
        let ap = self.alpha_preference;
        let (ret, successful) = self.node.record_poll(&filtered, self.should_reset, ap);
        if let Some(path) = ret {
            let node = std::mem::replace(&mut self.node, placeholder());
            self.node = extract(node, &path);
        }
        self.should_reset = false;
        successful
    }

    pub fn record_unsuccessful_poll(&mut self) {
        self.should_reset = true;
    }

    /// The same text as Go's `Tree.String()` (tree.go:93-122), for tests.
    pub fn to_go_string(&self) -> String {
        let mut out = String::new();
        let mut stack: Vec<(String, &Node)> = vec![(String::new(), &self.node)];
        while let Some((prefix, node)) = stack.pop() {
            out.push_str(&prefix);
            let next = format!("{prefix}    ");
            match node {
                Node::Unary(u) => {
                    out.push_str(&format!("{} Bits = [{}, {})\n", u.snow, u.decided_prefix, u.common_prefix));
                    if let Some(c) = &u.child {
                        stack.push((next, c));
                    }
                }
                Node::Binary(b) => {
                    out.push_str(&format!("{} Bit = {}\n", b.snow, b.bit));
                    if let (Some(c1), Some(c0)) = (&b.children[1], &b.children[0]) {
                        stack.push((next.clone(), c1));
                        stack.push((next, c0));
                    } else if b.children[0].is_some() || b.children[1].is_some() {
                        // Go's Printable checks only children[0] and would
                        // then print a nil child; this cannot happen.
                        unreachable!("binary node with one child");
                    }
                }
            }
        }
        out.trim_end_matches('\n').to_string()
    }
}

fn placeholder() -> Box<Node> {
    Box::new(Node::Unary(UnaryNode {
        preference: Id::EMPTY,
        decided_prefix: 0,
        common_prefix: 0,
        snow: UnarySnowflake::new(0, Vec::new()),
        should_reset: false,
        child: None,
    }))
}

fn extract(mut node: Box<Node>, path: &[usize]) -> Box<Node> {
    for &step in path {
        node = match *node {
            Node::Unary(u) => u.child.expect("path through a nil unary child"),
            Node::Binary(mut b) => b.children[step].take().expect("path through a nil binary child"),
        };
    }
    node
}

fn follow<'a>(mut node: &'a Node, path: &[usize]) -> &'a Node {
    for &step in path {
        node = match node {
            Node::Unary(u) => u.child.as_deref().expect("path through a nil unary child"),
            Node::Binary(b) => b.children[step].as_deref().expect("path through a nil binary child"),
        };
    }
    node
}

impl Node {
    fn preference(&self) -> Id {
        match self {
            Node::Unary(u) => u.preference,
            Node::Binary(b) => b.preferences[b.snow.preference()],
        }
    }

    fn decided_prefix(&self) -> usize {
        match self {
            Node::Unary(u) => u.decided_prefix,
            Node::Binary(b) => b.bit,
        }
    }

    fn finalized(&self) -> bool {
        match self {
            Node::Unary(u) => u.snow.finalized(),
            Node::Binary(b) => b.snow.finalized(),
        }
    }

    fn add(self: Box<Self>, choice: Id, ctx: &Ctx) -> Box<Node> {
        match *self {
            Node::Unary(u) => unary_add(u, choice, ctx),
            Node::Binary(mut b) => {
                // tree.go:497-511
                let bit = choice.bit(b.bit);
                if let Some(child) = b.children[bit].take() {
                    b.children[bit] = Some(child.add(choice, ctx));
                }
                Box::new(Node::Binary(b))
            }
        }
    }

    fn record_poll(&mut self, votes: &Bag<Id>, reset: bool, ap: usize) -> (Ret, bool) {
        match self {
            Node::Unary(u) => {
                // tree.go:408-449
                if reset {
                    u.snow.record_unsuccessful_poll();
                    u.should_reset = true;
                }
                let num_votes = votes.len();
                if num_votes < ap {
                    u.snow.record_unsuccessful_poll();
                    u.should_reset = true;
                    return (None, false);
                }
                u.snow.record_poll(num_votes);
                if let Some(child) = u.child.as_mut() {
                    let (child_ret, _) = child.record_poll(votes, u.should_reset, ap);
                    if u.snow.finalized() {
                        let mut path = vec![0];
                        path.extend(child_ret.unwrap_or_default());
                        return (Some(path), true);
                    }
                    // Go reads the old child pointer here, not the returned node.
                    u.preference = child.preference();
                }
                u.should_reset = false;
                (None, true)
            }
            Node::Binary(b) => {
                // tree.go:513-555
                let split = votes.split(|id| id.bit(b.bit) == 1);
                let bit = if split[1].len() >= ap { 1 } else { 0 };
                if reset {
                    b.snow.record_unsuccessful_poll();
                    b.should_reset[bit] = true;
                }
                b.should_reset[1 - bit] = true;
                let pruned = &split[bit];
                let num_votes = pruned.len();
                if num_votes < ap {
                    b.snow.record_unsuccessful_poll();
                    b.should_reset[bit] = true;
                    return (None, false);
                }
                b.snow.record_poll(num_votes, bit);
                if let Some(child) = b.children[bit].as_mut() {
                    let (child_ret, _) = child.record_poll(pruned, b.should_reset[bit], ap);
                    let child_path = child_ret.unwrap_or_default();
                    if b.snow.finalized() {
                        let mut path = vec![bit];
                        path.extend(child_path);
                        return (Some(path), true);
                    }
                    // Go reads the returned node here.
                    b.preferences[bit] = follow(child, &child_path).preference();
                }
                b.should_reset[bit] = false;
                (None, true)
            }
        }
    }
}

/// tree.go:328-406, the five cases.
fn unary_add(mut u: UnaryNode, new_choice: Id, ctx: &Ctx) -> Box<Node> {
    if u.snow.finalized() {
        return Box::new(Node::Unary(u));
    }
    let index = match first_difference_subset(u.decided_prefix, u.common_prefix, &u.preference, &new_choice) {
        None => {
            if let Some(child) = u.child.take() {
                u.child = Some(child.add(new_choice, ctx));
            }
            return Box::new(Node::Unary(u));
        }
        Some(i) => i,
    };

    let bit = u.preference.bit(index);
    let mut b = BinaryNode {
        preferences: [Id::EMPTY; 2],
        bit: index,
        snow: u.snow.extend(bit),
        should_reset: [u.should_reset, u.should_reset],
        children: [None, None],
    };
    b.preferences[bit] = u.preference;
    b.preferences[1 - bit] = new_choice;

    let new_child = Box::new(Node::Unary(UnaryNode {
        preference: new_choice,
        decided_prefix: index + 1,
        common_prefix: NUM_BITS,
        snow: ctx.new_unary(),
        should_reset: false,
        child: None,
    }));

    if u.decided_prefix + 1 == u.common_prefix {
        // Case 2
        let has_child = u.child.is_some();
        b.children[bit] = u.child.take();
        if has_child {
            b.children[1 - bit] = Some(new_child);
        }
        Box::new(Node::Binary(b))
    } else if index == u.decided_prefix {
        // Case 3
        u.decided_prefix += 1;
        b.children[bit] = Some(Box::new(Node::Unary(u)));
        b.children[1 - bit] = Some(new_child);
        Box::new(Node::Binary(b))
    } else if index + 1 == u.common_prefix {
        // Case 4
        u.common_prefix -= 1;
        let has_child = u.child.is_some();
        b.children[bit] = u.child.take();
        if has_child {
            b.children[1 - bit] = Some(new_child);
        }
        u.child = Some(Box::new(Node::Binary(b)));
        Box::new(Node::Unary(u))
    } else {
        // Case 5
        let original_decided_prefix = u.decided_prefix;
        u.decided_prefix = index + 1;
        let preference = u.preference;
        let snow = u.snow.clone_unary();
        b.children[bit] = Some(Box::new(Node::Unary(u)));
        b.children[1 - bit] = Some(new_child);
        Box::new(Node::Unary(UnaryNode {
            preference,
            decided_prefix: original_decided_prefix,
            common_prefix: index,
            snow,
            should_reset: false,
            child: Some(Box::new(Node::Binary(b))),
        }))
    }
}
