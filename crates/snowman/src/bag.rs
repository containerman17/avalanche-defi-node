//! `utils/bag.Bag`: a multiset with a running size. The threshold feature of
//! the Go type is not used by Snowman and is left out.

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Clone, Debug, Default)]
pub struct Bag<T: Eq + Hash + Copy> {
    counts: HashMap<T, usize>,
    size: usize,
}

impl<T: Eq + Hash + Copy> PartialEq for Bag<T> {
    fn eq(&self, other: &Self) -> bool {
        self.size == other.size && self.counts == other.counts
    }
}

impl<T: Eq + Hash + Copy> Bag<T> {
    pub fn new() -> Self {
        Bag { counts: HashMap::new(), size: 0 }
    }

    pub fn of(elts: &[T]) -> Self {
        let mut b = Bag::new();
        for e in elts {
            b.add(*e);
        }
        b
    }

    pub fn add(&mut self, elt: T) {
        self.add_count(elt, 1);
    }

    /// A count of zero is ignored, as in Go.
    pub fn add_count(&mut self, elt: T, count: usize) {
        if count == 0 {
            return;
        }
        *self.counts.entry(elt).or_insert(0) += count;
        self.size += count;
    }

    pub fn count(&self, elt: &T) -> usize {
        self.counts.get(elt).copied().unwrap_or(0)
    }

    pub fn len(&self) -> usize {
        self.size
    }

    pub fn is_empty(&self) -> bool {
        self.size == 0
    }

    /// Distinct elements (any order).
    pub fn list(&self) -> impl Iterator<Item = &T> {
        self.counts.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&T, usize)> {
        self.counts.iter().map(|(k, v)| (k, *v))
    }

    pub fn remove(&mut self, elt: &T) {
        if let Some(c) = self.counts.remove(elt) {
            self.size -= c;
        }
    }

    pub fn filter(&self, f: impl Fn(&T) -> bool) -> Bag<T> {
        let mut out = Bag::new();
        for (k, v) in &self.counts {
            if f(k) {
                out.add_count(*k, *v);
            }
        }
        out
    }

    /// `[elements where f is false, elements where f is true]`.
    pub fn split(&self, f: impl Fn(&T) -> bool) -> [Bag<T>; 2] {
        let mut out = [Bag::new(), Bag::new()];
        for (k, v) in &self.counts {
            out[f(k) as usize].add_count(*k, *v);
        }
        out
    }
}
