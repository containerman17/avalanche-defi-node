use super::*;
use week::{ADDRESS, TOPIC};

/// Empty address and topic alternatives are wildcards. A wildcard position
/// still requires the log to have a topic at that position.
#[derive(Debug, Default, Clone)]
pub struct LogFilter {
    pub addresses: Vec<Address>,
    pub topics: Vec<Vec<Hash>>,
}

impl LogFilter {
    pub fn matches(&self, log: &Log) -> bool {
        (self.addresses.is_empty() || self.addresses.contains(&log.address))
            && log.topics.len() >= self.topics.len()
            && self.topics.iter().zip(&log.topics).all(|(options, topic)| options.is_empty() || options.contains(topic))
    }
}

impl History {
    /// Visit matching logs in execution order. The height range is inclusive.
    /// Log indices are relative to the block, including logs excluded by the filter.
    pub fn visit_logs(
        &self,
        first: u64,
        last: u64,
        filter: &LogFilter,
        mut visit: impl FnMut(&StoredReceipt, u32, &Log) -> Result<()>,
    ) -> Result<()> {
        ensure!(first > 0 && first <= last && filter.topics.len() <= 4, "invalid log filter");
        let weeks = self.weeks();
        for w in covered(&weeks, first - 1, last)? {
            let start = w.meta(first.max(w.range.first))?.first_tx;
            let end = w.meta(last.min(w.range.last))?.end_tx;
            for n in (start..end).step_by(4096) {
                let stop = end.min(n.saturating_add(4096));
                let mut candidates = vec![true; (stop - n) as usize];
                if !filter.addresses.is_empty() {
                    intersect(w, n, stop, &mut candidates, &[ADDRESS], &filter.addresses)?;
                }
                for (j, topics) in filter.topics.iter().enumerate() {
                    if !topics.is_empty() {
                        intersect(w, n, stop, &mut candidates, &[TOPIC, j as u8], topics)?;
                    }
                }
                for (offset, found) in candidates.into_iter().enumerate() {
                    if !found {
                        continue;
                    }
                    let row = w.receipt(n + offset as u64)?;
                    ensure!((first..=last).contains(&row.height), "log outside requested range");
                    // Distinct logs in one receipt can jointly satisfy all the postings.
                    for (j, log) in row.receipt.logs.iter().enumerate() {
                        if filter.matches(log) {
                            let index = row.first_log.checked_add(j.try_into()?).context("log index overflow")?;
                            visit(&row, index, log)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

// Bound working memory even for a wildcard scan of the entire archive.
fn intersect<const N: usize>(w: &Week, from: u64, end: u64, hits: &mut [bool], prefix: &[u8], options: &[[u8; N]]) -> Result<()> {
    let mut union = vec![false; hits.len()];
    for key in options {
        let start = [prefix, key, &from.to_be_bytes()].concat();
        let stop = [prefix, key, &end.to_be_bytes()].concat();
        for row in w.table.range(start..stop) {
            let k = row.key()?;
            let n = u64::from_be_bytes(k[prefix.len() + N..].try_into()?);
            union[(n - from) as usize] = true;
        }
    }
    for (candidate, matched) in hits.iter_mut().zip(union) {
        *candidate &= matched;
    }
    Ok(())
}
