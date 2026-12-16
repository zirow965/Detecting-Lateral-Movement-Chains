//! Brute force: backward depth first search.
//!
//! For each event `e`, `go(e)` tries every predecessor of `e` (arrivals at
//! `e.s` in the window e.t - delta <= t < e.t), then every predecessor of
//! that one, with no depth limit and no memo. Cost O(E * max(1, d)^(L-1) * log E).

use crate::event::Event;

/// Per host: arrivals `(t, event index)` sorted by time (ARR in the report).
pub struct Arrivals(Vec<Vec<(u64, u32)>>);

impl Arrivals {
    /// `events` must be sorted by `t`.
    pub fn build(events: &[Event], n_hosts: usize) -> Self {
        let mut arr = vec![Vec::new(); n_hosts];
        for (i, e) in events.iter().enumerate() {
            arr[e.dst as usize].push((e.t, i as u32));
        }
        Arrivals(arr)
    }

    /// Predecessors of an event leaving `src` at time `t`: two binary searches.
    pub fn preds(&self, src: u32, t: u64, delta: u64) -> &[(u64, u32)] {
        let a = &self.0[src as usize];
        let lo = a.partition_point(|&(ta, _)| ta + delta < t);
        let hi = a.partition_point(|&(ta, _)| ta < t);
        &a[lo..hi]
    }
}

pub struct DfsResult {
    /// Longest chain length ending at each event (valid only if `completed`).
    pub len: Vec<u32>,
    /// Number of recursive calls made.
    pub calls: u64,
    /// False if the call budget ran out first.
    pub completed: bool,
}

/// L(e) for every event. Stops after `budget` recursive calls.
pub fn longest_chains(events: &[Event], n_hosts: usize, delta: u64, budget: u64) -> DfsResult {
    let arr = Arrivals::build(events, n_hosts);
    let mut calls = 0u64;

    fn go(e: usize, events: &[Event], arr: &Arrivals, delta: u64, calls: &mut u64, budget: u64) -> Option<u32> {
        *calls += 1;
        if *calls > budget {
            return None;
        }
        let ev = events[e];
        let mut best = 0;
        for &(_, p) in arr.preds(ev.src, ev.t, delta) {
            best = best.max(go(p as usize, events, arr, delta, calls, budget)?);
        }
        Some(best + 1)
    }

    let mut len = vec![0u32; events.len()];
    for e in 0..events.len() {
        match go(e, events, &arr, delta, &mut calls, budget) {
            Some(l) => len[e] = l,
            None => return DfsResult { len, calls, completed: false },
        }
    }
    DfsResult { len, calls, completed: true }
}

/// Average and maximum number of predecessors per event (avg. d and d).
pub fn pred_stats(events: &[Event], n_hosts: usize, delta: u64) -> (f64, usize) {
    let arr = Arrivals::build(events, n_hosts);
    let (mut sum, mut max) = (0usize, 0usize);
    for e in events {
        let c = arr.preds(e.src, e.t, delta).len();
        sum += c;
        max = max.max(c);
    }
    (sum as f64 / events.len().max(1) as f64, max)
}
