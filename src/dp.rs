//! Improved strategy: dynamic programming with a sorted deque for each host.
//!
//! L(e) = 1 + max { L(p) : p.d = e.s, 0 < e.t - p.t <= delta }, or 1 with no predecessors.
//!
//! Each host keeps a deque of arrivals (t, L, event) in time order with L
//! decreasing from front to back. Insert: pop from the back every entry with
//! L <= L_new. Query: pop from the front every entry older than delta; the
//! front is then the maximum. Each event is pushed and popped at most once,
//! so the scan is O(E) after the O(E log E) sort.
//!
//! Events with the same time stamp form a group: all are queried first, then
//! all are added, so p.t < e.t holds strictly.

use crate::event::Event;
use std::collections::VecDeque;

pub const NONE: u32 = u32::MAX;

pub struct DpResult {
    /// `len[i]` = length of the longest chain ending at event `i`.
    pub len: Vec<u32>,
    /// `parent[i]` = predecessor on that chain, or `NONE`.
    pub parent: Vec<u32>,
}

/// `events` must be sorted by `t`.
pub fn longest_chains(events: &[Event], n_hosts: usize, delta: u64) -> DpResult {
    let n = events.len();
    let mut len = vec![0u32; n];
    let mut parent = vec![NONE; n];
    // W[h]: (arrival time, chain length, event index)
    let mut w: Vec<VecDeque<(u64, u32, u32)>> = vec![VecDeque::new(); n_hosts];

    let mut i = 0;
    while i < n {
        let t = events[i].t;
        let mut j = i;
        while j < n && events[j].t == t {
            j += 1;
        }
        // 1) query every event of this time group
        for e in i..j {
            let q = &mut w[events[e].src as usize];
            while q.front().is_some_and(|&(tf, _, _)| t - tf > delta) {
                q.pop_front();
            }
            match q.front() {
                Some(&(_, lf, p)) => {
                    len[e] = lf + 1;
                    parent[e] = p;
                }
                None => len[e] = 1,
            }
        }
        // 2) then add them as arrivals at their destination
        for e in i..j {
            let q = &mut w[events[e].dst as usize];
            while q.back().is_some_and(|&(_, lb, _)| lb <= len[e]) {
                q.pop_back();
            }
            q.push_back((t, len[e], e as u32));
        }
        i = j;
    }
    DpResult { len, parent }
}

/// Reported chains: one per flagged event (L >= k) that no other flagged event
/// extends, rebuilt by following parent pointers (oldest event first).
pub fn reported_chains(r: &DpResult, k: u32) -> Vec<Vec<usize>> {
    let n = r.len.len();
    let mut extended = vec![false; n];
    for i in 0..n {
        let p = r.parent[i];
        if r.len[i] >= k && p != NONE && r.len[p as usize] >= k {
            extended[p as usize] = true;
        }
    }
    (0..n)
        .filter(|&i| r.len[i] >= k && !extended[i])
        .map(|e| {
            let mut chain = vec![e];
            let mut cur = r.parent[e];
            while cur != NONE {
                chain.push(cur as usize);
                cur = r.parent[cur as usize];
            }
            chain.reverse();
            chain
        })
        .collect()
}
