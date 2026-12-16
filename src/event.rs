//! Login event and the dataset that holds a log.

/// One login: `user` logged in from host `src` to host `dst` at time `t` (seconds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub t: u64,
    pub user: u32,
    pub src: u32,
    pub dst: u32,
}

/// A log of events sorted by time, with the ground truth of the generator.
#[derive(Clone, Debug, Default)]
pub struct Dataset {
    /// Sorted by `t` ascending.
    pub events: Vec<Event>,
    /// `labels[i]` is true when event `i` belongs to an injected attack.
    pub labels: Vec<bool>,
    pub n_hosts: usize,
    /// Domain controllers; every injected attack ends on one.
    pub critical: Vec<u32>,
}

impl Dataset {
    /// Sort events (and their labels) by time. Stable, so equal times keep their order.
    pub fn sort_by_time(&mut self) {
        let mut idx: Vec<usize> = (0..self.events.len()).collect();
        idx.sort_by_key(|&i| self.events[i].t);
        self.events = idx.iter().map(|&i| self.events[i]).collect();
        self.labels = idx.iter().map(|&i| self.labels[i]).collect();
    }
}
