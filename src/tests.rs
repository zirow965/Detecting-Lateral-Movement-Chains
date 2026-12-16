use crate::event::Event;
use crate::synth::{generate, GenConfig};
use crate::{dfs, dp};

fn ev(t: u64, src: u32, dst: u32) -> Event {
    Event { t, user: 0, src, dst }
}

/// Events with the same time stamp are not chained together (p.t < e.t is strict).
#[test]
fn equal_timestamps_are_not_chained() {
    let events = vec![ev(100, 0, 1), ev(100, 1, 2)];
    assert_eq!(dp::longest_chains(&events, 3, 3600).len, vec![1, 1]);
    assert_eq!(dfs::longest_chains(&events, 3, 3600, u64::MAX).len, vec![1, 1]);
}

/// A gap of exactly delta is allowed between events in a chain; delta + 1 is not.
#[test]
fn gap_of_exactly_delta_is_allowed() {
    let events = vec![ev(0, 0, 1), ev(3600, 1, 2), ev(7201, 2, 3)];
    assert_eq!(dp::longest_chains(&events, 4, 3600).len, vec![1, 2, 1]);
    assert_eq!(dfs::longest_chains(&events, 4, 3600, u64::MAX).len, vec![1, 2, 1]);
}

/// On 30 randomly generated inputs, the DP gives the same chain length for
/// every event as the exhaustive search (DFS with no budget).
#[test]
fn dp_matches_exhaustive_search_on_30_inputs() {
    for seed in 0..30 {
        let cfg = GenConfig {
            n_events: 300, n_workstations: 12, n_servers: 4, n_dcs: 1, n_admins: 2,
            duration: 4 * 3600, n_attacks: 2, attack_len: 4, delta: 1800, seed,
        };
        let ds = generate(&cfg);
        let d = dfs::longest_chains(&ds.events, ds.n_hosts, cfg.delta, u64::MAX);
        assert!(d.completed);
        assert_eq!(dp::longest_chains(&ds.events, ds.n_hosts, cfg.delta).len, d.len, "seed {seed}");
    }
}

/// Attack chains inserted into the input are found: the last hop of every
/// attack ends a chain of at least attack_len hops.
#[test]
fn injected_attacks_are_found() {
    let cfg = GenConfig { n_events: 20_000, n_attacks: 10, attack_len: 5, ..Default::default() };
    let ds = generate(&cfg);
    let r = dp::longest_chains(&ds.events, ds.n_hosts, cfg.delta);
    let ends: Vec<usize> = (0..ds.events.len())
        .filter(|&i| ds.labels[i] && ds.events[i].dst < cfg.n_dcs)
        .collect();
    assert_eq!(ends.len(), cfg.n_attacks as usize);
    for i in ends {
        assert!(r.len[i] >= cfg.attack_len, "attack end {i} has length {}", r.len[i]);
    }
}
