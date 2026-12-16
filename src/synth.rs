//! Seeded synthetic enterprise authentication log with injected attack chains.
//!
//! Purpose: controlled benchmark inputs (event count, window density, chain
//! length) with known ground truth. This is test infrastructure, not a model of
//! any specific network. Hosts have three roles: workstations, servers and
//! domain controllers (DCs). DCs are marked critical (attacks end on one).
//!
//! Benign traffic mix (per event):
//! * 55% user: home workstation -> server (popular servers chosen more often)
//! * 20% user: home workstation -> domain controller
//! * 10% service account: server -> server
//! * 10% administrator: any host -> server or workstation (creates benign chains)
//! *  5% user: workstation -> another workstation
//!
//! Attacks: start on a random workstation at a random time, hop through
//! `attack_len - 1` random workstations/servers with gaps in [60 s, delta/2],
//! and finish on a domain controller. Attackers switch accounts at random hops.

use crate::event::{Dataset, Event};
use crate::rng::SplitMix64;

#[derive(Clone, Debug)]
pub struct GenConfig {
    pub n_events: usize,
    pub n_workstations: u32,
    pub n_servers: u32,
    pub n_dcs: u32,
    pub n_admins: u32,
    /// Log duration in seconds.
    pub duration: u64,
    pub n_attacks: u32,
    /// Hops per injected attack chain.
    pub attack_len: u32,
    /// Window used to space attack hops (attack gaps are <= delta/2).
    pub delta: u64,
    pub seed: u64,
}

impl Default for GenConfig {
    fn default() -> Self {
        Self {
            n_events: 100_000,
            n_workstations: 2_000,
            n_servers: 200,
            n_dcs: 4,
            n_admins: 20,
            duration: 86_400,
            n_attacks: 10,
            attack_len: 5,
            delta: 3_600,
            seed: 42,
        }
    }
}

/// Host id layout: [0, dcs) DCs, [dcs, dcs+servers) servers, rest workstations.
/// User ids: [0, workstations) regular users (user i lives on workstation i),
/// then admins, then service accounts, then attacker accounts.
pub fn generate(cfg: &GenConfig) -> Dataset {
    let mut r = SplitMix64::new(cfg.seed);
    let dcs = cfg.n_dcs.max(1);
    let srv = cfg.n_servers.max(1);
    let ws = cfg.n_workstations.max(2);
    let n_hosts = (dcs + srv + ws) as usize;
    let dc = |i: u64| i as u32;
    let server = |i: u64| dcs + i as u32;
    let workstation = |i: u64| dcs + srv + i as u32;
    let admin_base = ws;
    let svc_base = ws + cfg.n_admins;
    let n_svc = 16u32;
    let atk_base = svc_base + n_svc;

    let attack_events = (cfg.n_attacks * cfg.attack_len) as usize;
    let benign = cfg.n_events.saturating_sub(attack_events);
    let mut events = Vec::with_capacity(cfg.n_events);
    let mut labels = Vec::with_capacity(cfg.n_events);

    for _ in 0..benign {
        let t = r.range(0, cfg.duration);
        let p = r.f64();
        let ev = if p < 0.55 {
            let u = r.range(0, ws as u64);
            Event { t, user: u as u32, src: workstation(u), dst: server(r.skewed(srv as u64)) }
        } else if p < 0.75 {
            let u = r.range(0, ws as u64);
            Event { t, user: u as u32, src: workstation(u), dst: dc(r.range(0, dcs as u64)) }
        } else if p < 0.85 {
            let a = r.range(0, srv as u64);
            let mut b = r.skewed(srv as u64);
            if b == a { b = (b + 1) % srv as u64; }
            Event { t, user: svc_base + r.range(0, n_svc as u64) as u32, src: server(a), dst: server(b) }
        } else if p < 0.95 {
            let admin = admin_base + r.range(0, cfg.n_admins.max(1) as u64) as u32;
            let src = r.range(0, n_hosts as u64) as u32;
            let mut dst = if r.f64() < 0.5 { server(r.range(0, srv as u64)) } else { workstation(r.range(0, ws as u64)) };
            if dst == src { dst = server((r.range(0, srv as u64) + 1) % srv as u64); }
            Event { t, user: admin, src, dst }
        } else {
            let u = r.range(0, ws as u64);
            let mut v = r.range(0, ws as u64);
            if v == u { v = (v + 1) % ws as u64; }
            Event { t, user: u as u32, src: workstation(u), dst: workstation(v) }
        };
        events.push(ev);
        labels.push(false);
    }

    for a in 0..cfg.n_attacks {
        let span = cfg.attack_len as u64 * cfg.delta;
        let mut t = r.range(0, cfg.duration.saturating_sub(span).max(1));
        let mut cur = workstation(r.range(0, ws as u64));
        let mut user = r.range(0, ws as u64) as u32; // starts with a stolen user credential
        for hop in 0..cfg.attack_len {
            let last = hop + 1 == cfg.attack_len;
            let mut next = if last {
                dc(r.range(0, dcs as u64))
            } else if r.f64() < 0.5 {
                workstation(r.range(0, ws as u64))
            } else {
                server(r.range(0, srv as u64))
            };
            if next == cur { next = if last { dc((next as u64 + 1) % dcs as u64) } else { workstation((r.range(0, ws as u64) + 1) % ws as u64) }; }
            if hop > 0 && r.f64() < 0.4 {
                user = atk_base + a; // switches to a harvested credential (e.g. admin)
            }
            events.push(Event { t, user, src: cur, dst: next });
            labels.push(true);
            cur = next;
            t += r.range(60, (cfg.delta / 2).max(61));
        }
    }

    let mut ds = Dataset { events, labels, n_hosts, critical: (0..dcs).collect() };
    ds.sort_by_time();
    ds
}
