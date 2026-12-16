//! CCS 501: lateral movement login chains on synthetic authentication logs.
//! Runs brute force DFS and the DP on the same synthetic inputs and writes
//! one CSV row per (configuration, algorithm).
//!
//! Usage: cargo run --release -- <experiment> [out.csv] [--quick]
//!   experiments: scale | density | k | delta | detection | all
//!   (detection writes its own CSV layout and is not part of `all`)
//!
//! Timing: std::time::Instant around the algorithm call only (input already
//! generated and time-sorted; sort cost recorded separately as algo "sort").
//! Each point repeated; median, min, max reported. DFS runs with a call budget;
//! a run that exceeds it is recorded with completed=false (did not finish).

mod dfs;
mod dp;
mod event;
mod rng;
mod synth;
#[cfg(test)]
mod tests;

use event::Dataset;
use synth::{generate, GenConfig};
use std::collections::HashSet;
use std::fs::{create_dir_all, OpenOptions};
use std::hint::black_box;
use std::io::Write;
use std::path::PathBuf;
use std::time::Instant;

const DFS_BUDGET: u64 = 3_000_000_000; // recursive calls, roughly a few minutes

struct Row {
    experiment: &'static str,
    n_events: usize,
    n_hosts: usize,
    delta: u64,
    k: u32,
    algo: &'static str,
    median: f64,
    min: f64,
    max: f64,
    calls: u64,
    completed: bool,
    flagged: usize,
    avg_d: f64,
    max_d: usize,
    extra: String,
}

const HEADER: &str = "experiment,n_events,n_hosts,delta,k,algo,median_s,min_s,max_s,calls,completed,flagged,avg_d,max_d,extra";

fn write_row(out: &PathBuf, r: &Row) {
    let mut f = OpenOptions::new().append(true).create(true).open(out).unwrap();
    writeln!(
        f,
        "{},{},{},{},{},{},{:.6},{:.6},{:.6},{},{},{},{:.3},{},{}",
        r.experiment, r.n_events, r.n_hosts, r.delta, r.k, r.algo, r.median, r.min, r.max,
        r.calls, r.completed, r.flagged, r.avg_d, r.max_d, r.extra
    )
    .unwrap();
    eprintln!(
        "{:9} n={:>9} d={:>7.2} k={} {:5} median={:>10.4}s calls={:>12} done={} flagged={}",
        r.experiment, r.n_events, r.avg_d, r.k, r.algo, r.median, r.calls, r.completed, r.flagged
    );
}

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[v.len() / 2], v[0], v[v.len() - 1])
}

/// Times the DP and the DFS baseline on one dataset. Returns whether the DFS
/// finished (callers stop growing the DFS series once it does not).
fn run_pair(out: &PathBuf, exp: &'static str, ds: &Dataset, delta: u64, k: u32, run_dfs: bool, reps: usize) -> bool {
    let (avg_d, max_d) = dfs::pred_stats(&ds.events, ds.n_hosts, delta);
    let base = |algo, (median, min, max), calls, completed, flagged| Row {
        experiment: exp, n_events: ds.events.len(), n_hosts: ds.n_hosts, delta, k, algo,
        median, min, max, calls, completed, flagged, avg_d, max_d, extra: String::new(),
    };

    // sort cost (shared preprocessing): shuffle-free re-sort of a copy
    let mut times = Vec::new();
    for _ in 0..reps {
        let mut c = ds.clone();
        c.events.reverse();
        c.labels.reverse();
        let t0 = Instant::now();
        c.sort_by_time();
        times.push(t0.elapsed().as_secs_f64());
        black_box(&c);
    }
    write_row(out, &base("sort", stats(times), 0, true, 0));

    let mut times = Vec::new();
    let mut flagged = 0;
    for _ in 0..reps {
        let t0 = Instant::now();
        let r = dp::longest_chains(&ds.events, ds.n_hosts, delta);
        times.push(t0.elapsed().as_secs_f64());
        flagged = r.len.iter().filter(|&&l| l >= k).count();
        black_box(&r);
    }
    write_row(out, &base("dp", stats(times), ds.events.len() as u64, true, flagged));

    let mut finished = false;
    if run_dfs {
        let mut times = Vec::new();
        let (mut calls, mut completed, mut dflag) = (0, true, 0);
        for rep in 0..reps {
            let t0 = Instant::now();
            let r = dfs::longest_chains(&ds.events, ds.n_hosts, delta, DFS_BUDGET);
            let el = t0.elapsed().as_secs_f64();
            times.push(el);
            calls = r.calls;
            completed = r.completed;
            dflag = r.len.iter().filter(|&&l| l >= k).count();
            if completed {
                assert_eq!(dflag, flagged, "DFS and DP disagree");
            }
            if !completed || (rep == 0 && el > 5.0) {
                break; // one rep is enough for slow runs
            }
        }
        write_row(out, &base("dfs", stats(times), calls, completed, dflag));
        finished = completed;
    }
    finished
}

fn org(n_events: usize, duration: u64, seed: u64) -> GenConfig {
    GenConfig { n_events, duration, n_attacks: 20, attack_len: 5, seed, ..Default::default() }
}

/// Fixed organisation and fixed event rate (100k logons/day); log duration grows.
fn exp_scale(out: &PathBuf, quick: bool) {
    let sizes: &[usize] = if quick { &[1_000, 10_000, 100_000] } else {
        &[1_000, 3_000, 10_000, 30_000, 100_000, 300_000, 1_000_000, 3_000_000, 10_000_000]
    };
    let mut on = true;
    for &n in sizes {
        let days = (n as f64 / 100_000.0).max(1.0 / 24.0);
        let ds = generate(&org(n, (days * 86_400.0) as u64, 1));
        let f = run_pair(out, "scale", &ds, 3600, 3, on, 5); on = on && f;
    }
}

/// Fixed organisation and fixed one-day duration; more events per day => denser windows => larger d.
fn exp_density(out: &PathBuf, quick: bool) {
    let sizes: &[usize] = if quick { &[10_000, 50_000, 200_000] } else {
        &[10_000, 25_000, 50_000, 100_000, 200_000, 400_000, 800_000, 1_600_000]
    };
    let mut on = true;
    for &n in sizes {
        let ds = generate(&org(n, 86_400, 2));
        let f = run_pair(out, "density", &ds, 3600, 4, on, 5); on = on && f;
    }
}

/// Fixed input; chain length threshold k grows.
fn exp_k(out: &PathBuf, quick: bool) {
    let ds = generate(&org(if quick { 50_000 } else { 200_000 }, 2 * 86_400, 3));
    let mut on = true;
    for k in 2..=8 {
        let f = run_pair(out, "k", &ds, 3600, k, on, 5); on = on && f;
    }
}

/// Fixed input; time window delta grows.
fn exp_delta(out: &PathBuf, quick: bool) {
    let ds = generate(&org(if quick { 50_000 } else { 200_000 }, 2 * 86_400, 4));
    let mut on = true;
    for delta in [300u64, 900, 1800, 3600, 7200, 14_400, 21_600] {
        let f = run_pair(out, "delta", &ds, delta, 3, on, 5); on = on && f;
    }
}

/// Detection quality on synthetic logs with known injected attacks.
/// Both chain algorithms are exact, so they flag the same events; this
/// checks that and measures what the shared answer catches.
/// An attack counts as detected when its final hop (the one onto a DC) has
/// chain length >= k. Writes its own CSV layout.
fn exp_detection(out: &PathBuf, quick: bool) {
    std::fs::write(out, "experiment,n_events,k,avg_d,attacks,attacks_detected,attack_events,attack_events_flagged,flagged,alerts,alerts_with_attack,dfs_agrees\n").unwrap();
    let mut cases: Vec<(&'static str, Dataset, u32)> = Vec::new();
    let sizes: &[usize] = if quick { &[10_000, 100_000] } else { &[10_000, 30_000, 100_000, 300_000, 1_000_000] };
    for &n in sizes {
        let days = (n as f64 / 100_000.0).max(1.0 / 24.0);
        cases.push(("scale", generate(&org(n, (days * 86_400.0) as u64, 1)), 3));
    }
    let dens: &[usize] = if quick { &[50_000, 200_000] } else { &[25_000, 100_000, 400_000, 1_600_000] };
    for &n in dens {
        cases.push(("density", generate(&org(n, 86_400, 2)), 3));
    }
    let kds = generate(&org(if quick { 50_000 } else { 200_000 }, 2 * 86_400, 3));
    for k in 2..=8 { cases.push(("k", kds.clone(), k)); }

    let delta = 3600;
    for (exp, ds, k) in &cases {
        let k = *k;
        let (avg_d, _) = dfs::pred_stats(&ds.events, ds.n_hosts, delta);
        let r = dp::longest_chains(&ds.events, ds.n_hosts, delta);
        let crit: HashSet<u32> = ds.critical.iter().copied().collect();
        let n = ds.events.len();
        let attack_idx: Vec<usize> = (0..n).filter(|&i| ds.labels[i]).collect();
        let finals: Vec<usize> = attack_idx.iter().copied().filter(|&i| crit.contains(&ds.events[i].dst)).collect();
        let detected: Vec<usize> = finals.iter().copied().filter(|&i| r.len[i] >= k).collect();
        let ae_flag = attack_idx.iter().filter(|&&i| r.len[i] >= k).count();
        let flagged = r.len.iter().filter(|&&l| l >= k).count();
        let reported = dp::reported_chains(&r, k);
        let with_attack = reported.iter().filter(|c| c.iter().any(|&i| ds.labels[i])).count();
        let en = if n <= 30_000 {
            let d = dfs::longest_chains(&ds.events, ds.n_hosts, delta, DFS_BUDGET);
            if d.completed { (d.len == r.len).to_string() } else { "budget".into() }
        } else { "skipped".into() };
        let line = format!("{exp},{n},{k},{avg_d:.3},{},{},{},{ae_flag},{flagged},{},{with_attack},{en}",
            finals.len(), detected.len(), attack_idx.len(), reported.len());
        eprintln!("{line}");
        let mut f = OpenOptions::new().append(true).open(out).unwrap();
        writeln!(f, "{line}").unwrap();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let exp = args.get(1).map(String::as_str).unwrap_or("all");
    let quick = args.iter().any(|a| a == "--quick");
    let out = PathBuf::from(
        args.iter().skip(2).find(|a| !a.starts_with("--")).cloned()
            .unwrap_or_else(|| format!("results/{exp}.csv")),
    );
    if let Some(p) = out.parent() { create_dir_all(p).ok(); }
    if exp == "detection" {
        exp_detection(&out, quick);
        eprintln!("wrote {}", out.display());
        return;
    }
    std::fs::write(&out, format!("{HEADER}\n")).unwrap();
    match exp {
        "scale" => exp_scale(&out, quick),
        "density" => exp_density(&out, quick),
        "k" => exp_k(&out, quick),
        "delta" => exp_delta(&out, quick),
        "all" => {
            exp_scale(&out, quick);
            exp_density(&out, quick);
            exp_k(&out, quick);
            exp_delta(&out, quick);
        }
        other => {
            eprintln!("unknown experiment {other}; use scale|density|k|delta|detection|all");
            std::process::exit(2);
        }
    }
    eprintln!("wrote {}", out.display());
}
