
# *Detecting and analyzing Lateral Movement Login Chains in Authentication Logs: DFS vs DP*


| File | What it does |
|---|---|
| `src/event.rs` | Login event `(t, user, src, dst)` and the dataset (events sorted by time, attack labels) |
| `src/rng.rs` | SplitMix64 random number generator, so each seed gives the same log |
| `src/synth.rs` | Synthetic organisation log with 20 injected 5-hop attacks |
| `src/dfs.rs` | Brute force: backward depth first search, with a call budget |
| `src/dp.rs` | Improved: dynamic programming with a sorted deque for each host |
| `src/main.rs` | The experiments: scale, density, k, delta, detection |
| `src/tests.rs` | The 4 tests listed in the report (`cargo test --release`) |
| `scripts/plot.py` | Draws Figs. 1–4 of the report from `results/all.csv` |

## Run

```
cargo run --release -- all        # scale, density, k and delta -> results/all.csv
cargo run --release -- detection  # detection quality          -> results/detection.csv
cargo run --release -- scale --quick
```

Then draw the figures (needs Python with matplotlib):

```
python scripts/plot.py results/all.csv figures/
```

This writes `runtime_scale`, `runtime_k`, `runtime_delta` and `runtime_density` (.png and .pdf) into `figures/`.

Each experiment can also be run on its own: `scale`, `density`, `k`, `delta`.
`--quick` uses smaller inputs. Times are medians of 5 runs; a run that takes more than 5 s is done once.
The DFS stops after 3×10⁹ recursive calls (`completed = false`).
